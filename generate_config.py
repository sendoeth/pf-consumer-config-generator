#!/usr/bin/env python3
"""
Consumer Configuration Generator -- given a producer manifest and a risk
tier, derives a valid consumer_config.json with all thresholds backed by
producer data, then runs a readiness round-trip to verify the config passes.

Zero external dependencies -- Python 3.8+ stdlib only.

Usage:
    python3 generate_config.py \
        --manifest producer_fixtures/sendoeth/producer_manifest.json \
        --risk-tier CONSERVATIVE \
        --consumer-id my_quant_desk \
        -o config_generation_report.json --summary

    python3 generate_config.py \
        --manifest producer_fixtures/sendoeth/producer_manifest.json \
        --risk-tier MODERATE \
        --emit-config consumer_config.json \
        -o report.json

    python3 generate_config.py \
        --manifest producer_fixtures/sendoeth/producer_manifest.json \
        --risk-tier MODERATE \
        --compare-tiers \
        -o report.json --summary
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys
from datetime import datetime, timezone


# =========================================================================
# Constants
# =========================================================================

GENERATOR_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

# Readiness round-trip check weights and scoring (matching check_readiness.py)
CHECK_WEIGHTS = {
    "C01": 0.20,   # Trust Pre-Check
    "C02": 0.15,   # Backtest Viability
    "C03": 0.15,   # Calibration Adequacy
    "C04": 0.15,   # Monitoring Wiring
    "C05": 0.15,   # Configuration Consistency
    "C06": 0.10,   # Volume Sufficiency
    "C07": 0.10,   # Proof Freshness
}

HARD_GATES = {"C01"}
VERDICT_SCORES = {"PASS": 1.0, "WARN": 0.6, "FAIL": 0.0}
GRADE_THRESHOLDS = {"A": 0.85, "B": 0.70, "C": 0.50, "D": 0.30, "F": 0.0}

VALID_RISK_TOLERANCES = ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]
VALID_INTEGRATION_MODES = ["MANUAL", "SEMI_AUTOMATED", "AUTOMATED"]
VALID_ESCALATION_POLICIES = [
    "AUTO_PAUSE_ON_DEGRADED", "MANUAL_REVIEW", "ALERT_ONLY"]
VALID_TRUST_VERDICTS = ["ADOPT", "ADOPT_WITH_CAVEATS", "WAIT", "AVOID"]


# =========================================================================
# Helpers
# =========================================================================

def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_str(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_get(d, *keys, default=None):
    current = d
    for k in keys:
        if isinstance(current, dict):
            current = current.get(k, default)
        else:
            return default
    return current


def _score_to_grade(score):
    for g in ["A", "B", "C", "D"]:
        if score >= GRADE_THRESHOLDS[g]:
            return g
    return "F"


def _is_semver(s):
    return bool(re.match(r'^\d+\.\d+\.\d+$', str(s)))


def _parse_iso(s):
    if not s or not isinstance(s, str):
        return None
    try:
        cleaned = s.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except (ValueError, TypeError):
        return None


def _load_json(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def _report_id(content_hash):
    return "CCG-{}".format(content_hash[:12].upper())


# =========================================================================
# RiskTierPolicy
# =========================================================================

class RiskTierPolicy:
    """Defines the 3 risk tiers with all threshold parameters."""

    RISK_TIERS = {
        "CONSERVATIVE": {
            "integration_mode": "SEMI_AUTOMATED",
            "confidence_floor_base": 0.60,
            "confidence_ece_multiplier": 5,
            "confidence_cap": 0.90,
            "position_cap": 0.05,
            "kelly_fraction": 0.25,
            "drift_hours": 6,
            "freshness_hours": 12,
            "escalation_policy": "AUTO_PAUSE_ON_DEGRADED",
            "alert_channels": ["webhook", "email"],
            "accuracy_ci_multiplier": 1.0,
            "trust_floor": 0.50,
            "symbol_accuracy_floor": 0.50,
            "min_per_symbol_n": 100,
        },
        "MODERATE": {
            "integration_mode": "AUTOMATED",
            "confidence_floor_base": 0.50,
            "confidence_ece_multiplier": 3,
            "confidence_cap": 0.80,
            "position_cap": 0.10,
            "kelly_fraction": 0.50,
            "drift_hours": 12,
            "freshness_hours": 24,
            "escalation_policy": "MANUAL_REVIEW",
            "alert_channels": ["webhook"],
            "accuracy_ci_multiplier": 0.95,
            "trust_floor": 0.40,
            "symbol_accuracy_floor": 0.48,
            "min_per_symbol_n": 50,
        },
        "AGGRESSIVE": {
            "integration_mode": "AUTOMATED",
            "confidence_floor_base": 0.40,
            "confidence_ece_multiplier": 2,
            "confidence_cap": 0.70,
            "position_cap": 0.20,
            "kelly_fraction": 1.0,
            "drift_hours": 24,
            "freshness_hours": 48,
            "escalation_policy": "ALERT_ONLY",
            "alert_channels": ["webhook"],
            "accuracy_ci_multiplier": 0.90,
            "trust_floor": 0.30,
            "symbol_accuracy_floor": 0.45,
            "min_per_symbol_n": 30,
        },
    }

    @classmethod
    def get(cls, tier):
        """Return policy dict for the given tier."""
        if tier not in cls.RISK_TIERS:
            raise ValueError(
                "Invalid risk tier: '{}'. Must be one of: {}".format(
                    tier, ", ".join(cls.RISK_TIERS.keys())))
        return cls.RISK_TIERS[tier]

    @classmethod
    def all_tiers(cls):
        return list(cls.RISK_TIERS.keys())


# =========================================================================
# ManifestLoader
# =========================================================================

class ManifestLoader:
    """Loads and validates producer manifest JSON files."""

    def __init__(self):
        self.manifest = None
        self.manifest_path = None
        self.source_artifacts = []

    def load_manifest(self, path):
        """Load a specific producer manifest."""
        if not os.path.exists(path):
            raise FileNotFoundError(
                "Manifest not found: {}".format(path))
        data = _load_json(path)
        if data is None:
            raise ValueError(
                "Failed to parse manifest: {}".format(path))
        self.manifest = data
        self.manifest_path = os.path.abspath(path)
        self.source_artifacts.append({
            "name": "producer_manifest",
            "path": self.manifest_path,
            "content_hash": _sha256_file(path),
        })
        return data

    def load_from_directory(self, dir_path):
        """Discover producer_manifest.json in a directory."""
        if not os.path.isdir(dir_path):
            raise FileNotFoundError(
                "Directory not found: {}".format(dir_path))
        patterns = ["producer_manifest.json", "manifest.json"]
        for pattern in patterns:
            full_path = os.path.join(dir_path, pattern)
            if os.path.exists(full_path):
                return self.load_manifest(full_path)
        raise FileNotFoundError(
            "No producer_manifest.json found in {}".format(dir_path))

    def get_source_artifacts(self):
        return self.source_artifacts[:]

    def get_producer_id(self):
        return _safe_get(self.manifest, "producer_id", default="unknown")


# =========================================================================
# ConfidenceFloorDeriver
# =========================================================================

class ConfidenceFloorDeriver:
    """Derives confidence_floor from calibration ECE and risk tier."""

    def derive(self, manifest, tier_policy):
        """Returns (value, trace_dict)."""
        ece = _safe_get(manifest, "calibration", "ece")
        brier = _safe_get(manifest, "calibration", "brier_score")
        tier_name = self._tier_name(tier_policy)

        base = tier_policy["confidence_floor_base"]
        multiplier = tier_policy["confidence_ece_multiplier"]
        cap = tier_policy["confidence_cap"]

        steps = []
        inputs = {"risk_tier": tier_name}

        if ece is not None:
            inputs["ece"] = ece
            raw = 1.0 - ece * multiplier
            steps.append("raw = 1.0 - {:.6f} * {} = {:.6f}".format(
                ece, multiplier, raw))

            floored = max(base, raw)
            steps.append("floor_by_tier = {:.2f}".format(base))
            steps.append("max(floor, raw) = {:.6f}".format(floored))

            capped = min(floored, cap)
            steps.append("capped at {:.2f} -> {:.6f}".format(cap, capped))

            value = round(capped, 4)
            rationale = ("ECE={:.6f} with {}x multiplier. "
                         "{}".format(
                             ece, multiplier,
                             "Excellent calibration allows high confidence "
                             "floor" if ece <= 0.05
                             else "Moderate calibration keeps floor near "
                             "baseline"))
        else:
            # No calibration data: penalty
            inputs["ece"] = None
            value = round(min(base + 0.10, cap), 4)
            steps.append("no ECE available, penalty +0.10 over base "
                         "{:.2f}".format(base))
            steps.append("result = min({:.2f}, {:.2f}) = {:.4f}".format(
                base + 0.10, cap, value))
            rationale = ("No calibration data available. Applied +0.10 "
                         "penalty over base floor for unknown calibration.")

        if brier is not None:
            inputs["brier_score"] = brier

        return value, {
            "field": "confidence_floor",
            "inputs": inputs,
            "formula": "max(floor_by_tier, 1.0 - ece * tier_multiplier)",
            "intermediate_steps": steps,
            "output": value,
            "rationale": rationale,
        }

    def _tier_name(self, tier_policy):
        for name, p in RiskTierPolicy.RISK_TIERS.items():
            if p is tier_policy:
                return name
        return "UNKNOWN"


# =========================================================================
# PositionSizingDeriver
# =========================================================================

class PositionSizingDeriver:
    """Derives max_position_pct from Kelly criterion."""

    def derive(self, manifest, tier_policy):
        """Returns (value, trace_dict)."""
        karma_net = _safe_get(manifest, "resolution", "karma", "net",
                              default=0) or 0
        accuracy = _safe_get(manifest, "resolution", "accuracy", "overall",
                             default=0) or 0
        tier_name = self._tier_name(tier_policy)

        position_cap = tier_policy["position_cap"]
        kelly_frac = tier_policy["kelly_fraction"]

        inputs = {
            "karma_net": karma_net,
            "accuracy": accuracy,
            "risk_tier": tier_name,
        }
        steps = []

        edge = accuracy - 0.50
        steps.append("edge = accuracy - 0.50 = {:.4f} - 0.50 = {:.4f}".format(
            accuracy, edge))

        if edge > 0:
            kelly = edge / 1.0  # simplified: edge / odds at even money
            steps.append("kelly = edge / 1.0 = {:.4f}".format(kelly))

            fractional = kelly * kelly_frac
            steps.append("fractional_kelly = {:.4f} * {:.2f} = {:.6f}".format(
                kelly, kelly_frac, fractional))

            value = round(min(fractional, position_cap), 4)
            steps.append("cap = min({:.6f}, {:.2f}) = {:.4f}".format(
                fractional, position_cap, value))

            rationale = ("Positive edge {:.4f} supports Kelly sizing. "
                         "{}-Kelly = {:.4f}, capped at {:.2f}.".format(
                             edge,
                             "Quarter" if kelly_frac == 0.25
                             else "Half" if kelly_frac == 0.50
                             else "Full",
                             fractional, position_cap))
        else:
            # Negative or zero edge
            value = round(position_cap * 0.25, 4)
            steps.append("edge <= 0: minimal position = "
                         "position_cap * 0.25 = {:.2f} * 0.25 = {:.4f}".format(
                             position_cap, value))

            rationale = ("No positive edge detected (edge={:.4f}). "
                         "Minimal position sizing at 25% of tier cap.".format(
                             edge))

        return value, {
            "field": "max_position_pct",
            "inputs": inputs,
            "formula": "min(edge / 1.0 * kelly_fraction, position_cap)",
            "intermediate_steps": steps,
            "output": value,
            "rationale": rationale,
        }

    def _tier_name(self, tier_policy):
        for name, p in RiskTierPolicy.RISK_TIERS.items():
            if p is tier_policy:
                return name
        return "UNKNOWN"


# =========================================================================
# MonitoringCadenceDeriver
# =========================================================================

class MonitoringCadenceDeriver:
    """Derives drift_check_interval_hours and freshness_max_hours."""

    def derive(self, manifest, tier_policy):
        """Returns ((drift_hours, freshness_hours), [trace1, trace2])."""
        cadence = _safe_get(manifest, "metadata", "signal_cadence_hours",
                            default=0) or 0
        tier_name = self._tier_name(tier_policy)

        tier_drift = tier_policy["drift_hours"]
        tier_fresh = tier_policy["freshness_hours"]

        # Drift check interval
        drift_steps = []
        drift_inputs = {"signal_cadence_hours": cadence,
                        "risk_tier": tier_name}

        if cadence >= 1:
            cadence_cap = cadence * 4
            drift_val = min(tier_drift, cadence_cap)
            drift_steps.append("tier_default = {}h".format(tier_drift))
            drift_steps.append(
                "cadence_cap = signal_cadence * 4 = {} * 4 = {}h".format(
                    cadence, cadence_cap))
            drift_steps.append(
                "result = min({}, {}) = {}h".format(
                    tier_drift, cadence_cap, drift_val))
            drift_rationale = ("Drift check capped by signal cadence "
                               "({}h * 4 = {}h).".format(
                                   cadence, cadence_cap))
        else:
            drift_val = tier_drift
            drift_steps.append("signal_cadence < 1h, using tier "
                               "default = {}h".format(tier_drift))
            drift_rationale = ("High-frequency producer (cadence={}h). "
                               "Using tier default {}h.".format(
                                   cadence, tier_drift))

        drift_trace = {
            "field": "drift_check_interval_hours",
            "inputs": drift_inputs,
            "formula": "min(tier_drift, signal_cadence * 4)",
            "intermediate_steps": drift_steps,
            "output": drift_val,
            "rationale": drift_rationale,
        }

        # Freshness max hours
        fresh_steps = []
        fresh_inputs = {"signal_cadence_hours": cadence,
                        "risk_tier": tier_name}

        if cadence >= 1:
            fresh_cap = cadence * 16
            fresh_val = min(tier_fresh, fresh_cap)
            fresh_steps.append("tier_default = {}h".format(tier_fresh))
            fresh_steps.append(
                "cadence_cap = signal_cadence * 16 = {} * 16 = {}h".format(
                    cadence, fresh_cap))
            fresh_steps.append(
                "result = min({}, {}) = {}h".format(
                    tier_fresh, fresh_cap, fresh_val))
            fresh_rationale = ("Freshness capped by signal cadence "
                               "({}h * 16 = {}h).".format(
                                   cadence, fresh_cap))
        else:
            fresh_val = tier_fresh
            fresh_steps.append("signal_cadence < 1h, using tier "
                               "default = {}h".format(tier_fresh))
            fresh_rationale = ("High-frequency producer (cadence={}h). "
                               "Using tier default {}h.".format(
                                   cadence, tier_fresh))

        fresh_trace = {
            "field": "freshness_max_hours",
            "inputs": fresh_inputs,
            "formula": "min(tier_freshness, signal_cadence * 16)",
            "intermediate_steps": fresh_steps,
            "output": fresh_val,
            "rationale": fresh_rationale,
        }

        return (drift_val, fresh_val), [drift_trace, fresh_trace]

    def _tier_name(self, tier_policy):
        for name, p in RiskTierPolicy.RISK_TIERS.items():
            if p is tier_policy:
                return name
        return "UNKNOWN"


# =========================================================================
# SymbolFilterDeriver
# =========================================================================

class SymbolFilterDeriver:
    """Derives which symbols to include/exclude based on per-symbol accuracy
    and sample size."""

    def derive(self, manifest, tier_policy):
        """Returns (included_symbols, trace_dict)."""
        per_symbol = _safe_get(manifest, "resolution", "per_symbol",
                               default={}) or {}
        coverage = _safe_get(manifest, "resolution", "symbol_coverage",
                             default=[]) or []
        tier_name = self._tier_name(tier_policy)

        acc_floor = tier_policy["symbol_accuracy_floor"]
        min_n = tier_policy["min_per_symbol_n"]

        inputs = {
            "symbol_coverage": coverage,
            "symbol_accuracy_floor": acc_floor,
            "min_per_symbol_n": min_n,
            "risk_tier": tier_name,
        }

        included = []
        excluded = []
        steps = []

        for sym in coverage:
            sym_data = per_symbol.get(sym, {})
            acc = _safe_get(sym_data, "accuracy", default=0) or 0
            n = _safe_get(sym_data, "n", default=0) or 0

            if acc >= acc_floor and n >= min_n:
                included.append(sym)
                steps.append("{}: acc={:.4f} >= {:.2f}, n={} >= {} -> "
                             "INCLUDE".format(sym, acc, acc_floor, n, min_n))
            else:
                reasons = []
                if acc < acc_floor:
                    reasons.append(
                        "acc {:.4f} < {:.2f}".format(acc, acc_floor))
                if n < min_n:
                    reasons.append("n {} < {}".format(n, min_n))
                excluded.append({
                    "symbol": sym,
                    "accuracy": acc,
                    "n": n,
                    "reasons": reasons,
                })
                steps.append("{}: {} -> EXCLUDE".format(
                    sym, ", ".join(reasons)))

        # If no symbols pass, include all with warning
        if not included and coverage:
            included = list(coverage)
            steps.append("WARNING: no symbols passed filter, including "
                         "all {} symbols".format(len(coverage)))
            rationale = ("No symbols met the {} tier filter "
                         "(acc >= {:.2f}, n >= {}). Including all symbols "
                         "with warning.".format(tier_name, acc_floor, min_n))
        elif excluded:
            rationale = ("Excluded {} symbol(s) below {} tier thresholds: "
                         "{}.".format(
                             len(excluded), tier_name,
                             ", ".join(e["symbol"] for e in excluded)))
        else:
            rationale = ("All {} symbols pass {} tier filter.".format(
                len(included), tier_name))

        return included, {
            "field": "symbol_filter",
            "inputs": inputs,
            "formula": ("include if accuracy >= floor AND n >= min_n, "
                        "else exclude"),
            "intermediate_steps": steps,
            "output": included,
            "rationale": rationale,
            "_excluded": excluded,
        }

    def _tier_name(self, tier_policy):
        for name, p in RiskTierPolicy.RISK_TIERS.items():
            if p is tier_policy:
                return name
        return "UNKNOWN"


# =========================================================================
# EscalationPolicyDeriver
# =========================================================================

class EscalationPolicyDeriver:
    """Derives monitoring_preferences from risk tier and producer data."""

    def derive(self, manifest, tier_policy, confidence_floor, drift_hours,
               freshness_hours):
        """Returns (monitoring_preferences_dict, [traces])."""
        tier_name = self._tier_name(tier_policy)
        lower_ci = _safe_get(manifest, "resolution", "accuracy", "lower_ci",
                             default=0) or 0
        ci_mult = tier_policy["accuracy_ci_multiplier"]

        # Escalation policy -- direct mapping from tier
        esc_policy = tier_policy["escalation_policy"]
        alert_channels = tier_policy["alert_channels"][:]

        esc_inputs = {"risk_tier": tier_name}
        esc_steps = [
            "{} -> {}".format(tier_name, esc_policy),
            "alert_channels = {}".format(alert_channels),
        ]
        esc_trace = {
            "field": "escalation_policy",
            "inputs": esc_inputs,
            "formula": "direct mapping from risk tier",
            "intermediate_steps": esc_steps,
            "output": esc_policy,
            "rationale": "{} tier maps to {} escalation with {} "
                         "alert channels.".format(
                             tier_name, esc_policy, len(alert_channels)),
        }

        # Accuracy floor -- derived from lower CI
        acc_inputs = {"lower_ci": lower_ci,
                      "accuracy_ci_multiplier": ci_mult,
                      "risk_tier": tier_name}
        raw_floor = lower_ci * ci_mult
        clamped = max(0.30, min(raw_floor, 0.60))
        acc_steps = [
            "raw = lower_ci * ci_multiplier = {:.4f} * {:.2f} "
            "= {:.4f}".format(lower_ci, ci_mult, raw_floor),
            "clamped to [0.30, 0.60] = {:.4f}".format(clamped),
        ]
        acc_floor = round(clamped, 4)
        acc_trace = {
            "field": "accuracy_floor",
            "inputs": acc_inputs,
            "formula": "clamp(lower_ci * ci_multiplier, 0.30, 0.60)",
            "intermediate_steps": acc_steps,
            "output": acc_floor,
            "rationale": ("Accuracy floor derived from lower CI "
                          "({:.4f}) scaled by {:.2f} for {} "
                          "tier.".format(lower_ci, ci_mult, tier_name)),
        }

        # Integration mode trace
        mode = tier_policy["integration_mode"]
        mode_trace = {
            "field": "integration_mode",
            "inputs": {"risk_tier": tier_name},
            "formula": "direct mapping from risk tier",
            "intermediate_steps": [
                "{} -> {}".format(tier_name, mode)],
            "output": mode,
            "rationale": "{} tier uses {} integration mode.".format(
                tier_name, mode),
        }

        mon_prefs = {
            "alert_channels": alert_channels,
            "drift_check_interval_hours": drift_hours,
            "freshness_max_hours": freshness_hours,
            "accuracy_floor": acc_floor,
            "escalation_policy": esc_policy,
        }

        return mon_prefs, [esc_trace, acc_trace, mode_trace]

    def _tier_name(self, tier_policy):
        for name, p in RiskTierPolicy.RISK_TIERS.items():
            if p is tier_policy:
                return name
        return "UNKNOWN"


# =========================================================================
# ConfigAssembler
# =========================================================================

class ConfigAssembler:
    """Assembles the complete consumer_config.json structure."""

    def assemble(self, producer_id, risk_tier, consumer_id,
                 confidence_floor, max_position_pct, symbol_filter,
                 monitoring_preferences, integration_mode):
        """Assemble a complete consumer config dict."""
        if not consumer_id:
            consumer_id = "{}_{}_consumer".format(
                producer_id, risk_tier.lower())

        display_name = "Auto-generated config for {} ({})".format(
            producer_id, risk_tier)

        return {
            "consumer_id": consumer_id,
            "display_name": display_name,
            "integration_mode": integration_mode,
            "risk_tolerance": risk_tier,
            "target_producers": [producer_id],
            "symbol_filter": symbol_filter,
            "confidence_floor": confidence_floor,
            "max_position_pct": max_position_pct,
            "monitoring_preferences": monitoring_preferences,
            "protocol_version": "1.0.0",
        }


# =========================================================================
# DerivationTracer
# =========================================================================

class DerivationTracer:
    """Collects derivation traces from each deriver."""

    def __init__(self):
        self.traces = []

    def add(self, trace):
        """Add a single trace dict."""
        # Strip internal keys
        clean = {k: v for k, v in trace.items() if not k.startswith("_")}
        self.traces.append(clean)

    def add_many(self, traces):
        """Add multiple trace dicts."""
        for t in traces:
            self.add(t)

    def get_traces(self):
        return self.traces[:]


# =========================================================================
# ReadinessRoundTripper
# =========================================================================

class ReadinessRoundTripper:
    """Reimplements the 7 readiness checks from check_readiness.py to
    verify the generated config passes. Produces the same verdicts as
    the real checkpoint tool."""

    EXPECTED_DIMENSIONS = [
        "operational_health", "proof_integrity", "schema_compliance",
        "consumption_track_record", "artifact_currency",
    ]

    TRUST_THRESHOLDS = {
        "CONSERVATIVE": 0.65,
        "MODERATE": 0.55,
        "AGGRESSIVE": 0.40,
    }

    def __init__(self, config, manifest):
        self.config = config
        self.manifest = manifest
        self.producer_id = _safe_get(manifest, "producer_id",
                                     default="unknown")

    def run_all(self):
        """Run all 7 checks and return the readiness_round_trip dict."""
        checks = [
            self._c01_trust_pre_check(),
            self._c02_backtest_viability(),
            self._c03_calibration_adequacy(),
            self._c04_monitoring_wiring(),
            self._c05_config_consistency(),
            self._c06_volume_sufficiency(),
            self._c07_proof_freshness(),
        ]

        # Compute overall
        passed = sum(1 for c in checks if c["verdict"] == "PASS")
        warned = sum(1 for c in checks if c["verdict"] == "WARN")
        failed = sum(1 for c in checks if c["verdict"] == "FAIL")

        hard_gate_triggered = any(
            c["verdict"] == "FAIL" and c.get("hard_gate", False)
            for c in checks)

        weighted_sum = sum(
            VERDICT_SCORES[c["verdict"]] * c["weight"]
            for c in checks)
        total_weight = sum(c["weight"] for c in checks)
        overall_score = weighted_sum / total_weight if total_weight else 0.0

        if hard_gate_triggered:
            verdict = "NOT_READY"
        elif overall_score >= 0.75:
            verdict = "READY"
        elif overall_score >= 0.50:
            verdict = "READY_WITH_WARNINGS"
        else:
            verdict = "NOT_READY"

        grade = _score_to_grade(overall_score)

        return {
            "verdict": verdict,
            "overall_score": round(overall_score, 4),
            "grade": grade,
            "checks_passed": passed,
            "checks_warned": warned,
            "checks_failed": failed,
            "hard_gate_triggered": hard_gate_triggered,
            "check_details": [
                {
                    "check_id": c["check_id"],
                    "verdict": c["verdict"],
                    "score": c["score"],
                    "summary": c["summary"],
                }
                for c in checks
            ],
        }

    # ------------------------------------------------------------------
    # Check runner helper
    # ------------------------------------------------------------------

    def _run_check(self, check_id, check_name, sub_checks, hard_gate=False):
        """Given a list of (passed, detail) tuples, compute check result."""
        total = len(sub_checks) if sub_checks else 1
        passed_count = sum(1 for p, _ in sub_checks if p)
        score = passed_count / total if total else 0.0

        if score >= 0.90:
            verdict = "PASS"
        elif score >= 0.50:
            verdict = "WARN"
        else:
            verdict = "FAIL"

        # Hard gate override for C01
        if check_id == "C01":
            tv = _safe_get(self.manifest, "trust", "verdict", default="")
            if tv == "AVOID":
                verdict = "FAIL"

        return {
            "check_id": check_id,
            "check_name": check_name,
            "verdict": verdict,
            "hard_gate": hard_gate,
            "score": round(score, 4),
            "weight": CHECK_WEIGHTS[check_id],
            "summary": "{}: {} ({}/{} sub-checks passed)".format(
                check_name, verdict, passed_count, total),
        }

    # ------------------------------------------------------------------
    # C01: Trust Pre-Check (HARD GATE)
    # ------------------------------------------------------------------

    def _c01_trust_pre_check(self):
        """Trust Pre-Check -- hard gate."""
        risk_tol = _safe_get(self.config, "risk_tolerance",
                             default="MODERATE")
        threshold = self.TRUST_THRESHOLDS.get(risk_tol, 0.55)
        trust = _safe_get(self.manifest, "trust", default={})

        sub = []

        # producer_trust_available
        has_trust = bool(trust)
        sub.append((has_trust, "trust data available"))

        # trust_verdict_acceptable
        tv = _safe_get(trust, "verdict", default="")
        no_avoid = tv != "AVOID"
        sub.append((no_avoid, "trust verdict != AVOID"))

        # trust_score_vs_risk_tolerance
        ts = _safe_get(trust, "composite_trust_score", default=0) or 0
        above = ts >= threshold
        sub.append((above, "trust score {:.3f} >= {:.2f}".format(
            ts, threshold)))

        # risk_factor_assessment
        rf = _safe_get(trust, "risk_factors", default=0) or 0
        high = _safe_get(trust, "risk_severities", "HIGH",
                         default=0) or 0
        rf_ok = rf <= 5
        sub.append((rf_ok, "risk factors: {} total ({} HIGH)".format(
            rf, high)))

        # trust_grade_minimum
        grade = _safe_get(trust, "grade", default="F")
        grade_ok = grade != "F"
        sub.append((grade_ok, "trust grade {} != F".format(grade)))

        # trust_dimension_coverage
        dims = _safe_get(trust, "dimensions", default={})
        if not isinstance(dims, dict):
            dims = {}
        all_covered = all(d in dims for d in self.EXPECTED_DIMENSIONS)
        sub.append((all_covered, "5/5 dimensions present"))

        # per_producer_verdict
        ok = tv in ("ADOPT", "ADOPT_WITH_CAVEATS") and ts >= threshold
        sub.append((ok, "per-producer OK: {} score={:.3f}".format(tv, ts)))

        return self._run_check("C01", "Trust Pre-Check", sub,
                               hard_gate=True)

    # ------------------------------------------------------------------
    # C02: Backtest Viability
    # ------------------------------------------------------------------

    def _c02_backtest_viability(self):
        """Backtest Viability check."""
        res = _safe_get(self.manifest, "resolution", default={})
        symbol_filter = _safe_get(self.config, "symbol_filter",
                                  default=[]) or []
        accuracy_floor = _safe_get(
            self.config, "monitoring_preferences", "accuracy_floor",
            default=0.48) or 0.48

        resolved = _safe_get(res, "resolved_signals", default=0) or 0
        resolution_rate = _safe_get(res, "resolution_rate",
                                    default=0) or 0
        accuracy = _safe_get(res, "accuracy", "overall", default=0) or 0
        lower_ci = _safe_get(res, "accuracy", "lower_ci", default=0) or 0
        upper_ci = _safe_get(res, "accuracy", "upper_ci", default=1) or 1
        days = _safe_get(self.manifest, "metadata", "days_active",
                         default=0) or 0
        karma_dir = _safe_get(res, "karma", "direction",
                              default="UNKNOWN")
        per_symbol = _safe_get(res, "per_symbol", default={}) or {}
        sym_coverage = _safe_get(res, "symbol_coverage",
                                 default=[]) or []

        sub = []

        # resolved_signal_count: PASS >=500
        sub.append((resolved >= 500,
                    "resolved={} (need >=500)".format(resolved)))

        # resolution_rate: PASS >=0.80, 0.60-0.80 also passes
        sub.append((resolution_rate >= 0.60,
                    "resolution_rate={:.1%}".format(resolution_rate)))

        # accuracy_above_baseline
        acc_stat = accuracy > 0.50 and lower_ci > 0.50
        sub.append((acc_stat,
                    "accuracy={:.4f} lower_ci={:.4f}".format(
                        accuracy, lower_ci)))

        # accuracy_above_consumer_floor
        sub.append((accuracy >= accuracy_floor,
                    "accuracy {:.4f} >= floor {:.2f}".format(
                        accuracy, accuracy_floor)))

        # symbol_coverage_match
        if symbol_filter:
            missing = [s for s in symbol_filter if s not in sym_coverage]
            sub.append((len(missing) == 0,
                        "symbol coverage: {} missing".format(
                            missing if missing else "none")))
        else:
            sub.append((True, "no symbol filter"))

        # days_active_minimum: PASS >=30, 14-29 also passes
        sub.append((days >= 14,
                    "days_active={} (need >=14)".format(days)))

        # karma_direction
        sub.append((karma_dir in ("POSITIVE", "NEUTRAL"),
                    "karma={}".format(karma_dir)))

        # per_symbol_accuracy
        if symbol_filter and per_symbol:
            all_have = all(s in per_symbol for s in symbol_filter)
            sub.append((all_have, "per-symbol data present"))
        else:
            sub.append((True, "per-symbol check skipped"))

        return self._run_check("C02", "Backtest Viability", sub)

    # ------------------------------------------------------------------
    # C03: Calibration Adequacy
    # ------------------------------------------------------------------

    def _c03_calibration_adequacy(self):
        """Calibration Adequacy check."""
        cal = _safe_get(self.manifest, "calibration", default={})

        ece = _safe_get(cal, "ece")
        brier = _safe_get(cal, "brier_score")
        verdict = _safe_get(cal, "verdict", default="")
        quality = _safe_get(cal, "confidence_quality", default="")
        bins = _safe_get(cal, "populated_bins", default=0) or 0
        reliability = _safe_get(cal, "reliability")
        recal = _safe_get(cal, "recalibration_method", default="")
        trustworthy = _safe_get(cal, "trustworthy", default=False)

        sub = []

        # ece_threshold: PASS <=0.05, WARN <=0.10
        if ece is not None:
            sub.append((ece <= 0.10,
                        "ECE={:.6f}".format(ece)))
        else:
            sub.append((False, "ECE not available"))

        # brier_score_threshold: PASS <=0.25, WARN <=0.30
        if brier is not None:
            sub.append((brier <= 0.30,
                        "Brier={:.4f}".format(brier)))
        else:
            sub.append((False, "Brier not available"))

        # calibration_verdict
        ok_verdicts = ("WELL_CALIBRATED", "UNDERCONFIDENT",
                       "UNDIFFERENTIATED")
        sub.append((verdict in ok_verdicts,
                    "verdict={}".format(verdict)))

        # confidence_quality
        good_q = ("EXCELLENT", "GOOD", "FAIR")
        sub.append((quality in good_q,
                    "quality={}".format(quality)))

        # populated_bins_minimum: PASS >=5, WARN >=3
        sub.append((bins >= 3,
                    "bins={}".format(bins)))

        # reliability_metric: PASS <=0.005, WARN <=0.01
        if reliability is not None:
            sub.append((reliability <= 0.01,
                        "reliability={:.6f}".format(reliability)))
        else:
            sub.append((False, "reliability not available"))

        # recalibration_available
        has_recal = bool(recal) and recal.lower() != "none"
        sub.append((has_recal, "recalibration={}".format(recal)))

        # calibration_trustworthy
        sub.append((bool(trustworthy),
                    "trustworthy={}".format(trustworthy)))

        return self._run_check("C03", "Calibration Adequacy", sub)

    # ------------------------------------------------------------------
    # C04: Monitoring Wiring
    # ------------------------------------------------------------------

    def _c04_monitoring_wiring(self):
        """Monitoring Wiring check."""
        mon = _safe_get(self.config, "monitoring_preferences",
                        default={}) or {}
        risk_tol = _safe_get(self.config, "risk_tolerance",
                             default="MODERATE")

        channels = _safe_get(mon, "alert_channels", default=[]) or []
        drift_hrs = _safe_get(mon, "drift_check_interval_hours",
                              default=0) or 0
        fresh_hrs = _safe_get(mon, "freshness_max_hours",
                              default=0) or 0
        acc_floor = _safe_get(mon, "accuracy_floor", default=0) or 0
        esc = _safe_get(mon, "escalation_policy", default="")
        conf_floor = _safe_get(self.config, "confidence_floor",
                               default=None)

        sub = []

        # alert_channels_configured
        sub.append((isinstance(channels, list) and len(channels) > 0,
                    "channels={}".format(channels)))

        # drift_check_interval_reasonable: PASS <=12h, WARN <=48h
        sub.append((0 < drift_hrs <= 48,
                    "drift={}h".format(drift_hrs)))

        # freshness_threshold_set
        sub.append((0 < fresh_hrs <= 168,
                    "freshness={}h".format(fresh_hrs)))

        # accuracy_floor_reasonable
        sub.append((0.40 <= acc_floor <= 0.60,
                    "accuracy_floor={:.2f}".format(acc_floor)))

        # escalation_policy_valid
        sub.append((esc in VALID_ESCALATION_POLICIES,
                    "escalation={}".format(esc)))

        # escalation_matches_risk
        if risk_tol == "CONSERVATIVE":
            esc_match = esc == "AUTO_PAUSE_ON_DEGRADED"
        elif risk_tol == "MODERATE":
            esc_match = esc in ("AUTO_PAUSE_ON_DEGRADED", "MANUAL_REVIEW")
        else:
            esc_match = True
        sub.append((esc_match, "escalation aligns with {}".format(risk_tol)))

        # monitoring_thresholds_complete
        fields_present = all([
            drift_hrs > 0,
            fresh_hrs > 0,
            acc_floor > 0,
            bool(esc),
        ])
        sub.append((fields_present, "all 4 monitoring fields set"))

        # confidence_floor_set
        cf_ok = (conf_floor is not None and
                 isinstance(conf_floor, (int, float)) and
                 0.0 <= conf_floor <= 1.0)
        sub.append((cf_ok, "confidence_floor={}".format(conf_floor)))

        return self._run_check("C04", "Monitoring Wiring", sub)

    # ------------------------------------------------------------------
    # C05: Configuration Consistency
    # ------------------------------------------------------------------

    def _c05_config_consistency(self):
        """Configuration Consistency check."""
        cfg = self.config
        risk_tol = _safe_get(cfg, "risk_tolerance", default="")
        mon = _safe_get(cfg, "monitoring_preferences", default={}) or {}

        sub = []

        # consumer_id_present
        cid = _safe_get(cfg, "consumer_id", default="")
        sub.append((bool(cid), "consumer_id='{}'".format(cid)))

        # integration_mode_valid
        mode = _safe_get(cfg, "integration_mode", default="")
        sub.append((mode in VALID_INTEGRATION_MODES,
                    "integration_mode={}".format(mode)))

        # risk_tolerance_valid
        sub.append((risk_tol in VALID_RISK_TOLERANCES,
                    "risk_tolerance={}".format(risk_tol)))

        # confidence_floor_bounded
        cf = _safe_get(cfg, "confidence_floor", default=None)
        cf_ok = (cf is not None and isinstance(cf, (int, float)) and
                 0.0 <= cf <= 1.0)
        sub.append((cf_ok, "confidence_floor={} in [0,1]".format(cf)))

        # max_position_bounded
        mp = _safe_get(cfg, "max_position_pct", default=None)
        mp_ok = (mp is not None and isinstance(mp, (int, float)) and
                 0.0 < mp <= 1.0)
        sub.append((mp_ok, "max_position_pct={}".format(mp)))

        # symbol_filter_populated
        sf = _safe_get(cfg, "symbol_filter", default=[]) or []
        sub.append((isinstance(sf, list) and len(sf) > 0,
                    "symbol_filter={} ({})".format(sf, len(sf))))

        # protocol_version_semver
        pv = _safe_get(cfg, "protocol_version", default="")
        sub.append((_is_semver(pv), "protocol_version={}".format(pv)))

        # target_producers_non_empty
        tp = _safe_get(cfg, "target_producers", default=[]) or []
        sub.append((isinstance(tp, list) and len(tp) > 0,
                    "target_producers={}".format(tp)))

        # risk_monitoring_alignment
        drift_hrs = _safe_get(mon, "drift_check_interval_hours",
                              default=0) or 0
        esc = _safe_get(mon, "escalation_policy", default="")

        if risk_tol == "CONSERVATIVE":
            aligned = (0 < drift_hrs <= 12 and
                       esc == "AUTO_PAUSE_ON_DEGRADED")
        elif risk_tol == "MODERATE":
            aligned = 0 < drift_hrs <= 24
        else:
            aligned = True
        sub.append((aligned, "risk-monitoring alignment"))

        # position_risk_alignment
        if risk_tol == "CONSERVATIVE":
            pos_ok = mp is not None and mp <= 0.05
        elif risk_tol == "MODERATE":
            pos_ok = mp is not None and mp <= 0.15
        else:
            pos_ok = True
        sub.append((pos_ok, "position-risk alignment"))

        return self._run_check("C05", "Configuration Consistency", sub)

    # ------------------------------------------------------------------
    # C06: Volume Sufficiency
    # ------------------------------------------------------------------

    def _c06_volume_sufficiency(self):
        """Volume Sufficiency check."""
        mode = _safe_get(self.config, "integration_mode",
                         default="MANUAL")
        symbol_filter = _safe_get(self.config, "symbol_filter",
                                  default=[]) or []
        res = _safe_get(self.manifest, "resolution", default={})
        total = _safe_get(res, "total_signals", default=0) or 0
        resolution_rate = _safe_get(res, "resolution_rate",
                                    default=0) or 0
        per_symbol = _safe_get(res, "per_symbol", default={}) or {}
        cadence = _safe_get(self.manifest, "metadata",
                            "signal_cadence_hours", default=0) or 0

        sub = []

        # total_signals_minimum: PASS >=500, WARN >=100
        sub.append((total >= 100,
                    "total_signals={}".format(total)))

        # signals_per_symbol_minimum
        if symbol_filter:
            all_ok = True
            for sym in symbol_filter:
                sym_data = per_symbol.get(sym, {})
                n = _safe_get(sym_data, "n", default=0) or 0
                if n < 30:
                    all_ok = False
            sub.append((all_ok, "per-symbol volume adequate"))
        else:
            sub.append((True, "no symbol filter"))

        # signal_cadence_adequate
        if mode == "AUTOMATED":
            cadence_ok = 0 < cadence <= 4
        elif mode == "SEMI_AUTOMATED":
            cadence_ok = 0 < cadence <= 24
        else:
            cadence_ok = cadence > 0
        sub.append((cadence_ok,
                    "cadence={}h for {} mode".format(cadence, mode)))

        # resolution_rate_adequate
        sub.append((resolution_rate >= 0.70,
                    "resolution_rate={:.1%}".format(resolution_rate)))

        return self._run_check("C06", "Volume Sufficiency", sub)

    # ------------------------------------------------------------------
    # C07: Proof Freshness
    # ------------------------------------------------------------------

    def _c07_proof_freshness(self):
        """Proof Freshness check."""
        trust = _safe_get(self.manifest, "trust", default={})
        meta = _safe_get(self.manifest, "metadata", default={})
        now = datetime.now(timezone.utc)

        sub = []

        # proof_surface_available
        has_trust = bool(trust) or bool(meta)
        sub.append((has_trust, "trust/metadata present"))

        # days_since_last_signal: PASS <=3, WARN <=7
        last_signal = _safe_get(meta, "last_signal")
        if last_signal:
            last_dt = _parse_iso(last_signal)
            if last_dt:
                delta = (now - last_dt).total_seconds() / 86400.0
                sub.append((delta <= 7,
                            "last signal {:.1f}d ago".format(delta)))
            else:
                sub.append((False, "cannot parse last_signal"))
        else:
            sub.append((False, "no last_signal"))

        # drift_status_acceptable
        drift = _safe_get(trust, "drift_status")
        if drift is not None:
            drift_ok = drift in ("STABLE", "WATCH", "DRIFTING")
            sub.append((drift_ok, "drift={}".format(drift)))
        else:
            # Infer from trust score
            ts = _safe_get(trust, "composite_trust_score",
                           default=0) or 0
            sub.append((ts >= 0.30,
                        "inferred drift from trust={:.3f}".format(ts)))

        # proof_hash_present
        proof_hash = _safe_get(self.manifest, "proof_surface_hash")
        sub.append((bool(proof_hash), "proof_hash={}".format(
            "present" if proof_hash else "missing")))

        # metadata_complete
        has_first = _safe_get(meta, "first_signal") is not None
        has_last = _safe_get(meta, "last_signal") is not None
        has_days = _safe_get(meta, "days_active") is not None
        sub.append((has_first and has_last and has_days,
                    "metadata fields complete"))

        return self._run_check("C07", "Proof Freshness", sub)


# =========================================================================
# RiskTierComparison
# =========================================================================

class RiskTierComparison:
    """Runs derivation for all 3 tiers and returns a comparison dict."""

    def compare(self, manifest):
        """Returns a dict of tier -> key derived fields."""
        result = {}

        for tier_name in RiskTierPolicy.all_tiers():
            tier_policy = RiskTierPolicy.get(tier_name)

            cf_deriver = ConfidenceFloorDeriver()
            conf_floor, _ = cf_deriver.derive(manifest, tier_policy)

            ps_deriver = PositionSizingDeriver()
            max_pos, _ = ps_deriver.derive(manifest, tier_policy)

            mc_deriver = MonitoringCadenceDeriver()
            (drift, fresh), _ = mc_deriver.derive(manifest, tier_policy)

            sf_deriver = SymbolFilterDeriver()
            symbols, sym_trace = sf_deriver.derive(manifest, tier_policy)

            ep_deriver = EscalationPolicyDeriver()
            mon_prefs, _ = ep_deriver.derive(
                manifest, tier_policy, conf_floor, drift, fresh)

            result[tier_name] = {
                "confidence_floor": conf_floor,
                "max_position_pct": max_pos,
                "drift_check_interval_hours": drift,
                "freshness_max_hours": fresh,
                "accuracy_floor": mon_prefs["accuracy_floor"],
                "escalation_policy": mon_prefs["escalation_policy"],
                "integration_mode": tier_policy["integration_mode"],
                "symbol_filter": symbols,
                "excluded_symbols": [
                    e["symbol"] for e in sym_trace.get("_excluded", [])],
            }

        return result


# =========================================================================
# HashChainBuilder
# =========================================================================

class HashChainBuilder:
    """Builds SHA-256 hash chain for report integrity."""

    def build(self, report_body, source_artifacts, previous_hash=None):
        """Zero-then-fill pattern."""
        artifact_hashes = [
            {"name": a["name"], "hash": a["content_hash"]}
            for a in source_artifacts
        ]

        # Compute report content hash (excluding meta hashes)
        content_for_hash = json.dumps(
            report_body, sort_keys=True, separators=(",", ":"))
        content_hash = _sha256_str(content_for_hash)

        # Report hash includes content + artifact hashes
        chain_input = content_hash + "".join(
            a["hash"] for a in artifact_hashes)
        if previous_hash:
            chain_input += previous_hash
        report_hash = _sha256_str(chain_input)

        chain_length = 1
        if previous_hash:
            chain_length += 1

        return {
            "algorithm": "SHA-256",
            "report_hash": report_hash,
            "previous_report_hash": previous_hash,
            "chain_length": chain_length,
            "artifact_hashes": artifact_hashes,
        }, content_hash


# =========================================================================
# LimitationGenerator
# =========================================================================

class LimitationGenerator:
    """Generates standard limitation disclosures for the config generator."""

    LIMITATIONS = [
        {
            "id": "L01_OFFLINE_DERIVATION",
            "description": (
                "Thresholds derived from stored manifests, not live "
                "producer data. Actual endpoint availability, latency, "
                "and rate limits not verified."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L02_SINGLE_PRODUCER",
            "description": (
                "Config targets a single producer. Multi-producer "
                "deployments may need different threshold settings and "
                "cross-correlation analysis."),
            "bias_direction": "UNDERSTATED_RISK",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L03_KELLY_SIMPLIFIED",
            "description": (
                "Position sizing uses simplified Kelly criterion at even "
                "money odds. Full Kelly requires win/loss magnitude "
                "distributions not available in manifest."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L04_SYMBOL_EXCLUSION_HINDSIGHT",
            "description": (
                "Per-symbol accuracy is backward-looking. Symbol that "
                "was weak historically may improve, and strong symbols "
                "may degrade."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L05_ROUND_TRIP_SELF_CHECK",
            "description": (
                "Readiness round-trip is an internal reimplementation, "
                "not an independent verification by a separate tool. "
                "Check logic may diverge from upstream."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L06_CALIBRATION_DEPENDENCY",
            "description": (
                "Confidence floor heavily depends on ECE quality. If "
                "ECE is unreliable due to small sample or bin "
                "clustering, derived floor may be inappropriate."),
            "bias_direction": "OVERSTATED_READINESS",
            "bias_magnitude": "MODERATE",
        },
        {
            "id": "L07_RISK_TIER_GENERIC",
            "description": (
                "Risk tiers are network-standard defaults, not "
                "calibrated per-consumer. Individual risk preferences, "
                "portfolio constraints, and correlation exposures not "
                "captured."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW",
        },
        {
            "id": "L08_POINT_IN_TIME",
            "description": (
                "Producer metrics reflect a snapshot. Accuracy, "
                "calibration, and trust scores may change after config "
                "generation. Periodic re-generation recommended."),
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "MODERATE",
        },
    ]

    def generate(self):
        return self.LIMITATIONS[:]


# =========================================================================
# ConfigGenerationReportBuilder (Orchestrator)
# =========================================================================

class ConfigGenerationReportBuilder:
    """Orchestrates the full config generation pipeline.

    1. Load manifest
    2. Derive all fields with traces
    3. Assemble config
    4. Run readiness round-trip
    5. Generate risk tier comparison (optional)
    6. Build hash chain
    7. Generate limitations
    8. Assemble report, zero-then-fill hashes
    """

    def __init__(self, risk_tier="MODERATE", consumer_id=None,
                 compare_tiers=False, previous_report_path=None):
        self.risk_tier = risk_tier
        self.consumer_id = consumer_id
        self.compare_tiers = compare_tiers
        self.previous_report_path = previous_report_path

    def build(self, manifest_path):
        """Build the full config generation report."""
        # 1. Load manifest
        loader = ManifestLoader()
        manifest = loader.load_manifest(manifest_path)
        producer_id = loader.get_producer_id()
        source_artifacts = loader.get_source_artifacts()

        tier_policy = RiskTierPolicy.get(self.risk_tier)
        tracer = DerivationTracer()

        # 2. Derive all fields
        # Confidence floor
        cf_deriver = ConfidenceFloorDeriver()
        confidence_floor, cf_trace = cf_deriver.derive(manifest, tier_policy)
        tracer.add(cf_trace)

        # Position sizing
        ps_deriver = PositionSizingDeriver()
        max_position, ps_trace = ps_deriver.derive(manifest, tier_policy)
        tracer.add(ps_trace)

        # Monitoring cadence
        mc_deriver = MonitoringCadenceDeriver()
        (drift_hours, freshness_hours), mc_traces = mc_deriver.derive(
            manifest, tier_policy)
        tracer.add_many(mc_traces)

        # Symbol filter
        sf_deriver = SymbolFilterDeriver()
        symbols, sf_trace = sf_deriver.derive(manifest, tier_policy)
        tracer.add(sf_trace)

        # Escalation policy + accuracy floor + integration mode
        ep_deriver = EscalationPolicyDeriver()
        mon_prefs, ep_traces = ep_deriver.derive(
            manifest, tier_policy, confidence_floor,
            drift_hours, freshness_hours)
        tracer.add_many(ep_traces)

        # 3. Assemble config
        assembler = ConfigAssembler()
        generated_config = assembler.assemble(
            producer_id=producer_id,
            risk_tier=self.risk_tier,
            consumer_id=self.consumer_id,
            confidence_floor=confidence_floor,
            max_position_pct=max_position,
            symbol_filter=symbols,
            monitoring_preferences=mon_prefs,
            integration_mode=tier_policy["integration_mode"],
        )

        # 4. Run readiness round-trip
        round_tripper = ReadinessRoundTripper(generated_config, manifest)
        readiness = round_tripper.run_all()

        # 5. Risk tier comparison (if requested)
        tier_comparison = {}
        if self.compare_tiers:
            comparer = RiskTierComparison()
            tier_comparison = comparer.compare(manifest)

        # 6. Load previous hash
        previous_hash = None
        if self.previous_report_path:
            prev = _load_json(self.previous_report_path)
            if prev:
                previous_hash = _safe_get(
                    prev, "hash_chain", "report_hash")

        # 7. Limitations
        lim_gen = LimitationGenerator()
        limitations = lim_gen.generate()

        # 8. Assemble report with zero placeholders
        report = {
            "schema_version": SCHEMA_VERSION,
            "meta": {
                "report_id": "CCG-000000000000",
                "generated_at": _now_iso(),
                "generator_version": GENERATOR_VERSION,
                "content_hash": "0" * 64,
                "consumer_id": generated_config["consumer_id"],
                "risk_tier": self.risk_tier,
            },
            "source_artifacts": source_artifacts,
            "generated_config": generated_config,
            "derivation_traces": tracer.get_traces(),
            "readiness_round_trip": readiness,
            "risk_tier_comparison": tier_comparison,
            "hash_chain": {
                "algorithm": "SHA-256",
                "report_hash": "0" * 64,
                "previous_report_hash": previous_hash,
                "chain_length": 1,
                "artifact_hashes": [],
            },
            "limitations": limitations,
        }

        # 9. Compute hashes (zero-then-fill)
        hash_builder = HashChainBuilder()
        hash_chain, content_hash = hash_builder.build(
            report, source_artifacts, previous_hash)

        # 10. Fill real values
        report["meta"]["content_hash"] = content_hash
        report["meta"]["report_id"] = _report_id(content_hash)
        report["hash_chain"] = hash_chain

        return report


# =========================================================================
# ASCII Summary Formatter
# =========================================================================

def format_summary(report):
    """Format a readable ASCII summary."""
    meta = report.get("meta", {})
    config = report.get("generated_config", {})
    traces = report.get("derivation_traces", [])
    readiness = report.get("readiness_round_trip", {})
    comparison = report.get("risk_tier_comparison", {})

    lines = []
    lines.append("")
    lines.append("=" * 68)
    lines.append("  CONSUMER CONFIGURATION GENERATOR REPORT")
    lines.append("=" * 68)
    lines.append("  Consumer:    {}".format(meta.get("consumer_id", "")))
    lines.append("  Risk Tier:   {}".format(meta.get("risk_tier", "")))
    lines.append("  Producer:    {}".format(
        config.get("target_producers", ["?"])[0]))
    lines.append("  Report ID:   {}".format(meta.get("report_id", "")))
    lines.append("  Generated:   {}".format(meta.get("generated_at", "")))
    lines.append("-" * 68)

    # Generated config key values
    lines.append("")
    lines.append("  GENERATED CONFIG:")
    lines.append("  " + "-" * 62)
    lines.append("  Integration Mode:   {}".format(
        config.get("integration_mode", "")))
    lines.append("  Confidence Floor:   {}".format(
        config.get("confidence_floor", "")))
    lines.append("  Max Position Pct:   {}".format(
        config.get("max_position_pct", "")))
    lines.append("  Symbol Filter:      {}".format(
        config.get("symbol_filter", [])))

    mon = config.get("monitoring_preferences", {})
    lines.append("  Drift Check:        {}h".format(
        mon.get("drift_check_interval_hours", "")))
    lines.append("  Freshness Max:      {}h".format(
        mon.get("freshness_max_hours", "")))
    lines.append("  Accuracy Floor:     {}".format(
        mon.get("accuracy_floor", "")))
    lines.append("  Escalation:         {}".format(
        mon.get("escalation_policy", "")))
    lines.append("  Alert Channels:     {}".format(
        mon.get("alert_channels", [])))
    lines.append("")

    # Derivation highlights
    lines.append("  DERIVATION HIGHLIGHTS:")
    lines.append("  " + "-" * 62)
    for t in traces:
        field = t.get("field", "?")
        output = t.get("output", "?")
        rationale = t.get("rationale", "")
        # Truncate rationale for display
        if len(rationale) > 60:
            rationale = rationale[:57] + "..."
        if isinstance(output, list):
            output_str = str(output)
        elif isinstance(output, float):
            output_str = "{:.4f}".format(output)
        else:
            output_str = str(output)
        lines.append("  {:<30} -> {:<12} {}".format(
            field, output_str, rationale))
    lines.append("")

    # Readiness round-trip result
    lines.append("  READINESS ROUND-TRIP:")
    lines.append("  " + "-" * 62)
    lines.append("  Verdict:   {}".format(readiness.get("verdict", "")))
    lines.append("  Score:     {:.2%}".format(
        readiness.get("overall_score", 0)))
    lines.append("  Grade:     {}".format(readiness.get("grade", "")))
    lines.append("  Checks:    {} PASS / {} WARN / {} FAIL".format(
        readiness.get("checks_passed", 0),
        readiness.get("checks_warned", 0),
        readiness.get("checks_failed", 0)))
    if readiness.get("hard_gate_triggered"):
        lines.append("  ** HARD GATE TRIGGERED -- NOT READY **")
    lines.append("")

    # Check detail table
    details = readiness.get("check_details", [])
    if details:
        lines.append("  {:<6} {:<28} {:<8} {:<8}".format(
            "ID", "Check", "Verdict", "Score"))
        lines.append("  " + "-" * 54)
        for d in details:
            lines.append("  {:<6} {:<28} {:<8} {:<8}".format(
                d["check_id"],
                d.get("summary", "")[:28],
                d["verdict"],
                "{:.0%}".format(d["score"])))
        lines.append("")

    # Risk tier comparison table
    if comparison:
        lines.append("  RISK TIER COMPARISON:")
        lines.append("  " + "-" * 62)
        fields = [
            "confidence_floor", "max_position_pct",
            "drift_check_interval_hours", "freshness_max_hours",
            "accuracy_floor", "escalation_policy", "integration_mode",
        ]
        # Header
        lines.append("  {:<32} {:<12} {:<12} {:<12}".format(
            "Field", "CONSERV", "MODERATE", "AGGRESSV"))
        lines.append("  " + "-" * 62)
        for f in fields:
            vals = []
            for tier in ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]:
                v = comparison.get(tier, {}).get(f, "?")
                if isinstance(v, float):
                    vals.append("{:.4f}".format(v))
                else:
                    vals.append(str(v)[:10])
            lines.append("  {:<32} {:<12} {:<12} {:<12}".format(
                f, vals[0], vals[1], vals[2]))

        # Symbol filter row
        lines.append("  {:<32} {:<12} {:<12} {:<12}".format(
            "symbol_filter",
            str(len(comparison.get("CONSERVATIVE", {}).get(
                "symbol_filter", []))),
            str(len(comparison.get("MODERATE", {}).get(
                "symbol_filter", []))),
            str(len(comparison.get("AGGRESSIVE", {}).get(
                "symbol_filter", []))),
        ))
        # Show excluded for each
        for tier in ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]:
            excluded = comparison.get(tier, {}).get("excluded_symbols", [])
            if excluded:
                lines.append("    {} excluded: {}".format(
                    tier, excluded))
        lines.append("")

    lines.append("=" * 68)
    return "\n".join(lines)


# =========================================================================
# CLI
# =========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Consumer Configuration Generator")
    parser.add_argument(
        "--manifest", required=True,
        help="Path to producer_manifest.json")
    parser.add_argument(
        "--risk-tier", default="MODERATE",
        choices=VALID_RISK_TOLERANCES,
        help="Risk tier (default: MODERATE)")
    parser.add_argument(
        "--consumer-id",
        help="Custom consumer ID (auto-generated if omitted)")
    parser.add_argument(
        "--emit-config",
        help="Also write bare consumer_config.json to this path")
    parser.add_argument(
        "--previous-report",
        help="Previous report for hash chain linking")
    parser.add_argument(
        "-o", "--output",
        default="config_generation_report.json",
        help="Output report path (default: config_generation_report.json)")
    parser.add_argument(
        "--summary", action="store_true",
        help="Print ASCII summary to stdout")
    parser.add_argument(
        "--json", action="store_true",
        help="Print full JSON to stdout")
    parser.add_argument(
        "--compare-tiers", action="store_true",
        help="Include all-3-tiers comparison in report")

    args = parser.parse_args()

    builder = ConfigGenerationReportBuilder(
        risk_tier=args.risk_tier,
        consumer_id=args.consumer_id,
        compare_tiers=args.compare_tiers,
        previous_report_path=args.previous_report,
    )

    report = builder.build(args.manifest)

    # Write report
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)

    # Emit bare config if requested
    if args.emit_config:
        with open(args.emit_config, "w") as f:
            json.dump(report["generated_config"], f, indent=2,
                      sort_keys=True)
        sys.stderr.write("Wrote consumer config to {}\n".format(
            args.emit_config))

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))

    if args.summary:
        print(format_summary(report))

    # Exit code based on readiness verdict
    verdict = report["readiness_round_trip"]["verdict"]
    if verdict == "NOT_READY":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
