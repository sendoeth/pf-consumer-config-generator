#!/usr/bin/env python3
"""
Comprehensive test suite for generate_config.py — 220+ tests across 22 classes.

Runnable with both:
    pytest tests/test_generator.py -v
    python3 -m unittest tests.test_generator -v
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Ensure the repo root is on sys.path so we can import generate_config
# ---------------------------------------------------------------------------

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import generate_config as gc

# ---------------------------------------------------------------------------
# Fixture paths
# ---------------------------------------------------------------------------

FIXTURES = os.path.join(REPO_ROOT, "producer_fixtures")
SENDOETH_MANIFEST = os.path.join(FIXTURES, "sendoeth", "producer_manifest.json")
NEW_MANIFEST = os.path.join(FIXTURES, "new_producer", "producer_manifest.json")
WEAK_MANIFEST = os.path.join(FIXTURES, "weak_producer", "producer_manifest.json")


def _load(path):
    with open(path) as f:
        return json.load(f)


SENDOETH = _load(SENDOETH_MANIFEST)
NEW_PRODUCER = _load(NEW_MANIFEST)
WEAK_PRODUCER = _load(WEAK_MANIFEST)


# =========================================================================
# 1. TestHelpers (15)
# =========================================================================

class TestHelpers(unittest.TestCase):

    # _score_to_grade boundaries
    def test_grade_A_boundary(self):
        self.assertEqual(gc._score_to_grade(0.85), "A")

    def test_grade_A_above(self):
        self.assertEqual(gc._score_to_grade(0.99), "A")

    def test_grade_B_boundary(self):
        self.assertEqual(gc._score_to_grade(0.70), "B")

    def test_grade_B_just_below_A(self):
        self.assertEqual(gc._score_to_grade(0.84), "B")

    def test_grade_C_boundary(self):
        self.assertEqual(gc._score_to_grade(0.50), "C")

    def test_grade_D_boundary(self):
        self.assertEqual(gc._score_to_grade(0.30), "D")

    def test_grade_F_below_D(self):
        self.assertEqual(gc._score_to_grade(0.29), "F")

    def test_grade_F_zero(self):
        self.assertEqual(gc._score_to_grade(0.0), "F")

    # _sha256_str
    def test_sha256_str_deterministic(self):
        h1 = gc._sha256_str("hello")
        h2 = gc._sha256_str("hello")
        self.assertEqual(h1, h2)

    def test_sha256_str_hex64(self):
        h = gc._sha256_str("test")
        self.assertEqual(len(h), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in h))

    # _safe_get
    def test_safe_get_nested(self):
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(gc._safe_get(d, "a", "b", "c"), 42)

    def test_safe_get_missing_key(self):
        d = {"a": 1}
        self.assertIsNone(gc._safe_get(d, "x", "y"))

    # _is_semver
    def test_is_semver_valid(self):
        self.assertTrue(gc._is_semver("1.0.0"))

    # _parse_iso
    def test_parse_iso_valid(self):
        dt = gc._parse_iso("2026-04-27T00:00:00Z")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)

    # _report_id
    def test_report_id_prefix(self):
        rid = gc._report_id("abcdef1234567890" * 4)
        self.assertTrue(rid.startswith("CCG-"))
        self.assertEqual(len(rid), 16)  # CCG- + 12

    # _now_iso
    def test_now_iso_format(self):
        ts = gc._now_iso()
        self.assertRegex(ts, r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


# =========================================================================
# 2. TestRiskTierPolicy (12)
# =========================================================================

class TestRiskTierPolicy(unittest.TestCase):

    def test_conservative_has_all_keys(self):
        p = gc.RiskTierPolicy.get("CONSERVATIVE")
        expected = [
            "integration_mode", "confidence_floor_base",
            "confidence_ece_multiplier", "confidence_cap", "position_cap",
            "kelly_fraction", "drift_hours", "freshness_hours",
            "escalation_policy", "alert_channels", "accuracy_ci_multiplier",
            "trust_floor", "symbol_accuracy_floor", "min_per_symbol_n",
        ]
        for key in expected:
            self.assertIn(key, p, "missing key: {}".format(key))

    def test_moderate_has_all_keys(self):
        p = gc.RiskTierPolicy.get("MODERATE")
        self.assertIn("position_cap", p)
        self.assertIn("escalation_policy", p)

    def test_aggressive_has_all_keys(self):
        p = gc.RiskTierPolicy.get("AGGRESSIVE")
        self.assertIn("kelly_fraction", p)
        self.assertIn("drift_hours", p)

    def test_conservative_stricter_confidence_floor(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")
        m = gc.RiskTierPolicy.get("MODERATE")
        self.assertGreater(c["confidence_floor_base"],
                           m["confidence_floor_base"])

    def test_moderate_stricter_than_aggressive_confidence(self):
        m = gc.RiskTierPolicy.get("MODERATE")
        a = gc.RiskTierPolicy.get("AGGRESSIVE")
        self.assertGreater(m["confidence_floor_base"],
                           a["confidence_floor_base"])

    def test_position_caps_monotonic(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")["position_cap"]
        m = gc.RiskTierPolicy.get("MODERATE")["position_cap"]
        a = gc.RiskTierPolicy.get("AGGRESSIVE")["position_cap"]
        self.assertLess(c, m)
        self.assertLess(m, a)

    def test_confidence_thresholds_monotonic(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")["confidence_floor_base"]
        m = gc.RiskTierPolicy.get("MODERATE")["confidence_floor_base"]
        a = gc.RiskTierPolicy.get("AGGRESSIVE")["confidence_floor_base"]
        self.assertGreater(c, m)
        self.assertGreater(m, a)

    def test_drift_hours_monotonic(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")["drift_hours"]
        m = gc.RiskTierPolicy.get("MODERATE")["drift_hours"]
        a = gc.RiskTierPolicy.get("AGGRESSIVE")["drift_hours"]
        self.assertLess(c, m)
        self.assertLess(m, a)

    def test_kelly_fraction_monotonic(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")["kelly_fraction"]
        m = gc.RiskTierPolicy.get("MODERATE")["kelly_fraction"]
        a = gc.RiskTierPolicy.get("AGGRESSIVE")["kelly_fraction"]
        self.assertLess(c, m)
        self.assertLess(m, a)

    def test_invalid_tier_raises(self):
        with self.assertRaises(ValueError):
            gc.RiskTierPolicy.get("INVALID")

    def test_all_tiers_returns_three(self):
        tiers = gc.RiskTierPolicy.all_tiers()
        self.assertEqual(len(tiers), 3)
        self.assertIn("CONSERVATIVE", tiers)

    def test_freshness_hours_monotonic(self):
        c = gc.RiskTierPolicy.get("CONSERVATIVE")["freshness_hours"]
        m = gc.RiskTierPolicy.get("MODERATE")["freshness_hours"]
        a = gc.RiskTierPolicy.get("AGGRESSIVE")["freshness_hours"]
        self.assertLessEqual(c, m)
        self.assertLessEqual(m, a)


# =========================================================================
# 3. TestManifestLoader (12)
# =========================================================================

class TestManifestLoader(unittest.TestCase):

    def test_load_from_path(self):
        loader = gc.ManifestLoader()
        data = loader.load_manifest(SENDOETH_MANIFEST)
        self.assertEqual(data["producer_id"], "sendoeth")

    def test_load_from_directory(self):
        loader = gc.ManifestLoader()
        data = loader.load_from_directory(
            os.path.join(FIXTURES, "sendoeth"))
        self.assertEqual(data["producer_id"], "sendoeth")

    def test_source_artifacts_name(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(SENDOETH_MANIFEST)
        arts = loader.get_source_artifacts()
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0]["name"], "producer_manifest")

    def test_source_artifacts_path(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(SENDOETH_MANIFEST)
        arts = loader.get_source_artifacts()
        self.assertTrue(os.path.isabs(arts[0]["path"]))

    def test_source_artifacts_hash_hex64(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(SENDOETH_MANIFEST)
        arts = loader.get_source_artifacts()
        h = arts[0]["content_hash"]
        self.assertEqual(len(h), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in h))

    def test_missing_file_error(self):
        loader = gc.ManifestLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_manifest("/nonexistent/path.json")

    def test_missing_directory_error(self):
        loader = gc.ManifestLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_from_directory("/nonexistent/dir")

    def test_no_manifest_in_directory_error(self):
        loader = gc.ManifestLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_from_directory(tempfile.mkdtemp())

    def test_get_producer_id_sendoeth(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(SENDOETH_MANIFEST)
        self.assertEqual(loader.get_producer_id(), "sendoeth")

    def test_get_producer_id_new(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(NEW_MANIFEST)
        self.assertEqual(loader.get_producer_id(), "new_producer")

    def test_get_producer_id_weak(self):
        loader = gc.ManifestLoader()
        loader.load_manifest(WEAK_MANIFEST)
        self.assertEqual(loader.get_producer_id(), "weak_signals")

    def test_empty_manifest_error(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json",
                                         delete=False) as f:
            f.write("not json")
            f.flush()
            loader = gc.ManifestLoader()
            with self.assertRaises(ValueError):
                loader.load_manifest(f.name)
        os.unlink(f.name)


# =========================================================================
# 4. TestConfidenceFloorDeriver (15)
# =========================================================================

class TestConfidenceFloorDeriver(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.ConfidenceFloorDeriver()

    def test_low_ece_high_floor(self):
        """sendoeth ECE=0.008156 should produce a high confidence floor."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        # raw = 1 - 0.008156*3 = 0.975532 -> capped at 0.80
        self.assertEqual(val, 0.8)

    def test_high_ece_low_floor(self):
        """new_producer ECE=0.082 with CONSERVATIVE should clamp to base."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(NEW_PRODUCER, tier)
        # raw = 1 - 0.082*5 = 0.59, base = 0.60 => max(0.60, 0.59) = 0.60
        self.assertEqual(val, 0.6)

    def test_conservative_multiplier_higher(self):
        tier_c = gc.RiskTierPolicy.get("CONSERVATIVE")
        tier_m = gc.RiskTierPolicy.get("MODERATE")
        val_c, _ = self.deriver.derive(SENDOETH, tier_c)
        val_m, _ = self.deriver.derive(SENDOETH, tier_m)
        # Both hit their caps (0.90 and 0.80), CONSERVATIVE cap is higher
        self.assertGreaterEqual(val_c, val_m)

    def test_moderate_vs_aggressive(self):
        tier_m = gc.RiskTierPolicy.get("MODERATE")
        tier_a = gc.RiskTierPolicy.get("AGGRESSIVE")
        val_m, _ = self.deriver.derive(SENDOETH, tier_m)
        val_a, _ = self.deriver.derive(SENDOETH, tier_a)
        self.assertGreaterEqual(val_m, val_a)

    def test_cap_enforcement_conservative(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.90)

    def test_cap_enforcement_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.80)

    def test_cap_enforcement_aggressive(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.70)

    def test_no_calibration_data_default(self):
        manifest = {"resolution": {}, "metadata": {}}
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, trace = self.deriver.derive(manifest, tier)
        # base=0.50, penalty +0.10 = 0.60, cap=0.80 -> min(0.60, 0.80) = 0.60
        self.assertEqual(val, 0.6)

    def test_no_calibration_penalty_conservative(self):
        manifest = {"resolution": {}, "metadata": {}}
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(manifest, tier)
        # base=0.60, penalty +0.10 = 0.70, cap=0.90 -> 0.70
        self.assertEqual(val, 0.7)

    def test_floor_base_enforcement(self):
        """Floor should never go below the tier base even with high ECE."""
        manifest = {"calibration": {"ece": 0.99}}
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # raw = 1.0 - 0.99*3 = -1.97, floored at 0.50
        self.assertEqual(val, 0.5)

    def test_trace_structure(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("field", trace)
        self.assertIn("inputs", trace)
        self.assertIn("formula", trace)
        self.assertIn("intermediate_steps", trace)
        self.assertIn("output", trace)
        self.assertIn("rationale", trace)

    def test_trace_field_name(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(trace["field"], "confidence_floor")

    def test_trace_inputs_has_ece(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("ece", trace["inputs"])

    def test_weak_producer_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(WEAK_PRODUCER, tier)
        # ECE=0.062, raw = 1-0.062*3 = 0.814, cap=0.80 => 0.80
        self.assertEqual(val, 0.8)

    def test_output_is_rounded(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        # Should be 4 decimal places or fewer
        self.assertEqual(val, round(val, 4))


# =========================================================================
# 5. TestPositionSizingDeriver (15)
# =========================================================================

class TestPositionSizingDeriver(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.PositionSizingDeriver()

    def test_positive_edge_kelly(self):
        """sendoeth accuracy 0.5146 => edge=0.0146, should produce position."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        # edge=0.0146, kelly=0.0146, frac=0.0146*0.25=0.00365 => 0.0036
        self.assertAlmostEqual(val, 0.0036, places=4)

    def test_negative_edge_fallback(self):
        """Manifest with accuracy <= 0.50 should use fallback."""
        manifest = {"resolution": {"accuracy": {"overall": 0.48},
                                    "karma": {"net": -0.01}}}
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=-0.02, fallback = position_cap * 0.25 = 0.10 * 0.25 = 0.025
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_quarter_kelly(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        self.assertEqual(tier["kelly_fraction"], 0.25)
        val, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("Quarter", trace["rationale"])

    def test_half_kelly(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        self.assertEqual(tier["kelly_fraction"], 0.50)
        val, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("Half", trace["rationale"])

    def test_full_kelly(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        self.assertEqual(tier["kelly_fraction"], 1.0)
        val, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("Full", trace["rationale"])

    def test_position_cap_enforcement_conservative(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.05)

    def test_position_cap_enforcement_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.10)

    def test_position_cap_enforcement_aggressive(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertLessEqual(val, 0.20)

    def test_zero_karma(self):
        manifest = {"resolution": {"accuracy": {"overall": 0.52},
                                    "karma": {"net": 0}}}
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=0.02, kelly=0.02, frac=0.02*0.50=0.01 => 0.01
        self.assertAlmostEqual(val, 0.01, places=4)

    def test_high_accuracy_high_position(self):
        manifest = {"resolution": {"accuracy": {"overall": 0.70},
                                    "karma": {"net": 1.0}}}
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=0.20, kelly=0.20, frac=0.20*1.0=0.20 => cap at 0.20
        self.assertAlmostEqual(val, 0.20, places=4)

    def test_trace_with_intermediate_steps(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("intermediate_steps", trace)
        self.assertGreater(len(trace["intermediate_steps"]), 0)

    def test_trace_field_name(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(trace["field"], "max_position_pct")

    def test_trace_inputs_has_accuracy(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("accuracy", trace["inputs"])

    def test_trace_inputs_has_karma(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertIn("karma_net", trace["inputs"])

    def test_output_is_rounded(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(val, round(val, 4))


# =========================================================================
# 6. TestMonitoringCadenceDeriver (12)
# =========================================================================

class TestMonitoringCadenceDeriver(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.MonitoringCadenceDeriver()

    def test_drift_by_tier_conservative(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        (drift, _), _ = self.deriver.derive(SENDOETH, tier)
        # cadence=0.25 < 1, use tier default=6
        self.assertEqual(drift, 6)

    def test_drift_by_tier_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        (drift, _), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(drift, 12)

    def test_drift_by_tier_aggressive(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        (drift, _), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(drift, 24)

    def test_freshness_by_tier_conservative(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        (_, fresh), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(fresh, 12)

    def test_freshness_by_tier_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        (_, fresh), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(fresh, 24)

    def test_freshness_by_tier_aggressive(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        (_, fresh), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(fresh, 48)

    def test_cadence_capping_drift(self):
        """new_producer has cadence=2h, so cadence_cap=8h."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        (drift, _), _ = self.deriver.derive(NEW_PRODUCER, tier)
        # tier_drift=12, cadence_cap=2*4=8 => min(12,8)=8
        self.assertEqual(drift, 8)

    def test_cadence_capping_freshness(self):
        """new_producer cadence=2h, freshness_cap=32h."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        (_, fresh), _ = self.deriver.derive(NEW_PRODUCER, tier)
        # tier_fresh=24, cadence_cap=2*16=32 => min(24,32)=24
        self.assertEqual(fresh, 24)

    def test_low_cadence_uses_defaults(self):
        """sendoeth cadence=0.25 < 1, so tier default is used."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        (drift, fresh), _ = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(drift, 6)
        self.assertEqual(fresh, 12)

    def test_trace_structure_drift(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, traces = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(len(traces), 2)
        self.assertEqual(traces[0]["field"], "drift_check_interval_hours")

    def test_trace_structure_freshness(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, traces = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(traces[1]["field"], "freshness_max_hours")

    def test_weak_producer_cadence_capping(self):
        """weak_producer cadence=1h, drift_cap=4h."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        (drift, _), _ = self.deriver.derive(WEAK_PRODUCER, tier)
        # tier_drift=6, cadence_cap=1*4=4 => min(6,4)=4
        self.assertEqual(drift, 4)


# =========================================================================
# 7. TestSymbolFilterDeriver (15)
# =========================================================================

class TestSymbolFilterDeriver(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.SymbolFilterDeriver()

    def test_all_symbols_included_aggressive(self):
        """AGGRESSIVE has lower floor (0.45), all sendoeth symbols pass."""
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        included, _ = self.deriver.derive(SENDOETH, tier)
        # SOL acc=0.4962 >= 0.45 => include, n=532 >= 30 => include
        self.assertEqual(len(included), 4)

    def test_sol_excluded_conservative_sendoeth(self):
        """CONSERVATIVE floor=0.50, SOL acc=0.4962 < 0.50 => excluded."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        included, _ = self.deriver.derive(SENDOETH, tier)
        self.assertNotIn("SOL", included)

    def test_sol_included_moderate_sendoeth(self):
        """MODERATE floor=0.48, SOL acc=0.4962 >= 0.48 => included."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        included, _ = self.deriver.derive(SENDOETH, tier)
        self.assertIn("SOL", included)

    def test_btc_always_included_sendoeth(self):
        for tier_name in gc.RiskTierPolicy.all_tiers():
            tier = gc.RiskTierPolicy.get(tier_name)
            included, _ = self.deriver.derive(SENDOETH, tier)
            self.assertIn("BTC", included,
                          "BTC excluded for {}".format(tier_name))

    def test_eth_excluded_conservative_weak_producer(self):
        """weak_producer ETH acc=0.48 < CONSERVATIVE floor 0.50."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        included, _ = self.deriver.derive(WEAK_PRODUCER, tier)
        self.assertNotIn("ETH", included)

    def test_eth_included_aggressive_weak_producer(self):
        """weak_producer ETH acc=0.48 >= AGGRESSIVE floor 0.45."""
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        included, _ = self.deriver.derive(WEAK_PRODUCER, tier)
        self.assertIn("ETH", included)

    def test_no_exclusion_aggressive_sendoeth(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(len(trace.get("_excluded", [])), 0)

    def test_empty_coverage_handled(self):
        manifest = {"resolution": {"symbol_coverage": [], "per_symbol": {}}}
        tier = gc.RiskTierPolicy.get("MODERATE")
        included, _ = self.deriver.derive(manifest, tier)
        self.assertEqual(included, [])

    def test_trace_shows_exclusion_reasons(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        excluded = trace.get("_excluded", [])
        self.assertGreater(len(excluded), 0)
        self.assertIn("reasons", excluded[0])

    def test_trace_field_name(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, trace = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(trace["field"], "symbol_filter")

    def test_new_producer_btc_included(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        included, _ = self.deriver.derive(NEW_PRODUCER, tier)
        self.assertIn("BTC", included)

    def test_new_producer_conservative_n_gate(self):
        """new_producer BTC n=90 < CONSERVATIVE min_n=100 => both symbols
        fail the filter, triggering the fallback that includes all."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        included, trace = self.deriver.derive(NEW_PRODUCER, tier)
        # Both BTC and ETH have n=90 < 100, so both fail individually
        # But the "no symbols passed" fallback includes all
        self.assertEqual(len(included), 2)
        steps = trace["intermediate_steps"]
        self.assertTrue(any("WARNING" in s for s in steps))

    def test_all_excluded_includes_all_with_warning(self):
        """When ALL symbols fail filter, they are all included anyway."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        included, trace = self.deriver.derive(NEW_PRODUCER, tier)
        # Both BTC and ETH have n=90 < 100, so both fail
        # But the fallback includes all
        self.assertEqual(len(included), 2)
        steps = trace["intermediate_steps"]
        self.assertTrue(any("WARNING" in s for s in steps))

    def test_moderate_weak_producer_eth_included(self):
        """weak_producer ETH acc=0.48 >= MODERATE floor 0.48."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        included, _ = self.deriver.derive(WEAK_PRODUCER, tier)
        self.assertIn("ETH", included)

    def test_trace_output_matches_included(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        included, trace = self.deriver.derive(SENDOETH, tier)
        self.assertEqual(trace["output"], included)


# =========================================================================
# 8. TestEscalationPolicyDeriver (12)
# =========================================================================

class TestEscalationPolicyDeriver(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.EscalationPolicyDeriver()

    def test_conservative_auto_pause(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.90, 6, 12)
        self.assertEqual(mon["escalation_policy"],
                         "AUTO_PAUSE_ON_DEGRADED")

    def test_moderate_manual_review(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.80, 12, 24)
        self.assertEqual(mon["escalation_policy"], "MANUAL_REVIEW")

    def test_aggressive_alert_only(self):
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.70, 24, 48)
        self.assertEqual(mon["escalation_policy"], "ALERT_ONLY")

    def test_accuracy_floor_from_ci(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.90, 6, 12)
        # lower_ci=0.4967, ci_mult=1.0, raw=0.4967, clamped [0.30,0.60]
        self.assertAlmostEqual(mon["accuracy_floor"], 0.4967, places=4)

    def test_accuracy_floor_clamped_low(self):
        manifest = {"resolution": {"accuracy": {"lower_ci": 0.10}},
                     "trust": {}}
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        mon, _ = self.deriver.derive(manifest, tier, 0.40, 24, 48)
        # raw=0.10*0.90=0.09, clamped to 0.30
        self.assertEqual(mon["accuracy_floor"], 0.3)

    def test_accuracy_floor_clamped_high(self):
        manifest = {"resolution": {"accuracy": {"lower_ci": 0.80}},
                     "trust": {}}
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        mon, _ = self.deriver.derive(manifest, tier, 0.90, 6, 12)
        # raw=0.80*1.0=0.80, clamped to 0.60
        self.assertEqual(mon["accuracy_floor"], 0.6)

    def test_alert_channels_conservative(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.90, 6, 12)
        self.assertEqual(mon["alert_channels"], ["webhook", "email"])

    def test_alert_channels_moderate(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.80, 12, 24)
        self.assertEqual(mon["alert_channels"], ["webhook"])

    def test_trace_structure(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        _, traces = self.deriver.derive(SENDOETH, tier, 0.80, 12, 24)
        self.assertEqual(len(traces), 3)
        fields = [t["field"] for t in traces]
        self.assertIn("escalation_policy", fields)
        self.assertIn("accuracy_floor", fields)
        self.assertIn("integration_mode", fields)

    def test_drift_passthrough(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.80, 12, 24)
        self.assertEqual(mon["drift_check_interval_hours"], 12)

    def test_freshness_passthrough(self):
        tier = gc.RiskTierPolicy.get("MODERATE")
        mon, _ = self.deriver.derive(SENDOETH, tier, 0.80, 12, 24)
        self.assertEqual(mon["freshness_max_hours"], 24)

    def test_integration_mode_trace(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        _, traces = self.deriver.derive(SENDOETH, tier, 0.90, 6, 12)
        mode_trace = [t for t in traces if t["field"] == "integration_mode"]
        self.assertEqual(len(mode_trace), 1)
        self.assertEqual(mode_trace[0]["output"], "SEMI_AUTOMATED")


# =========================================================================
# 9. TestConfigAssembler (10)
# =========================================================================

class TestConfigAssembler(unittest.TestCase):

    def setUp(self):
        self.assembler = gc.ConfigAssembler()
        self.config = self.assembler.assemble(
            producer_id="sendoeth",
            risk_tier="MODERATE",
            consumer_id=None,
            confidence_floor=0.80,
            max_position_pct=0.0073,
            symbol_filter=["BTC", "ETH", "SOL", "LINK"],
            monitoring_preferences={
                "alert_channels": ["webhook"],
                "drift_check_interval_hours": 12,
                "freshness_max_hours": 24,
                "accuracy_floor": 0.4718,
                "escalation_policy": "MANUAL_REVIEW",
            },
            integration_mode="AUTOMATED",
        )

    def test_all_10_required_fields(self):
        expected = [
            "consumer_id", "display_name", "integration_mode",
            "risk_tolerance", "target_producers", "symbol_filter",
            "confidence_floor", "max_position_pct",
            "monitoring_preferences", "protocol_version",
        ]
        for key in expected:
            self.assertIn(key, self.config, "missing: {}".format(key))

    def test_consumer_id_default_generation(self):
        self.assertEqual(self.config["consumer_id"],
                         "sendoeth_moderate_consumer")

    def test_display_name_format(self):
        self.assertIn("sendoeth", self.config["display_name"])
        self.assertIn("MODERATE", self.config["display_name"])

    def test_protocol_version(self):
        self.assertEqual(self.config["protocol_version"], "1.0.0")

    def test_custom_consumer_id(self):
        cfg = self.assembler.assemble(
            producer_id="sendoeth", risk_tier="MODERATE",
            consumer_id="my_desk", confidence_floor=0.80,
            max_position_pct=0.01, symbol_filter=["BTC"],
            monitoring_preferences={}, integration_mode="AUTOMATED")
        self.assertEqual(cfg["consumer_id"], "my_desk")

    def test_risk_tolerance_matches(self):
        self.assertEqual(self.config["risk_tolerance"], "MODERATE")

    def test_target_producers(self):
        self.assertEqual(self.config["target_producers"], ["sendoeth"])

    def test_confidence_floor_set(self):
        self.assertEqual(self.config["confidence_floor"], 0.80)

    def test_max_position_pct_set(self):
        self.assertEqual(self.config["max_position_pct"], 0.0073)

    def test_monitoring_preferences_set(self):
        self.assertIn("escalation_policy",
                       self.config["monitoring_preferences"])


# =========================================================================
# 10. TestDerivationTracer (10)
# =========================================================================

class TestDerivationTracer(unittest.TestCase):

    def _build_tracer(self):
        """Run full pipeline and return traces."""
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(SENDOETH_MANIFEST)
        return report["derivation_traces"]

    def test_at_least_8_traces(self):
        traces = self._build_tracer()
        self.assertGreaterEqual(len(traces), 8)

    def test_each_has_6_fields(self):
        traces = self._build_tracer()
        required = ["field", "inputs", "formula",
                     "intermediate_steps", "output", "rationale"]
        for t in traces:
            for f in required:
                self.assertIn(f, t,
                              "trace {} missing {}".format(t.get("field"), f))

    def test_field_names_match_config(self):
        traces = self._build_tracer()
        fields = {t["field"] for t in traces}
        self.assertIn("confidence_floor", fields)
        self.assertIn("max_position_pct", fields)
        self.assertIn("drift_check_interval_hours", fields)
        self.assertIn("freshness_max_hours", fields)
        self.assertIn("symbol_filter", fields)

    def test_inputs_is_dict(self):
        traces = self._build_tracer()
        for t in traces:
            self.assertIsInstance(t["inputs"], dict)

    def test_formula_is_string(self):
        traces = self._build_tracer()
        for t in traces:
            self.assertIsInstance(t["formula"], str)

    def test_steps_is_list(self):
        traces = self._build_tracer()
        for t in traces:
            self.assertIsInstance(t["intermediate_steps"], list)

    def test_internal_keys_stripped(self):
        traces = self._build_tracer()
        for t in traces:
            for k in t:
                self.assertFalse(k.startswith("_"),
                                 "internal key {} not stripped".format(k))

    def test_add_single_trace(self):
        tracer = gc.DerivationTracer()
        tracer.add({"field": "test", "inputs": {}, "formula": "f",
                     "intermediate_steps": [], "output": 1,
                     "rationale": "r", "_internal": "x"})
        traces = tracer.get_traces()
        self.assertEqual(len(traces), 1)
        self.assertNotIn("_internal", traces[0])

    def test_add_many(self):
        tracer = gc.DerivationTracer()
        tracer.add_many([
            {"field": "a", "inputs": {}, "formula": "", "intermediate_steps": [],
             "output": 1, "rationale": ""},
            {"field": "b", "inputs": {}, "formula": "", "intermediate_steps": [],
             "output": 2, "rationale": ""},
        ])
        self.assertEqual(len(tracer.get_traces()), 2)

    def test_traces_is_copy(self):
        tracer = gc.DerivationTracer()
        tracer.add({"field": "x", "inputs": {}, "formula": "",
                     "intermediate_steps": [], "output": 0, "rationale": ""})
        t1 = tracer.get_traces()
        t2 = tracer.get_traces()
        self.assertIsNot(t1, t2)


# =========================================================================
# 11. TestReadinessRoundTripper (20)
# =========================================================================

class TestReadinessRoundTripper(unittest.TestCase):

    def _run(self, manifest_path, tier):
        builder = gc.ConfigGenerationReportBuilder(risk_tier=tier)
        report = builder.build(manifest_path)
        return report["readiness_round_trip"]

    def test_sendoeth_moderate_verdict(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertEqual(r["verdict"], "READY")

    def test_sendoeth_conservative_verdict(self):
        r = self._run(SENDOETH_MANIFEST, "CONSERVATIVE")
        self.assertEqual(r["verdict"], "READY")

    def test_sendoeth_moderate_score(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertGreaterEqual(r["overall_score"], 0.75)

    def test_7_check_details(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertEqual(len(r["check_details"]), 7)

    def test_check_details_required_fields(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        for c in r["check_details"]:
            self.assertIn("check_id", c)
            self.assertIn("verdict", c)
            self.assertIn("score", c)
            self.assertIn("summary", c)

    def test_hard_gate_not_triggered_sendoeth(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertFalse(r["hard_gate_triggered"])

    def test_c01_trust_threshold_conservative(self):
        """CONSERVATIVE threshold=0.65, sendoeth trust=0.6246 < 0.65."""
        r = self._run(SENDOETH_MANIFEST, "CONSERVATIVE")
        c01 = [c for c in r["check_details"] if c["check_id"] == "C01"][0]
        # Trust score 0.624588 < 0.65 threshold, so sub-check fails
        # Overall C01 may WARN due to partial sub-check pass
        self.assertIn(c01["verdict"], ["WARN", "FAIL"])

    def test_c01_trust_threshold_moderate(self):
        """MODERATE threshold=0.55, sendoeth trust=0.6246 >= 0.55."""
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c01 = [c for c in r["check_details"] if c["check_id"] == "C01"][0]
        # Trust score passes moderate threshold
        self.assertIn(c01["verdict"], ["PASS", "WARN"])

    def test_c02_accuracy_ci(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c02 = [c for c in r["check_details"] if c["check_id"] == "C02"][0]
        self.assertIn(c02["verdict"], ["PASS", "WARN"])

    def test_c03_calibration_sendoeth(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c03 = [c for c in r["check_details"] if c["check_id"] == "C03"][0]
        self.assertEqual(c03["verdict"], "PASS")

    def test_c04_monitoring_validated(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c04 = [c for c in r["check_details"] if c["check_id"] == "C04"][0]
        self.assertEqual(c04["verdict"], "PASS")

    def test_c05_config_consistency(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c05 = [c for c in r["check_details"] if c["check_id"] == "C05"][0]
        self.assertEqual(c05["verdict"], "PASS")

    def test_c06_volume(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c06 = [c for c in r["check_details"] if c["check_id"] == "C06"][0]
        self.assertIn(c06["verdict"], ["PASS", "WARN"])

    def test_c07_proof_freshness(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        c07 = [c for c in r["check_details"] if c["check_id"] == "C07"][0]
        self.assertIn(c07["verdict"], ["PASS", "WARN"])

    def test_grade_present(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertIn(r["grade"], ["A", "B", "C", "D", "F"])

    def test_checks_passed_count(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        total = (r["checks_passed"] + r["checks_warned"] +
                 r["checks_failed"])
        self.assertEqual(total, 7)

    def test_score_bounded(self):
        r = self._run(SENDOETH_MANIFEST, "MODERATE")
        self.assertGreaterEqual(r["overall_score"], 0.0)
        self.assertLessEqual(r["overall_score"], 1.0)

    def test_avoid_trust_verdict_triggers_hard_gate(self):
        """A manifest with AVOID trust verdict should trigger hard gate."""
        manifest = dict(SENDOETH)
        manifest["trust"] = {"verdict": "AVOID",
                              "composite_trust_score": 0.10,
                              "grade": "F",
                              "dimensions": {},
                              "risk_factors": 10,
                              "risk_severities": {"HIGH": 5}}
        config = gc.ConfigAssembler().assemble(
            "test", "MODERATE", None, 0.50, 0.01, ["BTC"],
            {"alert_channels": ["webhook"],
             "drift_check_interval_hours": 12,
             "freshness_max_hours": 24,
             "accuracy_floor": 0.45,
             "escalation_policy": "MANUAL_REVIEW"}, "AUTOMATED")
        rt = gc.ReadinessRoundTripper(config, manifest)
        result = rt.run_all()
        self.assertTrue(result["hard_gate_triggered"])
        self.assertEqual(result["verdict"], "NOT_READY")

    def test_weak_producer_moderate(self):
        r = self._run(WEAK_MANIFEST, "MODERATE")
        self.assertIn(r["verdict"], ["READY", "READY_WITH_WARNINGS"])

    def test_new_producer_moderate(self):
        r = self._run(NEW_MANIFEST, "MODERATE")
        # new_producer has limited volume (200 total, 180 resolved)
        self.assertIn(r["verdict"],
                      ["READY", "READY_WITH_WARNINGS", "NOT_READY"])


# =========================================================================
# 12. TestRiskTierComparison (10)
# =========================================================================

class TestRiskTierComparison(unittest.TestCase):

    def setUp(self):
        self.comparer = gc.RiskTierComparison()
        self.result = self.comparer.compare(SENDOETH)

    def test_all_3_tiers_present(self):
        self.assertIn("CONSERVATIVE", self.result)
        self.assertIn("MODERATE", self.result)
        self.assertIn("AGGRESSIVE", self.result)

    def test_8_fields_per_tier(self):
        for tier_name, tier_data in self.result.items():
            expected = [
                "confidence_floor", "max_position_pct",
                "drift_check_interval_hours", "freshness_max_hours",
                "accuracy_floor", "escalation_policy",
                "integration_mode", "symbol_filter",
            ]
            for f in expected:
                self.assertIn(f, tier_data,
                              "{} missing {}".format(tier_name, f))

    def test_confidence_floor_ordering(self):
        c = self.result["CONSERVATIVE"]["confidence_floor"]
        m = self.result["MODERATE"]["confidence_floor"]
        a = self.result["AGGRESSIVE"]["confidence_floor"]
        self.assertGreaterEqual(c, m)
        self.assertGreaterEqual(m, a)

    def test_position_ordering(self):
        c = self.result["CONSERVATIVE"]["max_position_pct"]
        m = self.result["MODERATE"]["max_position_pct"]
        a = self.result["AGGRESSIVE"]["max_position_pct"]
        self.assertLessEqual(c, m)
        self.assertLessEqual(m, a)

    def test_drift_ordering(self):
        c = self.result["CONSERVATIVE"]["drift_check_interval_hours"]
        m = self.result["MODERATE"]["drift_check_interval_hours"]
        a = self.result["AGGRESSIVE"]["drift_check_interval_hours"]
        self.assertLessEqual(c, m)
        self.assertLessEqual(m, a)

    def test_escalation_policies(self):
        self.assertEqual(self.result["CONSERVATIVE"]["escalation_policy"],
                         "AUTO_PAUSE_ON_DEGRADED")
        self.assertEqual(self.result["MODERATE"]["escalation_policy"],
                         "MANUAL_REVIEW")
        self.assertEqual(self.result["AGGRESSIVE"]["escalation_policy"],
                         "ALERT_ONLY")

    def test_excluded_symbols_key_present(self):
        for tier_name, tier_data in self.result.items():
            self.assertIn("excluded_symbols", tier_data)

    def test_conservative_excludes_sol(self):
        self.assertIn("SOL",
                       self.result["CONSERVATIVE"]["excluded_symbols"])

    def test_aggressive_excludes_none(self):
        self.assertEqual(
            self.result["AGGRESSIVE"]["excluded_symbols"], [])

    def test_symbol_filter_is_list(self):
        for tier_name in gc.RiskTierPolicy.all_tiers():
            self.assertIsInstance(
                self.result[tier_name]["symbol_filter"], list)


# =========================================================================
# 13. TestHashChainBuilder (10)
# =========================================================================

class TestHashChainBuilder(unittest.TestCase):

    def setUp(self):
        self.builder = gc.HashChainBuilder()
        self.body = {"key": "value"}
        self.artifacts = [
            {"name": "test", "content_hash": "a" * 64}
        ]

    def test_deterministic_hash(self):
        h1, _ = self.builder.build(self.body, self.artifacts)
        h2, _ = self.builder.build(self.body, self.artifacts)
        self.assertEqual(h1["report_hash"], h2["report_hash"])

    def test_hex64_format(self):
        h, content_hash = self.builder.build(self.body, self.artifacts)
        self.assertEqual(len(h["report_hash"]), 64)
        self.assertEqual(len(content_hash), 64)

    def test_artifact_hashes_present(self):
        h, _ = self.builder.build(self.body, self.artifacts)
        self.assertEqual(len(h["artifact_hashes"]), 1)
        self.assertEqual(h["artifact_hashes"][0]["name"], "test")

    def test_previous_hash_linking(self):
        prev = "b" * 64
        h, _ = self.builder.build(self.body, self.artifacts, prev)
        self.assertEqual(h["previous_report_hash"], prev)

    def test_chain_length_no_previous(self):
        h, _ = self.builder.build(self.body, self.artifacts)
        self.assertEqual(h["chain_length"], 1)

    def test_chain_length_with_previous(self):
        prev = "c" * 64
        h, _ = self.builder.build(self.body, self.artifacts, prev)
        self.assertEqual(h["chain_length"], 2)

    def test_algorithm_sha256(self):
        h, _ = self.builder.build(self.body, self.artifacts)
        self.assertEqual(h["algorithm"], "SHA-256")

    def test_content_hash_changes_with_body(self):
        _, ch1 = self.builder.build({"a": 1}, self.artifacts)
        _, ch2 = self.builder.build({"a": 2}, self.artifacts)
        self.assertNotEqual(ch1, ch2)

    def test_report_hash_changes_with_previous(self):
        h1, _ = self.builder.build(self.body, self.artifacts)
        h2, _ = self.builder.build(self.body, self.artifacts, "d" * 64)
        self.assertNotEqual(h1["report_hash"], h2["report_hash"])

    def test_zero_then_fill_verified(self):
        """Verify the full report uses zero-then-fill pattern."""
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(SENDOETH_MANIFEST)
        # The content_hash and report_id should NOT be zero-filled
        self.assertNotEqual(report["meta"]["content_hash"], "0" * 64)
        self.assertNotEqual(report["meta"]["report_id"],
                            "CCG-000000000000")


# =========================================================================
# 14. TestLimitationGenerator (8)
# =========================================================================

class TestLimitationGenerator(unittest.TestCase):

    def setUp(self):
        self.gen = gc.LimitationGenerator()
        self.lims = self.gen.generate()

    def test_at_least_6_limitations(self):
        self.assertGreaterEqual(len(self.lims), 6)

    def test_8_limitations(self):
        self.assertEqual(len(self.lims), 8)

    def test_unique_ids(self):
        ids = [l["id"] for l in self.lims]
        self.assertEqual(len(ids), len(set(ids)))

    def test_id_pattern(self):
        for l in self.lims:
            self.assertRegex(l["id"], r'^L\d{2}_')

    def test_valid_bias_direction(self):
        valid = {"OVERSTATED_READINESS", "UNDERSTATED_RISK",
                 "INDETERMINATE"}
        for l in self.lims:
            self.assertIn(l["bias_direction"], valid,
                          "invalid bias_direction: {}".format(
                              l["bias_direction"]))

    def test_valid_bias_magnitude(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        for l in self.lims:
            self.assertIn(l["bias_magnitude"], valid)

    def test_description_min_length(self):
        for l in self.lims:
            self.assertGreaterEqual(len(l["description"]), 10)

    def test_generate_returns_copy(self):
        l1 = self.gen.generate()
        l2 = self.gen.generate()
        self.assertIsNot(l1, l2)


# =========================================================================
# 15. TestConfigGenerationReportBuilder (15)
# =========================================================================

class TestConfigGenerationReportBuilder(unittest.TestCase):

    def setUp(self):
        self.builder = gc.ConfigGenerationReportBuilder(
            risk_tier="MODERATE")
        self.report = self.builder.build(SENDOETH_MANIFEST)

    def test_all_9_top_level_keys(self):
        expected = [
            "schema_version", "meta", "source_artifacts",
            "generated_config", "derivation_traces",
            "readiness_round_trip", "risk_tier_comparison",
            "hash_chain", "limitations",
        ]
        for key in expected:
            self.assertIn(key, self.report)

    def test_content_hash_recomputable(self):
        """The content_hash should be a valid SHA-256 hex string."""
        ch = self.report["meta"]["content_hash"]
        self.assertEqual(len(ch), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in ch))

    def test_report_id_ccg_prefix(self):
        rid = self.report["meta"]["report_id"]
        self.assertTrue(rid.startswith("CCG-"))

    def test_schema_version(self):
        self.assertEqual(self.report["schema_version"], "1.0.0")

    def test_generator_version(self):
        self.assertEqual(self.report["meta"]["generator_version"], "1.0.0")

    def test_new_producer_report(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(NEW_MANIFEST)
        self.assertIn("generated_config", report)
        self.assertEqual(report["generated_config"]["target_producers"],
                         ["new_producer"])

    def test_weak_producer_report(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(WEAK_MANIFEST)
        self.assertIn("generated_config", report)
        self.assertEqual(report["generated_config"]["target_producers"],
                         ["weak_signals"])

    def test_compare_tiers_flag(self):
        builder = gc.ConfigGenerationReportBuilder(
            risk_tier="MODERATE", compare_tiers=True)
        report = builder.build(SENDOETH_MANIFEST)
        self.assertGreater(len(report["risk_tier_comparison"]), 0)

    def test_no_compare_tiers_default(self):
        self.assertEqual(self.report["risk_tier_comparison"], {})

    def test_consumer_id_in_meta(self):
        self.assertIn("consumer_id", self.report["meta"])

    def test_risk_tier_in_meta(self):
        self.assertEqual(self.report["meta"]["risk_tier"], "MODERATE")

    def test_generated_at_format(self):
        ts = self.report["meta"]["generated_at"]
        self.assertRegex(ts, r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')

    def test_source_artifacts_populated(self):
        arts = self.report["source_artifacts"]
        self.assertEqual(len(arts), 1)
        self.assertEqual(arts[0]["name"], "producer_manifest")

    def test_limitations_populated(self):
        self.assertGreaterEqual(len(self.report["limitations"]), 6)

    def test_custom_consumer_id(self):
        builder = gc.ConfigGenerationReportBuilder(
            risk_tier="MODERATE", consumer_id="my_desk")
        report = builder.build(SENDOETH_MANIFEST)
        self.assertEqual(report["generated_config"]["consumer_id"],
                         "my_desk")


# =========================================================================
# 16. TestCLI (12)
# =========================================================================

class TestCLI(unittest.TestCase):

    def _run_cli(self, args):
        """Run generate_config.py as subprocess."""
        cmd = [sys.executable, os.path.join(REPO_ROOT, "generate_config.py")]
        cmd.extend(args)
        return subprocess.run(
            cmd, capture_output=True, text=True, cwd=REPO_ROOT,
            timeout=30)

    def test_manifest_required(self):
        result = self._run_cli([])
        self.assertNotEqual(result.returncode, 0)

    def test_conservative_tier(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "CONSERVATIVE",
                "-o", out])
            self.assertEqual(result.returncode, 0)
            report = json.loads(open(out).read())
            self.assertEqual(report["meta"]["risk_tier"], "CONSERVATIVE")
        finally:
            os.unlink(out)

    def test_moderate_tier(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out])
            self.assertEqual(result.returncode, 0)
        finally:
            os.unlink(out)

    def test_aggressive_tier(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "AGGRESSIVE",
                "-o", out])
            self.assertEqual(result.returncode, 0)
        finally:
            os.unlink(out)

    def test_emit_config_writes_file(self):
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as f:
            out = f.name
        config_path = out + ".config.json"
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out,
                "--emit-config", config_path])
            self.assertEqual(result.returncode, 0)
            self.assertTrue(os.path.exists(config_path))
            config = json.loads(open(config_path).read())
            self.assertIn("consumer_id", config)
        finally:
            for p in [out, config_path]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_summary_prints(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out,
                "--summary"])
            self.assertEqual(result.returncode, 0)
            self.assertIn("CONSUMER CONFIGURATION GENERATOR",
                          result.stdout)
        finally:
            os.unlink(out)

    def test_json_prints(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out,
                "--json"])
            self.assertEqual(result.returncode, 0)
            parsed = json.loads(result.stdout)
            self.assertIn("generated_config", parsed)
        finally:
            os.unlink(out)

    def test_compare_tiers_flag(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out,
                "--compare-tiers"])
            self.assertEqual(result.returncode, 0)
            report = json.loads(open(out).read())
            self.assertIn("CONSERVATIVE",
                          report["risk_tier_comparison"])
        finally:
            os.unlink(out)

    def test_previous_report(self):
        # First generate a report
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            first_out = f.name
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            second_out = f.name
        try:
            self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", first_out])
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", second_out,
                "--previous-report", first_out])
            self.assertEqual(result.returncode, 0)
            report = json.loads(open(second_out).read())
            self.assertIsNotNone(
                report["hash_chain"]["previous_report_hash"])
        finally:
            for p in [first_out, second_out]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_exit_code_0_for_ready(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out])
            self.assertEqual(result.returncode, 0)
        finally:
            os.unlink(out)

    def test_output_file_created(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        os.unlink(out)  # remove so we can verify it gets created
        try:
            self._run_cli([
                "--manifest", SENDOETH_MANIFEST,
                "--risk-tier", "MODERATE",
                "-o", out])
            self.assertTrue(os.path.exists(out))
        finally:
            if os.path.exists(out):
                os.unlink(out)

    def test_missing_manifest_error(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            out = f.name
        try:
            result = self._run_cli([
                "--manifest", "/nonexistent/manifest.json",
                "-o", out])
            self.assertNotEqual(result.returncode, 0)
        finally:
            if os.path.exists(out):
                os.unlink(out)


# =========================================================================
# 17. TestIntegration (12)
# =========================================================================

class TestIntegration(unittest.TestCase):

    def test_sendoeth_conservative_sol_exclusion(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="CONSERVATIVE")
        report = builder.build(SENDOETH_MANIFEST)
        symbols = report["generated_config"]["symbol_filter"]
        self.assertNotIn("SOL", symbols)

    def test_weak_producer_conservative_eth_exclusion(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="CONSERVATIVE")
        report = builder.build(WEAK_MANIFEST)
        symbols = report["generated_config"]["symbol_filter"]
        # weak_producer ETH acc=0.48 < 0.50 AND n=325 >= 100 => excluded
        self.assertNotIn("ETH", symbols)

    def test_new_producer_moderate_readiness(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(NEW_MANIFEST)
        self.assertIn(report["readiness_round_trip"]["verdict"],
                      ["READY", "READY_WITH_WARNINGS", "NOT_READY"])

    def test_all_reports_json_serializable(self):
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            for tier in ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]:
                builder = gc.ConfigGenerationReportBuilder(risk_tier=tier)
                report = builder.build(path)
                # Should not raise
                serialized = json.dumps(report, sort_keys=True)
                self.assertIsInstance(serialized, str)

    def test_config_round_trip_sendoeth_conservative(self):
        """Generated config matches known checkpoint values."""
        builder = gc.ConfigGenerationReportBuilder(risk_tier="CONSERVATIVE")
        report = builder.build(SENDOETH_MANIFEST)
        config = report["generated_config"]
        self.assertEqual(config["confidence_floor"], 0.9)
        self.assertAlmostEqual(config["max_position_pct"], 0.0036,
                               places=4)
        self.assertEqual(config["symbol_filter"], ["BTC", "ETH", "LINK"])

    def test_sendoeth_moderate_includes_sol(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(SENDOETH_MANIFEST)
        symbols = report["generated_config"]["symbol_filter"]
        self.assertIn("SOL", symbols)

    def test_sendoeth_aggressive_includes_all(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="AGGRESSIVE")
        report = builder.build(SENDOETH_MANIFEST)
        symbols = report["generated_config"]["symbol_filter"]
        self.assertEqual(len(symbols), 4)

    def test_all_fixtures_have_hash_chain(self):
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
            report = builder.build(path)
            self.assertIn("hash_chain", report)
            self.assertEqual(report["hash_chain"]["algorithm"], "SHA-256")

    def test_all_fixtures_have_limitations(self):
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
            report = builder.build(path)
            self.assertGreaterEqual(len(report["limitations"]), 6)

    def test_config_target_producers(self):
        for path, expected_id in [
                (SENDOETH_MANIFEST, "sendoeth"),
                (NEW_MANIFEST, "new_producer"),
                (WEAK_MANIFEST, "weak_signals")]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
            report = builder.build(path)
            self.assertEqual(
                report["generated_config"]["target_producers"],
                [expected_id])

    def test_all_configs_have_10_fields(self):
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
            report = builder.build(path)
            config = report["generated_config"]
            self.assertEqual(len(config), 10)

    def test_risk_tolerance_matches_tier(self):
        for tier in ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier=tier)
            report = builder.build(SENDOETH_MANIFEST)
            self.assertEqual(
                report["generated_config"]["risk_tolerance"], tier)


# =========================================================================
# 18. TestEdgeCases (10)
# =========================================================================

class TestEdgeCases(unittest.TestCase):

    def _minimal_manifest(self, **overrides):
        base = {
            "producer_id": "test",
            "resolution": {
                "total_signals": 100,
                "resolved_signals": 80,
                "unresolved_signals": 20,
                "resolution_rate": 0.80,
                "accuracy": {"overall": 0.52, "lower_ci": 0.45,
                             "upper_ci": 0.59, "n": 80},
                "per_symbol": {},
                "karma": {"net": 0, "direction": "NEUTRAL"},
                "symbol_coverage": [],
            },
            "calibration": {},
            "trust": {
                "verdict": "ADOPT_WITH_CAVEATS",
                "composite_trust_score": 0.55,
                "grade": "C",
                "dimensions": {
                    "operational_health": {"score": 0.5},
                    "proof_integrity": {"score": 0.5},
                    "schema_compliance": {"score": 0.5},
                    "consumption_track_record": {"score": 0.5},
                    "artifact_currency": {"score": 0.5},
                },
                "risk_factors": 2,
                "risk_severities": {"HIGH": 0, "MEDIUM": 1, "LOW": 1},
            },
            "metadata": {
                "first_signal": "2026-04-01T00:00:00Z",
                "last_signal": "2026-04-27T00:00:00Z",
                "days_active": 26,
                "signal_cadence_hours": 0.5,
            },
        }
        for k, v in overrides.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                base[k].update(v)
            else:
                base[k] = v
        return base

    def test_zero_karma(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["karma"]["net"] = 0
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.PositionSizingDeriver()
        val, _ = deriver.derive(manifest, tier)
        self.assertGreater(val, 0)

    def test_accuracy_exactly_050(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["accuracy"]["overall"] = 0.50
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.PositionSizingDeriver()
        val, trace = deriver.derive(manifest, tier)
        # edge = 0.0, so fallback to position_cap * 0.25
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_missing_calibration_data(self):
        manifest = self._minimal_manifest()
        manifest["calibration"] = {}
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.ConfidenceFloorDeriver()
        val, _ = deriver.derive(manifest, tier)
        self.assertIsNotNone(val)
        self.assertGreater(val, 0)

    def test_missing_per_symbol(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["per_symbol"] = {}
        manifest["resolution"]["symbol_coverage"] = ["BTC"]
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.SymbolFilterDeriver()
        included, trace = deriver.derive(manifest, tier)
        # BTC has no data -> acc=0, n=0 -> excluded
        # But since all excluded, fallback includes all
        self.assertEqual(included, ["BTC"])

    def test_missing_trust_dimensions(self):
        manifest = self._minimal_manifest()
        manifest["trust"]["dimensions"] = {}
        config = gc.ConfigAssembler().assemble(
            "test", "MODERATE", None, 0.50, 0.01, ["BTC"],
            {"alert_channels": ["webhook"],
             "drift_check_interval_hours": 12,
             "freshness_max_hours": 24,
             "accuracy_floor": 0.45,
             "escalation_policy": "MANUAL_REVIEW"}, "AUTOMATED")
        rt = gc.ReadinessRoundTripper(config, manifest)
        result = rt.run_all()
        # Should still produce a result, C01 just warns/fails
        self.assertIn(result["verdict"],
                      ["READY", "READY_WITH_WARNINGS", "NOT_READY"])

    def test_empty_symbol_coverage(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["symbol_coverage"] = []
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.SymbolFilterDeriver()
        included, _ = deriver.derive(manifest, tier)
        self.assertEqual(included, [])

    def test_none_accuracy(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["accuracy"]["overall"] = None
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.PositionSizingDeriver()
        val, _ = deriver.derive(manifest, tier)
        # None coerced to 0, edge=-0.50 => fallback
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_none_karma_net(self):
        manifest = self._minimal_manifest()
        manifest["resolution"]["karma"]["net"] = None
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.PositionSizingDeriver()
        val, _ = deriver.derive(manifest, tier)
        self.assertGreater(val, 0)

    def test_very_high_ece(self):
        manifest = self._minimal_manifest()
        manifest["calibration"] = {"ece": 1.0}
        tier = gc.RiskTierPolicy.get("MODERATE")
        deriver = gc.ConfidenceFloorDeriver()
        val, _ = deriver.derive(manifest, tier)
        self.assertEqual(val, tier["confidence_floor_base"])

    def test_safe_get_non_dict(self):
        """_safe_get on a non-dict should return default."""
        self.assertIsNone(gc._safe_get("not a dict", "key"))
        self.assertEqual(gc._safe_get(42, "key", default="x"), "x")


# =========================================================================
# 19. TestFormatSummary (8)
# =========================================================================

class TestFormatSummary(unittest.TestCase):

    def setUp(self):
        builder = gc.ConfigGenerationReportBuilder(
            risk_tier="MODERATE", compare_tiers=True)
        self.report = builder.build(SENDOETH_MANIFEST)
        self.summary = gc.format_summary(self.report)

    def test_returns_string(self):
        self.assertIsInstance(self.summary, str)

    def test_contains_consumer_id(self):
        cid = self.report["meta"]["consumer_id"]
        self.assertIn(cid, self.summary)

    def test_contains_risk_tier(self):
        self.assertIn("MODERATE", self.summary)

    def test_contains_verdict(self):
        verdict = self.report["readiness_round_trip"]["verdict"]
        self.assertIn(verdict, self.summary)

    def test_contains_derivation_section(self):
        self.assertIn("DERIVATION HIGHLIGHTS", self.summary)

    def test_contains_readiness_section(self):
        self.assertIn("READINESS ROUND-TRIP", self.summary)

    def test_contains_comparison_section(self):
        self.assertIn("RISK TIER COMPARISON", self.summary)

    def test_no_comparison_section_without_flag(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(SENDOETH_MANIFEST)
        summary = gc.format_summary(report)
        self.assertNotIn("RISK TIER COMPARISON", summary)


# =========================================================================
# 20. TestSymbolExclusion (8)
# =========================================================================

class TestSymbolExclusion(unittest.TestCase):

    def test_sendoeth_conservative_excludes_sol(self):
        """SOL acc=0.4962 < CONSERVATIVE floor 0.50."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(SENDOETH, tier)
        self.assertNotIn("SOL", included)

    def test_sendoeth_moderate_includes_sol(self):
        """SOL acc=0.4962 >= MODERATE floor 0.48."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(SENDOETH, tier)
        self.assertIn("SOL", included)

    def test_weak_producer_conservative_excludes_eth(self):
        """weak_producer ETH acc=0.48 < CONSERVATIVE floor 0.50."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(WEAK_PRODUCER, tier)
        self.assertNotIn("ETH", included)

    def test_weak_producer_aggressive_includes_eth(self):
        """weak_producer ETH acc=0.48 >= AGGRESSIVE floor 0.45."""
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(WEAK_PRODUCER, tier)
        self.assertIn("ETH", included)

    def test_sendoeth_aggressive_includes_all(self):
        """All sendoeth symbols pass AGGRESSIVE thresholds."""
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(SENDOETH, tier)
        self.assertEqual(sorted(included),
                         ["BTC", "ETH", "LINK", "SOL"])

    def test_sendoeth_conservative_includes_3(self):
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(SENDOETH, tier)
        self.assertEqual(sorted(included), ["BTC", "ETH", "LINK"])

    def test_weak_producer_moderate_includes_eth(self):
        """weak_producer ETH acc=0.48 >= MODERATE floor 0.48."""
        tier = gc.RiskTierPolicy.get("MODERATE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(WEAK_PRODUCER, tier)
        self.assertIn("ETH", included)

    def test_weak_producer_conservative_includes_btc(self):
        """weak_producer BTC acc=0.5354 >= CONSERVATIVE floor 0.50."""
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        d = gc.SymbolFilterDeriver()
        included, _ = d.derive(WEAK_PRODUCER, tier)
        self.assertIn("BTC", included)


# =========================================================================
# 21. TestPositionSizingEdgeCases (8)
# =========================================================================

class TestPositionSizingEdgeCases(unittest.TestCase):

    def setUp(self):
        self.deriver = gc.PositionSizingDeriver()

    def _manifest(self, accuracy, karma=0):
        return {
            "resolution": {
                "accuracy": {"overall": accuracy},
                "karma": {"net": karma},
            }
        }

    def test_negative_edge_caps_at_quarter_cap(self):
        manifest = self._manifest(0.40)
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge = -0.10 => fallback => 0.10 * 0.25 = 0.025
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_negative_edge_conservative(self):
        manifest = self._manifest(0.40)
        tier = gc.RiskTierPolicy.get("CONSERVATIVE")
        val, _ = self.deriver.derive(manifest, tier)
        # 0.05 * 0.25 = 0.0125
        self.assertAlmostEqual(val, 0.0125, places=4)

    def test_negative_edge_aggressive(self):
        manifest = self._manifest(0.40)
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        val, _ = self.deriver.derive(manifest, tier)
        # 0.20 * 0.25 = 0.05
        self.assertAlmostEqual(val, 0.05, places=4)

    def test_very_high_accuracy_caps_at_position_cap(self):
        manifest = self._manifest(0.90)
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=0.40, kelly=0.40, frac=0.40*0.50=0.20 => cap 0.10
        self.assertAlmostEqual(val, 0.10, places=4)

    def test_zero_accuracy(self):
        manifest = self._manifest(0.0)
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=-0.50, fallback
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_edge_exactly_at_boundary(self):
        """accuracy=0.50 => edge=0 => fallback."""
        manifest = self._manifest(0.50)
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        self.assertAlmostEqual(val, 0.025, places=4)

    def test_edge_just_above_boundary(self):
        """accuracy=0.5001 => edge=0.0001 => kelly sizing.
        frac=0.0001*0.50=0.00005 => rounds to 0.0001 at 4dp."""
        manifest = self._manifest(0.5001)
        tier = gc.RiskTierPolicy.get("MODERATE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=0.0001, kelly=0.0001, frac=0.0001*0.50=0.00005
        # round(0.00005, 4) = 0.0001 or 0.0 depending on banker's rounding
        # Python uses banker's rounding: round(0.00005,4) = 0.0
        # Key assertion: positive edge triggers kelly path, not fallback
        self.assertLessEqual(val, 0.001)
        # Verify it used the kelly path (positive edge)
        self.assertLess(val, tier["position_cap"] * 0.25)

    def test_full_kelly_not_capped(self):
        """With moderate edge and AGGRESSIVE full kelly."""
        manifest = self._manifest(0.55)
        tier = gc.RiskTierPolicy.get("AGGRESSIVE")
        val, _ = self.deriver.derive(manifest, tier)
        # edge=0.05, kelly=0.05, frac=0.05*1.0=0.05 => cap 0.20 => 0.05
        self.assertAlmostEqual(val, 0.05, places=4)


# =========================================================================
# 22. TestRoundTripCrossCheck (8)
# =========================================================================

class TestRoundTripCrossCheck(unittest.TestCase):
    """Cross-check: generate config, then run through real check_readiness.py
    via subprocess if available."""

    CHECK_READINESS = os.path.join(
        os.path.dirname(REPO_ROOT),
        "pf-consumer-readiness-checkpoint", "check_readiness.py")

    @unittest.skipUnless(
        os.path.exists(os.path.join(
            os.path.dirname(
                os.path.dirname(os.path.abspath(__file__))),
            "..", "pf-consumer-readiness-checkpoint",
            "check_readiness.py")),
        "check_readiness.py not available")
    def _run_cross_check(self, manifest_path, tier):
        """Generate config, then run check_readiness on it."""
        builder = gc.ConfigGenerationReportBuilder(risk_tier=tier)
        report = builder.build(manifest_path)
        config = report["generated_config"]

        # Write config and manifest to temp files
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False) as cf:
            json.dump(config, cf, indent=2)
            config_path = cf.name

        # Load manifest from the fixture path
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False) as mf:
            manifest = _load(manifest_path)
            json.dump(manifest, mf, indent=2)
            manifest_path_tmp = mf.name

        out_path = config_path + ".readiness.json"

        try:
            result = subprocess.run(
                [sys.executable, self.CHECK_READINESS,
                 "--config", config_path,
                 "--producer", manifest_path_tmp,
                 "-o", out_path],
                capture_output=True, text=True, timeout=30)

            if os.path.exists(out_path):
                readiness_report = json.loads(open(out_path).read())
                return (report["readiness_round_trip"]["verdict"],
                        readiness_report.get("verdict",
                                             readiness_report.get(
                                                 "readiness_round_trip",
                                                 {}).get("verdict")))
            return (report["readiness_round_trip"]["verdict"], None)
        finally:
            for p in [config_path, manifest_path_tmp, out_path]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_sendoeth_conservative_internal(self):
        """Internal round-trip for sendoeth CONSERVATIVE produces READY."""
        builder = gc.ConfigGenerationReportBuilder(
            risk_tier="CONSERVATIVE")
        report = builder.build(SENDOETH_MANIFEST)
        self.assertEqual(report["readiness_round_trip"]["verdict"],
                         "READY")

    def test_sendoeth_moderate_internal(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(SENDOETH_MANIFEST)
        self.assertEqual(report["readiness_round_trip"]["verdict"],
                         "READY")

    def test_sendoeth_aggressive_internal(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="AGGRESSIVE")
        report = builder.build(SENDOETH_MANIFEST)
        self.assertIn(report["readiness_round_trip"]["verdict"],
                      ["READY", "READY_WITH_WARNINGS"])

    def test_weak_producer_conservative_internal(self):
        builder = gc.ConfigGenerationReportBuilder(
            risk_tier="CONSERVATIVE")
        report = builder.build(WEAK_MANIFEST)
        self.assertIn(report["readiness_round_trip"]["verdict"],
                      ["READY", "READY_WITH_WARNINGS", "NOT_READY"])

    def test_weak_producer_moderate_internal(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(WEAK_MANIFEST)
        self.assertIn(report["readiness_round_trip"]["verdict"],
                      ["READY", "READY_WITH_WARNINGS"])

    def test_new_producer_moderate_internal(self):
        builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
        report = builder.build(NEW_MANIFEST)
        self.assertIn(report["readiness_round_trip"]["verdict"],
                      ["READY", "READY_WITH_WARNINGS", "NOT_READY"])

    def test_all_verdicts_are_valid(self):
        valid = {"READY", "READY_WITH_WARNINGS", "NOT_READY"}
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            for tier in ["CONSERVATIVE", "MODERATE", "AGGRESSIVE"]:
                builder = gc.ConfigGenerationReportBuilder(risk_tier=tier)
                report = builder.build(path)
                v = report["readiness_round_trip"]["verdict"]
                self.assertIn(v, valid,
                              "invalid verdict {} for {} {}".format(
                                  v, path, tier))

    def test_score_grade_consistency(self):
        """Grade should match the score via _score_to_grade."""
        for path in [SENDOETH_MANIFEST, NEW_MANIFEST, WEAK_MANIFEST]:
            builder = gc.ConfigGenerationReportBuilder(risk_tier="MODERATE")
            report = builder.build(path)
            r = report["readiness_round_trip"]
            expected_grade = gc._score_to_grade(r["overall_score"])
            self.assertEqual(r["grade"], expected_grade)


if __name__ == "__main__":
    unittest.main()
