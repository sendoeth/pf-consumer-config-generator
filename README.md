# pf-consumer-config-generator

Zero-dependency Consumer Configuration Generator for the Post Fiat network. Turns a producer manifest plus a selected risk tier into a valid `consumer_config.json` with derived thresholds, symbol filters, monitoring cadence, escalation policy, and a readiness round-trip check.

## Quick Start

```bash
python3 generate_config.py \
  --manifest producer_fixtures/sendoeth/producer_manifest.json \
  --risk-tier MODERATE \
  -o report.json --summary
```

## What It Does

Given a producer manifest (resolution stats, calibration metrics, trust scores, per-symbol data), the generator:

1. **Derives confidence floor** from ECE + calibration quality (tier-scaled multiplier)
2. **Derives position sizing** from karma edge via Kelly criterion (quarter/half/full per tier)
3. **Derives monitoring cadence** from signal frequency and proof freshness
4. **Filters symbols** by per-symbol accuracy floor + minimum sample size
5. **Sets escalation policy** from risk tier (AUTO_PAUSE / MANUAL_REVIEW / ALERT_ONLY)
6. **Runs readiness round-trip** — 7 checks (C01-C07) confirming the generated config is viable
7. **Compares all 3 risk tiers** side-by-side with `--compare-tiers`

Each derived field includes a full derivation trace: inputs, formula, intermediate steps, output, and rationale.

## CLI Options

```
--manifest PATH        Producer manifest JSON (required)
--risk-tier TIER       CONSERVATIVE | MODERATE | AGGRESSIVE (default: MODERATE)
-o, --output PATH      Output report path (default: stdout)
--summary              Print human-readable summary
--compare-tiers        Include all 3 risk tiers side-by-side
--consumer-id ID       Custom consumer ID (default: derived from producer + tier)
--emit-config          Write standalone consumer_config.json alongside report
--previous-report PATH Previous report for hash chain linking
--json                 Machine-readable JSON summary to stdout
```

## Risk Tiers

| Field | CONSERVATIVE | MODERATE | AGGRESSIVE |
|-------|-------------|----------|------------|
| Kelly fraction | Quarter | Half | Full |
| Confidence floor base | 0.80 | 0.70 | 0.60 |
| Drift check | 6h | 12h | 24h |
| Freshness max | 12h | 24h | 48h |
| Symbol accuracy floor | 0.50 | 0.48 | 0.45 |
| Min per-symbol n | 100 | 50 | 25 |
| Escalation | AUTO_PAUSE | MANUAL_REVIEW | ALERT_ONLY |
| Integration mode | SEMI_AUTOMATED | AUTOMATED | AUTOMATED |

## Fixtures

Three producer profiles demonstrating different outcomes:

- **sendoeth/** — Real production data. 2,492 signals, 4 symbols, ADOPT_WITH_CAVEATS trust. CONSERVATIVE excludes SOL (accuracy 0.4962 < 0.50 floor).
- **new_producer/** — Limited history. 200 signals, 2 symbols, 8-day stale proof. Triggers volume and freshness warnings.
- **weak_producer/** — Marginal accuracy. 800 signals, 2 symbols, ETH at 0.48 accuracy. CONSERVATIVE excludes ETH, leaving BTC-only.

## Verification

```bash
# Run verifier (19 categories, 700 checks for sendoeth)
python3 verify_generator.py examples/config_generation_report.json

# Run tests (258 tests)
python3 -m pytest tests/test_generator.py -v
```

## Project Structure

```
generate_config.py           # Zero-dep generator (14 classes, ~1,800 lines)
verify_generator.py          # Zero-trust verifier (19 categories, 660-700 checks)
generator_schema.json        # JSON Schema draft 2020-12 (18 $defs)
producer_fixtures/
  sendoeth/                  # READY outcome (real data)
  new_producer/              # READY_WITH_WARNINGS outcome
  weak_producer/             # Marginal accuracy, symbol exclusion
examples/
  config_generation_report.json  # Dated report from sendoeth MODERATE
tests/
  test_generator.py          # 258 tests, 22 classes
```

## Requirements

Python 3.8+ (stdlib only — no external dependencies).

## License

MIT
