# CWE-Trace

**Diagnostic Framework for LLM Vulnerability Detection**

Evaluates whether LLMs genuinely reason about security vulnerabilities or merely
pattern-match on contaminated data. Based on the paper
["Calibration Without Comprehension: Diagnosing the Limits of Fine-Tuning LLMs
for Vulnerability Detection in Systems Software"](https://arxiv.org/abs/2606.20502)
(arXiv:2606.20502, Jun 2026).

## The Problem

LLMs scoring well on vulnerability benchmarks may be pattern-matching on
contaminated data rather than genuinely reasoning about security. Current
evaluations fail to distinguish:
- **Memorization** vs. **Generalization**
- **Pattern matching** vs. **Security reasoning**
- **Calibration** vs. **Comprehension**

## The Solution

CWE-Trace provides a diagnostic framework with:

1. **Temporal Split** — Pre-2025 (historical) vs. Post-2025 (leakage-free) datasets
2. **Context-Aware Pairs** — Vulnerable-patched code pairs preserving multi-file context
3. **Diagnostic Metrics** — DFI and HDD beyond binary accuracy
4. **Contamination Auditor** — Function-level data quality verification

## Architecture

```
cwe-trace/
├── cwe_trace/
│   ├── __init__.py           # Main exports
│   ├── cli.py                # CLI (evaluate, audit, taxonomy)
│   ├── core/
│   │   ├── models.py         # Data models (Sample, Evaluation, ContaminationReport)
│   │   └── cwe_taxonomy.py   # 130+ CWE nodes with hierarchy (CWE-1000)
│   ├── metrics/
│   │   └── __init__.py       # DFI + HDD metrics
│   ├── evaluator/
│   │   └── __init__.py       # CWETraceEvaluator
│   └── auditor/
│       └── contamination.py  # ContaminationAuditor
├── tests/
│   └── test_cwe_trace.py      # 20 tests
├── README.md
├── pyproject.toml
└── LICENSE
```

## Key Metrics

### Directional Failure Index (DFI)
Decomposes near-random scores into directional bias:
- **Positive DFI**: Model over-predicts vulnerable
- **Negative DFI**: Model under-predicts vulnerable
- **Range**: -100 to +100 percentage points

### Hierarchical Distance and Direction (HDD)
Measures reasoning depth in CWE taxonomy:
- **Distance**: Shortest path in CWE hierarchy between predicted and actual
- **Direction**: Whether error goes up (more general) or down (more specific)

## Quick Start

```bash
# Clone
git clone https://github.com/amurlaniakea/cwe-trace.git
cd cwe-trace

# Setup
python3 -m venv venv
source venv/bin/activate
pip install -e .

# Run evaluation
cwe-trace evaluate --dataset samples.json --predictions predictions.json

# Run contamination audit
cwe-trace audit --dataset samples.json

# Query CWE taxonomy
cwe-trace taxonomy --cwe CWE-416
cwe-trace taxonomy --distance CWE-416 CWE-404
cwe-trace taxonomy --direction CWE-416 CWE-404
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `evaluate` | Evaluate a model on a dataset |
| `audit` | Audit dataset for contamination |
| `taxonomy` | Query CWE taxonomy (lookup, distance, direction) |

## Paper Results (Baseline)

From the original paper (834 Linux kernel samples, 74 CWEs, 8 LLMs):

| Metric | Best Model | Score |
|--------|------------|-------|
| Binary Detection | - | 52.1% (+2.1pp above chance) |
| CWE Top-1 Accuracy | - | < 1.3% |
| DFI Range | - | -85.5 to +94.8 pp |
| Contaminated Samples (no signal) | - | 84% |
| CWE Misclassification Rate | - | ~31% |

Key finding: **Calibration without comprehension** — fine-tuning shifts output
distributions without improving underlying security reasoning.

## License

AGPL-3.0 — Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>

## References

- Arastoo Zibaeirad, Marco Vieira. "Calibration Without Comprehension: Diagnosing
  the Limits of Fine-Tuning LLMs for Vulnerability Detection in Systems Software."
  arXiv:2606.20502, Jun 2026.
