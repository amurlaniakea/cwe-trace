# CWE-Trace

**Diagnostic Framework for LLM Vulnerability Detection Reasoning**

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
cwe_trace/
├── core/
│   ├── dataset.py       # Dataset builder with temporal split
│   ├── models.py        # Data models (Sample, CWE, EvaluationResult)
│   └── cwe_taxonomy.py  # CWE hierarchy (CWE-1000)
├── metrics/
│   ├── dfi.py           # Directional Failure Index
│   └── hdd.py           # Hierarchical Distance and Direction
├── evaluator/
│   ├── detector.py      # Non-targeted & targeted detection
│   ├── classifier.py    # CWE classification
│   └── report.py        # Evaluation report generator
├── auditor/
│   ├── contamination.py # Contamination detection
│   └── quality.py       # Data quality audit
└── cli.py               # CLI interface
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
python3 -m cwe-trace evaluate --model gpt-4 --dataset samples.json

# Run contamination audit
python3 -m cwe-trace audit --dataset samples.json

# Generate report
python3 -m cwe-trace report --results results.json --output report.md
```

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
