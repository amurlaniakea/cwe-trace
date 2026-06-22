# Changelog

All notable changes to CWE-Trace will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-06-22

### Added
- CWE Taxonomy — 130+ CWE nodes with hierarchy (CWE-1000)
- DFI Metric — Directional Failure Index for decomposing near-random scores
- HDD Metric — Hierarchical Distance and Direction for measuring reasoning depth
- CWETraceEvaluator — Model evaluation on vulnerability datasets
- ContaminationAuditor — Function-level data quality verification
- CLI — `cwe-trace evaluate`, `cwe-trace audit`, `cwe-trace taxonomy`
- 22 tests
- Makefile with standard targets
- ruff, mypy, black configuration
- Coverage configuration (minimum 80%)
- SECURITY.md and CHANGELOG.md
- .gitignore cleanup (removed .egg-info from repo)

### Paper Results (Baseline)

From the original paper (834 Linux kernel samples, 74 CWEs, 8 LLMs):

| Metric | Best Model | Score |
|--------|------------|-------|
| Binary Detection | - | 52.1% (+2.1pp above chance) |
| CWE Top-1 Accuracy | - | < 1.3% |
| DFI Range | - | -85.5 to +94.8 pp |
| Contaminated Samples (no signal) | - | 84% |
| CWE Misclassification Rate | - | ~31% |

Key finding: **Calibration without comprehension** — fine-tuning shifts output distributions without improving underlying security reasoning.
