"""
CWE-Trace: Diagnostic Framework for LLM Vulnerability Detection

Based on: "Calibration Without Comprehension: Diagnosing the Limits of
          Fine-Tuning LLMs for Vulnerability Detection in Systems Software"
          (arXiv:2606.20502, Jun 2026)

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from .core.models import (
    EvaluationResult,
    EvaluationMode,
    ModelEvaluation,
    Severity,
    SplitType,
    VulnerabilitySample,
    CWENode,
    ContaminationReport,
)
from .core.cwe_taxonomy import CWETaxonomy, CWE_TAXONOMY
from .evaluator import CWETraceEvaluator
from .auditor.contamination import ContaminationAuditor
from .metrics import (
    compute_binary_metrics,
    compute_cwe_metrics,
    compute_dfi,
    compute_hdd,
    compute_contamination_impact,
)

__version__ = "0.1.1"
__all__ = [
    "CWETraceEvaluator",
    "CWETaxonomy",
    "CWE_TAXONOMY",
    "ContaminationAuditor",
    "VulnerabilitySample",
    "EvaluationResult",
    "ModelEvaluation",
    "EvaluationMode",
    "SplitType",
    "Severity",
    "CWENode",
    "ContaminationReport",
    "compute_dfi",
    "compute_hdd",
    "compute_binary_metrics",
    "compute_cwe_metrics",
    "compute_contamination_impact",
]
