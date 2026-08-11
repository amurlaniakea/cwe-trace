# SPDX-FileCopyrightText: 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Copyright (C) 2026 Pedro Sordo Martínez
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public
# License along with this program. If not, see
# <https://www.gnu.org/licenses/>.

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
