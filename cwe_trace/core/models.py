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
CWE-Trace: Core Data Models

Based on: "Calibration Without Comprehension: Diagnosing the Limits of
          Fine-Tuning LLMs for Vulnerability Detection in Systems Software"
          (arXiv:2606.20502, Jun 2026)

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

import json
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Vulnerability severity levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SplitType(str, Enum):
    """Dataset split types."""
    HISTORICAL = "historical"      # Pre-2025 (PBD - Primary Benchmark Dataset)
    LEAKAGE_FREE = "leakage_free"  # Post-2025 (LFD - Leakage Free Dataset)


class EvaluationMode(str, Enum):
    """Evaluation modes."""
    NON_TARGETED = "non_targeted"  # Binary: vulnerable or not
    TARGETED = "targeted"          # Given file is vulnerable, find the flaw
    CWE_CLASSIFICATION = "cwe"     # Classify the CWE type


@dataclass
class CWENode:
    """A node in the CWE taxonomy hierarchy."""
    cwe_id: str
    name: str
    parent_id: str | None
    depth: int
    children: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class VulnerabilitySample:
    """A single vulnerability sample with context-aware pairing."""
    sample_id: str
    cve_id: str
    cwe_id: str
    severity: Severity
    language: str
    split: SplitType

    # Code context
    vulnerable_code: str
    patched_code: str
    file_path: str
    function_name: str

    # Multi-file context
    related_files: dict[str, str] = field(default_factory=dict)
    # e.g., {"tcx.h": "typedef struct { bool flag; } tcx_t;"}

    # Metadata
    description: str = ""
    year: int = 0
    is_contaminated: bool = False
    contamination_notes: str = ""

    @property
    def fingerprint(self) -> str:
        """Unique fingerprint for deduplication."""
        data = f"{self.cve_id}:{self.file_path}:{self.function_name}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]


@dataclass
class EvaluationResult:
    """Result of evaluating a single sample."""
    sample_id: str
    model_name: str
    mode: EvaluationMode

    # Predictions
    predicted_vulnerable: bool
    predicted_cwe: str | None
    confidence: float

    # Ground truth
    actual_vulnerable: bool
    actual_cwe: str

    # Metrics
    correct_detection: bool
    correct_cwe: bool
    cwe_distance: int | None  # HDD distance in CWE hierarchy
    cwe_direction: str | None  # "up" (more general), "down" (more specific), "same"

    # Timing
    inference_time_ms: float = 0.0
    tokens_used: int = 0


@dataclass
class ModelEvaluation:
    """Aggregated evaluation results for a model."""
    model_name: str
    mode: EvaluationMode
    split: SplitType
    total_samples: int
    results: list[EvaluationResult] = field(default_factory=list)

    # Binary detection metrics
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0

    # DFI (Directional Failure Index)
    dfi: float = 0.0  # Range: -100 to +100 pp

    # HDD (Hierarchical Distance and Direction)
    hdd_mean_distance: float = 0.0
    hdd_up_ratio: float = 0.0    # Ratio of errors going up (more general)
    hdd_down_ratio: float = 0.0  # Ratio of errors going down (more specific)

    # CWE classification
    cwe_top1_accuracy: float = 0.0
    cwe_top5_accuracy: float = 0.0

    # Contamination analysis
    contaminated_samples: int = 0
    uncontaminated_samples: int = 0
    contaminated_accuracy: float = 0.0
    uncontaminated_accuracy: float = 0.0


@dataclass
class ContaminationReport:
    """Report on data contamination in a dataset."""
    dataset_name: str
    total_samples: int
    contaminated_samples: int
    uncontaminated_samples: int

    # Function-level analysis
    samples_with_no_signal: int  # 84% in paper
    samples_with_misclassification: int  # ~31% in paper
    samples_with_distribution_shift: int

    # Details
    details: list[dict[str, Any]] = field(default_factory=list)

    @property
    def contamination_rate(self) -> float:
        if self.total_samples == 0:
            return 0.0
        return self.contaminated_samples / self.total_samples

    @property
    def no_signal_rate(self) -> float:
        if self.contaminated_samples == 0:
            return 0.0
        return self.samples_with_no_signal / self.contaminated_samples
