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
CWE-Trace: Contamination Auditor

Detects and quantifies data contamination in vulnerability datasets.
Based on function-level distribution-shift verification.

Based on: "Calibration Without Comprehension" (arXiv:2606.20502, Jun 2026)

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.models import ContaminationReport, VulnerabilitySample, SplitType


class ContaminationAuditor:
    """
    Audits vulnerability datasets for contamination.

    Key findings from paper:
    - 84% of nominally contaminated samples carry no usable memorization signal
    - ~31% of contaminated samples carry CWE misclassification
    - Vulnerable functions are absent or cross-mapped across datasets
    """

    def __init__(self, samples: list[VulnerabilitySample]):
        self.samples = samples

    def audit(self) -> ContaminationReport:
        """Run full contamination audit."""
        contaminated = [s for s in self.samples if s.is_contaminated]
        uncontaminated = [s for s in self.samples if not s.is_contaminated]

        # Function-level analysis
        no_signal = 0
        misclassified = 0
        distribution_shift = 0
        details = []

        for sample in contaminated:
            issues = []

            # Check 1: No usable memorization signal
            if self._has_no_signal(sample):
                no_signal += 1
                issues.append("no_memorization_signal")

            # Check 2: CWE misclassification
            if self._has_misclassification(sample):
                misclassified += 1
                issues.append("cwe_misclassification")

            # Check 3: Distribution shift
            if self._has_distribution_shift(sample):
                distribution_shift += 1
                issues.append("distribution_shift")

            if issues:
                details.append({
                    "sample_id": sample.sample_id,
                    "cve_id": sample.cve_id,
                    "cwe_id": sample.cwe_id,
                    "issues": issues,
                })

        return ContaminationReport(
            dataset_name="CWE-Trace Dataset",
            total_samples=len(self.samples),
            contaminated_samples=len(contaminated),
            uncontaminated_samples=len(uncontaminated),
            samples_with_no_signal=no_signal,
            samples_with_misclassification=misclassified,
            samples_with_distribution_shift=distribution_shift,
            details=details,
        )

    def _has_no_signal(self, sample: VulnerabilitySample) -> bool:
        """
        Check if a contaminated sample has no usable memorization signal.

        Criteria:
        - Vulnerable function is absent from training data
        - Function is cross-mapped (different CWE in training vs. test)
        - Code context is too different from training samples
        """
        # Heuristic: if the sample's CWE doesn't match common training CWEs
        # or if the vulnerable code is very short (likely stripped context)
        if len(sample.vulnerable_code.strip()) < 50:
            return True

        # Check for cross-mapping (simplified)
        common_training_cwes = {
            "CWE-120", "CWE-121", "CWE-122",  # Buffer overflows
            "CWE-190", "CWE-191",              # Integer issues
            "CWE-416", "CWE-415",              # Memory management
            "CWE-476",                          # NULL pointer
            "CWE-787",                          # Out-of-bounds write
        }

        if sample.cwe_id not in common_training_cwes:
            return True

        return False

    def _has_misclassification(self, sample: VulnerabilitySample) -> bool:
        """
        Check if a sample has CWE misclassification.

        Criteria:
        - CWE ID doesn't match the actual vulnerability pattern
        - Multiple CWEs could apply but only one is labeled
        """
        # Heuristic: check if the CWE ID appears inconsistent with code patterns
        code_lower = sample.vulnerable_code.lower()

        # Buffer overflow patterns
        buffer_patterns = ["strcpy", "strcat", "sprintf", "gets", "memcpy"]
        if sample.cwe_id in ("CWE-120", "CWE-121", "CWE-122"):
            if not any(p in code_lower for p in buffer_patterns):
                return True

        # NULL pointer patterns
        if sample.cwe_id == "CWE-476":
            if "null" not in code_lower and "NULL" not in sample.vulnerable_code:
                return True

        # Integer overflow patterns
        if sample.cwe_id in ("CWE-190", "CWE-191"):
            if "int" not in code_lower and "long" not in code_lower:
                return True

        return False

    def _has_distribution_shift(self, sample: VulnerabilitySample) -> bool:
        """
        Check if a sample has distribution shift between training and test.

        Criteria:
        - Code style differs significantly from typical training samples
        - File type or language features are atypical
        """
        # Heuristic: very long or very short functions suggest distribution shift
        lines = sample.vulnerable_code.count("\n")
        if lines > 200 or lines < 3:
            return True

        return False

    def generate_report(self, output_path: str | None = None) -> str:
        """Generate a human-readable contamination report."""
        report = self.audit()

        lines = [
            "# CWE-Trace Contamination Audit Report",
            "",
            f"**Dataset:** {report.dataset_name}",
            f"**Total samples:** {report.total_samples}",
            f"**Contaminated:** {report.contaminated_samples} ({report.contamination_rate*100:.1f}%)",
            f"**Uncontaminated:** {report.uncontaminated_samples}",
            "",
            "## Function-Level Analysis",
            "",
            f"| Metric | Count | Rate |",
            f"|--------|-------|------|",
            f"| No memorization signal | {report.samples_with_no_signal} | {report.no_signal_rate*100:.1f}% |",
            f"| CWE misclassification | {report.samples_with_misclassification} | {report.samples_with_misclassification / report.contaminated_samples * 100:.1f}% |" if report.contaminated_samples > 0 else f"| CWE misclassification | {report.samples_with_misclassification} | N/A |",
            f"| Distribution shift | {report.samples_with_distribution_shift} | {report.samples_with_distribution_shift / report.contaminated_samples * 100:.1f}% |" if report.contaminated_samples > 0 else f"| Distribution shift | {report.samples_with_distribution_shift} | N/A |",
            "",
        ]

        if report.details:
            lines.append("## Detailed Findings")
            lines.append("")
            for detail in report.details[:20]:
                lines.append(f"- **{detail['cve_id']}** ({detail['cwe_id']}): {', '.join(detail['issues'])}")
            lines.append("")

        result = "\n".join(lines)

        if output_path:
            with open(output_path, "w") as f:
                f.write(result)

        return result
