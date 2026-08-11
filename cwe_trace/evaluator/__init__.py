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
CWE-Trace: Main Evaluator

Orchestrates the full evaluation pipeline:
1. Load dataset with temporal split
2. Run binary detection evaluation
3. Run CWE classification evaluation
4. Compute DFI and HDD metrics
5. Run contamination audit
6. Generate report

Based on: "Calibration Without Comprehension" (arXiv:2606.20502, Jun 2026)

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..core.models import (
    EvaluationResult,
    EvaluationMode,
    ModelEvaluation,
    SplitType,
    VulnerabilitySample,
)
from ..core.cwe_taxonomy import CWETaxonomy
from ..metrics import (
    compute_binary_metrics,
    compute_cwe_metrics,
    compute_dfi,
    compute_hdd,
    compute_contamination_impact,
)
from ..auditor.contamination import ContaminationAuditor


class CWETraceEvaluator:
    """
    Main evaluator for CWE-Trace framework.

    Evaluates LLMs on vulnerability detection and CWE classification
    with diagnostic metrics (DFI, HDD) and contamination analysis.
    """

    def __init__(self, taxonomy: CWETaxonomy | None = None):
        self.taxonomy = taxonomy or CWETaxonomy()

    def evaluate_dataset(
        self,
        samples: list[VulnerabilitySample],
        model_predictions: dict[str, dict[str, Any]],
        mode: EvaluationMode = EvaluationMode.NON_TARGETED,
    ) -> ModelEvaluation:
        """
        Evaluate a model on a dataset.

        Args:
            samples: List of vulnerability samples
            model_predictions: Dict mapping sample_id -> prediction dict
                Prediction dict format:
                {
                    "predicted_vulnerable": bool,
                    "predicted_cwe": str | None,
                    "confidence": float,
                    "inference_time_ms": float,
                }
            mode: Evaluation mode

        Returns:
            ModelEvaluation with all metrics
        """
        results: list[EvaluationResult] = []

        for sample in samples:
            pred = model_predictions.get(sample.sample_id, {})
            if not pred:
                continue

            predicted_vulnerable = pred.get("predicted_vulnerable", False)
            predicted_cwe = pred.get("predicted_cwe")
            confidence = pred.get("confidence", 0.0)
            inference_time = pred.get("inference_time_ms", 0.0)

            # Compute CWE distance and direction
            cwe_distance = None
            cwe_direction = None
            if predicted_cwe and mode == EvaluationMode.CWE_CLASSIFICATION:
                cwe_distance = self.taxonomy.get_distance(predicted_cwe, sample.cwe_id)
                cwe_direction = self.taxonomy.get_direction(predicted_cwe, sample.cwe_id)

            result = EvaluationResult(
                sample_id=sample.sample_id,
                model_name="model",
                mode=mode,
                predicted_vulnerable=predicted_vulnerable,
                predicted_cwe=predicted_cwe,
                confidence=confidence,
                actual_vulnerable=True,  # All samples in dataset are vulnerable
                actual_cwe=sample.cwe_id,
                correct_detection=predicted_vulnerable == True,
                correct_cwe=predicted_cwe == sample.cwe_id,
                cwe_distance=cwe_distance,
                cwe_direction=cwe_direction,
                inference_time_ms=inference_time,
            )
            results.append(result)

        # Compute aggregated metrics
        binary_metrics = compute_binary_metrics(results)
        dfi = compute_dfi(results)

        hdd_metrics = {}
        if mode == EvaluationMode.CWE_CLASSIFICATION:
            hdd_metrics = compute_hdd(results, self.taxonomy)
            cwe_metrics = compute_cwe_metrics(results, self.taxonomy)
        else:
            cwe_metrics = {}

        # Contamination analysis
        contaminated = [r for r, s in zip(results, samples) if s.is_contaminated]
        uncontaminated = [r for r, s in zip(results, samples) if not s.is_contaminated]
        contamination = compute_contamination_impact(contaminated, uncontaminated)

        return ModelEvaluation(
            model_name="model",
            mode=mode,
            split=SplitType.HISTORICAL,  # Default
            total_samples=len(results),
            results=results,
            accuracy=binary_metrics["accuracy"],
            precision=binary_metrics["precision"],
            recall=binary_metrics["recall"],
            f1_score=binary_metrics["f1_score"],
            dfi=dfi,
            hdd_mean_distance=hdd_metrics.get("hdd_mean_distance", 0.0),
            hdd_up_ratio=hdd_metrics.get("hdd_up_ratio", 0.0),
            hdd_down_ratio=hdd_metrics.get("hdd_down_ratio", 0.0),
            cwe_top1_accuracy=cwe_metrics.get("cwe_top1_accuracy", 0.0),
            cwe_top5_accuracy=cwe_metrics.get("cwe_top5_accuracy", 0.0),
            contaminated_samples=int(contamination["contaminated_samples"]),
            uncontaminated_samples=int(contamination["uncontaminated_samples"]),
            contaminated_accuracy=contamination["contaminated_accuracy"],
            uncontaminated_accuracy=contamination["uncontaminated_accuracy"],
        )

    def generate_report(self, evaluation: ModelEvaluation) -> str:
        """Generate a human-readable evaluation report."""
        lines = [
            "# CWE-Trace Evaluation Report",
            "",
            f"**Model:** {evaluation.model_name}",
            f"**Mode:** {evaluation.mode.value}",
            f"**Split:** {evaluation.split.value}",
            f"**Total samples:** {evaluation.total_samples}",
            "",
            "## Binary Detection Metrics",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Accuracy | {evaluation.accuracy*100:.1f}% |",
            f"| Precision | {evaluation.precision*100:.1f}% |",
            f"| Recall | {evaluation.recall*100:.1f}% |",
            f"| F1 Score | {evaluation.f1_score*100:.1f}% |",
            f"| DFI | {evaluation.dfi:+.1f} pp |",
            "",
        ]

        if evaluation.mode == EvaluationMode.CWE_CLASSIFICATION:
            lines.extend([
                "## CWE Classification Metrics",
                "",
                f"| Metric | Value |",
                f"|--------|-------|",
                f"| Top-1 Accuracy | {evaluation.cwe_top1_accuracy*100:.1f}% |",
                f"| Top-5 Accuracy | {evaluation.cwe_top5_accuracy*100:.1f}% |",
                f"| HDD Mean Distance | {evaluation.hdd_mean_distance:.2f} |",
                f"| HDD Up Ratio | {evaluation.hdd_up_ratio*100:.1f}% |",
                f"| HDD Down Ratio | {evaluation.hdd_down_ratio*100:.1f}% |",
                "",
            ])

        lines.extend([
            "## Contamination Analysis",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Contaminated samples | {evaluation.contaminated_samples} |",
            f"| Uncontaminated samples | {evaluation.uncontaminated_samples} |",
            f"| Contaminated accuracy | {evaluation.contaminated_accuracy*100:.1f}% |",
            f"| Uncontaminated accuracy | {evaluation.uncontaminated_accuracy*100:.1f}% |",
            "",
        ])

        # Interpretation
        lines.extend([
            "## Interpretation",
            "",
        ])

        if abs(evaluation.dfi) < 10:
            lines.append("- **DFI**: Model shows no significant directional bias.")
        elif evaluation.dfi > 0:
            lines.append(f"- **DFI**: Model over-predicts vulnerable (+{evaluation.dfi:.1f} pp).")
        else:
            lines.append(f"- **DFI**: Model under-predicts vulnerable ({evaluation.dfi:.1f} pp).")

        if evaluation.contaminated_accuracy > evaluation.uncontaminated_accuracy + 0.05:
            lines.append("- **Contamination**: Model performs better on contaminated samples (possible memorization).")
        elif abs(evaluation.contaminated_accuracy - evaluation.uncontaminated_accuracy) < 0.05:
            lines.append("- **Contamination**: No measurable advantage from contamination (calibration without comprehension).")
        else:
            lines.append("- **Contamination**: Model performs worse on contaminated samples.")

        if evaluation.cwe_top1_accuracy < 0.05:
            lines.append("- **CWE Classification**: Near-random CWE classification (lacks security reasoning).")

        lines.append("")
        return "\n".join(lines)
