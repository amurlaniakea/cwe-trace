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
CWE-Trace: Diagnostic Metrics

DFI (Directional Failure Index) and HDD (Hierarchical Distance and Direction)
for evaluating LLM vulnerability detection reasoning.

Based on: "Calibration Without Comprehension" (arXiv:2606.20502, Jun 2026)

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

from ..core.cwe_taxonomy import CWETaxonomy
from ..core.models import EvaluationResult, ModelEvaluation


def compute_dfi(results: list[EvaluationResult]) -> float:
    """
    Compute the Directional Failure Index (DFI).

    DFI decomposes near-random scores into directional bias:
    - Positive DFI: Model over-predicts vulnerable (false positives)
    - Negative DFI: Model under-predicts vulnerable (false negatives)
    - Range: -100 to +100 percentage points

    Formula:
        DFI = (FP_rate - FN_rate) * 100
        where:
            FP_rate = FP / (FP + TN)
            FN_rate = FN / (FN + TP)

    Args:
        results: List of evaluation results

    Returns:
        DFI value in range [-100, 100]
    """
    tp = fp = tn = fn = 0

    for r in results:
        if r.actual_vulnerable and r.predicted_vulnerable:
            tp += 1
        elif r.actual_vulnerable and not r.predicted_vulnerable:
            fn += 1
        elif not r.actual_vulnerable and r.predicted_vulnerable:
            fp += 1
        else:
            tn += 1

    fp_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fn_rate = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    dfi = (fp_rate - fn_rate) * 100.0
    return round(dfi, 2)


def compute_hdd(results: list[EvaluationResult], taxonomy: CWETaxonomy) -> dict[str, float]:
    """
    Compute Hierarchical Distance and Direction (HDD).

    HDD measures reasoning depth in CWE taxonomy:
    - Mean distance: Average shortest path between predicted and actual CWE
    - Up ratio: Proportion of errors going up (more general)
    - Down ratio: Proportion of errors going down (more specific)

    Args:
        results: List of evaluation results (CWE classification mode)
        taxonomy: CWE taxonomy instance

    Returns:
        Dict with hdd_mean_distance, hdd_up_ratio, hdd_down_ratio
    """
    distances = []
    up_count = 0
    down_count = 0
    unrelated_count = 0
    total_errors = 0

    for r in results:
        if r.cwe_direction is None:
            continue

        if r.cwe_distance is not None and r.cwe_distance >= 0:
            distances.append(r.cwe_distance)

        if r.cwe_direction == "up":
            up_count += 1
            total_errors += 1
        elif r.cwe_direction == "down":
            down_count += 1
            total_errors += 1
        elif r.cwe_direction == "unrelated":
            unrelated_count += 1
            total_errors += 1

    mean_distance = sum(distances) / len(distances) if distances else 0.0
    up_ratio = up_count / total_errors if total_errors > 0 else 0.0
    down_ratio = down_count / total_errors if total_errors > 0 else 0.0

    return {
        "hdd_mean_distance": round(mean_distance, 2),
        "hdd_up_ratio": round(up_ratio, 4),
        "hdd_down_ratio": round(down_ratio, 4),
        "hdd_unrelated_ratio": round(unrelated_count / total_errors, 4) if total_errors > 0 else 0.0,
        "hdd_total_errors": total_errors,
        "hdd_mean_distance_samples": len(distances),
    }


def compute_binary_metrics(results: list[EvaluationResult]) -> dict[str, float]:
    """
    Compute standard binary detection metrics.

    Returns:
        Dict with accuracy, precision, recall, f1_score
    """
    tp = fp = tn = fn = 0

    for r in results:
        if r.actual_vulnerable and r.predicted_vulnerable:
            tp += 1
        elif r.actual_vulnerable and not r.predicted_vulnerable:
            fn += 1
        elif not r.actual_vulnerable and r.predicted_vulnerable:
            fp += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "total": total,
    }


def compute_cwe_metrics(results: list[EvaluationResult], taxonomy: CWETaxonomy) -> dict[str, float]:
    """
    Compute CWE classification metrics.

    Returns:
        Dict with top1_accuracy, top5_accuracy, mean_hdd_distance
    """
    correct_top1 = 0
    correct_top5 = 0
    total = 0

    for r in results:
        if r.predicted_cwe is None:
            continue

        total += 1
        if r.correct_cwe:
            correct_top1 += 1
            correct_top5 += 1
        elif r.cwe_distance is not None and r.cwe_distance <= 2:
            correct_top5 += 1

    top1 = correct_top1 / total if total > 0 else 0.0
    top5 = correct_top5 / total if total > 0 else 0.0

    return {
        "cwe_top1_accuracy": round(top1, 4),
        "cwe_top5_accuracy": round(top5, 4),
        "cwe_total_classified": total,
    }


def compute_contamination_impact(
    contaminated_results: list[EvaluationResult],
    uncontaminated_results: list[EvaluationResult],
) -> dict[str, float]:
    """
    Compare model performance on contaminated vs. uncontaminated samples.

    Key finding from paper: contamination provides no measurable advantage.
    84% of nominally contaminated samples carry no usable memorization signal.

    Returns:
        Dict with accuracy comparison
    """
    def accuracy(results):
        if not results:
            return 0.0
        correct = sum(1 for r in results if r.correct_detection)
        return correct / len(results)

    acc_contaminated = accuracy(contaminated_results)
    acc_uncontaminated = accuracy(uncontaminated_results)
    delta = acc_contaminated - acc_uncontaminated

    return {
        "contaminated_accuracy": round(acc_contaminated, 4),
        "uncontaminated_accuracy": round(acc_uncontaminated, 4),
        "accuracy_delta": round(delta, 4),
        "contaminated_samples": len(contaminated_results),
        "uncontaminated_samples": len(uncontaminated_results),
        "contamination_advantage": "none" if abs(delta) < 0.05 else ("positive" if delta > 0 else "negative"),
    }
