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

"""CWE-Trace tests."""

import pytest

from cwe_trace.core.models import (
    EvaluationMode,
    EvaluationResult,
    Severity,
    SplitType,
    VulnerabilitySample,
)
from cwe_trace.core.cwe_taxonomy import CWETaxonomy, CWE_TAXONOMY
from cwe_trace.metrics import (
    compute_binary_metrics,
    compute_cwe_metrics,
    compute_dfi,
    compute_hdd,
    compute_contamination_impact,
)
from cwe_trace.evaluator import CWETraceEvaluator
from cwe_trace.auditor.contamination import ContaminationAuditor


class TestCWETaxonomy:
    def test_get_node(self):
        tax = CWETaxonomy()
        node = tax.get_node("CWE-416")
        assert node is not None
        assert node.name == "Use After Free"
        assert node.parent_id == "CWE-404"

    def test_get_ancestors(self):
        tax = CWETaxonomy()
        ancestors = tax.get_ancestors("CWE-416")
        assert "CWE-416" in ancestors
        assert "CWE-404" in ancestors
        assert "CWE-1000" in ancestors

    def test_get_distance_same(self):
        tax = CWETaxonomy()
        assert tax.get_distance("CWE-416", "CWE-416") == 0

    def test_get_distance_parent_child(self):
        tax = CWETaxonomy()
        dist = tax.get_distance("CWE-416", "CWE-404")
        assert dist == 1

    def test_get_distance_siblings(self):
        tax = CWETaxonomy()
        dist = tax.get_distance("CWE-415", "CWE-416")
        assert dist == 2  # Both children of CWE-404

    def test_get_direction_same(self):
        tax = CWETaxonomy()
        assert tax.get_direction("CWE-416", "CWE-416") == "same"

    def test_get_direction_up(self):
        tax = CWETaxonomy()
        # CWE-404 is parent of CWE-416
        assert tax.get_direction("CWE-404", "CWE-416") == "up"

    def test_get_direction_down(self):
        tax = CWETaxonomy()
        # CWE-416 is child of CWE-404
        assert tax.get_direction("CWE-416", "CWE-404") == "down"

    def test_get_depth(self):
        tax = CWETaxonomy()
        assert tax.get_depth("CWE-1000") == 0
        assert tax.get_depth("CWE-119") == 1
        assert tax.get_depth("CWE-416") == 3


class TestBinaryMetrics:
    def test_perfect_predictions(self):
        results = [
            EvaluationResult("s1", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, True, "CWE-120", True, True, 0, "same"),
            EvaluationResult("s2", "m", EvaluationMode.NON_TARGETED, False, None, 1.0, False, "CWE-120", True, True, None, None),
        ]
        metrics = compute_binary_metrics(results)
        assert metrics["accuracy"] == 1.0
        assert metrics["precision"] == 1.0
        assert metrics["recall"] == 1.0
        assert metrics["f1_score"] == 1.0

    def test_all_wrong(self):
        results = [
            EvaluationResult("s1", "m", EvaluationMode.NON_TARGETED, False, None, 1.0, True, "CWE-120", False, False, None, None),
            EvaluationResult("s2", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, False, "CWE-120", False, False, None, None),
        ]
        metrics = compute_binary_metrics(results)
        assert metrics["accuracy"] == 0.0

    def test_dfi_positive(self):
        """Model over-predicts vulnerable (false positives)."""
        results = [
            EvaluationResult("s1", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, True, "CWE-120", True, True, 0, "same"),
            EvaluationResult("s2", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, False, "CWE-120", True, False, None, None),
        ]
        dfi = compute_dfi(results)
        assert dfi > 0  # Positive = over-predicts

    def test_dfi_negative(self):
        """Model under-predicts vulnerable (false negatives)."""
        results = [
            EvaluationResult("s1", "m", EvaluationMode.NON_TARGETED, False, None, 1.0, True, "CWE-120", False, False, None, None),
            EvaluationResult("s2", "m", EvaluationMode.NON_TARGETED, False, None, 1.0, False, "CWE-120", True, True, None, None),
        ]
        dfi = compute_dfi(results)
        assert dfi < 0  # Negative = under-predicts


class TestHDD:
    def test_hdd_perfect(self):
        results = [
            EvaluationResult("s1", "m", EvaluationMode.CWE_CLASSIFICATION, True, "CWE-416", 1.0, True, "CWE-416", True, True, 0, "same"),
        ]
        tax = CWETaxonomy()
        hdd = compute_hdd(results, tax)
        assert hdd["hdd_mean_distance"] == 0.0

    def test_hdd_with_errors(self):
        results = [
            EvaluationResult("s1", "m", EvaluationMode.CWE_CLASSIFICATION, True, "CWE-404", 1.0, True, "CWE-416", False, False, 1, "up"),
        ]
        tax = CWETaxonomy()
        hdd = compute_hdd(results, tax)
        assert hdd["hdd_mean_distance"] == 1.0
        assert hdd["hdd_up_ratio"] == 1.0


class TestContaminationImpact:
    def test_no_difference(self):
        cont = [
            EvaluationResult("s1", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, True, "CWE-120", True, True, 0, "same"),
        ]
        uncont = [
            EvaluationResult("s2", "m", EvaluationMode.NON_TARGETED, True, None, 1.0, True, "CWE-120", True, True, 0, "same"),
        ]
        result = compute_contamination_impact(cont, uncont)
        assert result["accuracy_delta"] == 0.0
        assert result["contamination_advantage"] == "none"


class TestContaminationAuditor:
    def test_audit_clean_dataset(self):
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.LEAKAGE_FREE,
                vulnerable_code="void func() { free(ptr); ptr = NULL; }",
                patched_code="void func() { free(ptr); }",
                file_path="kernel/test.c", function_name="test_func",
                is_contaminated=False,
            ),
        ]
        auditor = ContaminationAuditor(samples)
        report = auditor.audit()
        assert report.total_samples == 1
        assert report.contaminated_samples == 0

    def test_audit_contaminated_dataset(self):
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.HISTORICAL,
                vulnerable_code="short",
                patched_code="",
                file_path="kernel/test.c", function_name="test_func",
                is_contaminated=True,
            ),
        ]
        auditor = ContaminationAuditor(samples)
        report = auditor.audit()
        assert report.contaminated_samples == 1
        # Short code should be flagged as no signal
        assert report.samples_with_no_signal >= 1

    def test_generate_report_no_contaminated(self):
        """Bug fix: generate_report should not crash with zero contaminated samples."""
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.LEAKAGE_FREE,
                vulnerable_code="void func() { free(ptr); }",
                patched_code="void func() { }",
                file_path="kernel/test.c", function_name="test_func",
                is_contaminated=False,
            ),
        ]
        auditor = ContaminationAuditor(samples)
        # This should NOT raise ZeroDivisionError
        report = auditor.generate_report()
        assert "Contamination Audit Report" in report
        assert "0.0%" in report

    def test_generate_report_with_contaminated(self):
        """generate_report should work correctly with contaminated samples."""
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.HISTORICAL,
                vulnerable_code="void func() { free(ptr); }",
                patched_code="void func() { }",
                file_path="kernel/test.c", function_name="test_func",
                is_contaminated=True,
            ),
            VulnerabilitySample(
                sample_id="s2", cve_id="CVE-2024-0002", cwe_id="CWE-120",
                severity=Severity.HIGH, language="C", split=SplitType.LEAKAGE_FREE,
                vulnerable_code="char buf[10]; strcpy(buf, input);",
                patched_code="char buf[10]; strncpy(buf, input, sizeof(buf)-1);",
                file_path="kernel/test2.c", function_name="test_func2",
                is_contaminated=False,
            ),
        ]
        auditor = ContaminationAuditor(samples)
        report = auditor.generate_report()
        assert "Contamination Audit Report" in report
        assert "50.0%" in report  # 1 of 2 contaminated


class TestCWETraceEvaluator:
    def test_evaluate_dataset(self):
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.HISTORICAL,
                vulnerable_code="void func() { free(ptr); }",
                patched_code="void func() { }",
                file_path="kernel/test.c", function_name="test_func",
            ),
        ]
        predictions = {
            "s1": {"predicted_vulnerable": True, "confidence": 0.9},
        }
        evaluator = CWETraceEvaluator()
        result = evaluator.evaluate_dataset(samples, predictions)
        assert result.total_samples == 1
        assert result.accuracy == 1.0

    def test_generate_report(self):
        samples = [
            VulnerabilitySample(
                sample_id="s1", cve_id="CVE-2024-0001", cwe_id="CWE-416",
                severity=Severity.HIGH, language="C", split=SplitType.HISTORICAL,
                vulnerable_code="void func() { free(ptr); }",
                patched_code="void func() { }",
                file_path="kernel/test.c", function_name="test_func",
            ),
        ]
        predictions = {
            "s1": {"predicted_vulnerable": True, "confidence": 0.9},
        }
        evaluator = CWETraceEvaluator()
        result = evaluator.evaluate_dataset(samples, predictions)
        report = evaluator.generate_report(result)
        assert "# CWE-Trace Evaluation Report" in report
        assert "DFI" in report
