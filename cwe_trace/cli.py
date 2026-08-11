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
CWE-Trace: CLI

Copyright (C) 2026 Pedro Sordo Martínez <amurlaniakea@gmail.com>
License: AGPL-3.0
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core.cwe_taxonomy import CWETaxonomy
from .core.models import Severity
from .core.models import EvaluationMode, SplitType, VulnerabilitySample
from .evaluator import CWETraceEvaluator
from .auditor.contamination import ContaminationAuditor
from .metrics import compute_dfi, compute_hdd, compute_binary_metrics


def main():
    parser = argparse.ArgumentParser(
        prog="cwe-trace",
        description="CWE-Trace: Diagnostic Framework for LLM Vulnerability Detection",
        epilog="Based on arXiv:2606.20502 (Jun 2026)",
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # evaluate
    eval_parser = subparsers.add_parser("evaluate", help="Evaluate a model on a dataset")
    eval_parser.add_argument("--dataset", required=True, help="Path to dataset JSON")
    eval_parser.add_argument("--predictions", required=True, help="Path to predictions JSON")
    eval_parser.add_argument("--mode", default="non_targeted",
                            choices=["non_targeted", "targeted", "cwe"])
    eval_parser.add_argument("--output", "-o", help="Output file for report")

    # audit
    audit_parser = subparsers.add_parser("audit", help="Audit dataset for contamination")
    audit_parser.add_argument("--dataset", required=True, help="Path to dataset JSON")
    audit_parser.add_argument("--output", "-o", help="Output file for audit report")

    # report
    report_parser = subparsers.add_parser("report", help="Generate report from results")
    report_parser.add_argument("--results", required=True, help="Path to results JSON")
    report_parser.add_argument("--output", "-o", help="Output file for report")

    # taxonomy
    tax_parser = subparsers.add_parser("taxonomy", help="Query CWE taxonomy")
    tax_parser.add_argument("--cwe", help="CWE ID to look up")
    tax_parser.add_argument("--distance", nargs=2, help="Distance between two CWEs")
    tax_parser.add_argument("--direction", nargs=2, help="Direction between two CWEs")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    taxonomy = CWETaxonomy()

    if args.command == "evaluate":
        _cmd_evaluate(args, taxonomy)
    elif args.command == "audit":
        _cmd_audit(args)
    elif args.command == "report":
        _cmd_report(args)
    elif args.command == "taxonomy":
        _cmd_taxonomy(args, taxonomy)


def _cmd_evaluate(args, taxonomy):
    """Run evaluation command."""
    with open(args.dataset) as f:
        dataset = json.load(f)
    with open(args.predictions) as f:
        predictions = json.load(f)

    mode = EvaluationMode(args.mode)
    evaluator = CWETraceEvaluator(taxonomy)

    # Convert dataset to samples (simplified)
    samples = []
    for item in dataset.get("samples", []):
        samples.append(VulnerabilitySample(
            sample_id=item["sample_id"],
            cve_id=item.get("cve_id", ""),
            cwe_id=item.get("cwe_id", "CWE-119"),
            severity=Severity(item.get("severity", "high")),
            language=item.get("language", "C"),
            split=SplitType(item.get("split", "historical")),
            vulnerable_code=item.get("vulnerable_code", ""),
            patched_code=item.get("patched_code", ""),
            file_path=item.get("file_path", ""),
            function_name=item.get("function_name", ""),
            is_contaminated=item.get("is_contaminated", False),
        ))

    evaluation = evaluator.evaluate_dataset(samples, predictions, mode)
    report = evaluator.generate_report(evaluation)
    print(report)

    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"\nReport saved to {args.output}")


def _cmd_audit(args):
    """Run contamination audit command."""
    with open(args.dataset) as f:
        dataset = json.load(f)

    samples = []
    for item in dataset.get("samples", []):
        samples.append(VulnerabilitySample(
            sample_id=item["sample_id"],
            cve_id=item.get("cve_id", ""),
            cwe_id=item.get("cwe_id", "CWE-119"),
            severity=Severity(item.get("severity", "high")),
            language=item.get("language", "C"),
            split=SplitType(item.get("split", "historical")),
            vulnerable_code=item.get("vulnerable_code", ""),
            patched_code=item.get("patched_code", ""),
            file_path=item.get("file_path", ""),
            function_name=item.get("function_name", ""),
            is_contaminated=item.get("is_contaminated", False),
        ))

    auditor = ContaminationAuditor(samples)
    report = auditor.generate_report(args.output)
    print(report)


def _cmd_report(args):
    """Generate report from results."""
    with open(args.results) as f:
        results = json.load(f)
    print(json.dumps(results, indent=2))


def _cmd_taxonomy(args, taxonomy):
    """Query CWE taxonomy."""
    if args.cwe:
        node = taxonomy.get_node(args.cwe)
        if node:
            print(f"{node.cwe_id}: {node.name}")
            print(f"  Parent: {node.parent_id}")
            print(f"  Depth: {node.depth}")
            print(f"  Children: {', '.join(node.children[:10])}")
        else:
            print(f"CWE not found: {args.cwe}")

    if args.distance:
        dist = taxonomy.get_distance(args.distance[0], args.distance[1])
        print(f"Distance between {args.distance[0]} and {args.distance[1]}: {dist}")

    if args.direction:
        direction = taxonomy.get_direction(args.direction[0], args.direction[1])
        print(f"Direction from {args.direction[0]} to {args.direction[1]}: {direction}")


if __name__ == "__main__":
    main()
