"""SARIF 2.1.0 report exporter for GitHub Code Scanning integration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pyanvil import __version__
from pyanvil.models import AuditFinding


def findings_to_sarif(
    findings: list[AuditFinding],
    tool_name: str = "pyanvil",
) -> dict[str, Any]:
    """Convert PyAnvil findings into a valid SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title.replace(" ", ""),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation or finding.title},
                "defaultConfiguration": {"level": finding.severity},
            }

        uri = finding.file_path.replace("\\", "/")
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "informationUri": "https://github.com/sirwonka/pyanvil",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(findings: list[AuditFinding], output_path: Path) -> Path:
    """Write SARIF 2.1.0 JSON to disk, creating parent directories as needed."""
    import json

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = findings_to_sarif(findings)
    output_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return output_path
