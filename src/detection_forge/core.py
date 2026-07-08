from __future__ import annotations

from dataclasses import dataclass
import json


CATALOG = {
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "fields": ["process.name", "process.command_line", "actor.user.name", "device.hostname"],
        "suspicious": ["powershell", "encodedcommand", "cmd.exe /c", "bash -c"],
        "ocsf_class": "Process Activity",
    },
    "T1078": {
        "name": "Valid Accounts",
        "fields": ["actor.user.name", "src_endpoint.ip", "auth_protocol", "status"],
        "suspicious": ["impossible travel", "mfa fatigue", "new country", "disabled mfa"],
        "ocsf_class": "Authentication",
    },
}


@dataclass(frozen=True)
class DetectionKit:
    rule_yml: str
    events_jsonl: str
    coverage_md: str


def build_detection(technique: str, platform: str = "generic") -> DetectionKit:
    item = CATALOG.get(technique, CATALOG["T1059"])
    rule = _render_rule(technique, item, platform)
    events = _render_events(technique, item, platform)
    coverage = _render_coverage(technique, item, platform)
    return DetectionKit(rule_yml=rule, events_jsonl=events, coverage_md=coverage)


def critique_rule(rule_text: str) -> list[str]:
    findings: list[str] = []
    lowered = rule_text.lower()
    for required in ["title:", "detection:", "condition:", "attack."]:
        if required not in lowered:
            findings.append(f"Missing expected rule element: {required}")
    weak_terms = ["*powershell*", "contains: powershell", "process.name: powershell"]
    if any(term in lowered for term in weak_terms) and "command_line" not in lowered:
        findings.append("Predicate may be weak: add command-line context or parent process evidence.")
    if "falsepositives:" not in lowered:
        findings.append("Missing false-positive analysis.")
    if not findings:
        findings.append("No critical gaps found in the starter-rule checklist.")
    return findings


def _render_rule(technique: str, item: dict, platform: str) -> str:
    suspicious = "\n      - " + "\n      - ".join(item["suspicious"])
    return f"""title: Suspicious {item['name']} on {platform}
id: detection-forge-{technique.lower()}-{platform}
status: experimental
description: Starter detection for {technique} using OCSF-style {item['ocsf_class']} telemetry.
logsource:
  product: {platform}
  category: {item['ocsf_class']}
detection:
  selection:
    process.command_line|contains:{suspicious}
  condition: selection
fields:
{chr(10).join(f"  - {field}" for field in item['fields'])}
falsepositives:
  - Administrative scripts, software deployment, helpdesk troubleshooting.
tags:
  - attack.{technique}
"""


def _render_events(technique: str, item: dict, platform: str) -> str:
    event = {
        "metadata": {"product": platform, "technique": technique},
        "class_name": item["ocsf_class"],
        "process": {"name": "powershell.exe", "command_line": "powershell -EncodedCommand SQBFAFgA"},
        "actor": {"user": {"name": "demo.user"}},
        "device": {"hostname": "workstation-7"},
    }
    benign = {
        "metadata": {"product": platform, "technique": "benign"},
        "class_name": item["ocsf_class"],
        "process": {"name": "powershell.exe", "command_line": "Get-Process"},
        "actor": {"user": {"name": "admin.user"}},
        "device": {"hostname": "admin-box"},
    }
    return "\n".join(json.dumps(row) for row in [event, benign])


def _render_coverage(technique: str, item: dict, platform: str) -> str:
    fields = ", ".join(item["fields"])
    return f"""# Coverage Notes

- Technique: {technique} - {item['name']}
- Platform: {platform}
- OCSF class: {item['ocsf_class']}
- Required fields: {fields}
- Validation: replay `tests/events.jsonl` and confirm one malicious event matches.
- Analyst review: confirm environment-specific admin tooling before enabling.
"""

