"""Report drift, safe dry-run plans, and Slack webhook previews."""

from __future__ import annotations

from typing import Any


def compare_reports(current: dict[str, Any], previous: dict[str, Any]) -> dict[str, Any]:
    current_by_id = {item["id"]: item for item in current.get("findings", [])}
    previous_by_id = {item["id"]: item for item in previous.get("findings", [])}
    new_ids = sorted(current_by_id.keys() - previous_by_id.keys())
    resolved_ids = sorted(previous_by_id.keys() - current_by_id.keys())
    return {
        "previous_score": previous.get("cloud_health_score"),
        "current_score": current.get("cloud_health_score"),
        "score_delta": (current.get("cloud_health_score", 0) - previous.get("cloud_health_score", 0)),
        "new_regressions": [current_by_id[key] for key in new_ids],
        "resolved_findings": [previous_by_id[key] for key in resolved_ids],
        "unchanged_findings": len(current_by_id.keys() & previous_by_id.keys()),
    }


def make_slack_payload(report: dict[str, Any]) -> dict[str, Any]:
    high = [f for f in report.get("findings", []) if f.get("severity") == "HIGH"]
    lines = [f"• *{f.get('title', 'Finding')}* — `{f.get('resource', '')}` ({f.get('region', 'global')})" for f in high]
    text = (f"CloudSentinel: {len(high)} high-severity finding(s); health score {report.get('cloud_health_score', 'n/a')}/100. "
            f"Estimated monthly savings: ${report.get('estimated_monthly_savings', 0):,.2f}.")
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]
    if lines:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines[:30])}})
    return {"text": text, "blocks": blocks}


def build_remediation_dry_run(report: dict[str, Any]) -> dict[str, Any]:
    """Plan additive tag operations only. This function deliberately performs no AWS calls."""
    actions = []
    for finding in report.get("findings", []):
        if finding.get("check") != "missing_required_tags":
            continue
        commands = finding.get("cli_commands", [])
        if str(finding.get("resource_type", "")).lower() == "s3":
            continue  # put-bucket-tagging replaces the full set; keep it out of the safe subset.
        if commands:
            actions.append({"finding_id": finding["id"], "safe": True, "action": "additive_ec2_tags",
                            "command": commands[0], "executed": False})
    return {"mode": "dry-run", "executed": False, "planned_actions": actions,
            "note": "No AWS mutation was performed. Placeholder tag values require owner-approved values before execution."}
