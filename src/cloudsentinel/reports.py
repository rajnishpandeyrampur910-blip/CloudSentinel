"""JSON and self-contained HTML report writers."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def write_json(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def render_html(report: dict[str, Any]) -> str:
    cards = []
    for finding in report.get("findings", []):
        commands = "".join(f"<code>{html.escape(command)}</code>" for command in finding.get("cli_commands", []))
        controls = "".join(f"<span class='control'>{html.escape(control)}</span>" for control in finding.get("cis_controls", [])) or "<span class='control'>CloudSentinel custom check</span>"
        terraform = html.escape(finding.get("terraform_patch", ""))
        cards.append(
            "<article class='finding'><span class='badge " + html.escape(finding.get("severity", "LOW").lower()) + "'>" +
            html.escape(finding.get("severity", "LOW")) + "</span><span class='badge'>" +
            html.escape(finding.get("category", "")) + "</span><h2>" + html.escape(finding.get("title", "Finding")) +
            "</h2><p><b>Resource:</b> " + html.escape(finding.get("resource", "")) + " · " + html.escape(finding.get("region", "global")) + "</p><div class='controls'>" + controls + "</div><p>" +
            html.escape(finding.get("evidence", "")) + "</p><p><b>Fix:</b> " +
            html.escape(finding.get("remediation", "")) + "</p><h3>AWS CLI</h3><div class='commands'>" + commands +
            "</div><details><summary>Terraform patch</summary><pre>" + terraform + "</pre></details></article>"
        )
    cost = report.get("breakdown", {}).get("cost", {})
    security = report.get("breakdown", {}).get("security", {})
    header = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CloudSentinel report</title><style>body{font:16px system-ui;background:#f3f6fa;color:#152337;margin:0;padding:32px}.wrap{max-width:950px;margin:auto}header,.finding{background:white;border:1px solid #e1e7ef;border-radius:16px;padding:24px;margin-bottom:16px}header{background:#10233f;color:white}.stats{display:flex;gap:16px;flex-wrap:wrap}.stat{padding:15px;background:#ffffff18;border-radius:12px;min-width:160px}.stat strong{font-size:26px;display:block}.badge{display:inline-block;padding:4px 9px;border-radius:12px;background:#e9eef5;margin-right:6px;font-size:12px}.high{background:#fee2e2;color:#991b1b}.medium{background:#fef3c7;color:#854d0e}.low{background:#dbeafe;color:#1e40af}.commands code,pre{display:block;overflow-wrap:anywhere;background:#101827;color:#d7f9e8;padding:10px;margin:7px 0;border-radius:8px;white-space:pre-wrap}.control{display:inline-block;background:#f0edff;color:#5146a7;padding:5px 8px;margin:2px;border-radius:12px;font-size:11px}h1{margin:0 0 10px}summary{cursor:pointer;font-weight:700}</style></head><body><main class="wrap"><header><h1>CloudSentinel scan report</h1>
"""
    summary = (
        f"<p>Account {html.escape(str(report.get('account_id', 'unknown')))} · "
        f"{html.escape(str(report.get('region', '')))} · {html.escape(str(report.get('scanned_at', '')))}</p>"
        f"<div class='stats'><div class='stat'><strong>{report.get('cloud_health_score', 0)}/100</strong>Cloud Health Score</div>"
        f"<div class='stat'><strong>${report.get('estimated_monthly_savings', 0):,.2f}</strong>Estimated monthly savings</div>"
        f"<div class='stat'><strong>${report.get('forecast_30_day_spend', 0):,.2f}</strong>30-day run-rate forecast</div>"
        f"<div class='stat'><strong>{len(report.get('findings', []))}</strong>Findings</div></div>"
        f"<p>Cost score: {cost.get('score', 100)} · Security score: {security.get('score', 100)} · Regions: {html.escape(', '.join(report.get('regions', [report.get('region', '')])))}</p>"
        f"<p>Estimated untagged spend: {report.get('tag_hygiene', {}).get('untagged_spend_percent', 0)}% · Priced spend coverage: {html.escape(report.get('tag_hygiene', {}).get('spend_coverage_note', 'not reported'))}</p></header>"
    )
    return header + summary + "<h2>Findings</h2>" + ("".join(cards) or "<p>No findings. Your scanned resources passed these checks.</p>") + "</main></body></html>"


def write_html(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(report), encoding="utf-8")
    return target
