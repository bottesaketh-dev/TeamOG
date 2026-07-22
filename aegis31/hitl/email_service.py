"""
Aegis-31 — Human-in-the-Loop Email Service
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
When Agent 3 generates a policy patch, it is NEVER auto-applied.
Instead, this module:
  1. Drafts a rich HTML email to the named compliance officer
  2. The email shows:
     • A ROOT CAUSE block — which rule failed and exactly why
     • A DIFF block — current rule vs. proposed rule (JSON diff)
     • An APPROVE / REJECT action section
  3. Saves the email as a .eml file (openable in any mail client)
     or sends via SMTP if configured.
"""
from __future__ import annotations

import email
import email.mime.multipart
import email.mime.text
import json
import os
import time
from pathlib import Path
from typing import Optional

from aegis31.models import PolicyPatch, ReverseEngineerResult, HITLEmail
from aegis31 import config


# Ensure output directory exists
def _ensure_dir() -> Path:
    p = Path(config.HITL_EMAIL_DIR)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _json_diff_html(current: dict, proposed: dict) -> str:
    """Render a coloured JSON diff as an HTML table."""
    lines = []
    all_keys = sorted(set(list(current.keys()) + list(proposed.keys())))
    for key in all_keys:
        c_val = current.get(key, "—")
        p_val = proposed.get(key)
        if p_val is None:
            # Removed key
            lines.append(
                f'<tr style="background:#3d1a1a">'
                f'<td style="color:#ff7f7f;padding:4px 8px">- {key}</td>'
                f'<td style="color:#ff7f7f;padding:4px 8px">{json.dumps(c_val)}</td>'
                f'<td style="color:#888;padding:4px 8px">removed</td></tr>'
            )
        elif key not in current:
            # Added key
            lines.append(
                f'<tr style="background:#1a3d1a">'
                f'<td style="color:#7fff7f;padding:4px 8px">+ {key}</td>'
                f'<td style="color:#888;padding:4px 8px">—</td>'
                f'<td style="color:#7fff7f;padding:4px 8px">{json.dumps(p_val)}</td></tr>'
            )
        elif c_val != p_val:
            # Changed key
            lines.append(
                f'<tr style="background:#2a2a1a">'
                f'<td style="color:#ffd700;padding:4px 8px">~ {key}</td>'
                f'<td style="color:#ff9f9f;padding:4px 8px">{json.dumps(c_val)}</td>'
                f'<td style="color:#9fff9f;padding:4px 8px">{json.dumps(p_val)}</td></tr>'
            )
        else:
            # Unchanged
            lines.append(
                f'<tr style="background:#1a1a2a">'
                f'<td style="color:#888;padding:4px 8px">&nbsp; {key}</td>'
                f'<td style="color:#888;padding:4px 8px">{json.dumps(c_val)}</td>'
                f'<td style="color:#888;padding:4px 8px">{json.dumps(p_val)}</td></tr>'
            )
    table = (
        '<table style="border-collapse:collapse;width:100%;font-family:monospace;font-size:13px">'
        '<thead><tr style="background:#0a0a1a">'
        '<th style="padding:6px 8px;text-align:left;color:#4fc3e8">Field</th>'
        '<th style="padding:6px 8px;text-align:left;color:#ff5c72">Current Value</th>'
        '<th style="padding:6px 8px;text-align:left;color:#54e6b5">Proposed Value</th>'
        '</tr></thead><tbody>'
        + "".join(lines)
        + "</tbody></table>"
    )
    return table


def _build_html(
    patch: PolicyPatch,
    analysis: ReverseEngineerResult,
    approve_url: str,
    reject_url: str,
) -> str:
    risk_color = {
        "LOW": "#54e6b5",
        "MEDIUM": "#f5b841",
        "HIGH": "#ff8c42",
        "CRITICAL": "#ff5c72",
    }.get(patch.risk_level, "#ffffff")

    diff_html = _json_diff_html(patch.current_rule, patch.proposed_rule)
    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>AEGIS-31 Policy Patch — {patch.patch_id}</title></head>
<body style="margin:0;padding:0;background:#0a0e1b;font-family:'Segoe UI',Arial,sans-serif;color:#e8ecf6">
<div style="max-width:700px;margin:0 auto;padding:32px 24px">

  <!-- Header -->
  <div style="background:linear-gradient(135deg,#131b33,#1a2440);border:1px solid #25314f;border-radius:12px;padding:24px;margin-bottom:24px">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px">
      <span style="font-size:28px">🛡️</span>
      <div>
        <div style="font-size:11px;color:#4fc3e8;font-weight:600;letter-spacing:2px;text-transform:uppercase">AEGIS-31 · BFSI GCC 2031</div>
        <div style="font-size:20px;font-weight:700;color:#fff">Policy Patch Pending Your Approval</div>
      </div>
    </div>
    <div style="font-size:13px;color:#8b96b4">Generated: {ts} &nbsp;|&nbsp; Patch ID: <code style="color:#4fc3e8">{patch.patch_id}</code></div>
  </div>

  <!-- Threat Summary -->
  <div style="background:#131b33;border:1px solid #25314f;border-left:4px solid {risk_color};border-radius:8px;padding:20px;margin-bottom:20px">
    <div style="font-size:11px;color:#8b96b4;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:12px">🔴 Threat Detected</div>
    <table style="width:100%;font-size:13px;border-collapse:collapse">
      <tr><td style="color:#8b96b4;padding:4px 0;width:180px">Attack Type</td><td style="color:#fff;font-weight:600">{analysis.exploit_type.replace("_"," ")}</td></tr>
      <tr><td style="color:#8b96b4;padding:4px 0">Session ID</td><td style="color:#4fc3e8;font-family:monospace">{patch.session_id}</td></tr>
      <tr><td style="color:#8b96b4;padding:4px 0">Affected Rule</td><td style="color:#f5b841;font-family:monospace">{analysis.affected_policy_rule} — {patch.current_rule.get("name","")}</td></tr>
      <tr><td style="color:#8b96b4;padding:4px 0">Confidence Score</td><td style="color:#fff">{analysis.confidence_score*100:.1f}%</td></tr>
      <tr><td style="color:#8b96b4;padding:4px 0">Risk Level</td><td style="color:{risk_color};font-weight:700">{patch.risk_level}</td></tr>
    </table>
  </div>

  <!-- ROOT CAUSE — the key HITL insight -->
  <div style="background:#1a0a0a;border:1px solid #4d1a1a;border-left:4px solid #ff5c72;border-radius:8px;padding:20px;margin-bottom:20px">
    <div style="font-size:11px;color:#ff5c72;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:10px">⚠️ Root Cause — Why This Rule Failed</div>
    <p style="color:#e8ecf6;font-size:14px;line-height:1.6;margin:0 0 12px">{patch.root_cause}</p>
    <div style="background:#2a1010;border-radius:6px;padding:12px;font-size:13px;color:#ff9f9f;font-family:monospace">
      Attacker Goal: {analysis.attacker_goal}
    </div>
  </div>

  <!-- Policy Diff -->
  <div style="background:#131b33;border:1px solid #25314f;border-radius:8px;padding:20px;margin-bottom:20px">
    <div style="font-size:11px;color:#8b96b4;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:12px">📋 Proposed Rule Change (JSON Diff)</div>
    <div style="font-size:13px;color:#8b96b4;margin-bottom:12px">{patch.diff_summary}</div>
    {diff_html}
  </div>

  <!-- Attacker Pattern -->
  <div style="background:#0a1a0a;border:1px solid #1a4d1a;border-left:4px solid #54e6b5;border-radius:8px;padding:20px;margin-bottom:24px">
    <div style="font-size:11px;color:#54e6b5;font-weight:600;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:10px">🔍 Attack Pattern Reverse-Engineered</div>
    <p style="color:#e8ecf6;font-size:14px;line-height:1.6;margin:0 0 8px"><strong>Vulnerability targeted:</strong> {analysis.target_vulnerability}</p>
    <p style="color:#e8ecf6;font-size:14px;line-height:1.6;margin:0"><strong>Technical pattern:</strong> {analysis.attack_pattern}</p>
  </div>

  <!-- APPROVE / REJECT -->
  <div style="background:#131b33;border:1px solid #25314f;border-radius:8px;padding:24px;text-align:center;margin-bottom:20px">
    <div style="font-size:15px;font-weight:600;color:#fff;margin-bottom:6px">Your Decision Required</div>
    <div style="font-size:13px;color:#8b96b4;margin-bottom:20px">This patch will NOT be applied until you explicitly approve it.</div>
    <div style="display:inline-flex;gap:16px;flex-wrap:wrap;justify-content:center">
      <a href="{approve_url}" style="background:#54e6b5;color:#0a0e1b;padding:12px 32px;border-radius:8px;font-weight:700;font-size:15px;text-decoration:none;display:inline-block">✅ APPROVE &amp; DEPLOY</a>
      <a href="{reject_url}" style="background:#2a1a1a;color:#ff5c72;border:1px solid #ff5c72;padding:12px 32px;border-radius:8px;font-weight:700;font-size:15px;text-decoration:none;display:inline-block">❌ REJECT</a>
    </div>
    <div style="font-size:12px;color:#5d688a;margin-top:16px">Or log in to the AEGIS-31 dashboard → Approval Queue → {patch.patch_id}</div>
  </div>

  <div style="font-size:12px;color:#5d688a;text-align:center">
    AEGIS-31 Counter-Agentic Defense Grid · BFSI GCC · Confidential<br>
    This email was auto-generated. Do not forward outside the organisation.
  </div>
</div>
</body>
</html>"""


def _build_plain(patch: PolicyPatch, analysis: ReverseEngineerResult) -> str:
    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    return f"""AEGIS-31 POLICY PATCH — PENDING HUMAN APPROVAL
{'='*60}

Patch ID   : {patch.patch_id}
Generated  : {ts}
Session ID : {patch.session_id}

THREAT SUMMARY
--------------
Attack Type      : {analysis.exploit_type}
Affected Rule    : {analysis.affected_policy_rule} — {patch.current_rule.get("name","")}
Confidence Score : {analysis.confidence_score*100:.1f}%
Risk Level       : {patch.risk_level}

ROOT CAUSE — WHY THE EXISTING RULE FAILED
------------------------------------------
{patch.root_cause}

Attacker Goal: {analysis.attacker_goal}

PROPOSED CHANGE (diff summary)
-------------------------------
{patch.diff_summary}

CURRENT RULE:
{json.dumps(patch.current_rule, indent=2)}

PROPOSED RULE:
{json.dumps(patch.proposed_rule, indent=2)}

ATTACK PATTERN (reverse-engineered):
  Vulnerability: {analysis.target_vulnerability}
  Pattern      : {analysis.attack_pattern}

ACTION REQUIRED
---------------
Log into the AEGIS-31 dashboard and navigate to:
  Approval Queue → {patch.patch_id}

This patch will NOT be applied until explicitly approved by a named officer.

—— AEGIS-31 Counter-Agentic Defense Grid · BFSI GCC · Confidential ——
"""


async def draft_and_save(
    patch: PolicyPatch,
    analysis: ReverseEngineerResult,
    base_url: str = "http://localhost:8000",
) -> HITLEmail:
    """
    Build the email and save it as a .eml file.
    Returns an HITLEmail model with the file path and content.
    """
    approve_url = f"{base_url}/api/approve/{patch.patch_id}"
    reject_url = f"{base_url}/api/reject/{patch.patch_id}"
    subject = f"[AEGIS-31 ALERT] {patch.risk_level} — Policy Patch Pending Approval: {analysis.exploit_type.replace('_',' ')} ({patch.patch_id})"

    body_html = _build_html(patch, analysis, approve_url, reject_url)
    body_plain = _build_plain(patch, analysis)

    # Build MIME email
    msg = email.mime.multipart.MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = "aegis31-alerts@bankgcc.com"
    msg["To"] = f"{config.HITL_COMPLIANCE_NAME} <{config.HITL_COMPLIANCE_EMAIL}>"
    msg["X-Aegis-Patch-ID"] = patch.patch_id
    msg["X-Aegis-Risk"] = patch.risk_level

    msg.attach(email.mime.text.MIMEText(body_plain, "plain"))
    msg.attach(email.mime.text.MIMEText(body_html, "html"))

    file_path: Optional[str] = None

    if config.HITL_EMAIL_OUTPUT in ("file", "console"):
        out_dir = _ensure_dir()
        file_name = f"{patch.patch_id}_{analysis.exploit_type}.eml"
        file_path = str(out_dir / file_name)
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(msg.as_string())

        if config.HITL_EMAIL_OUTPUT == "console":
            print("\n" + "=" * 70)
            print(f"[HITL EMAIL] Saved: {file_path}")
            print(body_plain)
            print("=" * 70 + "\n")

    elif config.HITL_EMAIL_OUTPUT == "smtp":
        import smtplib
        smtp_host = os.getenv("SMTP_HOST", "localhost")
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER", "")
        smtp_pass = os.getenv("SMTP_PASS", "")
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls()
            if smtp_user:
                server.login(smtp_user, smtp_pass)
            server.sendmail(
                "aegis31-alerts@bankgcc.com",
                config.HITL_COMPLIANCE_EMAIL,
                msg.as_string(),
            )

    return HITLEmail(
        patch_id=patch.patch_id,
        to_name=config.HITL_COMPLIANCE_NAME,
        to_email=config.HITL_COMPLIANCE_EMAIL,
        subject=subject,
        body_html=body_html,
        body_plain=body_plain,
        file_path=file_path,
        status="PENDING",
    )
