#!/usr/bin/env python3
"""Audit emails for phishing, spoofing, suspicious URLs, and risky attachments.

Accepts either raw .eml files/directories or JSON output from scan_emails.py.
Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import email
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr
import json
import os
from pathlib import Path
import re
import smtplib
import ssl
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse
import urllib.request

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".ps1", ".hta", ".msi", ".msp",
    ".iso", ".img", ".lnk", ".reg", ".docm", ".xlsm", ".pptm",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "rb.gy", "cutt.ly", "shorturl.at",
}

URGENCY_PHRASES = (
    "account suspended",
    "verify your account",
    "immediate action required",
    "unauthorized login",
    "confirm your identity",
    "password will expire",
    "wire transfer",
    "urgent payment",
    "click here immediately",
)

IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)


def extract_domain(addr_header: str) -> str:
    """Return lowercase domain from an email address header."""
    _, addr = parseaddr(addr_header or "")
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower()
    return ""


def root_domain(domain: str) -> str:
    """Best-effort registrable domain heuristic (last two labels)."""
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower()


def audit_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Evaluate security risk indicators for a normalized email record."""
    findings: list[dict[str, Any]] = []
    score = 0

    from_hdr = rec.get("from", "")
    reply_to_hdr = rec.get("reply_to", "")
    return_path_hdr = rec.get("return_path", "")
    auth_results = (rec.get("authentication_results") or "").lower()
    subject = rec.get("subject", "")
    snippet = rec.get("snippet", "")
    urls = rec.get("urls") or []
    attachments = rec.get("attachments") or []

    from_domain = extract_domain(from_hdr)
    reply_domain = extract_domain(reply_to_hdr)
    return_domain = extract_domain(return_path_hdr)

    # 1. Authentication header checks
    for proto in ("spf", "dkim", "dmarc"):
        if f"{proto}=fail" in auth_results or f"{proto}=softfail" in auth_results:
            score += 30
            findings.append({
                "severity": "HIGH",
                "rule": f"{proto}_failure",
                "detail": f"Authentication-Results indicates {proto} failure.",
            })

    # 2. Domain mismatch checks
    if from_domain and reply_domain and root_domain(from_domain) != root_domain(reply_domain):
        score += 25
        findings.append({
            "severity": "MEDIUM",
            "rule": "reply_to_mismatch",
            "detail": f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain}).",
        })

    if from_domain and return_domain and root_domain(from_domain) != root_domain(return_domain):
        score += 15
        findings.append({
            "severity": "LOW",
            "rule": "return_path_mismatch",
            "detail": f"From domain ({from_domain}) differs from Return-Path ({return_domain}).",
        })

    # Display name spoofing: e.g. "PayPal <evil@random.com>" or "ceo@company.com <evil@other.com>"
    display_name, actual_addr = parseaddr(from_hdr)
    if "@" in display_name and extract_domain(display_name) != extract_domain(actual_addr):
        score += 35
        findings.append({
            "severity": "HIGH",
            "rule": "display_name_spoof",
            "detail": f"Display name contains another email/domain: {from_hdr}",
        })

    # 3. URL checks
    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if IP_HOST_RE.match(host):
            score += 35
            findings.append({
                "severity": "HIGH",
                "rule": "ip_literal_url",
                "detail": f"URL uses raw IP address: {url}",
            })
        if "xn--" in host:
            score += 30
            findings.append({
                "severity": "HIGH",
                "rule": "punycode_url",
                "detail": f"URL uses punycode/IDN domain: {host}",
            })
        if host in SHORTENER_DOMAINS:
            score += 15
            findings.append({
                "severity": "MEDIUM",
                "rule": "url_shortener",
                "detail": f"Shortened URL hides final destination: {url}",
            })
        if parsed.scheme == "http" and any(k in url.lower() for k in ("login", "verify", "account", "password")):
            score += 20
            findings.append({
                "severity": "MEDIUM",
                "rule": "insecure_credential_link",
                "detail": f"Non-HTTPS link with credential keywords: {url}",
            })

    # 4. Attachment checks
    for att in attachments:
        filename = (att.get("filename") or "").strip()
        lower_name = filename.lower()
        suffix = Path(lower_name).suffix
        parts = lower_name.split(".")
        if len(parts) >= 3 and f".{parts[-1]}" in RISKY_EXTENSIONS:
            score += 45
            findings.append({
                "severity": "CRITICAL",
                "rule": "double_extension_attachment",
                "detail": f"Double extension executable attachment: {filename}",
            })
        elif suffix in RISKY_EXTENSIONS:
            score += 35
            findings.append({
                "severity": "HIGH",
                "rule": "risky_attachment",
                "detail": f"Potentially dangerous attachment type ({suffix}): {filename}",
            })

    # 5. Social engineering urgency cues
    haystack = f"{subject}\n{snippet}".lower()
    matched_cues = [phrase for phrase in URGENCY_PHRASES if phrase in haystack]
    if matched_cues and urls:
        score += 15
        findings.append({
            "severity": "MEDIUM",
            "rule": "urgency_with_links",
            "detail": f"Urgency/credential language ({', '.join(matched_cues[:3])}) paired with links.",
        })

    if score >= 70:
        risk_level = "CRITICAL"
    elif score >= 40:
        risk_level = "HIGH"
    elif score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "source_ref": rec.get("source_ref", ""),
        "subject": subject,
        "from": from_hdr,
        "date": rec.get("date", ""),
        "risk_score": min(score, 100),
        "risk_level": risk_level,
        "findings": findings,
    }


def load_eml_records(target: Path) -> list[dict[str, Any]]:
    """Minimal .eml loader when running standalone without scan_emails.py."""
    files = [target] if target.is_file() else sorted(target.rglob("*.eml"))
    records: list[dict[str, Any]] = []
    for path in files:
        msg = email.message_from_bytes(path.read_bytes(), policy=policy.default)
        body_parts: list[str] = []
        attachments: list[dict[str, Any]] = []
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            if disp == "attachment" or (fname and disp != "inline"):
                attachments.append({"filename": fname or "unnamed"})
            elif part.get_content_type() in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    body_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
        body = "\n".join(body_parts)
        records.append({
            "source_ref": str(path),
            "subject": str(msg.get("Subject") or ""),
            "from": str(msg.get("From") or ""),
            "reply_to": str(msg.get("Reply-To") or ""),
            "return_path": str(msg.get("Return-Path") or ""),
            "date": str(msg.get("Date") or ""),
            "authentication_results": str(msg.get("Authentication-Results") or ""),
            "snippet": body[:500],
            "urls": sorted(set(URL_RE.findall(body)))[:25],
            "attachments": attachments,
        })
    return records


def format_markdown(results: list[dict[str, Any]]) -> str:
    """Render audit results as Markdown."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_res = sorted(results, key=lambda r: (order.get(r["risk_level"], 9), -r["risk_score"]))
    lines = [f"# Email Security Audit ({len(sorted_res)} messages)", ""]
    for idx, res in enumerate(sorted_res, start=1):
        lines.append(
            f"## {idx}. [{res['risk_level']} | {res['risk_score']}/100] {res['subject'] or '(No Subject)'}"
        )
        lines.append(f"- **From:** {res['from']}")
        lines.append(f"- **Source:** `{res['source_ref']}`")
        if res["findings"]:
            for f in res["findings"]:
                lines.append(f"- **[{f['severity']}] `{f['rule']}`:** {f['detail']}")
        else:
            lines.append("- No suspicious indicators detected.")
        lines.append("")
    return "\n".join(lines)


RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

SMTP_HOST_MAP = {
    "gmail.com": "smtp.gmail.com",
    "googlemail.com": "smtp.gmail.com",
    "outlook.com": "smtp.office365.com",
    "hotmail.com": "smtp.office365.com",
    "live.com": "smtp.office365.com",
    "icloud.com": "smtp.mail.me.com",
    "yahoo.com": "smtp.mail.yahoo.com",
    "fastmail.com": "smtp.fastmail.com",
}


def filter_suspicious(results: list[dict[str, Any]], threshold: str) -> list[dict[str, Any]]:
    """Return audited emails meeting or exceeding the risk threshold."""
    min_rank = RISK_ORDER[threshold]
    return [r for r in results if RISK_ORDER.get(r["risk_level"], 0) >= min_rank]


def build_alert_summary(flagged: list[dict[str, Any]]) -> str:
    """Format a concise plain-text alert summary for flagged suspicious emails."""
    lines = [f"Suspicious Email Alert: {len(flagged)} message(s) flagged", ""]
    for idx, item in enumerate(flagged, start=1):
        rules = ", ".join(f["rule"] for f in item.get("findings", []))
        lines.append(
            f"{idx}. [{item['risk_level']} {item['risk_score']}/100] "
            f"{item['subject'] or '(No Subject)'} | From: {item['from']}"
        )
        if rules:
            lines.append(f"   Rules: {rules}")
    return "\n".join(lines)


def notify_webhook(webhook_url: str, flagged: list[dict[str, Any]]) -> None:
    """Send suspicious email summary to a Slack/Discord/generic JSON webhook."""
    summary = build_alert_summary(flagged)
    payload = json.dumps(
        {
            "text": summary,
            "content": summary,
            "flagged_count": len(flagged),
            "alerts": flagged,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "email-security-scan/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise RuntimeError(f"Webhook returned HTTP {resp.status}")


def notify_email(recipient: str, flagged: list[dict[str, Any]]) -> None:
    """Send an alert email via SMTP when suspicious messages are detected."""
    sender = os.environ.get("EMAIL_ADDRESS", "").strip()
    password = os.environ.get("EMAIL_PASSWORD", "")
    domain = sender.split("@")[-1].lower() if "@" in sender else ""
    host = os.environ.get("EMAIL_SMTP_HOST", "").strip() or SMTP_HOST_MAP.get(domain, "")
    port = int(os.environ.get("EMAIL_SMTP_PORT", "465"))

    if not sender or not password or not host:
        raise RuntimeError(
            "Missing SMTP credentials. Set EMAIL_ADDRESS, EMAIL_PASSWORD, "
            "and EMAIL_SMTP_HOST (if not a standard provider)."
        )

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = f"[Security Alert] {len(flagged)} suspicious email(s) detected"
    msg.set_content(build_alert_summary(flagged))

    ctx = ssl.create_default_context()
    if port == 587:
        with smtplib.SMTP(host, port, timeout=20) as smtp:
            smtp.starttls(context=ctx)
            smtp.login(sender, password)
            smtp.send_message(msg)
    else:
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=20) as smtp:
            smtp.login(sender, password)
            smtp.send_message(msg)


def notify_desktop(flagged: list[dict[str, Any]]) -> None:
    """Show a desktop notification on Windows (best-effort)."""
    title = f"Email Security Alert ({len(flagged)} suspicious)"
    top = flagged[0]
    body = f"[{top['risk_level']}] {top['subject'] or '(No Subject)'} from {top['from']}"
    safe_title = title.replace("'", "''")
    safe_body = body[:200].replace("'", "''")
    if sys.platform == "win32":
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
            "$n.Visible = $true; "
            f"$n.ShowBalloonTip(8000, '{safe_title}', '{safe_body}', [System.Windows.Forms.ToolTipIcon]::Warning); "
            "Start-Sleep -Seconds 2; $n.Dispose()"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Security audit for emails.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="JSON file produced by scan_emails.py")
    group.add_argument("--eml", help="Path to .eml file or directory of .eml files")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument(
        "--notify-threshold",
        choices=["MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum risk level that triggers notifications (default: HIGH)",
    )
    parser.add_argument(
        "--notify-webhook",
        default=os.environ.get("ALERT_WEBHOOK_URL", ""),
        help="Webhook URL (Slack/Discord/generic) to notify on suspicious emails",
    )
    parser.add_argument(
        "--notify-email",
        default=os.environ.get("ALERT_EMAIL_TO", ""),
        help="Recipient email address for SMTP security alerts",
    )
    parser.add_argument(
        "--notify-desktop",
        action="store_true",
        help="Show a desktop notification if suspicious emails are found",
    )
    args = parser.parse_args()

    try:
        if args.input:
            data = json.loads(Path(args.input).read_text(encoding="utf-8-sig"))
            records = data.get("emails", data if isinstance(data, list) else [])
        else:
            target = Path(args.eml).expanduser()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            records = load_eml_records(target)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    audited = [audit_record(r) for r in records]
    flagged = filter_suspicious(audited, args.notify_threshold)

    if flagged:
        if args.notify_webhook:
            try:
                notify_webhook(args.notify_webhook, flagged)
            except Exception as exc:
                print(f"Warning: webhook notification failed: {exc}", file=sys.stderr)
        if args.notify_email:
            try:
                notify_email(args.notify_email, flagged)
            except Exception as exc:
                print(f"Warning: email notification failed: {exc}", file=sys.stderr)
        if args.notify_desktop:
            notify_desktop(flagged)

    if args.format == "markdown":
        print(format_markdown(audited))
    else:
        print(
            json.dumps(
                {
                    "total_audited": len(audited),
                    "flagged_count": len(flagged),
                    "notify_threshold": args.notify_threshold,
                    "results": audited,
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
