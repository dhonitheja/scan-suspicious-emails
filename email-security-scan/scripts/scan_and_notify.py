#!/usr/bin/env python3
"""One-step email scanner, security auditor, and suspicious-mail notifier.

Scans a mailbox by email ID (IMAP) or local .eml/.mbox files, optionally filters
for a specific sender/target mail ID, audits every message for phishing/malware
indicators, and sends notifications when suspicious emails are found.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys

# Allow importing sibling skill scripts without external packaging
_THIS_DIR = Path(__file__).resolve().parent
_SCANNER_SCRIPTS = _THIS_DIR.parent.parent / "email-scanner" / "scripts"
sys.path.insert(0, str(_THIS_DIR))
sys.path.insert(0, str(_SCANNER_SCRIPTS))

import scan_emails  # noqa: E402
import security_audit  # noqa: E402


def matches_mail_id(record: dict, mail_id: str) -> bool:
    """Check whether a normalized email record involves the given mail ID."""
    needle = mail_id.strip().lower()
    if not needle:
        return True
    fields = (
        record.get("from", ""),
        record.get("to", ""),
        record.get("reply_to", ""),
        record.get("return_path", ""),
    )
    return any(needle in (f or "").lower() for f in fields)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan a mailbox or local files for suspicious emails and notify."
    )
    parser.add_argument(
        "--email",
        help="Mailbox email ID to scan via IMAP (sets EMAIL_ADDRESS if provided)",
    )
    parser.add_argument(
        "--target-sender",
        help="Optional specific mail ID to filter messages (From/To/Reply-To/Return-Path)",
    )
    parser.add_argument(
        "--source",
        choices=["imap", "eml", "mbox"],
        default="imap",
        help="Source to scan (default: imap)",
    )
    parser.add_argument("--path", help="Path to .eml file/dir or .mbox file")
    parser.add_argument("--folder", default="INBOX", help="IMAP folder (default: INBOX)")
    parser.add_argument("--days", type=int, default=7, help="Lookback days for IMAP (0 = all)")
    parser.add_argument("--limit", type=int, default=50, help="Max emails to scan")
    parser.add_argument("--unread-only", action="store_true", help="IMAP only: UNSEEN messages")
    parser.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt securely for EMAIL_PASSWORD if not set in environment",
    )
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    parser.add_argument(
        "--notify-threshold",
        choices=["MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum risk level that triggers notifications (default: HIGH)",
    )
    parser.add_argument(
        "--notify-desktop",
        action="store_true",
        help="Show a Windows desktop notification if suspicious emails are found",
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
        "--notify-self",
        action="store_true",
        help="Send SMTP security alert to the scanned --email / EMAIL_ADDRESS",
    )
    args = parser.parse_args()

    if args.email:
        os.environ["EMAIL_ADDRESS"] = args.email.strip()

    if args.source == "imap" and not os.environ.get("EMAIL_PASSWORD") and args.prompt_password:
        os.environ["EMAIL_PASSWORD"] = getpass.getpass(
            f"App password for {os.environ.get('EMAIL_ADDRESS', 'mailbox')}: "
        )

    try:
        if args.source == "imap":
            records = scan_emails.scan_imap(
                folder=args.folder,
                days=args.days,
                limit=args.limit,
                unread_only=args.unread_only,
                query=args.target_sender,
            )
        else:
            if not args.path:
                raise ValueError("--path is required for eml and mbox sources.")
            target = Path(args.path).expanduser()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            if args.source == "eml":
                records = scan_emails.scan_eml_path(target, args.limit)
            else:
                records = scan_emails.scan_mbox_path(target, args.limit)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.target_sender:
        records = [r for r in records if matches_mail_id(r, args.target_sender)]

    audited = [security_audit.audit_record(r) for r in records]
    flagged = security_audit.filter_suspicious(audited, args.notify_threshold)

    notify_to = args.notify_email
    if not notify_to and args.notify_self:
        notify_to = os.environ.get("EMAIL_ADDRESS", "").strip()

    if flagged:
        if args.notify_webhook:
            try:
                security_audit.notify_webhook(args.notify_webhook, flagged)
            except Exception as exc:
                print(f"Warning: webhook notification failed: {exc}", file=sys.stderr)
        if notify_to:
            try:
                security_audit.notify_email(notify_to, flagged)
            except Exception as exc:
                print(f"Warning: email notification failed: {exc}", file=sys.stderr)
        if args.notify_desktop:
            security_audit.notify_desktop(flagged)

    if args.format == "markdown":
        print(security_audit.format_markdown(audited))
    else:
        print(
            json.dumps(
                {
                    "total_scanned": len(records),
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
