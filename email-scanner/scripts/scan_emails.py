#!/usr/bin/env python3
"""Scan and triage emails from IMAP servers or local .eml / .mbox files.

Uses only the Python standard library. Outputs structured JSON or a Markdown
digest with basic category classification, URL extraction, and attachment info.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
import html
import imaplib
import json
import mailbox
import os
from pathlib import Path
import re
import ssl
import sys
from typing import Any

IMAP_HOST_MAP = {
    "gmail.com": "imap.gmail.com",
    "googlemail.com": "imap.gmail.com",
    "outlook.com": "outlook.office365.com",
    "hotmail.com": "outlook.office365.com",
    "live.com": "outlook.office365.com",
    "icloud.com": "imap.mail.me.com",
    "me.com": "imap.mail.me.com",
    "yahoo.com": "imap.mail.yahoo.com",
    "fastmail.com": "imap.fastmail.com",
}

CATEGORY_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "security_alert",
        (
            "security alert",
            "suspicious sign",
            "new sign-in",
            "password reset",
            "verification code",
            "2fa",
            "two-factor",
            "unusual activity",
            "verify your account",
        ),
    ),
    (
        "finance_invoice",
        (
            "invoice",
            "receipt",
            "payment",
            "statement",
            "billing",
            "order confirmation",
            "amount due",
            "subscription",
            "charged",
        ),
    ),
    (
        "action_required",
        (
            "action required",
            "urgent",
            "deadline",
            "asap",
            "follow up",
            "please review",
            "reminder",
            "response needed",
            "interview",
        ),
    ),
    (
        "newsletter_promo",
        (
            "unsubscribe",
            "newsletter",
            "digest",
            "weekly update",
            "% off",
            "sale ends",
            "promotion",
        ),
    ),
]

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def decode_mime_header(value: str | None) -> str:
    """Decode an RFC 2047 MIME header safely."""
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return str(value)


def strip_html(raw_html: str) -> str:
    """Convert HTML email body to compact plain text."""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw_html)
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)
    return WS_RE.sub(" ", text).strip()


def extract_body_and_attachments(msg: EmailMessage) -> tuple[str, list[dict[str, Any]]]:
    """Extract plain-text body preview and attachment metadata."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename:
                filename = decode_mime_header(filename)
            if disposition == "attachment" or (filename and disposition != "inline"):
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    {
                        "filename": filename or "unnamed",
                        "content_type": part.get_content_type(),
                        "size_bytes": len(payload),
                    }
                )
                continue

            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload is None:
                    continue
                charset = part.get_content_charset() or "utf-8"
                decoded = payload.decode(charset, errors="replace")
                if ctype == "text/plain":
                    plain_parts.append(decoded)
                else:
                    html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if msg.get_content_type() == "text/html":
                html_parts.append(decoded)
            else:
                plain_parts.append(decoded)

    body_text = "\n".join(plain_parts).strip()
    if not body_text and html_parts:
        body_text = strip_html("\n".join(html_parts))
    else:
        body_text = WS_RE.sub(" ", body_text).strip()

    return body_text, attachments


def classify_email(subject: str, body: str) -> str:
    """Assign a triage category based on subject and body keywords."""
    haystack = f"{subject}\n{body[:2000]}".lower()
    for category, keywords in CATEGORY_RULES:
        if any(kw in haystack for kw in keywords):
            return category
    return "general"


def parse_message(msg: EmailMessage, source_ref: str) -> dict[str, Any]:
    """Normalize an EmailMessage into a structured dictionary."""
    subject = decode_mime_header(msg.get("Subject"))
    sender = decode_mime_header(msg.get("From"))
    to_addr = decode_mime_header(msg.get("To"))
    reply_to = decode_mime_header(msg.get("Reply-To"))
    return_path = decode_mime_header(msg.get("Return-Path"))
    date_raw = msg.get("Date") or ""
    date_iso = ""
    if date_raw:
        try:
            parsed = parsedate_to_datetime(date_raw)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            date_iso = parsed.isoformat()
        except Exception:
            date_iso = date_raw

    body_text, attachments = extract_body_and_attachments(msg)
    urls = sorted(set(URL_RE.findall(body_text)))[:25]
    auth_results = decode_mime_header(msg.get("Authentication-Results"))

    return {
        "source_ref": source_ref,
        "message_id": decode_mime_header(msg.get("Message-ID")),
        "date": date_iso,
        "from": sender,
        "to": to_addr,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "category": classify_email(subject, body_text),
        "snippet": body_text[:400],
        "urls": urls,
        "attachments": attachments,
        "authentication_results": auth_results,
    }


def scan_eml_path(target: Path, limit: int) -> list[dict[str, Any]]:
    """Scan a single .eml file or directory of .eml files."""
    files = [target] if target.is_file() else sorted(target.rglob("*.eml"))
    results: list[dict[str, Any]] = []
    for path in files[:limit]:
        raw = path.read_bytes()
        msg = email.message_from_bytes(raw, policy=policy.default)
        results.append(parse_message(msg, str(path)))
    return results


def scan_mbox_path(target: Path, limit: int) -> list[dict[str, Any]]:
    """Scan a local .mbox archive."""
    mbox = mailbox.mbox(str(target))
    results: list[dict[str, Any]] = []
    try:
        for idx, mbox_msg in enumerate(mbox):
            if idx >= limit:
                break
            raw = mbox_msg.as_bytes()
            msg = email.message_from_bytes(raw, policy=policy.default)
            results.append(parse_message(msg, f"{target}#{idx}"))
    finally:
        mbox.close()
    return results


def infer_imap_host(address: str) -> str:
    """Infer IMAP host from email domain if EMAIL_IMAP_HOST is unset."""
    domain = address.split("@")[-1].strip().lower() if "@" in address else ""
    if domain in IMAP_HOST_MAP:
        return IMAP_HOST_MAP[domain]
    if domain:
        return f"imap.{domain}"
    return ""


def scan_imap(
    folder: str,
    days: int,
    limit: int,
    unread_only: bool,
    query: str | None,
) -> list[dict[str, Any]]:
    """Fetch and parse emails from an IMAP mailbox."""
    address = os.environ.get("EMAIL_ADDRESS", "").strip()
    password = os.environ.get("EMAIL_PASSWORD", "")
    host = os.environ.get("EMAIL_IMAP_HOST", "").strip() or infer_imap_host(address)
    port = int(os.environ.get("EMAIL_IMAP_PORT", "993"))

    if not address or not password or not host:
        raise RuntimeError(
            "Missing IMAP credentials. Set EMAIL_ADDRESS and EMAIL_PASSWORD "
            "(and EMAIL_IMAP_HOST if not a standard provider)."
        )

    criteria: list[str] = []
    if unread_only:
        criteria.append("UNSEEN")
    if days > 0:
        since_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime(
            "%d-%b-%Y"
        )
        criteria.extend(["SINCE", since_date])
    if query:
        safe_q = query.replace('"', "")
        criteria.extend(["TEXT", f'"{safe_q}"'])
    if not criteria:
        criteria = ["ALL"]

    ctx = ssl.create_default_context()
    results: list[dict[str, Any]] = []
    with imaplib.IMAP4_SSL(host, port, ssl_context=ctx) as client:
        client.login(address, password)
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError(f"Failed to select IMAP folder: {folder}")

        status, data = client.search(None, *criteria)
        if status != "OK":
            raise RuntimeError(f"IMAP search failed with criteria: {criteria}")

        msg_ids = (data[0] or b"").split()
        # Most recent first
        for msg_id in reversed(msg_ids[-limit:]):
            fetch_status, msg_data = client.fetch(msg_id, "(RFC822)")
            if fetch_status != "OK" or not msg_data:
                continue
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2:
                    msg = email.message_from_bytes(part[1], policy=policy.default)
                    results.append(parse_message(msg, f"imap:{folder}:{msg_id.decode()}"))
                    break
    return results


def format_markdown(records: list[dict[str, Any]]) -> str:
    """Render scanned emails as a readable Markdown digest."""
    lines = [f"# Email Scan Digest ({len(records)} messages)", ""]
    for idx, rec in enumerate(records, start=1):
        lines.append(f"## {idx}. {rec['subject'] or '(No Subject)'}")
        lines.append(f"- **Category:** `{rec['category']}`")
        lines.append(f"- **From:** {rec['from']}")
        lines.append(f"- **Date:** {rec['date']}")
        if rec["attachments"]:
            att_list = ", ".join(
                f"{a['filename']} ({a['size_bytes']} B)" for a in rec["attachments"]
            )
            lines.append(f"- **Attachments:** {att_list}")
        if rec["snippet"]:
            lines.append(f"- **Preview:** {rec['snippet']}")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan emails from IMAP, .eml, or .mbox.")
    parser.add_argument("--source", choices=["imap", "eml", "mbox"], required=True)
    parser.add_argument("--path", help="Path to .eml file/directory or .mbox file")
    parser.add_argument("--folder", default="INBOX", help="IMAP folder (default: INBOX)")
    parser.add_argument("--days", type=int, default=7, help="Lookback days for IMAP (0 = all)")
    parser.add_argument("--limit", type=int, default=50, help="Max emails to return")
    parser.add_argument("--unread-only", action="store_true", help="IMAP only: UNSEEN messages")
    parser.add_argument("--query", help="IMAP TEXT search filter")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args()

    try:
        if args.source == "imap":
            records = scan_imap(args.folder, args.days, args.limit, args.unread_only, args.query)
        else:
            if not args.path:
                raise ValueError("--path is required for eml and mbox sources.")
            target = Path(args.path).expanduser()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            if args.source == "eml":
                records = scan_eml_path(target, args.limit)
            else:
                records = scan_mbox_path(target, args.limit)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "markdown":
        print(format_markdown(records))
    else:
        print(json.dumps({"total_scanned": len(records), "emails": records}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
