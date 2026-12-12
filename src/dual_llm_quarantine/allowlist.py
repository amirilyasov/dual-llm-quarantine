"""
allowlist.py -- Fail-Closed TTL Sender Allowlist (Zero-Token Pre-Filter)
========================================================================
Screens untrusted inbound messages BEFORE any LLM is ever invoked:
- Exact RFC-5322 lowercase email matching via stdlib `email.utils.parseaddr()`
  (rejects wildcards and defeats display-name spoofing like
  `"trusted@corp.com" <attacker@evil.tld>`).
- Per-sender TTL (`expires_at: YYYY-MM-DD`, `warn_days_before: 5`):
  * Expired senders are automatically excluded (fail-closed) and surfaced for
    a one-time cutoff notice.
  * Senders within `warn_days_before` days of expiry are surfaced for an
    advance renewal prompt.
"""

from __future__ import annotations

import email.utils
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_WARN_DAYS = 5


def today_utc() -> date:
    return datetime.now(timezone.utc).date()


def extract_email_address(from_header: str) -> tuple[str, str]:
    """Safely extract (display_name, lowercase_email) using RFC-compliant parseaddr."""
    display_name, addr = email.utils.parseaddr(from_header or "")
    return display_name.strip(), addr.strip().lower()


def parse_expiry_date(raw: Any) -> date | None:
    if raw is None or str(raw).strip() == "":
        return None
    return date.fromisoformat(str(raw).strip())


@dataclass(frozen=True)
class SenderPolicy:
    email: str
    name: str
    expires_at: str | None = None
    warn_days_before: int = DEFAULT_WARN_DAYS
    days_left: int | None = None


@dataclass(frozen=True)
class AllowlistReport:
    approved: dict[str, SenderPolicy] = field(default_factory=dict)
    expiring_soon: list[SenderPolicy] = field(default_factory=list)
    expired: list[SenderPolicy] = field(default_factory=list)


def evaluate_allowlist(raw_config: dict[str, Any], as_of: date | None = None) -> AllowlistReport:
    """Evaluate a raw allowlist config object and partition active, expiring, and expired senders."""
    today = as_of or today_utc()
    approved: dict[str, SenderPolicy] = {}
    expiring_soon: list[SenderPolicy] = []
    expired: list[SenderPolicy] = []

    for entry in raw_config.get("approved_senders", []):
        if isinstance(entry, str):
            addr = entry.strip().lower()
            name = addr
            expires_at = None
            warn_days = DEFAULT_WARN_DAYS
        elif isinstance(entry, dict):
            addr = str(entry.get("email", "")).strip().lower()
            name = str(entry.get("name") or addr).strip()
            expires_at = parse_expiry_date(entry.get("expires_at"))
            warn_days = int(entry.get("warn_days_before", DEFAULT_WARN_DAYS))
        else:
            continue

        # Reject malformed addresses and wildcard patterns (fail-closed)
        if not addr or "@" not in addr or "*" in addr or " " in addr:
            continue

        days_left: int | None = None
        if expires_at is not None:
            days_left = (expires_at - today).days

        policy = SenderPolicy(
            email=addr,
            name=name,
            expires_at=expires_at.isoformat() if expires_at else None,
            warn_days_before=warn_days,
            days_left=days_left,
        )

        if days_left is not None:
            if days_left < 0:
                expired.append(policy)
                continue  # Fail-closed: expired sender never enters approved map
            if days_left <= warn_days:
                expiring_soon.append(policy)

        approved[addr] = policy

    return AllowlistReport(approved=approved, expiring_soon=expiring_soon, expired=expired)


def load_allowlist_file(path: Path, as_of: date | None = None) -> AllowlistReport:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("Allowlist JSON must be an object containing 'approved_senders'.")
    return evaluate_allowlist(data, as_of=as_of)


def is_sender_authorized(from_header: str, report: AllowlistReport) -> tuple[bool, SenderPolicy | None]:
    """Check whether the RFC-parsed address in a From header matches an active non-expired sender."""
    _, addr = extract_email_address(from_header)
    policy = report.approved.get(addr)
    return (policy is not None), policy
