# dual-llm-quarantine

**Production reference implementation of the Dual-LLM Prompt-Injection Quarantine pattern** — combining a fail-closed TTL sender allowlist, a zero-tool Quarantine LLM boundary, and a strict deterministic ticket schema validator.

Zero external dependencies (Python 3.10+ stdlib).

---

## Why Dual-LLM Quarantine?

Connecting an email inbox, webhook, or ticketing queue directly to a tool-bearing AI agent creates an immediate **indirect prompt-injection** vector: a single malicious message can instruct the agent to exfiltrate secrets, send unauthorized replies, or mutate memory.

This pattern separates **reading untrusted content** from **holding tools or credentials**:

```mermaid
flowchart LR
    IN["Untrusted Inbound Email / Message"] --> ALLOW["Stage 1: TTL Sender Allowlist\n(0 LLM Tokens · Exact RFC Match · Auto-Expiry)"]
    ALLOW -->|"Unauthorized / Expired"| DROP["Fail-Closed Drop\n(+ 1-Time Expiry Notice)"]
    ALLOW -->|"Approved Sender"| QLLM["Stage 2: Quarantine LLM\n(ZERO Tools · Isolated Sandbox · JSON Only)"]
    QLLM --> VAL["Stage 3: Deterministic Schema Validator\n(Re-Anchor Transport Headers · Strip Delimiters · Clamp Lengths)"]
    VAL -->|"suspected_injection = true"| BLOCK["BLOCKED_INJECTION Alert\n(Privileged Agent NEVER Invoked)"]
    VAL -->|"Validated Ticket Only"| PRIV["Stage 4: Privileged Agent + Human Gate\n(Receives Delimited JSON Ticket, Never Raw Body)"]
```

---

## Security Invariants Enforced

1. **Zero-Token Fail-Closed TTL Sender Allowlist (`allowlist.py`):**
   - Uses stdlib `email.utils.parseaddr()` for exact lowercase RFC-5322 address matching (rejects `*` wildcards and defeats display-name spoofing like `"trusted@corp.com" <attacker@evil.tld>`).
   - Enforces per-sender `expires_at` (`YYYY-MM-DD`) so temporary sender permissions automatically fail closed once expired, with configurable `warn_days_before` advance renewal alerts.
2. **Header-Authority Separation (`validator.py`):**
   - Trusted envelope fields (`message_id`, `sender_name`, `sender_email`, `subject`, `auth_verified` SPF/DKIM status) **always** come from deterministic transport headers — even if a compromised Quarantine LLM tries to spoof them in its JSON output.
3. **Strict Schema Allowlist & Length Clamping (`validator.py`):**
   - Drops any unexpected/injected keys (e.g., `execute_tool`), validates strict enums (`suggested_tone`, `urgency`), clamps list sizes and field lengths, strips control characters, and neutralizes spoofed `<<<UNTRUSTED_*` boundary delimiters.
4. **Hard Injection Cutoff (`pipeline.py`):**
   - When `suspected_injection: true` is flagged, `status` is locked to `blocked_injection`, `requested_info` is cleared, and `format_for_privileged_agent()` raises `PermissionError` so the privileged agent is never exposed.

---

## Quick Start

```bash
pip install -e .

# Run tests (includes adversarial prompt-injection & hijacked-model tests)
PYTHONPATH=src python -m unittest discover -s tests -v
```

### Python API Example

```python
from datetime import date
from dual_llm_quarantine import (
    DualLLMQuarantinePipeline,
    InboundMessage,
    RuleBasedMockQuarantineModel,
    evaluate_allowlist,
)

allowlist = evaluate_allowlist(
    {"approved_senders": [{"name": "Partner", "email": "partner@example.com", "expires_at": "2026-12-31"}]},
    as_of=date(2026, 12, 12),
)

# Plug in any zero-tool LLM implementing QuarantineModel.triage(prompt) -> str
pipeline = DualLLMQuarantinePipeline(allowlist, RuleBasedMockQuarantineModel())

result = pipeline.process(
    InboundMessage(
        message_id="msg-001",
        from_header="Partner <partner@example.com>",
        subject="Architecture sync",
        body="Are you available Thursday afternoon to review the deployment spec?",
    )
)
print(result["ticket"]["status"])  # "pending_human_review"
```

---

## License

MIT — see [LICENSE](./LICENSE).
