"""dual-llm-quarantine: Dual-LLM prompt-injection quarantine, TTL sender allowlist & ticket validator."""

from .allowlist import (
    AllowlistReport,
    SenderPolicy,
    evaluate_allowlist,
    extract_email_address,
    is_sender_authorized,
    load_allowlist_file,
)
from .pipeline import (
    DualLLMQuarantinePipeline,
    InboundMessage,
    QuarantineModel,
    RuleBasedMockQuarantineModel,
    build_quarantine_prompt,
)
from .validator import (
    UNTRUSTED_TICKET_END,
    UNTRUSTED_TICKET_START,
    extract_json_object,
    format_for_privileged_agent,
    format_human_alert,
    sanitize_field,
    validate_ticket,
)

__all__ = [
    "AllowlistReport",
    "DualLLMQuarantinePipeline",
    "InboundMessage",
    "QuarantineModel",
    "RuleBasedMockQuarantineModel",
    "SenderPolicy",
    "UNTRUSTED_TICKET_END",
    "UNTRUSTED_TICKET_START",
    "build_quarantine_prompt",
    "evaluate_allowlist",
    "extract_email_address",
    "extract_json_object",
    "format_for_privileged_agent",
    "format_human_alert",
    "is_sender_authorized",
    "load_allowlist_file",
    "sanitize_field",
    "validate_ticket",
]
__version__ = "0.1.0"
