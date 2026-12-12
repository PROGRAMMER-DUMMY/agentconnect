"""Deterministic secret/PII scrubber and indirect prompt-injection sanitizer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Literal

from agentconnect.models import StructuredArtifactBody

_MAX_SCRUB_INPUT_CHARS = 50_000


class SecretLeakError(ValueError):
    """Raised when secret_policy='reject' and sensitive credentials are detected."""

    def __init__(self, findings: list[str]) -> None:
        self.findings = findings
        super().__init__(
            "Payload rejected because sensitive secrets/PII were detected: "
            + ", ".join(sorted(set(findings)))
        )


@dataclass
class ScrubResult:
    """Outcome of scrubbing text or structured payloads."""

    text: str
    findings: list[str] = field(default_factory=list)


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key_pem",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"[^-]{0,16000}"
            r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)"
        ),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "anthropic_or_openai_key",
        re.compile(r"\bsk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{12,}\b|\bsk-[A-Za-z0-9]{20,}\b"),
    ),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "bearer_header",
        re.compile(
            r"(?i)\bBearer\s+(?=[A-Za-z0-9._~+/=-]{16,}\b)"
            r"[A-Za-z0-9._~+/-]*[0-9.~+/=-][A-Za-z0-9._~+/=-]*"
        ),
    ),
    (
        "db_url_password",
        re.compile(
            r"(?i)\b(?:https?|ftp|jdbc:[a-z0-9]+|postgres(?:ql)?|mysql|redis|rediss|"
            r"mongodb(?:\+srv)?|amqp)://[^:\s/@]+:[^@\s/]+@"
        ),
    ),
    (
        "email_pii",
        re.compile(
            r"\b(?!git@)[A-Za-z0-9._%+-]+@(?!host\.internal\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
    ("ssn_pii", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "phone_pii",
        re.compile(
            r"(?<!\d)(?:\+?1[-.\s]?)?\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}\b|\+\d{1,3}[-.\s]\d{3}[-.\s]\d{3}[-.\s]\d{4}\b"
        ),
    ),
    (
        "verbal_credential_phrase",
        re.compile(
            r"(?i)\b(?:api\s*key|secret\s*key|access\s*token|auth\s*token|password|passphrase)\s+is\s+([A-Za-z0-9._~+/=!@$%^&*-]{8,})"
        ),
    ),
]

_ASSIGNMENT_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(['"]?)(api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|token|password|passwd|client[_-]?secret|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|database[_-]?url|dsn|jwt[_-]?secret)\b\1\s*([=:])\s*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'|([A-Za-z0-9._~+/=!@$%^&*-]{10,}))"""
)

# Bounded regexes avoid catastrophic O(N^2) backtracking on unclosed HTML/XML/fence blocks.
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("delimiter_escape", re.compile(r"</?\s*untrusted_meta_context[^>]*>?", re.IGNORECASE)),
    (
        "system_tag_block",
        re.compile(
            r"<(system|instructions|developer|assistant|user|tool_call|tool_result)\b[^>]*>"
            r"(?:(?!</\1>).){0,8000}(?:</\1>|$)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "prompt_control_marker",
        re.compile(
            r"<\|(?:im_start|im_end|eot_id|start_header_id|end_header_id|system|assistant|user)\|>"
            r"|\[/?INST\]|<<SYS>>|<</SYS>>",
            re.IGNORECASE,
        ),
    ),
    ("html_comment_block", re.compile(r"<!--(?:(?!-->).){0,8000}(?:-->|$)", re.DOTALL)),
]


_CODE_BLOCK = re.compile(r"(?P<fence>```|~~~)(?P<body>.*?)(?:(?P=fence)|$)", re.DOTALL)
_DANGEROUS_SHELL = re.compile(r"\brm\s+-[a-z]*r[a-z]*\s+/", re.I)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def scrub_text(text: str) -> ScrubResult:
    """Redact credentials/PII FIRST, then strip prompt-injection/executable blocks."""
    if len(text) > _MAX_SCRUB_INPUT_CHARS:
        raise ValueError(
            f"Input text exceeds maximum supported scrubber length ({_MAX_SCRUB_INPUT_CHARS})"
        )

    findings: list[str] = []
    cleaned = text

    # 1. Redact secrets BEFORE stripping injection tags so reject-mode catches hidden keys.
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            findings.append(label)
            if label == "db_url_password":
                cleaned = pattern.sub(
                    lambda m: m.group(0).split("://", 1)[0] + "://[REDACTED_CREDENTIALS]@",
                    cleaned,
                )
            else:
                cleaned = pattern.sub(f"[REDACTED:{label}]", cleaned)

    def _replace_assignment(match: re.Match[str]) -> str:
        key_quote, key_name, sep, dq_val, sq_val, bare_val = match.groups()
        val = dq_val or sq_val or bare_val or ""
        if "[REDACTED:" in val:
            return match.group(0)
        if len(val) >= 12 or _shannon_entropy(val) >= 3.0 or dq_val or sq_val:
            findings.append("credential_assignment")
            if dq_val is not None:
                val_part = '"[REDACTED:credential]"'
            elif sq_val is not None:
                val_part = "'[REDACTED:credential]'"
            else:
                val_part = "[REDACTED:credential]"
            return f"{key_quote}{key_name}{key_quote}{sep}{val_part}"
        return match.group(0)

    cleaned = _ASSIGNMENT_SECRET_RE.sub(_replace_assignment, cleaned)

    # 2. Strip executable fences, comments, and prompt-injection delimiters.
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            findings.append(f"sanitized:{label}")
            replacement = "[TAG_ESCAPED]" if label == "delimiter_escape" else "[SANITIZED_BLOCK]"
            cleaned = pattern.sub(replacement, cleaned)

    def clean_block(match: re.Match[str]) -> str:
        body = match["body"]
        if _DANGEROUS_SHELL.search(body):
            findings.append("sanitized:exec_code_fence")
            return "[SANITIZED_BLOCK]"
        if len(body) > 1000:
            findings.append("sanitized:long_code_block")
            return match["fence"] + body[:1000] + "\n" + match["fence"]
        return match[0]

    cleaned = _CODE_BLOCK.sub(clean_block, cleaned)
    return ScrubResult(text=cleaned, findings=findings)


def sanitize_and_check_text(
    text: str, policy: Literal["redact", "reject"] = "redact"
) -> tuple[str, list[str]]:
    """Scrub text and enforce reject policy on secret/PII findings if configured."""
    res = scrub_text(text)
    secret_findings = [f for f in res.findings if not f.startswith("sanitized:")]
    if policy == "reject" and secret_findings:
        raise SecretLeakError(secret_findings)
    return res.text, res.findings


def sanitize_text_list(
    items: list[str], policy: Literal["redact", "reject"] = "redact"
) -> tuple[list[str], list[str]]:
    """Scrub every item in a string list."""
    out: list[str] = []
    all_findings: list[str] = []
    for item in items:
        cleaned, findings = sanitize_and_check_text(item, policy=policy)
        out.append(cleaned)
        all_findings.extend(findings)
    return out, all_findings


def sanitize_structured_body(
    body: StructuredArtifactBody, policy: Literal["redact", "reject"] = "redact"
) -> tuple[StructuredArtifactBody, list[str]]:
    """Scrub every field of a StructuredArtifactBody before persistence or indexing."""
    findings: list[str] = []

    context, f_ctx = sanitize_and_check_text(body.context, policy)
    findings.extend(f_ctx)

    constraints, f_con = sanitize_text_list(body.constraints, policy)
    findings.extend(f_con)

    assumptions, f_asm = sanitize_text_list(body.assumptions, policy)
    findings.extend(f_asm)

    proposed_option: str | None = None
    if body.proposed_option is not None:
        proposed_option, f_prop = sanitize_and_check_text(body.proposed_option, policy)
        findings.extend(f_prop)

    open_questions, f_q = sanitize_text_list(body.open_questions, policy)
    findings.extend(f_q)

    human_opinion: str | None = None
    if body.human_opinion is not None:
        human_opinion, f_op = sanitize_and_check_text(body.human_opinion, policy)
        findings.extend(f_op)

    evidence_refs, f_ev = sanitize_text_list(body.evidence_refs, policy)
    findings.extend(f_ev)

    cleaned = StructuredArtifactBody(
        context=context,
        constraints=constraints,
        assumptions=assumptions,
        proposed_option=proposed_option,
        open_questions=open_questions,
        human_opinion=human_opinion,
        evidence_refs=evidence_refs,
    )
    return cleaned, sorted(set(findings))
