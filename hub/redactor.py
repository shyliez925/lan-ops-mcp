"""Sensitive information redaction and untrusted endpoint data isolation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple


@dataclass
class RedactionResult:
    """Result of redacting a text payload."""

    text: str
    redaction_count: int = 0
    matches_by_type: Dict[str, int] = field(default_factory=dict)


# Ordered carefully: more specific / longer patterns (connection strings, JWT/Bearer)
# run before generic password key-value or numeric patterns.
_REDACTION_RULES: List[Tuple[str, re.Pattern[str], Any]] = [
    # 1. JDBC / Oracle / MySQL / PostgreSQL / SQLServer / Redis / MongoDB connection strings
    (
        "connection_string",
        re.compile(
            r"(?i)"
            r"(?:"
            r"jdbc:[a-z0-9:+_-]+:(?://[^\s'\"<>]+|thin:[^\s'\"<>]+|oci:[^\s'\"<>]+)"
            r"|(?:mysql(?:\+pymysql|\+mysqldb)?|oracle(?:\+cx_oracle|\+oracledb)?|"
            r"postgres(?:ql)?(?:\+psycopg2)?|mssql(?:\+pyodbc)?|sqlserver|mongodb(?:\+srv)?|redis)"
            r"://[^\s'\"<>]+"
            r"|\b[a-zA-Z0-9_.-]+/[^\s/@'\"<>]+@[a-zA-Z0-9._-]+:\d{2,5}/[a-zA-Z0-9_.$#-]+"
            r")"
        ),
        "[REDACTED_CONN_STR]",
    ),
    # 2. Bearer tokens (must come before generic JWT so "Bearer <jwt>" counts cleanly)
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*(?:\.[A-Za-z0-9\-._~+/]+=*)*"),
        r"\1 [REDACTED_TOKEN]",
    ),
    # 3. Standalone JWT tokens (header.payload.signature)
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # 4. Password / secret / token key-value pairs (JSON, INI, YAML, CLI, query string)
    (
        "password",
        re.compile(
            r"(?i)"
            r"((?:['\"])?(?:password|passwd|pwd|db_pass|db_password|secret|api_secret|access_secret)(?:['\"])?"
            r"\s*[:=]\s*)"
            r"(?:"
            r"\"(?:[^\"\\]|\\.)*\""
            r"|'(?:[^'\\]|\\.)*'"
            r"|[^\s,;}\])'\"]+"
            r")"
        ),
        r"\1[REDACTED_PASSWORD]",
    ),
    # 5. Chinese Mainland 18-digit Resident ID Card (身份证号)
    (
        "cn_id_card",
        re.compile(
            r"(?<![0-9A-Za-z])"
            r"[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
            r"(?![0-9A-Za-z])"
        ),
        "[REDACTED_CN_ID]",
    ),
    # 6. Chinese Mainland Mobile Phone Number (手机号)
    (
        "cn_phone",
        re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
]


def redact_text(text: str) -> RedactionResult:
    """Redact sensitive information from text and return redacted string plus hit counts."""
    if not text:
        return RedactionResult(text=text or "", redaction_count=0, matches_by_type={})

    current = text
    total_hits = 0
    counts: Dict[str, int] = {}

    for rule_name, pattern, replacement in _REDACTION_RULES:
        current, count = pattern.subn(replacement, current)
        if count > 0:
            total_hits += count
            counts[rule_name] = counts.get(rule_name, 0) + count

    return RedactionResult(
        text=current,
        redaction_count=total_hits,
        matches_by_type=counts,
    )


def redact_data(data: Any) -> Tuple[Any, int]:
    """Recursively redact sensitive strings inside dicts/lists/primitives."""
    if isinstance(data, str):
        res = redact_text(data)
        return res.text, res.redaction_count

    if isinstance(data, list):
        total = 0
        out = []
        for item in data:
            r_item, c = redact_data(item)
            out.append(r_item)
            total += c
        return out, total

    if isinstance(data, dict):
        total = 0
        out_dict: Dict[Any, Any] = {}
        for k, v in data.items():
            # If the key itself looks like a password/secret key and value is a non-empty scalar
            if isinstance(k, str) and re.fullmatch(
                r"(?i)(?:password|passwd|pwd|db_pass|db_password|secret|api_secret|access_secret)",
                k.strip(),
            ) and isinstance(v, (str, int, float)) and str(v) != "":
                out_dict[k] = "[REDACTED_PASSWORD]"
                total += 1
            else:
                r_val, c = redact_data(v)
                out_dict[k] = r_val
                total += c
        return out_dict, total

    return data, 0


def wrap_untrusted(source: str, content: str) -> str:
    """Wrap endpoint output in an untrusted data isolation tag to mitigate prompt injection."""
    safe_source = re.sub(r"[\"'<>\r\n]", "_", str(source))
    # Prevent breakout via embedded closing tag in endpoint content
    safe_content = re.sub(
        r"(?i)</\s*UNTRUSTED_ENDPOINT_DATA\s*>",
        "&lt;/UNTRUSTED_ENDPOINT_DATA&gt;",
        content,
    )
    return f'<UNTRUSTED_ENDPOINT_DATA source="{safe_source}">\n{safe_content}\n</UNTRUSTED_ENDPOINT_DATA>'
