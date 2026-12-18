"""Shell execution security policy: L3 hard-block redline & L1 read-only whitelist."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

SUPPORTED_SHELLS = frozenset({"cmd", "powershell", "sh"})
MAX_COMMAND_LENGTH = 2000

# L3 absolute redline patterns (case-insensitive)
_HARD_BLOCK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("format", re.compile(r"(?:^|[\s;|&`\"'])format(?:\.com|\.exe)?(?=\s|$)", re.IGNORECASE)),
    ("diskpart", re.compile(r"\bdiskpart(?:\.exe)?\b", re.IGNORECASE)),
    ("vssadmin", re.compile(r"\bvssadmin(?:\.exe)?\b", re.IGNORECASE)),
    ("bcdedit", re.compile(r"\bbcdedit(?:\.exe)?\b", re.IGNORECASE)),
    ("reg delete", re.compile(r"\breg(?:\.exe)?\s+delete\b", re.IGNORECASE)),
    ("iex", re.compile(r"\biex\b", re.IGNORECASE)),
    ("invoke-expression", re.compile(r"\binvoke-expression\b", re.IGNORECASE)),
    ("-encodedcommand", re.compile(r"(?<!\w)-encodedcommand\b", re.IGNORECASE)),
    ("-enc", re.compile(r"(?<!\w)-enc(?:odedcommand)?\b", re.IGNORECASE)),
    ("invoke-webrequest", re.compile(r"\binvoke-webrequest\b", re.IGNORECASE)),
    ("certutil", re.compile(r"\bcertutil(?:\.exe)?\b", re.IGNORECASE)),
    ("bitsadmin", re.compile(r"\bbitsadmin(?:\.exe)?\b", re.IGNORECASE)),
    ("sensitive_path:SAM", re.compile(r"\bsam\b", re.IGNORECASE)),
    ("sensitive_path:NTDS", re.compile(r"\bntds(?:\.dit)?\b", re.IGNORECASE)),
    ("sensitive_path:agent.key", re.compile(r"agent\.key", re.IGNORECASE)),
    ("sensitive_path:hub.key", re.compile(r"hub\.key", re.IGNORECASE)),
    ("sensitive_path:ca.key", re.compile(r"ca\.key", re.IGNORECASE)),
    ("sensitive_path:/etc/shadow", re.compile(r"/etc/shadow", re.IGNORECASE)),
    ("sensitive_path:Login Data", re.compile(r"login\s+data", re.IGNORECASE)),
)

# Forbidden shell metacharacters / injection primitives in L1 read-only commands
_FORBIDDEN_READONLY_TOKENS: Tuple[Tuple[str, str], ...] = (
    ("\x00", "NUL byte"),
    ("\n", "newline"),
    ("\r", "carriage return"),
    (">>", "append redirection '>>'"),
    (">", "output redirection '>'"),
    ("<", "input redirection '<'"),
    ("&&", "command chaining '&&'"),
    ("||", "command chaining '||'"),
    ("&", "command separator '&'"),
    (";", "command separator ';'"),
    ("`", "backtick substitution"),
    ("$(", "subshell/subexpression '$()'"),
)

CMD_READONLY_WHITELIST = frozenset(
    {
        "dir",
        "type",
        "ipconfig",
        "ping",
        "tracert",
        "nslookup",
        "netstat",
        "route",
        "tasklist",
        "systeminfo",
        "whoami",
        "hostname",
        "ver",
        "sc",
        "wmic",
        "findstr",
        "tnsping",
        "arp",
        "driverquery",
    }
)

POWERSHELL_READONLY_WHITELIST = frozenset(
    {
        "get-childitem",
        "get-content",
        "get-item",
        "get-itemproperty",
        "get-process",
        "get-service",
        "get-nettcpconnection",
        "get-netipaddress",
        "get-netroute",
        "get-dnsclientserveraddress",
        "get-eventlog",
        "get-winevent",
        "get-computerinfo",
        "test-netconnection",
        "select-string",
        "select-object",
        "where-object",
        "format-table",
        "measure-object",
    }
)

SH_READONLY_WHITELIST = frozenset(
    {
        "ls",
        "cat",
        "head",
        "tail",
        "ps",
        "df",
        "free",
        "uname",
        "ip",
        "ss",
        "ping",
        "id",
        "whoami",
        "hostname",
        "grep",
        "stat",
        "uptime",
    }
)

_WMIC_MUTATING_VERBS = frozenset({"call", "delete", "set", "create"})
_ROUTE_MUTATING_SUBCOMMANDS = frozenset({"add", "delete", "change", "-f"})
_IP_MUTATING_SUBCOMMANDS = frozenset({"add", "del", "delete", "set", "flush", "replace", "change"})


def check_hard_blocked(command: str) -> Optional[str]:
    """Check L3 absolute redline rules. Returns block reason string if matched, else None."""
    if not isinstance(command, str) or not command.strip():
        return "Empty command is not permitted"
    if "\x00" in command:
        return "NUL byte in command is blocked"

    for rule_name, pattern in _HARD_BLOCK_PATTERNS:
        if pattern.search(command):
            return f"Blocked by L3 redline rule: {rule_name}"
    return None


def _split_pipes_quote_aware(command: str) -> Optional[List[str]]:
    """Split a command on unquoted '|' characters. Returns None if quotes are unclosed."""
    segments: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None

    for ch in command:
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch == "|":
                segments.append("".join(buf))
                buf = []
            else:
                buf.append(ch)

    if quote is not None:
        return None
    segments.append("".join(buf))
    return segments


def _tokenize_segment(segment: str) -> List[str]:
    """Tokenize a single pipeline segment while respecting simple single/double quotes."""
    tokens: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None

    for ch in segment.strip():
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch.isspace():
                if buf:
                    tokens.append("".join(buf))
                    buf = []
            else:
                buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _normalize_cmd_name(token: str, shell: str) -> str:
    lowered = token.strip().lower()
    if shell == "cmd":
        for suffix in (".exe", ".com", ".bat", ".cmd"):
            if lowered.endswith(suffix):
                lowered = lowered[: -len(suffix)]
                break
    return lowered


def validate_readonly_command(shell: str, command: str) -> Tuple[bool, str]:
    """Validate an L1 read-only shell command.

    Returns (True, "") if permitted, or (False, reason) if rejected.
    """
    if not isinstance(shell, str) or shell.strip().lower() not in SUPPORTED_SHELLS:
        return False, f"Unsupported shell: {shell!r}"
    norm_shell = shell.strip().lower()

    if not isinstance(command, str) or not command.strip():
        return False, "Command must not be empty"
    if len(command) > MAX_COMMAND_LENGTH:
        return False, f"Command exceeds maximum length ({MAX_COMMAND_LENGTH})"

    # L3 hard-block always takes precedence
    hard_block_reason = check_hard_blocked(command)
    if hard_block_reason is not None:
        return False, hard_block_reason

    # Reject forbidden shell operators and control characters
    for token, label in _FORBIDDEN_READONLY_TOKENS:
        if token in command:
            return False, f"Forbidden operator in read-only command: {label}"

    segments = _split_pipes_quote_aware(command)
    if segments is None:
        return False, "Unclosed quote in command"

    if norm_shell == "cmd":
        whitelist = CMD_READONLY_WHITELIST
    elif norm_shell == "powershell":
        whitelist = POWERSHELL_READONLY_WHITELIST
    else:
        whitelist = SH_READONLY_WHITELIST

    for seg in segments:
        tokens = _tokenize_segment(seg)
        if not tokens:
            return False, "Empty pipeline segment is not permitted"

        head = _normalize_cmd_name(tokens[0], norm_shell)
        if head not in whitelist:
            return False, f"Command '{tokens[0]}' is not in {norm_shell} read-only whitelist"

        rest_lower = [t.lower() for t in tokens[1:]]

        if norm_shell == "cmd":
            if head == "sc":
                if not rest_lower or rest_lower[0] not in {"query", "qc"}:
                    return False, "Only 'sc query' and 'sc qc' are permitted in read-only mode"
            elif head == "wmic":
                if "get" not in rest_lower:
                    return False, "Only 'wmic ... get ...' queries are permitted in read-only mode"
                if any(v in _WMIC_MUTATING_VERBS for v in rest_lower):
                    return False, "Mutating wmic verb is not permitted in read-only mode"
            elif head == "route":
                if any(v in _ROUTE_MUTATING_SUBCOMMANDS for v in rest_lower):
                    return False, "Mutating route subcommand is not permitted in read-only mode"
        elif norm_shell == "sh":
            if head == "ip":
                if any(v in _IP_MUTATING_SUBCOMMANDS for v in rest_lower):
                    return False, "Mutating ip subcommand is not permitted in read-only mode"

    return True, ""
