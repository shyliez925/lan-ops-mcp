"""SQLite persistence and tamper-evident SHA-256 hash-chain audit module."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def parse_iso_datetime(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_entry_hash(
    *,
    timestamp: str,
    actor: str,
    action: str,
    host_id: Optional[str],
    tool_or_runbook: Optional[str],
    proposal_id: Optional[str],
    status: str,
    redaction_count: int,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash for an audit log entry."""
    payload = {
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "host_id": host_id,
        "tool_or_runbook": tool_or_runbook,
        "proposal_id": proposal_id,
        "status": status,
        "redaction_count": redaction_count,
        "details_json": details_json,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditStore:
    """SQLite storage for sessions, proposals, and tamper-evident audit_logs."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # Use autocommit mode (isolation_level=None) so we explicitly manage
        # BEGIN IMMEDIATE / COMMIT / ROLLBACK transactions for cross-process safety.
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            timeout=30.0,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_token TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    user_name TEXT,
                    status TEXT NOT NULL,
                    granted_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    source TEXT NOT NULL DEFAULT 'agent_tray'
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_host_status
                    ON sessions(host_id, status);

                CREATE TABLE IF NOT EXISTS proposals (
                    proposal_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    runbook_id TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    high_risk INTEGER NOT NULL DEFAULT 0,
                    requested_by TEXT NOT NULL,
                    it_approved_by TEXT,
                    user_approved INTEGER NOT NULL DEFAULT 0,
                    rejected_by TEXT,
                    reject_reason TEXT,
                    result_json TEXT,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_proposals_status
                    ON proposals(status, created_at);

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    host_id TEXT,
                    tool_or_runbook TEXT,
                    proposal_id TEXT,
                    status TEXT NOT NULL,
                    redaction_count INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_host_action
                    ON audit_logs(host_id, action);

                CREATE TABLE IF NOT EXISTS diag_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL,
                    symptom TEXT NOT NULL,
                    reporter TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    report_summary TEXT,
                    screenshot_base64 TEXT,
                    proposal_ids TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_diag_tickets_created
                    ON diag_tickets(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_diag_tickets_host
                    ON diag_tickets(host_id, created_at DESC);
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------
    def record_session_grant(
        self,
        *,
        host_id: str,
        session_token: str,
        expires_at: str,
        user_name: Optional[str] = None,
        source: str = "agent_tray",
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                # Revoke any prior active sessions for the same host to keep one active session
                cur.execute(
                    """
                    UPDATE sessions
                    SET status = 'REVOKED', revoked_at = ?
                    WHERE host_id = ? AND status = 'ACTIVE' AND session_token != ?
                    """,
                    (now, host_id, session_token),
                )
                cur.execute(
                    """
                    INSERT INTO sessions (
                        session_token, host_id, user_name, status,
                        granted_at, expires_at, revoked_at, source
                    ) VALUES (?, ?, ?, 'ACTIVE', ?, ?, NULL, ?)
                    ON CONFLICT(session_token) DO UPDATE SET
                        host_id = excluded.host_id,
                        user_name = excluded.user_name,
                        status = 'ACTIVE',
                        expires_at = excluded.expires_at,
                        revoked_at = NULL,
                        source = excluded.source
                    """,
                    (session_token, host_id, user_name, now, expires_at, source),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return {
            "host_id": host_id,
            "user_name": user_name,
            "status": "ACTIVE",
            "granted_at": now,
            "expires_at": expires_at,
            "source": source,
        }

    def record_session_revoke(
        self,
        *,
        host_id: str,
        session_token: Optional[str] = None,
    ) -> int:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                if session_token:
                    cur.execute(
                        """
                        UPDATE sessions
                        SET status = 'REVOKED', revoked_at = ?
                        WHERE host_id = ? AND session_token = ? AND status = 'ACTIVE'
                        """,
                        (now, host_id, session_token),
                    )
                else:
                    cur.execute(
                        """
                        UPDATE sessions
                        SET status = 'REVOKED', revoked_at = ?
                        WHERE host_id = ? AND status = 'ACTIVE'
                        """,
                        (now, host_id),
                    )
                changed = cur.rowcount
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
            return changed

    def get_active_session(self, host_id: str) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                SELECT * FROM sessions
                WHERE host_id = ? AND status = 'ACTIVE'
                ORDER BY granted_at DESC
                LIMIT 1
                """,
                (host_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            record = dict(row)
            try:
                exp = parse_iso_datetime(record["expires_at"])
            except Exception:
                return None
            if exp <= now:
                cur.execute("BEGIN IMMEDIATE")
                try:
                    cur.execute(
                        "UPDATE sessions SET status = 'EXPIRED' WHERE session_token = ?",
                        (record["session_token"],),
                    )
                    cur.execute("COMMIT")
                except Exception:
                    cur.execute("ROLLBACK")
                    raise
                return None
            return record

    # ------------------------------------------------------------------
    # Proposals
    # ------------------------------------------------------------------
    def create_proposal(
        self,
        *,
        proposal_id: str,
        host_id: str,
        runbook_id: str,
        params: Dict[str, Any],
        reason: str,
        high_risk: bool,
        requested_by: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        params_json = json.dumps(params, sort_keys=True, ensure_ascii=False)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO proposals (
                        proposal_id, host_id, runbook_id, params_json, reason,
                        status, high_risk, requested_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        host_id,
                        runbook_id,
                        params_json,
                        reason,
                        1 if high_risk else 0,
                        requested_by,
                        now,
                        now,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return self.get_proposal(proposal_id)  # type: ignore[return-value]

    def _row_to_proposal(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["params"] = json.loads(d.pop("params_json"))
        res_json = d.pop("result_json")
        d["result"] = json.loads(res_json) if res_json is not None else None
        d["high_risk"] = bool(d["high_risk"])
        d["user_approved"] = bool(d["user_approved"])
        return d

    def get_proposal(self, proposal_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,)
            )
            row = cur.fetchone()
            return self._row_to_proposal(row) if row else None

    def list_proposals(
        self,
        *,
        status: Optional[str] = None,
        host_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        clauses = []
        args: List[Any] = []
        if status:
            clauses.append("status = ?")
            args.append(status.upper())
        if host_id:
            clauses.append("host_id = ?")
            args.append(host_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        args.append(limit)
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM proposals {where} ORDER BY created_at DESC LIMIT ?",
                args,
            )
            return [self._row_to_proposal(r) for r in cur.fetchall()]

    def update_proposal(
        self,
        proposal_id: str,
        *,
        status: str,
        expected_status: Optional[str] = None,
        it_approved_by: Optional[str] = None,
        user_approved: Optional[bool] = None,
        rejected_by: Optional[str] = None,
        reject_reason: Optional[str] = None,
        result: Optional[Any] = None,
        error_message: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Atomically update proposal state; if expected_status is given, requires rowcount == 1."""
        now = utc_now_iso()
        sets = ["status = ?", "updated_at = ?"]
        args: List[Any] = [status, now]

        if it_approved_by is not None:
            sets.append("it_approved_by = ?")
            args.append(it_approved_by)
        if user_approved is not None:
            sets.append("user_approved = ?")
            args.append(1 if user_approved else 0)
        if rejected_by is not None:
            sets.append("rejected_by = ?")
            args.append(rejected_by)
        if reject_reason is not None:
            sets.append("reject_reason = ?")
            args.append(reject_reason)
        if result is not None:
            sets.append("result_json = ?")
            args.append(json.dumps(result, ensure_ascii=False))
        if error_message is not None:
            sets.append("error_message = ?")
            args.append(error_message)

        where = "proposal_id = ?"
        args.append(proposal_id)
        if expected_status is not None:
            where += " AND status = ?"
            args.append(expected_status)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    f"UPDATE proposals SET {', '.join(sets)} WHERE {where}",
                    args,
                )
                changed = cur.rowcount
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
            if changed != 1:
                return None
        return self.get_proposal(proposal_id)


    # ------------------------------------------------------------------
    # Self-Hosted Diagnostic Tickets
    # ------------------------------------------------------------------
    _VALID_DIAG_MODES = frozenset({"self_hosted_llm", "baseline_triage"})
    _VALID_DIAG_STATUSES = frozenset({"QUEUED", "RUNNING", "COMPLETED", "FAILED"})

    def _row_to_diag_ticket(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        raw_props = d.get("proposal_ids")
        try:
            parsed_props = json.loads(raw_props) if raw_props else []
            if not isinstance(parsed_props, list):
                parsed_props = []
        except Exception:
            parsed_props = []
        d["proposal_ids"] = [str(p) for p in parsed_props]
        return d

    def create_diag_ticket(
        self,
        *,
        host_id: str,
        symptom: str,
        reporter: str,
        mode: str = "baseline_triage",
        status: str = "QUEUED",
        ticket_id: Optional[str] = None,
        report_summary: Optional[str] = None,
        screenshot_base64: Optional[str] = None,
        proposal_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if mode not in self._VALID_DIAG_MODES:
            raise ValueError(f"Unsupported diag mode: {mode}")
        if status not in self._VALID_DIAG_STATUSES:
            raise ValueError(f"Unsupported diag status: {status}")

        tid = (ticket_id or "").strip() or f"diag-{secrets.token_hex(6)}"
        now = utc_now_iso()
        props_json = json.dumps(list(proposal_ids or []), ensure_ascii=False)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    """
                    INSERT INTO diag_tickets (
                        ticket_id, host_id, symptom, reporter, mode, status,
                        report_summary, screenshot_base64, proposal_ids,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        host_id,
                        symptom,
                        reporter,
                        mode,
                        status,
                        report_summary,
                        screenshot_base64,
                        props_json,
                        now,
                        now,
                    ),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return self.get_diag_ticket(tid)  # type: ignore[return-value]

    def update_diag_ticket(
        self,
        ticket_id: str,
        *,
        status: Optional[str] = None,
        mode: Optional[str] = None,
        report_summary: Optional[str] = None,
        screenshot_base64: Optional[str] = None,
        proposal_ids: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        if status is not None and status not in self._VALID_DIAG_STATUSES:
            raise ValueError(f"Unsupported diag status: {status}")
        if mode is not None and mode not in self._VALID_DIAG_MODES:
            raise ValueError(f"Unsupported diag mode: {mode}")

        now = utc_now_iso()
        sets = ["updated_at = ?"]
        args: List[Any] = [now]

        if status is not None:
            sets.append("status = ?")
            args.append(status)
        if mode is not None:
            sets.append("mode = ?")
            args.append(mode)
        if report_summary is not None:
            sets.append("report_summary = ?")
            args.append(report_summary)
        if screenshot_base64 is not None:
            sets.append("screenshot_base64 = ?")
            args.append(screenshot_base64)
        if proposal_ids is not None:
            sets.append("proposal_ids = ?")
            args.append(json.dumps(list(proposal_ids), ensure_ascii=False))

        args.append(ticket_id)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute(
                    f"UPDATE diag_tickets SET {', '.join(sets)} WHERE ticket_id = ?",
                    args,
                )
                changed = cur.rowcount
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
            if changed != 1:
                return None
        return self.get_diag_ticket(ticket_id)

    def get_diag_ticket(self, ticket_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM diag_tickets WHERE ticket_id = ?", (ticket_id,)
            )
            row = cur.fetchone()
            return self._row_to_diag_ticket(row) if row else None

    def list_diag_tickets(
        self,
        limit: int = 50,
        *,
        host_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        clauses = []
        args: List[Any] = []
        if host_id:
            clauses.append("host_id = ?")
            args.append(host_id)
        if status:
            clauses.append("status = ?")
            args.append(status.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        args.append(limit)
        with self._lock:
            cur = self._conn.execute(
                f"SELECT * FROM diag_tickets {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                args,
            )
            return [self._row_to_diag_ticket(r) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # Tamper-evident Audit Logs (SHA-256 hash chain)
    # ------------------------------------------------------------------
    def log_event(
        self,
        *,
        actor: str,
        action: str,
        status: str = "OK",
        host_id: Optional[str] = None,
        tool_or_runbook: Optional[str] = None,
        proposal_id: Optional[str] = None,
        redaction_count: int = 0,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        timestamp = utc_now_iso()
        details_json = json.dumps(
            details or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                cur.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
                last_row = cur.fetchone()
                prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH

                entry_hash = compute_entry_hash(
                    timestamp=timestamp,
                    actor=actor,
                    action=action,
                    host_id=host_id,
                    tool_or_runbook=tool_or_runbook,
                    proposal_id=proposal_id,
                    status=status,
                    redaction_count=redaction_count,
                    details_json=details_json,
                    prev_hash=prev_hash,
                )
                cur.execute(
                    """
                    INSERT INTO audit_logs (
                        timestamp, actor, action, host_id, tool_or_runbook,
                        proposal_id, status, redaction_count, details_json,
                        prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        actor,
                        action,
                        host_id,
                        tool_or_runbook,
                        proposal_id,
                        status,
                        redaction_count,
                        details_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                entry_id = cur.lastrowid
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

        return {
            "id": entry_id,
            "timestamp": timestamp,
            "actor": actor,
            "action": action,
            "host_id": host_id,
            "tool_or_runbook": tool_or_runbook,
            "proposal_id": proposal_id,
            "status": status,
            "redaction_count": redaction_count,
            "details": details or {},
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_audit_logs(
        self,
        *,
        page: int = 1,
        page_size: int = 50,
        host_id: Optional[str] = None,
        action: Optional[str] = None,
    ) -> Dict[str, Any]:
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        offset = (page - 1) * page_size

        clauses = []
        args: List[Any] = []
        if host_id:
            clauses.append("host_id = ?")
            args.append(host_id)
        if action:
            clauses.append("action = ?")
            args.append(action)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._lock:
            cur = self._conn.cursor()
            cur.execute(f"SELECT COUNT(*) AS cnt FROM audit_logs {where}", args)
            total = cur.fetchone()["cnt"]

            cur.execute(
                f"SELECT * FROM audit_logs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*args, page_size, offset],
            )
            items = []
            for row in cur.fetchall():
                d = dict(row)
                d["details"] = json.loads(d.pop("details_json"))
                items.append(d)

        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
        }

    def export_anchor(self) -> Dict[str, Any]:
        """Export the latest hash-chain anchor for external tamper/truncation verification."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("SELECT COUNT(*) AS cnt FROM audit_logs")
            total = cur.fetchone()["cnt"]
            cur.execute("SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
            last_row = cur.fetchone()

        return {
            "latest_id": last_row["id"] if last_row else 0,
            "latest_hash": last_row["entry_hash"] if last_row else GENESIS_HASH,
            "total_entries": total,
            "exported_at": utc_now_iso(),
        }

    def verify_chain(self, expected_anchor_hash: Optional[str] = None) -> Dict[str, Any]:
        """Verify integrity of the entire SHA-256 audit log hash chain and optional external anchor."""
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit_logs ORDER BY id ASC")
            rows = cur.fetchall()

        expected_prev = GENESIS_HASH
        latest_hash: Optional[str] = None

        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "total_entries": len(rows),
                    "first_broken_id": row["id"],
                    "error": f"prev_hash mismatch at entry {row['id']}",
                    "latest_hash": latest_hash,
                    "anchor_matched": False if expected_anchor_hash is not None else None,
                }
            recomputed = compute_entry_hash(
                timestamp=row["timestamp"],
                actor=row["actor"],
                action=row["action"],
                host_id=row["host_id"],
                tool_or_runbook=row["tool_or_runbook"],
                proposal_id=row["proposal_id"],
                status=row["status"],
                redaction_count=row["redaction_count"],
                details_json=row["details_json"],
                prev_hash=row["prev_hash"],
            )
            if row["entry_hash"] != recomputed:
                return {
                    "valid": False,
                    "total_entries": len(rows),
                    "first_broken_id": row["id"],
                    "error": f"entry_hash mismatch at entry {row['id']}",
                    "latest_hash": latest_hash,
                    "anchor_matched": False if expected_anchor_hash is not None else None,
                }
            expected_prev = row["entry_hash"]
            latest_hash = row["entry_hash"]

        anchor_matched: Optional[bool] = None
        if expected_anchor_hash is not None:
            actual_hash = latest_hash if latest_hash is not None else GENESIS_HASH
            anchor_matched = hmac.compare_digest(actual_hash, expected_anchor_hash)
            if not anchor_matched:
                return {
                    "valid": False,
                    "total_entries": len(rows),
                    "first_broken_id": None,
                    "error": "expected_anchor_hash mismatch (possible tail truncation or tampering)",
                    "latest_hash": latest_hash,
                    "anchor_matched": False,
                }

        return {
            "valid": True,
            "total_entries": len(rows),
            "first_broken_id": None,
            "error": None,
            "latest_hash": latest_hash,
            "anchor_matched": anchor_matched,
        }
