"""Database management for AEGIS.

Maintains local SQLite storage for assessment history, findings, score trends,
historical comparisons, and unresolved finding tracking. Uses parameterized
queries throughout and preserves backward compatibility with existing records.
"""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).resolve().parent.parent / "aegis.db"


def get_connection() -> sqlite3.Connection:
    """Create a connection to the local SQLite database."""
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_column(connection: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    """Safely add a column to an existing SQLite table if it does not exist."""
    existing = {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in existing:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def initialize_database() -> None:
    """Initialize database tables and apply non-destructive schema migrations."""
    connection = get_connection()
    try:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    findings TEXT,
                    recommendations TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            _ensure_column(
                connection,
                "assessments",
                "assessment_type",
                "TEXT NOT NULL DEFAULT 'SELF_REPORTED'"
            )
            _ensure_column(
                connection,
                "assessments",
                "metadata_json",
                "TEXT DEFAULT '{}'"
            )

            connection.execute("""
                CREATE TABLE IF NOT EXISTS findings_tracker (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id INTEGER,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    recommendation TEXT,
                    status TEXT NOT NULL DEFAULT 'UNRESOLVED',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    resolved_at TIMESTAMP,
                    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
                )
            """)
    finally:
        connection.close()


def save_assessment(
    category: str,
    score: int,
    risk_level: str,
    findings: str,
    recommendations: str,
    assessment_type: str = "SELF_REPORTED",
    structured_findings: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None
) -> int:
    """Save an assessment record and optionally register unresolved findings."""
    initialize_database()
    bounded_score = max(0, min(100, int(round(score))))
    clean_type = (
        assessment_type
        if assessment_type in ("CONFIRMED_OBSERVATION", "SELF_REPORTED")
        else "SELF_REPORTED"
    )
    metadata_str = json.dumps(metadata or {}, ensure_ascii=False)

    connection = get_connection()
    try:
        with connection:
            cursor = connection.cursor()
            cursor.execute("""
                INSERT INTO assessments
                (category, score, risk_level, findings, recommendations, assessment_type, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                str(category),
                bounded_score,
                str(risk_level),
                findings,
                recommendations,
                clean_type,
                metadata_str
            ))
            assessment_id = cursor.lastrowid

            if structured_findings:
                for item in structured_findings:
                    severity = str(item.get("severity", "MEDIUM")).upper()
                    title = str(item.get("title", "")).strip()
                    rec = str(item.get("recommendation", "")).strip()
                    is_issue = bool(item.get("is_issue", severity in ("CRITICAL", "HIGH", "MEDIUM", "WARNING")))
                    if not title or not is_issue:
                        continue

                    existing_open = cursor.execute("""
                        SELECT id FROM findings_tracker
                        WHERE category = ? AND title = ? AND status = 'UNRESOLVED'
                        LIMIT 1
                    """, (str(category), title)).fetchone()

                    if existing_open is None:
                        cursor.execute("""
                            INSERT INTO findings_tracker
                            (assessment_id, category, severity, title, recommendation, status)
                            VALUES (?, ?, ?, ?, ?, 'UNRESOLVED')
                        """, (assessment_id, str(category), severity, title, rec))

            return assessment_id
    finally:
        connection.close()


def get_assessment_history(
    limit: Optional[int] = None,
    category: Optional[str] = None
) -> List[tuple]:
    """Retrieve assessment history ordered by newest first using parameterized SQL."""
    initialize_database()
    connection = get_connection()
    try:
        cursor = connection.cursor()
        base_sql = (
            "SELECT id, category, score, risk_level, findings, recommendations, created_at "
            "FROM assessments"
        )
        params: List[Any] = []
        if category:
            base_sql += " WHERE category = ?"
            params.append(category)

        base_sql += " ORDER BY created_at DESC, id DESC"

        if limit is not None and int(limit) > 0:
            base_sql += " LIMIT ?"
            params.append(int(limit))

        rows = cursor.execute(base_sql, tuple(params)).fetchall()
        return [tuple(row) for row in rows]
    finally:
        connection.close()


def get_assessment_records(
    limit: Optional[int] = None,
    category: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieve rich assessment records as dictionaries including assessment_type."""
    initialize_database()
    connection = get_connection()
    try:
        cursor = connection.cursor()
        base_sql = (
            "SELECT id, category, score, risk_level, findings, recommendations, "
            "assessment_type, metadata_json, created_at FROM assessments"
        )
        params: List[Any] = []
        if category:
            base_sql += " WHERE category = ?"
            params.append(category)

        base_sql += " ORDER BY created_at DESC, id DESC"

        if limit is not None and int(limit) > 0:
            base_sql += " LIMIT ?"
            params.append(int(limit))

        rows = cursor.execute(base_sql, tuple(params)).fetchall()
        records = []
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
            except (json.JSONDecodeError, TypeError):
                meta = {}
            records.append({
                "id": r["id"],
                "category": r["category"],
                "score": r["score"],
                "risk_level": r["risk_level"],
                "findings": r["findings"],
                "recommendations": r["recommendations"],
                "assessment_type": r["assessment_type"] or "SELF_REPORTED",
                "metadata": meta,
                "created_at": r["created_at"]
            })
        return records
    finally:
        connection.close()


def get_last_assessment_timestamp() -> Optional[str]:
    """Return the most recent assessment timestamp stored in SQLite, or None."""
    initialize_database()
    connection = get_connection()
    try:
        row = connection.execute(
            "SELECT created_at FROM assessments ORDER BY created_at DESC, id DESC LIMIT 1"
        ).fetchone()
        return str(row["created_at"]) if row else None
    finally:
        connection.close()


def get_latest_assessments_by_category() -> Dict[str, Dict[str, Any]]:
    """Retrieve the most recent assessment for each category."""
    initialize_database()
    connection = get_connection()
    try:
        cursor = connection.cursor()
        query = """
            SELECT a.id, a.category, a.score, a.risk_level, a.findings,
                   a.recommendations, a.assessment_type, a.metadata_json, a.created_at
            FROM assessments a
            INNER JOIN (
                SELECT category, MAX(id) as max_id
                FROM assessments
                GROUP BY category
            ) latest ON a.id = latest.max_id
            ORDER BY a.created_at DESC, a.id DESC
        """
        rows = cursor.execute(query).fetchall()
        result: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"]) if r["metadata_json"] else {}
            except (json.JSONDecodeError, TypeError):
                meta = {}
            result[r["category"]] = {
                "id": r["id"],
                "category": r["category"],
                "score": r["score"],
                "risk_level": r["risk_level"],
                "findings": r["findings"],
                "recommendations": r["recommendations"],
                "assessment_type": r["assessment_type"] or "SELF_REPORTED",
                "metadata": meta,
                "created_at": r["created_at"]
            }
        return result
    finally:
        connection.close()


def get_score_trends(category: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return chronological assessment score records for trend visualization."""
    initialize_database()
    connection = get_connection()
    try:
        sql = (
            "SELECT id, category, score, risk_level, assessment_type, created_at "
            "FROM assessments"
        )
        params: List[Any] = []
        if category:
            sql += " WHERE category = ?"
            params.append(category)
        sql += " ORDER BY created_at ASC, id ASC"
        rows = connection.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]
    finally:
        connection.close()


def compare_latest_with_previous(category: str) -> Optional[Dict[str, Any]]:
    """Compare the two most recent assessments for a given category."""
    records = get_assessment_records(limit=2, category=category)
    if not records:
        return None
    latest = records[0]
    previous = records[1] if len(records) > 1 else None
    delta = (latest["score"] - previous["score"]) if previous else None
    return {
        "category": category,
        "latest": latest,
        "previous": previous,
        "delta": delta
    }


def compare_two_assessments(baseline_id: int, target_id: int) -> Optional[Dict[str, Any]]:
    """Compare any two saved assessments by ID and determine posture direction."""
    initialize_database()
    connection = get_connection()
    try:
        rows = connection.execute("""
            SELECT id, category, score, risk_level, findings, recommendations,
                   assessment_type, created_at
            FROM assessments
            WHERE id IN (?, ?)
        """, (int(baseline_id), int(target_id))).fetchall()
        by_id = {r["id"]: dict(r) for r in rows}
    finally:
        connection.close()

    base = by_id.get(int(baseline_id))
    target = by_id.get(int(target_id))
    if not base or not target:
        return None

    delta = int(target["score"]) - int(base["score"])
    if delta > 0:
        verdict = "IMPROVED"
    elif delta < 0:
        verdict = "DETERIORATED"
    else:
        verdict = "UNCHANGED"

    return {
        "baseline": base,
        "target": target,
        "score_delta": delta,
        "verdict": verdict,
        "risk_tier_changed": base["risk_level"] != target["risk_level"]
    }


def get_findings(
    status: Optional[str] = None,
    category: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Retrieve tracked security findings filtered by status and/or category."""
    initialize_database()
    connection = get_connection()
    try:
        sql = (
            "SELECT id, assessment_id, category, severity, title, recommendation, "
            "status, created_at, resolved_at FROM findings_tracker"
        )
        clauses = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if category:
            clauses.append("category = ?")
            params.append(category)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, id DESC"
        rows = connection.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]
    finally:
        connection.close()


def update_finding_status(finding_id: int, status: str) -> bool:
    """Mark a tracked finding as RESOLVED or UNRESOLVED."""
    clean_status = status.upper()
    if clean_status not in ("RESOLVED", "UNRESOLVED"):
        raise ValueError("Status must be 'RESOLVED' or 'UNRESOLVED'.")

    initialize_database()
    connection = get_connection()
    try:
        with connection:
            if clean_status == "RESOLVED":
                cur = connection.execute("""
                    UPDATE findings_tracker
                    SET status = 'RESOLVED', resolved_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                """, (int(finding_id),))
            else:
                cur = connection.execute("""
                    UPDATE findings_tracker
                    SET status = 'UNRESOLVED', resolved_at = NULL
                    WHERE id = ?
                """, (int(finding_id),))
            return cur.rowcount > 0
    finally:
        connection.close()


def get_database_stats() -> Dict[str, Any]:
    """Return summary counts and local database size."""
    initialize_database()
    connection = get_connection()
    try:
        total_assessments = connection.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
        unresolved = connection.execute(
            "SELECT COUNT(*) FROM findings_tracker WHERE status = 'UNRESOLVED'"
        ).fetchone()[0]
        resolved = connection.execute(
            "SELECT COUNT(*) FROM findings_tracker WHERE status = 'RESOLVED'"
        ).fetchone()[0]
    finally:
        connection.close()

    size_kb = round(DB_PATH.stat().st_size / 1024.0, 2) if DB_PATH.exists() else 0.0
    return {
        "total_assessments": total_assessments,
        "unresolved_findings": unresolved,
        "resolved_findings": resolved,
        "db_path": str(DB_PATH),
        "db_size_kb": size_kb
    }


def clear_assessment_history() -> None:
    """Clear all records from assessments and findings_tracker tables."""
    initialize_database()
    connection = get_connection()
    try:
        with connection:
            connection.execute("DELETE FROM findings_tracker")
            connection.execute("DELETE FROM assessments")
    finally:
        connection.close()
