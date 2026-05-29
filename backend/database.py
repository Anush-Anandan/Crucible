# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: database.py
#  Purpose: SQLite database — store and retrieve all
#           findings, SIGMA rules, and scan sessions
# ─────────────────────────────────────────────────────────

import sqlite3
import json
import uuid
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(__file__))
from config import DB_PATH


def get_connection():
    """
    Creates and returns a SQLite database connection.
    Called every time we need to read or write.
    """
    conn = sqlite3.connect(DB_PATH)

    # Return rows as dictionaries instead of tuples
    # This means we get row['name'] instead of row[0]
    conn.row_factory = sqlite3.Row

    # Enable foreign key support
    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def init_database():
    """
    Creates all database tables if they don't exist yet.
    Safe to call multiple times — won't overwrite existing data.
    Called once when Crucible starts.
    """
    conn = get_connection()

    try:
        cursor = conn.cursor()

        # ── Table 1: scan_sessions ────────────────────────
        # Each time you upload a scan file = one session
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_sessions (
                id          TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                source      TEXT NOT NULL,
                file_path   TEXT,
                scan_date   TEXT NOT NULL,
                created_at  TEXT NOT NULL,
                total_findings  INTEGER DEFAULT 0,
                status      TEXT DEFAULT 'pending'
            )
        """)

        # ── Table 2: findings ─────────────────────────────
        # Every vulnerability found — one row per finding
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id                      TEXT PRIMARY KEY,
                session_id              TEXT,
                source                  TEXT NOT NULL,
                host_ip                 TEXT,
                hostname                TEXT,
                port                    TEXT,
                protocol                TEXT,
                service_name            TEXT,
                service_product         TEXT,
                service_version         TEXT,
                vulnerability_name      TEXT,
                vulnerability_type      TEXT,
                affected_service        TEXT,
                attack_vector           TEXT,
                severity                TEXT,
                cvss_score              REAL DEFAULT 0.0,
                description             TEXT,
                endpoint                TEXT,
                confidence              TEXT,
                remediation             TEXT,
                exploit_steps           TEXT,
                indicators_of_compromise TEXT,
                mitre_technique_id      TEXT,
                mitre_technique_name    TEXT,
                mitre_tactic            TEXT,
                mitre_valid             INTEGER DEFAULT 0,
                mitre_url               TEXT,
                ai_confidence           TEXT,
                ai_error                TEXT,
                sigma_rule              TEXT,
                sigma_valid             INTEGER DEFAULT 0,
                sigma_error             TEXT,
                needs_review            INTEGER DEFAULT 0,
                created_at              TEXT NOT NULL,
                FOREIGN KEY (session_id)
                    REFERENCES scan_sessions(id)
            )
        """)

        # ── Table 3: reports ──────────────────────────────
        # Generated PDF reports
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id          TEXT PRIMARY KEY,
                session_id  TEXT,
                report_type TEXT NOT NULL,
                file_path   TEXT NOT NULL,
                created_at  TEXT NOT NULL,
                FOREIGN KEY (session_id)
                    REFERENCES scan_sessions(id)
            )
        """)

        conn.commit()
        print("[Crucible][DB] ✔ Database initialised successfully")
        print(f"[Crucible][DB] ✔ Location: {DB_PATH}")

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR initialising database: {e}")
        raise

    finally:
        conn.close()


# ── Session Operations ────────────────────────────────────

def create_session(name, source, file_path=None):
    """
    Creates a new scan session.
    A session groups all findings from one scan file.

    Args:
        name      (str): Human readable name e.g. 'Nmap scan 24 May'
        source    (str): 'nmap' | 'burp' | 'manual'
        file_path (str): Path to the uploaded scan file

    Returns:
        str: The new session ID
    """
    session_id = str(uuid.uuid4())
    now        = datetime.now().isoformat()

    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO scan_sessions
                (id, name, source, file_path, scan_date, created_at, status)
            VALUES
                (?, ?, ?, ?, ?, ?, 'processing')
        """, (session_id, name, source, file_path, now, now))

        conn.commit()
        print(f"[Crucible][DB] ✔ Session created: {session_id[:8]}...")
        return session_id

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR creating session: {e}")
        raise
    finally:
        conn.close()


def update_session_status(session_id, status, total_findings=None):
    """
    Updates a session's status.

    Args:
        session_id     (str): Session ID to update
        status         (str): 'processing' | 'complete' | 'error'
        total_findings (int): Number of findings in this session
    """
    conn = get_connection()
    try:
        if total_findings is not None:
            conn.execute("""
                UPDATE scan_sessions
                SET status = ?, total_findings = ?
                WHERE id = ?
            """, (status, total_findings, session_id))
        else:
            conn.execute("""
                UPDATE scan_sessions
                SET status = ?
                WHERE id = ?
            """, (status, session_id))

        conn.commit()

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR updating session: {e}")
    finally:
        conn.close()


def get_all_sessions():
    """
    Returns all scan sessions, newest first.

    Returns:
        list: List of session dicts
    """
    conn = get_connection()
    try:
        cursor = conn.execute("""
            SELECT * FROM scan_sessions
            ORDER BY created_at DESC
        """)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR fetching sessions: {e}")
        return []
    finally:
        conn.close()


def get_session(session_id):
    """
    Returns a single session by ID.

    Args:
        session_id (str): Session ID

    Returns:
        dict or None
    """
    conn = get_connection()
    try:
        cursor = conn.execute(
            "SELECT * FROM scan_sessions WHERE id = ?",
            (session_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR fetching session: {e}")
        return None
    finally:
        conn.close()


# ── Finding Operations ────────────────────────────────────

def save_finding(finding, session_id=None):
    """
    Saves a single enriched finding to the database.
    Handles JSON serialisation of list fields automatically.

    Args:
        finding    (dict): Enriched finding dict from AI engine
        session_id (str):  Optional session ID to link to

    Returns:
        str: The finding ID
    """
    finding_id = str(uuid.uuid4())
    now        = datetime.now().isoformat()

    # Convert list fields to JSON strings for storage
    exploit_steps = json.dumps(
        finding.get("exploit_steps", [])
    )
    iocs = json.dumps(
        finding.get("indicators_of_compromise", [])
    )

    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO findings (
                id, session_id, source, host_ip, hostname,
                port, protocol, service_name, service_product,
                service_version, vulnerability_name,
                vulnerability_type, affected_service,
                attack_vector, severity, cvss_score,
                description, endpoint, confidence,
                remediation, exploit_steps,
                indicators_of_compromise,
                mitre_technique_id, mitre_technique_name,
                mitre_tactic, mitre_valid, mitre_url,
                ai_confidence, ai_error,
                sigma_rule, sigma_valid, sigma_error,
                needs_review, created_at
            ) VALUES (
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )
        """, (
            finding_id,
            session_id,
            finding.get("source",              "unknown"),
            finding.get("host_ip",             "unknown"),
            finding.get("hostname",            "unknown"),
            finding.get("port",                "unknown"),
            finding.get("protocol",            "unknown"),
            finding.get("service_name",        "unknown"),
            finding.get("service_product",     "unknown"),
            finding.get("service_version",     "unknown"),
            finding.get("vulnerability_name",  ""),
            finding.get("vulnerability_type",  "Unknown"),
            finding.get("affected_service",    "Unknown"),
            finding.get("attack_vector",       "Unknown"),
            finding.get("severity",            "Unknown"),
            finding.get("cvss_score",          0.0),
            finding.get("description",         ""),
            finding.get("endpoint",            ""),
            finding.get("confidence",          ""),
            finding.get("remediation",         ""),
            exploit_steps,
            iocs,
            finding.get("mitre_technique_id",   ""),
            finding.get("mitre_technique_name",  ""),
            finding.get("mitre_tactic",         ""),
            1 if finding.get("mitre_valid") else 0,
            finding.get("mitre_url",            ""),
            finding.get("ai_confidence",        ""),
            finding.get("ai_error",             ""),
            finding.get("sigma_rule",           ""),
            1 if finding.get("sigma_valid") else 0,
            finding.get("sigma_error",          ""),
            1 if finding.get("needs_review") else 0,
            now
        ))

        conn.commit()
        return finding_id

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR saving finding: {e}")
        raise
    finally:
        conn.close()


def save_findings(findings, session_id=None):
    """
    Saves a list of findings to the database.

    Args:
        findings   (list): List of enriched finding dicts
        session_id (str):  Optional session ID

    Returns:
        list: List of saved finding IDs
    """
    if not findings:
        return []

    saved_ids = []
    for finding in findings:
        try:
            fid = save_finding(finding, session_id)
            saved_ids.append(fid)
        except Exception as e:
            print(f"[Crucible][DB] ERROR saving finding: {e}")
            continue

    print(f"[Crucible][DB] ✔ Saved {len(saved_ids)}/{len(findings)} finding(s)")
    return saved_ids


def get_all_findings(session_id=None):
    """
    Returns all findings, optionally filtered by session.

    Args:
        session_id (str): Optional — filter by session

    Returns:
        list: List of finding dicts
    """
    conn = get_connection()
    try:
        if session_id:
            cursor = conn.execute("""
                SELECT * FROM findings
                WHERE session_id = ?
                ORDER BY severity DESC, cvss_score DESC
            """, (session_id,))
        else:
            cursor = conn.execute("""
                SELECT * FROM findings
                ORDER BY created_at DESC
            """)

        rows = cursor.fetchall()

        # Convert back to proper Python types
        findings = []
        for row in rows:
            f = dict(row)
            f["exploit_steps"] = json.loads(
                f.get("exploit_steps") or "[]"
            )
            f["indicators_of_compromise"] = json.loads(
                f.get("indicators_of_compromise") or "[]"
            )
            f["mitre_valid"] = bool(f.get("mitre_valid"))
            f["sigma_valid"] = bool(f.get("sigma_valid"))
            f["needs_review"] = bool(f.get("needs_review"))
            findings.append(f)

        return findings

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR fetching findings: {e}")
        return []
    finally:
        conn.close()


def get_finding(finding_id):
    """
    Returns a single finding by ID.

    Args:
        finding_id (str): Finding ID

    Returns:
        dict or None
    """
    conn = get_connection()
    try:
        cursor = conn.execute(
            "SELECT * FROM findings WHERE id = ?",
            (finding_id,)
        )
        row = cursor.fetchone()
        if not row:
            return None

        f = dict(row)
        f["exploit_steps"] = json.loads(
            f.get("exploit_steps") or "[]"
        )
        f["indicators_of_compromise"] = json.loads(
            f.get("indicators_of_compromise") or "[]"
        )
        f["mitre_valid"]   = bool(f.get("mitre_valid"))
        f["sigma_valid"]   = bool(f.get("sigma_valid"))
        f["needs_review"]  = bool(f.get("needs_review"))
        return f

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR fetching finding: {e}")
        return None
    finally:
        conn.close()


def get_findings_by_severity(severity):
    """
    Returns all findings filtered by severity level.

    Args:
        severity (str): 'Critical' | 'High' | 'Medium' | 'Low'

    Returns:
        list: List of finding dicts
    """
    conn = get_connection()
    try:
        cursor = conn.execute("""
            SELECT * FROM findings
            WHERE severity = ?
            ORDER BY cvss_score DESC
        """, (severity,))

        rows = cursor.fetchall()
        findings = []
        for row in rows:
            f = dict(row)
            f["exploit_steps"] = json.loads(
                f.get("exploit_steps") or "[]"
            )
            f["indicators_of_compromise"] = json.loads(
                f.get("indicators_of_compromise") or "[]"
            )
            findings.append(f)
        return findings

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR: {e}")
        return []
    finally:
        conn.close()


def delete_finding(finding_id):
    """
    Deletes a finding by ID.

    Args:
        finding_id (str): Finding ID to delete

    Returns:
        bool: True if deleted, False if not found
    """
    conn = get_connection()
    try:
        cursor = conn.execute(
            "DELETE FROM findings WHERE id = ?",
            (finding_id,)
        )
        conn.commit()
        return cursor.rowcount > 0

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR deleting finding: {e}")
        return False
    finally:
        conn.close()


# ── Statistics ────────────────────────────────────────────

def get_statistics():
    """
    Returns summary statistics for the dashboard.

    Returns:
        dict: Stats including counts by severity, MITRE coverage etc.
    """
    conn = get_connection()
    try:
        stats = {}

        # Total findings
        cursor = conn.execute("SELECT COUNT(*) FROM findings")
        stats["total_findings"] = cursor.fetchone()[0]

        # Total sessions
        cursor = conn.execute("SELECT COUNT(*) FROM scan_sessions")
        stats["total_sessions"] = cursor.fetchone()[0]

        # Findings by severity
        cursor = conn.execute("""
            SELECT severity, COUNT(*) as count
            FROM findings
            GROUP BY severity
        """)
        severity_counts = {}
        for row in cursor.fetchall():
            severity_counts[row[0]] = row[1]
        stats["by_severity"] = severity_counts

        # SIGMA coverage
        cursor = conn.execute("""
            SELECT COUNT(*) FROM findings
            WHERE sigma_valid = 1
        """)
        stats["sigma_rules_generated"] = cursor.fetchone()[0]

        # MITRE coverage
        cursor = conn.execute("""
            SELECT COUNT(*) FROM findings
            WHERE mitre_valid = 1
        """)
        stats["mitre_mapped"] = cursor.fetchone()[0]

        # Findings needing review
        cursor = conn.execute("""
            SELECT COUNT(*) FROM findings
            WHERE needs_review = 1
        """)
        stats["needs_review"] = cursor.fetchone()[0]

        # Top MITRE techniques
        cursor = conn.execute("""
            SELECT mitre_technique_id,
                   mitre_technique_name,
                   COUNT(*) as count
            FROM findings
            WHERE mitre_technique_id != ''
            GROUP BY mitre_technique_id
            ORDER BY count DESC
            LIMIT 5
        """)
        stats["top_techniques"] = [
            dict(zip(
                ["technique_id", "technique_name", "count"],
                row
            ))
            for row in cursor.fetchall()
        ]

        return stats

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR getting stats: {e}")
        return {}
    finally:
        conn.close()


# ── Report Operations ─────────────────────────────────────

def save_report(session_id, report_type, file_path):
    """
    Saves a generated report record.

    Args:
        session_id  (str): Session the report belongs to
        report_type (str): 'redteam' | 'soc_playbook'
        file_path   (str): Path to the generated PDF

    Returns:
        str: Report ID
    """
    report_id = str(uuid.uuid4())
    now       = datetime.now().isoformat()

    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO reports
                (id, session_id, report_type, file_path, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (report_id, session_id, report_type, file_path, now))

        conn.commit()
        return report_id

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR saving report: {e}")
        raise
    finally:
        conn.close()


def get_reports(session_id=None):
    """
    Returns all reports, optionally filtered by session.

    Returns:
        list: List of report dicts
    """
    conn = get_connection()
    try:
        if session_id:
            cursor = conn.execute("""
                SELECT * FROM reports
                WHERE session_id = ?
                ORDER BY created_at DESC
            """, (session_id,))
        else:
            cursor = conn.execute("""
                SELECT * FROM reports
                ORDER BY created_at DESC
            """)

        rows = cursor.fetchall()
        return [dict(row) for row in rows]

    except sqlite3.Error as e:
        print(f"[Crucible][DB] ERROR fetching reports: {e}")
        return []
    finally:
        conn.close()
