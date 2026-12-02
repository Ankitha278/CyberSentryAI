from contextlib import contextmanager
import csv
from datetime import date, datetime, timedelta, timezone
import hmac
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
DATABASE = BASE_DIR / "database.db"
EVENT_TYPES = (
    "Failed login",
    "Successful login",
    "Access denied",
    "Network connection",
    "File change",
    "Other",
)
SEVERITIES = ("Low", "Moderate", "High", "Critical")
EVENT_STATUSES = ("Open", "Under review", "Resolved")
ALERT_STATUSES = ("Active", "Acknowledged", "Resolved")
INCIDENT_SEVERITIES = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Investigating", "Resolved", "Closed")
DETECTION_WINDOW = timedelta(minutes=15)
RISK_SCORING_CONFIG = {
    "maximum_score": 100,
    "event_severity_weights": {
        "Low": 1,
        "Moderate": 2,
        "High": 4,
        "Critical": 7,
    },
    "component_caps": {
        "event_severity": 30,
        "repeated_failed_logins": 25,
        "suspicious_events": 20,
        "open_incidents": 15,
        "critical_alerts": 10,
    },
    "failed_login_threshold": 5,
    "failed_login_source_points": 10,
    "failed_login_extra_event_points": 3,
    "suspicious_event_points": 2,
    "open_incident_points": 5,
    "critical_alert_points": 5,
}
MOBILE_RISK_CONFIG = {
    "maximum_score": 100,
    "severity_points": {
        "Low": 10,
        "Medium": 30,
        "High": 55,
        "Critical": 75,
    },
    "additional_finding_points": 10,
}
MOBILE_DEMO_SCENARIOS = {"baseline", "suspicious", "high_risk"}

app = Flask(__name__, instance_path=str(INSTANCE_DIR))


def load_secret_key():
    configured_key = os.environ.get("FLASK_SECRET_KEY")
    if configured_key:
        return configured_key

    if os.environ.get("FLASK_ENV", "").lower() == "production":
        raise RuntimeError("Set FLASK_SECRET_KEY before running in production.")

    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    key_path = INSTANCE_DIR / ".secret_key"
    if not key_path.exists():
        key_path.write_text(secrets.token_hex(32), encoding="utf-8")
    return key_path.read_text(encoding="utf-8").strip()


app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("FLASK_ENV", "").lower() == "production"
        or os.environ.get("COOKIE_SECURE") == "1"
    ),
)


@contextmanager
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def initialize_database():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                is_active INTEGER NOT NULL DEFAULT 1
                    CHECK (is_active IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        user_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)")
        }
        if "role" not in user_columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'analyst'"
            )
        if "created_at" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN created_at TEXT")
            conn.execute(
                "UPDATE users SET created_at = CURRENT_TIMESTAMP "
                "WHERE created_at IS NULL"
            )
        if "is_active" not in user_columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL "
                "DEFAULT 1 CHECK (is_active IN (0, 1))"
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Moderate', 'High', 'Critical')),
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open'
                    CHECK (status IN ('Open', 'Under review', 'Resolved')),
                is_suspicious INTEGER NOT NULL DEFAULT 0
                    CHECK (is_suspicious IN (0, 1)),
                detection_reason TEXT,
                created_by INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (created_by) REFERENCES users(id)
            )
            """
        )
        event_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(security_events)")
        }
        if "status" not in event_columns:
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'"
            )
        if "is_suspicious" not in event_columns:
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN is_suspicious "
                "INTEGER NOT NULL DEFAULT 0"
            )
        if "detection_reason" not in event_columns:
            conn.execute(
                "ALTER TABLE security_events ADD COLUMN detection_reason TEXT"
            )
        if "created_by" not in event_columns:
            conn.execute("ALTER TABLE security_events ADD COLUMN created_by INTEGER")
        if "created_at" not in event_columns:
            conn.execute("ALTER TABLE security_events ADD COLUMN created_at TEXT")
            conn.execute(
                "UPDATE security_events SET created_at = CURRENT_TIMESTAMP "
                "WHERE created_at IS NULL"
            )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_created_at
            ON security_events(created_at)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_security_events_source_type_created
            ON security_events(source_ip, event_type, created_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                security_event_id INTEGER,
                alert_type TEXT NOT NULL DEFAULT 'Legacy alert',
                source_ip TEXT,
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Medium', 'Moderate', 'High', 'Critical')),
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Active'
                    CHECK (status IN ('Active', 'Acknowledged', 'Resolved')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                detection_key TEXT,
                FOREIGN KEY (security_event_id) REFERENCES security_events(id)
            )
            """
        )
        alert_schema = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'alerts'"
        ).fetchone()["sql"]
        if "'Medium'" not in alert_schema and "'medium'" not in alert_schema.lower():
            conn.execute(
                """
                CREATE TABLE alerts_migrated (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    security_event_id INTEGER,
                    alert_type TEXT NOT NULL DEFAULT 'Legacy alert',
                    source_ip TEXT,
                    severity TEXT NOT NULL
                        CHECK (severity IN ('Low', 'Medium', 'Moderate', 'High', 'Critical')),
                    description TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Active'
                        CHECK (status IN ('Active', 'Acknowledged', 'Resolved')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    detection_key TEXT,
                    FOREIGN KEY (security_event_id) REFERENCES security_events(id)
                )
                """
            )
            conn.execute(
                """
                INSERT INTO alerts_migrated
                    (id, security_event_id, severity, description, status, created_at)
                SELECT id, security_event_id, severity, description, status, created_at
                FROM alerts
                """
            )
            conn.execute("DROP TABLE alerts")
            conn.execute("ALTER TABLE alerts_migrated RENAME TO alerts")
        else:
            alert_columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(alerts)")
            }
            if "alert_type" not in alert_columns:
                conn.execute(
                    "ALTER TABLE alerts ADD COLUMN alert_type TEXT NOT NULL "
                    "DEFAULT 'Legacy alert'"
                )
            if "source_ip" not in alert_columns:
                conn.execute("ALTER TABLE alerts ADD COLUMN source_ip TEXT")
            if "detection_key" not in alert_columns:
                conn.execute("ALTER TABLE alerts ADD COLUMN detection_key TEXT")

        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_detection_key
            ON alerts(detection_key)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_created_at
            ON alerts(created_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Medium', 'Moderate', 'High', 'Critical')),
                status TEXT NOT NULL DEFAULT 'Open'
                    CHECK (status IN (
                        'Open', 'Investigating', 'Under investigation',
                        'Resolved', 'Closed'
                    )),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                created_by INTEGER,
                alert_id INTEGER
            )
            """
        )
        incident_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(incidents)")
        }
        incident_schema = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'incidents'"
        ).fetchone()["sql"]
        required_incident_columns = {
            "id", "title", "description", "severity", "status",
            "created_at", "updated_at", "created_by", "alert_id",
        }
        if (
            not required_incident_columns.issubset(incident_columns)
            or "'Investigating'" not in incident_schema
            or "'Closed'" not in incident_schema
            or "'Medium'" not in incident_schema
        ):
            if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'incidents_migrated'"
            ).fetchone():
                raise RuntimeError(
                    "An incomplete incident migration table already exists."
                )

            title_expression = "title" if "title" in incident_columns else "'Legacy incident'"
            description_expression = (
                "COALESCE(description, '')"
                if "description" in incident_columns else "''"
            )
            severity_expression = (
                "CASE severity WHEN 'Moderate' THEN 'Medium' ELSE severity END"
                if "severity" in incident_columns else "'Medium'"
            )
            status_expression = (
                """
                CASE status
                    WHEN 'Under investigation' THEN 'Investigating'
                    WHEN 'Open' THEN 'Open'
                    WHEN 'Investigating' THEN 'Investigating'
                    WHEN 'Resolved' THEN 'Resolved'
                    WHEN 'Closed' THEN 'Closed'
                    ELSE 'Open'
                END
                """
                if "status" in incident_columns else "'Open'"
            )
            created_expression = (
                "COALESCE(created_at, CURRENT_TIMESTAMP)"
                if "created_at" in incident_columns else "CURRENT_TIMESTAMP"
            )
            updated_expression = (
                "COALESCE(updated_at, created_at, CURRENT_TIMESTAMP)"
                if {"updated_at", "created_at"}.issubset(incident_columns)
                else created_expression
            )
            creator_expression = "created_by" if "created_by" in incident_columns else "NULL"
            alert_expression = "alert_id" if "alert_id" in incident_columns else "NULL"

            conn.execute("ALTER TABLE incidents RENAME TO incidents_legacy_migration")
            conn.execute(
                """
                CREATE TABLE incidents_migrated (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL
                        CHECK (severity IN ('Low', 'Medium', 'Moderate', 'High', 'Critical')),
                    status TEXT NOT NULL DEFAULT 'Open'
                        CHECK (status IN (
                            'Open', 'Investigating', 'Under investigation',
                            'Resolved', 'Closed'
                        )),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    created_by INTEGER,
                    alert_id INTEGER
                )
                """
            )
            conn.execute(
                f"""
                INSERT INTO incidents_migrated
                    (id, title, description, severity, status, created_at,
                     updated_at, created_by, alert_id)
                SELECT id, {title_expression}, {description_expression},
                       {severity_expression}, {status_expression},
                       {created_expression}, {updated_expression},
                       {creator_expression}, {alert_expression}
                FROM incidents_legacy_migration
                """
            )
            conn.execute("DROP TABLE incidents_legacy_migration")
            conn.execute("ALTER TABLE incidents_migrated RENAME TO incidents")

        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_alert_id
            ON incidents(alert_id)
            WHERE alert_id IS NOT NULL
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_incidents_status_severity_created
            ON incidents(status, severity, created_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                note TEXT NOT NULL,
                author_id INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
                FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE SET NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_incident_notes_incident_created
            ON incident_notes(incident_id, created_at, id)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                risk_level TEXT NOT NULL
                    CHECK (risk_level IN ('Low', 'Moderate', 'High', 'Critical')),
                contributing_factors TEXT NOT NULL,
                recommendations TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_risk_assessments_created_at
            ON risk_assessments(created_at, id)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mobile_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                nickname TEXT NOT NULL,
                platform TEXT NOT NULL CHECK (platform IN ('Android', 'iOS')),
                model TEXT,
                consent INTEGER NOT NULL CHECK (consent = 1),
                registration_status TEXT NOT NULL DEFAULT 'Registered'
                    CHECK (registration_status = 'Registered'),
                connection_status TEXT NOT NULL DEFAULT 'Not connected'
                    CHECK (connection_status IN ('Not connected', 'Connected')),
                registered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (user_id, nickname),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_mobile_devices_owner
            ON mobile_devices(user_id, registered_at, id)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mobile_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                mode TEXT NOT NULL CHECK (mode IN ('DEMO', 'ANDROID')),
                demo_scenario TEXT,
                risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
                risk_level TEXT NOT NULL
                    CHECK (risk_level IN ('Low', 'Moderate', 'High', 'Critical')),
                security_status TEXT NOT NULL
                    CHECK (security_status IN ('SAFE', 'SUSPICIOUS', 'HIGH_RISK')),
                checks_completed TEXT NOT NULL,
                unavailable_checks TEXT NOT NULL,
                recommendations TEXT NOT NULL,
                summary TEXT NOT NULL,
                scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (device_id) REFERENCES mobile_devices(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_mobile_scans_owner_time
            ON mobile_scans(user_id, scanned_at, id)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mobile_scan_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                device_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                finding_key TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
                title TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (scan_id, finding_key),
                FOREIGN KEY (scan_id) REFERENCES mobile_scans(id) ON DELETE CASCADE,
                FOREIGN KEY (device_id) REFERENCES mobile_devices(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_mobile_findings_scan
            ON mobile_scan_findings(scan_id, severity, id)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mobile_device_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL
                    CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
                description TEXT NOT NULL,
                source_mode TEXT NOT NULL CHECK (source_mode IN ('DEMO', 'ANDROID')),
                occurred_at TEXT NOT NULL,
                FOREIGN KEY (device_id) REFERENCES mobile_devices(id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id) REFERENCES mobile_scans(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_mobile_device_events_owner_time
            ON mobile_device_events(user_id, occurred_at, id)
            """
        )


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def add_csrf_token():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_state_changes():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("_csrf_token", "")
        if not expected_token or not hmac.compare_digest(
            submitted_token, expected_token
        ):
            abort(400, description="The form expired or its security token was invalid. Refresh and try again.")


def authenticated_user():
    user_id = session.get("user_id")
    if not user_id:
        flash("Please log in to continue.", "error")
        return None

    with get_db() as conn:
        user = conn.execute(
            """
            SELECT id, full_name, username, email, role, is_active
            FROM users WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

    if user is None or not user["is_active"]:
        session.clear()
        flash("Your account is unavailable. Please log in again.", "error")
        return None
    return user


def classify_risk_score(score):
    if score < 25:
        return "Low"
    if score < 50:
        return "Moderate"
    if score < 75:
        return "High"
    return "Critical"


def analyze_mobile_demo(scenario):
    unavailable_checks = [
        "Application inventory: no authorized app-scanner data is connected.",
        "Live authentication history: no phone telemetry is connected.",
        "Network traffic and DNS: not available in this web prototype.",
        "Operating-system integrity and security settings: not available.",
    ]
    checks_completed = ["Rule-based analysis of a labeled demonstration profile."]
    recommendations = [
        "Connect an authorized mobile security agent before drawing conclusions about the actual device.",
    ]
    findings = []

    if scenario == "suspicious":
        findings.append(
            {
                "finding_key": "demo_repeated_auth_failures",
                "category": "Unauthorized Access",
                "severity": "Medium",
                "title": "Repeated failed sign-in attempts (DEMO)",
                "explanation": (
                    "This selected demonstration profile represents repeated failed "
                    "sign-in events. No events were collected from the phone."
                ),
                "recommendation": (
                    "Review account sign-in history and use unique passwords and "
                    "multi-factor authentication where available."
                ),
            }
        )
    elif scenario == "high_risk":
        findings.extend(
            [
                {
                    "finding_key": "demo_repeated_auth_failures",
                    "category": "Unauthorized Access",
                    "severity": "High",
                    "title": "Repeated authentication failures (DEMO)",
                    "explanation": (
                        "This demonstration profile represents repeated failed "
                        "authentication events requiring account review. This is "
                        "not phone-collected telemetry."
                    ),
                    "recommendation": (
                        "Review account access history, change exposed credentials, "
                        "and enable multi-factor authentication."
                    ),
                },
                {
                    "finding_key": "demo_suspicious_network_indicator",
                    "category": "Network Security",
                    "severity": "High",
                    "title": "Untrusted network indicator (DEMO)",
                    "explanation": (
                        "A synthetic test indicator represents an untrusted network "
                        "signal. No live network connections were inspected."
                    ),
                    "recommendation": (
                        "Avoid sensitive activity on untrusted networks and verify "
                        "network details using an approved device security tool."
                    ),
                },
            ]
        )

    weighted_points = sum(
        MOBILE_RISK_CONFIG["severity_points"][finding["severity"]]
        for finding in findings
    )
    repeat_points = max(0, len(findings) - 1) * MOBILE_RISK_CONFIG[
        "additional_finding_points"
    ]
    score = min(
        MOBILE_RISK_CONFIG["maximum_score"],
        weighted_points + repeat_points,
    )
    risk_level = classify_risk_score(score)
    if not findings:
        security_status = "SAFE"
        summary = (
            "DEMO SCAN found no simulated suspicious indicators in the selected "
            "profile. No phone telemetry was received; this is not a real-device "
            "safety result."
        )
        recommendations.append(
            "Keep the phone and apps updated, and run a scan using an authorized "
            "mobile security agent when available."
        )
    elif score >= 50:
        security_status = "HIGH_RISK"
        summary = (
            "DEMO SCAN identified multiple simulated indicators. This result is "
            "from a test profile and does not describe the actual phone."
        )
    else:
        security_status = "SUSPICIOUS"
        summary = (
            "DEMO SCAN identified a simulated indicator that needs review. No "
            "security data was collected from the actual phone."
        )

    recommendations.extend(
        finding["recommendation"] for finding in findings
    )
    return {
        "risk_score": score,
        "risk_level": risk_level,
        "security_status": security_status,
        "checks_completed": checks_completed,
        "unavailable_checks": unavailable_checks,
        "recommendations": list(dict.fromkeys(recommendations)),
        "findings": findings,
        "summary": summary,
    }


def calculate_risk_assessment(conn, assessed_at=None):
    config = RISK_SCORING_CONFIG
    caps = config["component_caps"]
    assessed_at = assessed_at or datetime.now(timezone.utc).replace(tzinfo=None)
    window_start = assessed_at - DETECTION_WINDOW

    severity_counts = {
        severity: 0 for severity in config["event_severity_weights"]
    }
    severity_rows = conn.execute(
        "SELECT severity, COUNT(*) AS total FROM security_events GROUP BY severity"
    ).fetchall()
    for row in severity_rows:
        if row["severity"] in severity_counts:
            severity_counts[row["severity"]] = row["total"]

    total_weighted_severity = sum(
        config["event_severity_weights"][severity] * count
        for severity, count in severity_counts.items()
    )
    event_severity_points = min(
        caps["event_severity"], total_weighted_severity
    )
    high_risk_events = severity_counts["High"] + severity_counts["Critical"]

    suspicious_events = conn.execute(
        "SELECT COUNT(*) FROM security_events WHERE is_suspicious = 1"
    ).fetchone()[0]
    suspicious_points = min(
        caps["suspicious_events"],
        suspicious_events * config["suspicious_event_points"],
    )

    failed_login_rows = conn.execute(
        """
        SELECT source_ip, created_at
        FROM security_events
        WHERE event_type = ?
        ORDER BY datetime(created_at), id
        """,
        ("Failed login",),
    ).fetchall()
    failed_logins_by_ip = {}
    for row in failed_login_rows:
        event_time = parse_event_time(row["created_at"])
        if window_start <= event_time <= assessed_at:
            failed_logins_by_ip[row["source_ip"]] = (
                failed_logins_by_ip.get(row["source_ip"], 0) + 1
            )
    threshold = config["failed_login_threshold"]
    repeated_login_sources = {
        source_ip: count
        for source_ip, count in failed_logins_by_ip.items()
        if count >= threshold
    }
    repeated_login_points = min(
        caps["repeated_failed_logins"],
        sum(
            config["failed_login_source_points"]
            + (count - threshold + 1)
            * config["failed_login_extra_event_points"]
            for count in repeated_login_sources.values()
        ),
    )

    open_incident_row = conn.execute(
        """
        SELECT COUNT(*) AS open_incidents,
               COALESCE(SUM(CASE
                   WHEN severity = 'Critical' THEN 1 ELSE 0
               END), 0) AS critical_incidents
        FROM incidents
        WHERE status IN ('Open', 'Investigating', 'Under investigation')
        """
    ).fetchone()
    open_incidents = open_incident_row["open_incidents"]
    critical_incidents = open_incident_row["critical_incidents"]
    open_incident_points = min(
        caps["open_incidents"],
        open_incidents * config["open_incident_points"],
    )

    critical_alerts = conn.execute(
        """
        SELECT COUNT(*)
        FROM alerts
        WHERE severity = 'Critical' AND status != 'Resolved'
        """
    ).fetchone()[0]
    critical_alert_points = min(
        caps["critical_alerts"],
        critical_alerts * config["critical_alert_points"],
    )

    factors = [
        {
            "label": "Recorded event severity",
            "value": ", ".join(
                f"{severity}: {count}"
                for severity, count in severity_counts.items()
                if count
            ) or "No events recorded",
            "points": event_severity_points,
            "maximum": caps["event_severity"],
        },
        {
            "label": "Repeated failed logins in the last 15 minutes",
            "value": (
                "; ".join(
                    f"{source_ip}: {count}"
                    for source_ip, count in sorted(repeated_login_sources.items())
                ) or "No IP reached the configured threshold"
            ),
            "points": repeated_login_points,
            "maximum": caps["repeated_failed_logins"],
        },
        {
            "label": "Suspicious events",
            "value": str(suspicious_events),
            "points": suspicious_points,
            "maximum": caps["suspicious_events"],
        },
        {
            "label": "Open incidents",
            "value": f"{open_incidents} open, including {critical_incidents} critical",
            "points": open_incident_points,
            "maximum": caps["open_incidents"],
        },
        {
            "label": "Unresolved critical alerts",
            "value": str(critical_alerts),
            "points": critical_alert_points,
            "maximum": caps["critical_alerts"],
        },
    ]
    score = min(
        config["maximum_score"],
        sum(factor["points"] for factor in factors),
    )

    recommendations = []
    if repeated_login_sources:
        recommendations.append(
            "Review authentication logs for the listed source IPs and strengthen account protection, including rate limits and multi-factor authentication where available."
        )
    if suspicious_events:
        recommendations.append(
            "Investigate rule-flagged events and verify their source, context, and recorded detection reason."
        )
    if high_risk_events:
        recommendations.append(
            "Prioritize review of High and Critical security events and document any response actions."
        )
    if open_incidents:
        recommendations.append(
            "Assign owners and next steps to open incidents; resolve or close cases only after review."
        )
    if critical_alerts:
        recommendations.append(
            "Review unresolved Critical alerts promptly and record the disposition in the linked incident, if applicable."
        )
    if not recommendations:
        recommendations.append(
            "Continue routine event review and reassess after new events or incident updates are recorded."
        )

    return {
        "risk_score": score,
        "risk_level": classify_risk_score(score),
        "high_risk_events": high_risk_events,
        "critical_incidents": critical_incidents,
        "contributing_factors": factors,
        "recommendations": recommendations,
        "created_at": assessed_at.isoformat(timespec="microseconds"),
    }


def decode_risk_assessment(row):
    assessment = dict(row)
    assessment["contributing_factors"] = json.loads(
        assessment["contributing_factors"]
    )
    assessment["recommendations"] = json.loads(assessment["recommendations"])
    return assessment


def validate_report_filters(args, available_event_types):
    start_date = args.get("start_date", "").strip()
    end_date = args.get("end_date", "").strip()
    severity = args.get("severity", "").strip()
    event_type = args.get("event_type", "").strip()
    incident_status = args.get("incident_status", "").strip()

    parsed_dates = {}
    for field, value in (("start_date", start_date), ("end_date", end_date)):
        if not value:
            continue
        try:
            parsed_dates[field] = date.fromisoformat(value)
        except ValueError:
            abort(400, description=f"Enter a valid {field.replace('_', ' ')}.")
        if parsed_dates[field].isoformat() != value:
            abort(400, description=f"Enter a valid {field.replace('_', ' ')}.")
    if (
        parsed_dates.get("start_date")
        and parsed_dates.get("end_date")
        and parsed_dates["start_date"] > parsed_dates["end_date"]
    ):
        abort(400, description="Start date must be on or before end date.")

    if severity not in {"", "Low", "Medium", "High", "Critical"}:
        abort(400, description="Choose a valid severity.")
    if event_type and event_type not in available_event_types:
        abort(400, description="Choose a valid event type.")
    if incident_status not in {"", "Open", "Investigating", "Resolved", "Closed"}:
        abort(400, description="Choose a valid incident status.")

    return {
        "start_date": start_date,
        "end_date": end_date,
        "severity": severity,
        "event_type": event_type,
        "incident_status": incident_status,
    }


def report_table_columns(conn, table_name):
    if table_name not in {
        "security_events", "alerts", "incidents", "risk_assessments"
    }:
        raise ValueError("Unexpected report table.")
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    if exists is None:
        return set()
    return {
        row["name"]
        for row in conn.execute(f'PRAGMA table_info("{table_name}")')
    }


def build_report_date_filters(alias, filters, columns):
    clauses = []
    parameters = []
    if "created_at" not in columns:
        return clauses, parameters
    if filters["start_date"]:
        clauses.append(f"date({alias}.created_at) >= ?")
        parameters.append(filters["start_date"])
    if filters["end_date"]:
        clauses.append(f"date({alias}.created_at) <= ?")
        parameters.append(filters["end_date"])
    return clauses, parameters


def build_report_data(args):
    with get_db() as conn:
        event_columns = report_table_columns(conn, "security_events")
        alert_columns = report_table_columns(conn, "alerts")
        incident_columns = report_table_columns(conn, "incidents")
        risk_columns = report_table_columns(conn, "risk_assessments")

        if {"event_type", "created_at"}.issubset(event_columns):
            event_types = [
                row["event_type"]
                for row in conn.execute(
                    """
                    SELECT DISTINCT event_type FROM security_events
                    WHERE event_type IS NOT NULL AND event_type != ''
                    ORDER BY event_type
                    """
                ).fetchall()
            ]
        else:
            event_types = []

        filters = validate_report_filters(args, event_types)
        severity = filters["severity"]
        severity_values = (
            ("Medium", "Moderate") if severity == "Medium" else (severity,)
        )

        event_rows = []
        event_total = 0
        suspicious_total = 0
        if {"id", "event_type", "created_at"}.issubset(event_columns):
            event_clauses, event_parameters = build_report_date_filters(
                "e", filters, event_columns
            )
            if severity and "severity" in event_columns:
                placeholders = ",".join("?" for _ in severity_values)
                event_clauses.append(f"e.severity IN ({placeholders})")
                event_parameters.extend(severity_values)
            if filters["event_type"]:
                event_clauses.append("e.event_type = ?")
                event_parameters.append(filters["event_type"])
            event_where = (
                " WHERE " + " AND ".join(event_clauses)
                if event_clauses else ""
            )
            is_suspicious_expression = (
                "COALESCE(e.is_suspicious, 0)"
                if "is_suspicious" in event_columns
                else (
                    "CASE WHEN COALESCE(e.detection_reason, '') != '' "
                    "THEN 1 ELSE 0 END"
                    if "detection_reason" in event_columns else "0"
                )
            )
            counts = conn.execute(
                f"""
                SELECT COUNT(*) AS total,
                       COALESCE(SUM({is_suspicious_expression}), 0) AS suspicious
                FROM security_events AS e
                {event_where}
                """,
                event_parameters,
            ).fetchone()
            event_total = counts["total"]
            suspicious_total = counts["suspicious"]
            event_fields = [
                "id", "event_type", "source_ip", "severity", "description",
                "detection_reason", "created_at",
            ]
            selected_event_fields = [
                field for field in event_fields if field in event_columns
            ]
            select_event_fields = [
                f"e.{field}" for field in selected_event_fields
            ]
            select_event_fields.append(
                f"{is_suspicious_expression} AS is_suspicious"
            )
            event_rows = conn.execute(
                f"""
                SELECT {", ".join(select_event_fields)}
                FROM security_events AS e
                {event_where}
                ORDER BY datetime(e.created_at) DESC, e.id DESC
                """,
                event_parameters,
            ).fetchall()

        alert_rows = []
        alerts_by_severity = {
            "Low": 0, "Medium": 0, "High": 0, "Critical": 0,
        }
        if {"id", "created_at"}.issubset(alert_columns):
            alert_clauses, alert_parameters = build_report_date_filters(
                "a", filters, alert_columns
            )
            if severity and "severity" in alert_columns:
                placeholders = ",".join("?" for _ in severity_values)
                alert_clauses.append(f"a.severity IN ({placeholders})")
                alert_parameters.extend(severity_values)
            alert_where = (
                " WHERE " + " AND ".join(alert_clauses)
                if alert_clauses else ""
            )
            if "severity" in alert_columns:
                severity_rows = conn.execute(
                    f"""
                    SELECT CASE WHEN severity = 'Moderate' THEN 'Medium'
                                ELSE severity END AS severity_label,
                           COUNT(*) AS total
                    FROM alerts AS a
                    {alert_where}
                    GROUP BY severity_label
                    """,
                    alert_parameters,
                ).fetchall()
                alerts_by_severity.update(
                    {
                        row["severity_label"]: row["total"]
                        for row in severity_rows
                        if row["severity_label"] in alerts_by_severity
                    }
                )
            alert_fields = [
                "id", "alert_type", "source_ip", "severity", "description",
                "status", "created_at",
            ]
            selected_alert_fields = [
                field for field in alert_fields if field in alert_columns
            ]
            if selected_alert_fields:
                alert_rows = conn.execute(
                    f"""
                    SELECT {", ".join(f"a.{field}" for field in selected_alert_fields)}
                    FROM alerts AS a
                    {alert_where}
                    ORDER BY datetime(a.created_at) DESC, a.id DESC
                    """,
                    alert_parameters,
                ).fetchall()

        incident_rows = []
        incidents_by_status = {
            "Open": 0, "Investigating": 0, "Resolved": 0, "Closed": 0,
        }
        if {"id", "created_at"}.issubset(incident_columns):
            incident_clauses, incident_parameters = build_report_date_filters(
                "i", filters, incident_columns
            )
            if severity and "severity" in incident_columns:
                placeholders = ",".join("?" for _ in severity_values)
                incident_clauses.append(f"i.severity IN ({placeholders})")
                incident_parameters.extend(severity_values)
            if filters["incident_status"] and "status" in incident_columns:
                if filters["incident_status"] == "Investigating":
                    incident_clauses.append(
                        "i.status IN ('Investigating', 'Under investigation')"
                    )
                else:
                    incident_clauses.append("i.status = ?")
                    incident_parameters.append(filters["incident_status"])
            incident_where = (
                " WHERE " + " AND ".join(incident_clauses)
                if incident_clauses else ""
            )
            if "status" in incident_columns:
                status_rows = conn.execute(
                    f"""
                    SELECT CASE WHEN status = 'Under investigation'
                                THEN 'Investigating' ELSE status END AS status_label,
                           COUNT(*) AS total
                    FROM incidents AS i
                    {incident_where}
                    GROUP BY status_label
                    """,
                    incident_parameters,
                ).fetchall()
                incidents_by_status.update(
                    {
                        row["status_label"]: row["total"]
                        for row in status_rows
                        if row["status_label"] in incidents_by_status
                    }
                )
            incident_fields = [
                "id", "title", "description", "severity", "status",
                "created_at", "updated_at",
            ]
            selected_incident_fields = [
                field for field in incident_fields if field in incident_columns
            ]
            if selected_incident_fields:
                incident_rows = conn.execute(
                    f"""
                    SELECT {", ".join(f"i.{field}" for field in selected_incident_fields)}
                    FROM incidents AS i
                    {incident_where}
                    ORDER BY datetime(i.created_at) DESC, i.id DESC
                    """,
                    incident_parameters,
                ).fetchall()

        latest_risk_assessment = None
        if {"id", "risk_score", "risk_level", "created_at"}.issubset(risk_columns):
            risk_clauses, risk_parameters = build_report_date_filters(
                "r", filters, risk_columns
            )
            risk_where = (
                " WHERE " + " AND ".join(risk_clauses)
                if risk_clauses else ""
            )
            latest_risk_assessment = conn.execute(
                f"""
                SELECT r.id, r.risk_score, r.risk_level, r.created_at
                FROM risk_assessments AS r
                {risk_where}
                ORDER BY datetime(r.created_at) DESC, r.id DESC
                LIMIT 1
                """,
                risk_parameters,
            ).fetchone()

    return {
        "filters": filters,
        "event_types": event_types,
        "total_events": event_total,
        "suspicious_events": suspicious_total,
        "event_rows": event_rows,
        "alerts_by_severity": alerts_by_severity,
        "alert_rows": alert_rows,
        "incidents_by_status": incidents_by_status,
        "incident_rows": incident_rows,
        "latest_risk_assessment": latest_risk_assessment,
        "generated_at": datetime.now(timezone.utc).replace(
            tzinfo=None
        ).isoformat(timespec="seconds"),
    }


def parse_event_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def current_event_burst(rows, event_id, now):
    burst = []
    previous_time = None
    for row in rows:
        event_time = parse_event_time(row["created_at"])
        if previous_time is not None and event_time - previous_time > DETECTION_WINDOW:
            burst = []
        burst.append(row)
        previous_time = event_time

    if not burst or burst[-1]["id"] != event_id:
        return []

    cutoff = now - DETECTION_WINDOW
    return [
        row for row in burst
        if cutoff <= parse_event_time(row["created_at"]) <= now
    ]


def create_detection_alert(conn, event, related_events, alert_type, severity, reason):
    anchor_id = related_events[0]["id"]
    detection_key = f"{alert_type}:{event['source_ip']}:{anchor_id}"
    matching_ids = [row["id"] for row in related_events]
    placeholders = ",".join("?" for _ in matching_ids)
    conn.execute(
        f"""
        UPDATE security_events
        SET is_suspicious = 1,
            detection_reason = COALESCE(NULLIF(detection_reason, ''), ?)
        WHERE id IN ({placeholders})
        """,
        [reason, *matching_ids],
    )
    existing_alert = conn.execute(
        "SELECT id, severity FROM alerts WHERE detection_key = ?",
        (detection_key,),
    ).fetchone()
    severity_rank = {
        "Low": 1,
        "Medium": 2,
        "Moderate": 2,
        "High": 3,
        "Critical": 4,
    }
    if existing_alert is not None:
        if severity_rank[severity] > severity_rank[existing_alert["severity"]]:
            conn.execute(
                "UPDATE alerts SET severity = ?, description = ? WHERE id = ?",
                (severity, reason, existing_alert["id"]),
            )
        return False

    cursor = conn.execute(
        """
        INSERT INTO alerts
            (security_event_id, alert_type, source_ip, severity, description,
             status, created_at, detection_key)
        VALUES (?, ?, ?, ?, ?, 'Active', ?, ?)
        ON CONFLICT(detection_key) DO NOTHING
        """,
        (
            event["id"],
            alert_type,
            event["source_ip"],
            severity,
            reason,
            event["created_at"],
            detection_key,
        ),
    )
    return cursor.rowcount == 1


def detect_threats(conn, event_id):
    event = conn.execute(
        """
        SELECT id, event_type, source_ip, severity, description, created_at
        FROM security_events WHERE id = ?
        """,
        (event_id,),
    ).fetchone()
    if event is None:
        return 0

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    created_at = parse_event_time(event["created_at"])
    if created_at > now:
        now = created_at
    alerts_created = 0

    if event["event_type"] == "Failed login":
        rows = conn.execute(
            """
            SELECT id, created_at FROM security_events
            WHERE source_ip = ? AND event_type = 'Failed login'
            ORDER BY datetime(created_at), id
            """,
            (event["source_ip"],),
        ).fetchall()
        burst_events = current_event_burst(rows, event_id, now)
        if len(burst_events) >= 5:
            severity = "Critical" if len(burst_events) >= 8 else "High"
            reason = (
                f"{len(burst_events)} failed-login events from "
                f"{event['source_ip']} within a rolling 15-minute window."
            )
            alerts_created += create_detection_alert(
                conn,
                event,
                burst_events,
                "Repeated failed logins",
                severity,
                reason,
            )

    if event["event_type"] != "Failed login":
        rows = conn.execute(
            """
            SELECT id, created_at FROM security_events
            WHERE source_ip = ? AND event_type = ?
              AND (severity IN ('High', 'Critical') OR is_suspicious = 1)
            ORDER BY datetime(created_at), id
            """,
            (event["source_ip"], event["event_type"]),
        ).fetchall()
        burst_events = current_event_burst(rows, event_id, now)
        if len(burst_events) >= 3:
            count = len(burst_events)
            if count >= 8:
                severity = "Critical"
            elif count >= 5:
                severity = "High"
            elif count == 4:
                severity = "Medium"
            else:
                severity = "Low"
            reason = (
                f"{count} repeated {event['event_type'].lower()} events from "
                f"{event['source_ip']} within a rolling 15-minute window."
            )
            alerts_created += create_detection_alert(
                conn,
                event,
                burst_events,
                "Repeated suspicious activity",
                severity,
                reason,
            )

    return alerts_created


def run_detection(conn):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = now - DETECTION_WINDOW
    candidates = conn.execute(
        """
        SELECT id, event_type, source_ip, created_at
        FROM security_events
        WHERE event_type = 'Failed login'
           OR severity IN ('High', 'Critical')
           OR is_suspicious = 1
        ORDER BY datetime(created_at), id
        """
    ).fetchall()
    latest_by_rule = {}
    for event in candidates:
        event_time = parse_event_time(event["created_at"])
        if cutoff <= event_time <= now:
            latest_by_rule[(event["event_type"], event["source_ip"])] = event["id"]

    return sum(
        detect_threats(conn, event_id)
        for event_id in latest_by_rule.values()
    )


@app.route("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get(
            "full_name", request.form.get("fullname", "")
        ).strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not all((full_name, username, email, password)):
            flash("Please complete all fields.", "error")
            return render_template("register.html")
        if len(full_name) > 120 or len(username) > 80 or len(email) > 254:
            flash("One or more fields exceed the allowed length.", "error")
            return render_template("register.html")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.", "error")
            return render_template("register.html")
        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        try:
            with get_db() as conn:
                conn.execute(
                    """
                    INSERT INTO users
                        (full_name, username, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        full_name,
                        username,
                        email,
                        generate_password_hash(password),
                        datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
                            timespec="seconds"
                        ),
                    ),
                )
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "error")
            return render_template("register.html")

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("home"))

    return render_template("register.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    with get_db() as conn:
        user = conn.execute(
            """
            SELECT id, full_name, username, password_hash, role, is_active
            FROM users WHERE username = ?
            """,
            (username,),
        ).fetchone()

    if (
        user
        and user["is_active"]
        and check_password_hash(user["password_hash"], password)
    ):
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["full_name"] = user["full_name"]
        session["role"] = user["role"]
        csrf_token()
        return redirect(url_for("dashboard"))

    flash("Invalid username or password.", "error")
    return redirect(url_for("home"))


@app.route("/dashboard")
def dashboard():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    with get_db() as conn:
        stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                COALESCE(SUM(is_suspicious), 0) AS suspicious_events
            FROM security_events
            """
        ).fetchone()
        incidents = conn.execute(
            """
            SELECT
                COUNT(*) AS total_incidents,
                COALESCE(SUM(CASE WHEN status = 'Open' THEN 1 ELSE 0 END), 0)
                    AS open_incidents,
                COALESCE(SUM(CASE WHEN status IN (
                    'Investigating', 'Under investigation'
                ) THEN 1 ELSE 0 END), 0) AS investigating_incidents,
                COALESCE(SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END), 0)
                    AS resolved_incidents,
                COALESCE(SUM(CASE WHEN severity = 'Critical'
                                  AND status NOT IN ('Resolved', 'Closed')
                                  THEN 1 ELSE 0 END), 0)
                    AS critical_incidents,
                COALESCE(SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END), 0)
                    AS closed_incidents
            FROM incidents
            """
        ).fetchone()
        alerts = conn.execute(
            """
            SELECT COUNT(*) AS total_alerts,
                   COALESCE(SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), 0)
                       AS critical_alerts,
                   COALESCE(SUM(CASE WHEN status != 'Resolved' THEN 1 ELSE 0 END), 0)
                       AS active_alerts
            FROM alerts
            """
        ).fetchone()
        latest_alert_id = conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM alerts"
        ).fetchone()[0]
        severity_rows = conn.execute(
            """
            SELECT severity, COUNT(*) AS total
            FROM security_events
            GROUP BY severity
            """
        ).fetchall()
        trend_rows = conn.execute(
            """
            SELECT date(created_at) AS event_date, COUNT(*) AS total
            FROM security_events
            WHERE created_at >= datetime('now', '-6 days', 'start of day')
            GROUP BY date(created_at)
            ORDER BY event_date
            """
        ).fetchall()
        recent_events = conn.execute(
            """
            SELECT id, event_type, source_ip, severity, description, status,
                   is_suspicious, created_at
            FROM security_events
            ORDER BY created_at DESC, id DESC
            LIMIT 8
            """
        ).fetchall()
        recent_alerts = conn.execute(
            """
            SELECT id, alert_type, source_ip, severity, description, status,
                   created_at
            FROM alerts
            ORDER BY created_at DESC, id DESC
            LIMIT 5
            """
        ).fetchall()
        latest_risk_row = conn.execute(
            """
            SELECT id, risk_score, risk_level, contributing_factors,
                   recommendations, created_at
            FROM risk_assessments
            ORDER BY datetime(created_at) DESC, id DESC
            LIMIT 1
            """
        ).fetchone()
        latest_risk_assessment = (
            decode_risk_assessment(latest_risk_row)
            if latest_risk_row is not None else None
        )
        latest_mobile_scan = conn.execute(
            """
            SELECT s.id, s.risk_score, s.risk_level, s.security_status,
                   s.scanned_at, d.nickname
            FROM mobile_scans AS s
            JOIN mobile_devices AS d ON d.id = s.device_id
            WHERE s.user_id = ?
            ORDER BY datetime(s.scanned_at) DESC, s.id DESC
            LIMIT 1
            """,
            (user["id"],),
        ).fetchone()
        mobile_summary = conn.execute(
            """
            SELECT COUNT(*) AS scan_count,
                   COALESCE(SUM(
                       (SELECT COUNT(*) FROM mobile_scan_findings AS f
                        WHERE f.scan_id = s.id AND f.user_id = s.user_id)
                   ), 0) AS finding_count,
                   COALESCE(SUM(
                       (SELECT COUNT(*) FROM mobile_scan_findings AS f
                        WHERE f.scan_id = s.id AND f.user_id = s.user_id
                          AND f.severity IN ('High', 'Critical'))
                   ), 0) AS high_finding_count
            FROM mobile_scans AS s
            WHERE s.user_id = ?
            """,
            (user["id"],),
        ).fetchone()
        registered_mobile_devices = conn.execute(
            "SELECT COUNT(*) FROM mobile_devices WHERE user_id = ?",
            (user["id"],),
        ).fetchone()[0]

    today = datetime.now(timezone.utc).date()
    daily_totals = {row["event_date"]: row["total"] for row in trend_rows}
    trend_labels = [
        (today - timedelta(days=offset)).isoformat()
        for offset in range(6, -1, -1)
    ]
    trend_values = [daily_totals.get(day, 0) for day in trend_labels]
    severity_totals = {
        severity: 0 for severity in SEVERITIES
    }
    severity_totals.update(
        {row["severity"]: row["total"] for row in severity_rows}
    )

    return render_template(
        "dashboard.html",
        user=user,
        stats=stats,
        incidents=incidents,
        total_alerts=alerts["total_alerts"],
        critical_alerts=alerts["critical_alerts"],
        active_alerts=alerts["active_alerts"],
        latest_alert_id=latest_alert_id,
        latest_risk_assessment=latest_risk_assessment,
        latest_mobile_scan=latest_mobile_scan,
        mobile_summary=mobile_summary,
        registered_mobile_devices=registered_mobile_devices,
        trend_labels=trend_labels,
        trend_values=trend_values,
        severity_labels=list(severity_totals),
        severity_values=list(severity_totals.values()),
        recent_events=recent_events,
        recent_alerts=recent_alerts,
    )


@app.route("/mobile-security", methods=["GET"])
def mobile_security():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    scan_id_value = request.args.get("scan_id", "").strip()
    if scan_id_value and (
        not scan_id_value.isascii() or not scan_id_value.isdecimal()
    ):
        abort(400, description="Choose a valid scan history ID.")
    scan_id = int(scan_id_value) if scan_id_value else None

    with get_db() as conn:
        devices = conn.execute(
            """
            SELECT d.id, d.nickname, d.platform, d.model, d.registered_at,
                   d.registration_status, d.connection_status,
                   s.id AS latest_scan_id, s.risk_score AS latest_risk_score,
                   s.risk_level AS latest_risk_level,
                   s.security_status AS latest_security_status,
                   s.scanned_at AS latest_scanned_at
            FROM mobile_devices AS d
            LEFT JOIN mobile_scans AS s ON s.id = (
                SELECT ms.id FROM mobile_scans AS ms
                WHERE ms.device_id = d.id AND ms.user_id = d.user_id
                ORDER BY datetime(ms.scanned_at) DESC, ms.id DESC LIMIT 1
            )
            WHERE d.user_id = ?
            ORDER BY datetime(d.registered_at) DESC, d.id DESC
            """,
            (user["id"],),
        ).fetchall()
        history = conn.execute(
            """
            SELECT s.id, s.device_id, d.nickname, d.platform, s.mode,
                   s.demo_scenario, s.risk_score, s.risk_level,
                   s.security_status, s.scanned_at,
                   (SELECT COUNT(*) FROM mobile_scan_findings f
                    WHERE f.scan_id = s.id AND f.user_id = s.user_id)
                       AS finding_count
            FROM mobile_scans AS s
            JOIN mobile_devices AS d ON d.id = s.device_id
            WHERE s.user_id = ?
            ORDER BY datetime(s.scanned_at) DESC, s.id DESC
            LIMIT 50
            """,
            (user["id"],),
        ).fetchall()
        selected_scan = None
        findings = []
        if scan_id:
            selected_scan = conn.execute(
                """
                SELECT s.*, d.nickname, d.platform, d.model
                FROM mobile_scans AS s
                JOIN mobile_devices AS d ON d.id = s.device_id
                WHERE s.id = ? AND s.user_id = ? AND d.user_id = ?
                """,
                (scan_id, user["id"], user["id"]),
            ).fetchone()
            if selected_scan is None:
                abort(404)
            selected_scan = dict(selected_scan)
            for field in ("checks_completed", "unavailable_checks", "recommendations"):
                selected_scan[field] = json.loads(selected_scan[field])
            findings = conn.execute(
                """
                SELECT id, category, severity, title, explanation,
                       recommendation, created_at
                FROM mobile_scan_findings
                WHERE scan_id = ? AND user_id = ?
                ORDER BY id
                """,
                (scan_id, user["id"]),
            ).fetchall()
        elif history:
            return redirect(url_for("mobile_security", scan_id=history[0]["id"]))

        device_events = conn.execute(
            """
            SELECT e.event_type, e.severity, e.description, e.source_mode,
                   e.occurred_at, d.nickname
            FROM mobile_device_events AS e
            JOIN mobile_devices AS d ON d.id = e.device_id
            WHERE e.user_id = ?
            ORDER BY datetime(e.occurred_at) DESC, e.id DESC
            LIMIT 50
            """,
            (user["id"],),
        ).fetchall()

    return render_template(
        "mobile_security.html",
        user=user,
        devices=devices,
        history=history,
        selected_scan=selected_scan,
        findings=findings,
        device_events=device_events,
        demo_scenarios=(
            ("baseline", "SAFE demonstration"),
            ("suspicious", "SUSPICIOUS demonstration"),
            ("high_risk", "HIGH RISK demonstration"),
        ),
    )


@app.route("/mobile-security/devices", methods=["POST"])
def register_mobile_device():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    nickname = request.form.get("nickname", "").strip()
    platform = request.form.get("platform", "").strip()
    model = request.form.get("model", "").strip()
    consent = request.form.get("consent", "")
    if not 2 <= len(nickname) <= 80:
        abort(400, description="Device nickname must be 2–80 characters.")
    if platform not in {"Android", "iOS"}:
        abort(400, description="Choose Android or iOS.")
    if len(model) > 100:
        abort(400, description="Device model must be 100 characters or fewer.")
    if consent != "yes":
        abort(400, description="Confirm that you own or are authorized to manage this device.")

    registered_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
        timespec="seconds"
    )
    try:
        with get_db() as conn:
            cursor = conn.execute(
                """
                INSERT INTO mobile_devices
                    (user_id, nickname, platform, model, consent,
                     registration_status, connection_status, registered_at)
                VALUES (?, ?, ?, ?, 1, 'Registered', 'Not connected', ?)
                """,
                (user["id"], nickname, platform, model or None, registered_at),
            )
            device_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        flash("That device nickname is already registered in your account.", "error")
        return redirect(url_for("mobile_security"))

    flash(
        f"Device '{nickname}' registered. It is not connected; no phone data was collected.",
        "success",
    )
    return redirect(url_for("mobile_security", device_id=device_id))


@app.route("/mobile-security/devices/<int:device_id>/scan", methods=["POST"])
def scan_mobile_device(device_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    scenario = request.form.get("scenario", "").strip()
    if scenario not in MOBILE_DEMO_SCENARIOS:
        abort(400, description="Choose a valid demonstration scan profile.")
    scanned_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
        timespec="seconds"
    )
    with get_db() as conn:
        device = conn.execute(
            """
            SELECT id, nickname, platform, model
            FROM mobile_devices
            WHERE id = ? AND user_id = ?
            """,
            (device_id, user["id"]),
        ).fetchone()
        if device is None:
            abort(404)

        analysis = analyze_mobile_demo(scenario)
        cursor = conn.execute(
            """
            INSERT INTO mobile_scans
                (device_id, user_id, mode, demo_scenario, risk_score, risk_level,
                 security_status, checks_completed, unavailable_checks,
                 recommendations, summary, scanned_at)
            VALUES (?, ?, 'DEMO', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                user["id"],
                scenario,
                analysis["risk_score"],
                analysis["risk_level"],
                analysis["security_status"],
                json.dumps(analysis["checks_completed"], separators=(",", ":")),
                json.dumps(analysis["unavailable_checks"], separators=(",", ":")),
                json.dumps(analysis["recommendations"], separators=(",", ":")),
                analysis["summary"],
                scanned_at,
            ),
        )
        scan_id = cursor.lastrowid
        for finding in analysis["findings"]:
            conn.execute(
                """
                INSERT INTO mobile_scan_findings
                    (scan_id, device_id, user_id, finding_key, category, severity,
                     title, explanation, recommendation, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    device_id,
                    user["id"],
                    finding["finding_key"],
                    finding["category"],
                    finding["severity"],
                    finding["title"],
                    finding["explanation"],
                    finding["recommendation"],
                    scanned_at,
                ),
            )
            conn.execute(
                """
                INSERT INTO mobile_device_events
                    (device_id, scan_id, user_id, event_type, severity,
                     description, source_mode, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, 'DEMO', ?)
                """,
                (
                    device_id,
                    scan_id,
                    user["id"],
                    finding["category"],
                    finding["severity"],
                    f"{device['nickname']}: {finding['explanation']}",
                    scanned_at,
                ),
            )
            alert_severity = finding["severity"]
            alert_key = (
                f"mobile-demo:{device_id}:{finding['finding_key']}"
            )
            conn.execute(
                """
                INSERT INTO alerts
                    (security_event_id, alert_type, source_ip, severity,
                     description, status, created_at, detection_key)
                VALUES (NULL, ?, NULL, ?, ?, 'Active', ?, ?)
                ON CONFLICT(detection_key) DO NOTHING
                """,
                (
                    f"Mobile DEMO · {finding['category']}",
                    alert_severity,
                    (
                        f"[DEMO SCAN] {device['nickname']} ({device['platform']}): "
                        f"{finding['title']}. {finding['explanation']}"
                    ),
                    scanned_at,
                    alert_key,
                ),
            )

    flash(
        f"DEMO SCAN completed for '{device['nickname']}'. No phone telemetry was collected.",
        "success",
    )
    return redirect(url_for("mobile_security", scan_id=scan_id))


@app.route("/mobile-security/scans/<int:scan_id>/export.csv")
def export_mobile_scan_csv(scan_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    with get_db() as conn:
        scan = conn.execute(
            """
            SELECT s.id, s.mode, s.demo_scenario, s.risk_score, s.risk_level,
                   s.security_status, s.summary, s.scanned_at,
                   d.nickname, d.platform
            FROM mobile_scans AS s
            JOIN mobile_devices AS d ON d.id = s.device_id
            WHERE s.id = ? AND s.user_id = ? AND d.user_id = ?
            """,
            (scan_id, user["id"], user["id"]),
        ).fetchone()
        if scan is None:
            abort(404)
        findings = conn.execute(
            """
            SELECT category, severity, title, explanation, recommendation,
                   created_at
            FROM mobile_scan_findings
            WHERE scan_id = ? AND user_id = ?
            ORDER BY id
            """,
            (scan_id, user["id"]),
        ).fetchall()

    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        ["Device", "Platform", "Mode", "Scan timestamp", "Risk score",
         "Risk level", "Security status", "Finding category", "Severity",
         "Finding", "Explanation", "Recommendation"]
    )

    def safe_mobile_csv_value(value):
        text = "" if value is None else str(value)
        if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
            return "'" + text
        return text

    if findings:
        for finding in findings:
            writer.writerow(
                [
                    safe_mobile_csv_value(scan["nickname"]),
                    safe_mobile_csv_value(scan["platform"]),
                    safe_mobile_csv_value(scan["mode"]),
                    safe_mobile_csv_value(scan["scanned_at"]),
                    scan["risk_score"],
                    safe_mobile_csv_value(scan["risk_level"]),
                    safe_mobile_csv_value(scan["security_status"]),
                    safe_mobile_csv_value(finding["category"]),
                    safe_mobile_csv_value(finding["severity"]),
                    safe_mobile_csv_value(finding["title"]),
                    safe_mobile_csv_value(finding["explanation"]),
                    safe_mobile_csv_value(finding["recommendation"]),
                ]
            )
    else:
        writer.writerow(
            [
                safe_mobile_csv_value(scan["nickname"]),
                safe_mobile_csv_value(scan["platform"]),
                safe_mobile_csv_value(scan["mode"]),
                safe_mobile_csv_value(scan["scanned_at"]),
                scan["risk_score"],
                safe_mobile_csv_value(scan["risk_level"]),
                safe_mobile_csv_value(scan["security_status"]),
                "",
                "",
                safe_mobile_csv_value(scan["summary"]),
                safe_mobile_csv_value(scan["summary"]),
                "",
            ]
        )
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="mobile-security-scan-{scan_id}.csv"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/risk-assessment", methods=["GET", "POST"])
def risk_assessment():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    if request.method == "POST":
        assessed_at = datetime.now(timezone.utc).replace(tzinfo=None)
        with get_db() as conn:
            assessment = calculate_risk_assessment(conn, assessed_at)
            cursor = conn.execute(
                """
                INSERT INTO risk_assessments
                    (risk_score, risk_level, contributing_factors,
                     recommendations, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    assessment["risk_score"],
                    assessment["risk_level"],
                    json.dumps(
                        assessment["contributing_factors"],
                        ensure_ascii=True,
                        separators=(",", ":"),
                    ),
                    json.dumps(
                        assessment["recommendations"],
                        ensure_ascii=True,
                        separators=(",", ":"),
                    ),
                    assessment["created_at"],
                ),
            )
            assessment["id"] = cursor.lastrowid
        flash(
            f"Risk assessment #{assessment['id']} saved with a score of "
            f"{assessment['risk_score']}/100 ({assessment['risk_level']}).",
            "success",
        )
        return redirect(url_for("risk_assessment"))

    assessment_id = request.args.get("assessment_id", "").strip()
    if assessment_id and not assessment_id.isdecimal():
        abort(400, description="Choose a valid assessment history ID.")

    with get_db() as conn:
        assessment_rows = conn.execute(
            """
            SELECT id, risk_score, risk_level, contributing_factors,
                   recommendations, created_at
            FROM risk_assessments
            ORDER BY datetime(created_at) DESC, id DESC
            LIMIT 25
            """
        ).fetchall()
        assessments = [decode_risk_assessment(row) for row in assessment_rows]
        if assessment_id:
            assessment_row = conn.execute(
                """
                SELECT id, risk_score, risk_level, contributing_factors,
                       recommendations, created_at
                FROM risk_assessments
                WHERE id = ?
                """,
                (int(assessment_id),),
            ).fetchone()
            if assessment_row is None:
                abort(404)
            current_assessment = decode_risk_assessment(assessment_row)
        elif assessments:
            current_assessment = assessments[0]
        else:
            current_assessment = calculate_risk_assessment(conn)
        mobile_summary = conn.execute(
            """
            SELECT COUNT(*) AS scan_count,
                   COALESCE(SUM(
                       (SELECT COUNT(*) FROM mobile_scan_findings AS f
                        WHERE f.scan_id = s.id AND f.user_id = s.user_id)
                   ), 0) AS finding_count,
                   COALESCE(SUM(
                       (SELECT COUNT(*) FROM mobile_scan_findings AS f
                        WHERE f.scan_id = s.id AND f.user_id = s.user_id
                          AND f.severity IN ('High', 'Critical'))
                   ), 0) AS high_finding_count
            FROM mobile_scans AS s
            WHERE s.user_id = ?
            """,
            (user["id"],),
        ).fetchone()
        latest_mobile_scan = conn.execute(
            """
            SELECT s.id, s.risk_score, s.risk_level, s.security_status,
                   s.scanned_at, d.nickname
            FROM mobile_scans AS s
            JOIN mobile_devices AS d ON d.id = s.device_id
            WHERE s.user_id = ?
            ORDER BY datetime(s.scanned_at) DESC, s.id DESC
            LIMIT 1
            """,
            (user["id"],),
        ).fetchone()

    return render_template(
        "risk_assessment.html",
        user=user,
        assessment=current_assessment,
        assessments=assessments,
        preview=not assessments and not assessment_id,
        selected_history=bool(assessment_id),
        mobile_summary=mobile_summary,
        latest_mobile_scan=latest_mobile_scan,
    )


@app.route("/reports")
def reports():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    report = build_report_data(request.args)
    with get_db() as conn:
        latest_mobile_scan = conn.execute(
            """
            SELECT s.id, s.risk_score, s.risk_level, s.security_status,
                   s.scanned_at, d.nickname
            FROM mobile_scans AS s
            JOIN mobile_devices AS d ON d.id = s.device_id
            WHERE s.user_id = ?
            ORDER BY datetime(s.scanned_at) DESC, s.id DESC
            LIMIT 1
            """,
            (user["id"],),
        ).fetchone()
    return render_template(
        "reports.html",
        user=user,
        report=report,
        latest_mobile_scan=latest_mobile_scan,
    )


@app.route("/reports/export.csv")
def export_reports_csv():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    report = build_report_data(request.args)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        [
            "Record type", "ID", "Event type", "Title", "Source IP",
            "Severity", "Status", "Description", "Suspicious",
            "Created at", "Updated at", "Risk score", "Risk level",
        ]
    )

    def safe_csv_value(value):
        if value is None:
            return ""
        text = str(value)
        if text.startswith(("=", "+", "-", "@", "\t", "\r")):
            return "'" + text
        return text

    writer.writerow(
        [
            "Summary", "", "", "", "", "", "", "Total security events",
            report["total_events"], "", "", "", "",
        ]
    )
    writer.writerow(
        [
            "Summary", "", "", "", "", "", "", "Suspicious events",
            report["suspicious_events"], "", "", "", "",
        ]
    )
    for severity, total in report["alerts_by_severity"].items():
        writer.writerow(
            ["Alert summary", "", "", "", "", severity, "", "Alert count", total]
        )
    for status, total in report["incidents_by_status"].items():
        writer.writerow(
            ["Incident summary", "", "", "", "", "", status, "Incident count", total]
        )

    for row in report["event_rows"]:
        record = dict(row)
        writer.writerow(
            safe_csv_value(value)
            for value in (
                "Security event",
                record.get("id"),
                record.get("event_type"),
                "",
                record.get("source_ip"),
                record.get("severity"),
                "",
                record.get("description"),
                record.get("is_suspicious"),
                record.get("created_at"),
                "",
                "",
                "",
            )
        )
    for row in report["alert_rows"]:
        record = dict(row)
        writer.writerow(
            safe_csv_value(value)
            for value in (
                "Alert",
                record.get("id"),
                record.get("alert_type"),
                "",
                record.get("source_ip"),
                record.get("severity"),
                record.get("status"),
                record.get("description"),
                "",
                record.get("created_at"),
                "",
                "",
                "",
            )
        )
    for row in report["incident_rows"]:
        record = dict(row)
        writer.writerow(
            safe_csv_value(value)
            for value in (
                "Incident",
                record.get("id"),
                "",
                record.get("title"),
                "",
                record.get("severity"),
                record.get("status"),
                record.get("description"),
                "",
                record.get("created_at"),
                record.get("updated_at"),
                "",
                "",
            )
        )
    latest_risk = report["latest_risk_assessment"]
    if latest_risk is not None:
        writer.writerow(
            safe_csv_value(value)
            for value in (
                "Risk assessment",
                latest_risk["id"],
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                latest_risk["created_at"],
                "",
                latest_risk["risk_score"],
                latest_risk["risk_level"],
            )
        )

    filename_start = report["filters"]["start_date"] or "all"
    filename_end = report["filters"]["end_date"] or "dates"
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="cybersentry-report-{filename_start}-'
        f'{filename_end}.csv"'
    )
    return response


@app.route("/security-events", methods=["GET", "POST"])
def security_events():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    if request.method == "POST":
        event_type = request.form.get("event_type", "").strip()
        source_ip = request.form.get("source_ip", "").strip()
        severity = request.form.get("severity", "").strip()
        description = request.form.get("description", "").strip()

        errors = []
        if event_type not in EVENT_TYPES:
            errors.append("Choose a valid event type.")
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError:
            errors.append("Enter a valid IPv4 or IPv6 source address.")
        if severity not in SEVERITIES:
            errors.append("Choose a valid severity.")
        if not description:
            errors.append("Description is required.")
        elif len(description) > 1000:
            errors.append("Description must be 1,000 characters or fewer.")

        if errors:
            for error in errors:
                flash(error, "error")
            return redirect(url_for("security_events"))

        created_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
            timespec="seconds"
        )
        with get_db() as conn:
            cursor = conn.execute(
                """
                INSERT INTO security_events
                    (event_type, source_ip, severity, description, is_suspicious,
                     created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    source_ip,
                    severity,
                    description,
                    0,
                    user["id"],
                    created_at,
                ),
            )
            alerts_created = detect_threats(conn, cursor.lastrowid)

        if alerts_created:
            flash(
                f"Event saved. The rule-based detector generated {alerts_created} alert(s); review them on the Alerts page.",
                "warning",
            )
        else:
            flash("Security event saved. No detection rule was triggered.", "success")
        return redirect(url_for("security_events"))

    search = request.args.get("q", "").strip()[:100]
    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()
    if severity_filter not in SEVERITIES:
        severity_filter = ""
    if status_filter not in EVENT_STATUSES:
        status_filter = ""

    clauses = []
    parameters = []
    if search:
        pattern = f"%{search}%"
        clauses.append(
            "(event_type LIKE ? OR source_ip LIKE ? OR description LIKE ?)"
        )
        parameters.extend((pattern, pattern, pattern))
    if severity_filter:
        clauses.append("severity = ?")
        parameters.append(severity_filter)
    if status_filter:
        clauses.append("status = ?")
        parameters.append(status_filter)

    query = """
        SELECT id, event_type, source_ip, severity, description, status,
               is_suspicious, created_at
        FROM security_events
    """
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY created_at DESC, id DESC LIMIT 200"

    with get_db() as conn:
        events = conn.execute(query, parameters).fetchall()

    return render_template(
        "security_events.html",
        user=user,
        events=events,
        event_types=EVENT_TYPES,
        severities=SEVERITIES,
        event_statuses=EVENT_STATUSES,
        search=search,
        severity_filter=severity_filter,
        status_filter=status_filter,
    )


@app.route("/threat-detection", methods=["GET"])
def threat_detection():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    search = request.args.get("q", "").strip()[:100]
    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()
    allowed_severities = ("Low", "Medium", "High", "Critical")
    if severity_filter not in allowed_severities:
        severity_filter = ""
    if status_filter not in {"Suspicious", "Normal"}:
        status_filter = ""

    clauses = []
    parameters = []
    if search:
        pattern = f"%{search}%"
        clauses.append("(source_ip LIKE ? OR event_type LIKE ?)")
        parameters.extend((pattern, pattern))
    if severity_filter:
        clauses.append("severity = ?")
        parameters.append(
            "Moderate" if severity_filter == "Medium" else severity_filter
        )
    if status_filter == "Suspicious":
        clauses.append("is_suspicious = 1")
    elif status_filter == "Normal":
        clauses.append("is_suspicious = 0")

    event_query = """
        SELECT id, event_type, source_ip, severity, description,
               detection_reason, is_suspicious, created_at
        FROM security_events
    """
    if clauses:
        event_query += " WHERE " + " AND ".join(clauses)
    event_query += " ORDER BY datetime(created_at) DESC, id DESC LIMIT 200"

    with get_db() as conn:
        stats = conn.execute(
            """
            SELECT COUNT(*) AS total_events,
                   COALESCE(SUM(is_suspicious), 0) AS suspicious_events,
                   COALESCE(SUM(CASE WHEN severity = 'High'
                                     THEN 1 ELSE 0 END), 0) AS high_events,
                   COALESCE(SUM(CASE WHEN severity = 'Critical'
                                     THEN 1 ELSE 0 END), 0) AS critical_events
            FROM security_events
            """
        ).fetchall()
        detected_events = conn.execute(event_query, parameters).fetchall()
        detection_alerts = conn.execute(
            """
            SELECT id, alert_type, source_ip, severity, description, status,
                   created_at
            FROM alerts
            WHERE detection_key IS NOT NULL
            ORDER BY datetime(created_at) DESC, id DESC
            LIMIT 100
            """
        ).fetchall()

    return render_template(
        "threat_detection.html",
        user=user,
        stats=stats[0],
        detected_events=detected_events,
        detection_alerts=detection_alerts,
        search=search,
        severity_filter=severity_filter,
        status_filter=status_filter,
        severities=allowed_severities,
    )


@app.route("/threat-detection/run", methods=["POST"])
def run_threat_detection():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    with get_db() as conn:
        alerts_created = run_detection(conn)

    if alerts_created:
        flash(
            f"Detection completed. {alerts_created} new alert(s) were created.",
            "success",
        )
    else:
        flash(
            "Detection completed. No new matching activity was found; existing alerts were not duplicated.",
            "success",
        )
    return redirect(url_for("threat_detection"))


@app.route("/incidents", methods=["GET", "POST"])
def incidents():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        severity = request.form.get("severity", "").strip()
        status = request.form.get("status", "").strip()
        errors = []
        if not title:
            errors.append("Incident title is required.")
        elif len(title) > 160:
            errors.append("Incident title must be 160 characters or fewer.")
        if not description:
            errors.append("Incident description is required.")
        elif len(description) > 4000:
            errors.append("Incident description must be 4,000 characters or fewer.")
        if severity not in INCIDENT_SEVERITIES:
            errors.append("Choose a valid incident severity.")
        if status not in INCIDENT_STATUSES:
            errors.append("Choose a valid incident status.")
        if errors:
            for error in errors:
                flash(error, "error")
            return redirect(url_for("incidents"))

        now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
            timespec="microseconds"
        )
        with get_db() as conn:
            cursor = conn.execute(
                """
                INSERT INTO incidents
                    (title, description, severity, status, created_at, updated_at,
                     created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, description, severity, status, now, now, user["id"]),
            )
            incident_id = cursor.lastrowid
        flash(f"Incident #{incident_id} created.", "success")
        return redirect(url_for("incident_detail", incident_id=incident_id))

    search = request.args.get("q", "").strip()[:100]
    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()
    if severity_filter not in INCIDENT_SEVERITIES:
        severity_filter = ""
    if status_filter not in INCIDENT_STATUSES:
        status_filter = ""

    clauses = []
    parameters = []
    if search:
        pattern = f"%{search}%"
        clauses.append("(CAST(i.id AS TEXT) LIKE ? OR i.title LIKE ?)")
        parameters.extend((pattern, pattern))
    if severity_filter:
        if severity_filter == "Medium":
            clauses.append("i.severity IN ('Medium', 'Moderate')")
        else:
            clauses.append("i.severity = ?")
            parameters.append(severity_filter)
    if status_filter:
        if status_filter == "Investigating":
            clauses.append("i.status IN ('Investigating', 'Under investigation')")
        else:
            clauses.append("i.status = ?")
            parameters.append(status_filter)

    incident_query = """
        SELECT i.id, i.title, i.description, i.severity, i.status,
               i.created_at, i.updated_at, i.alert_id,
               COALESCE(u.full_name, u.username, '—') AS created_by_name
        FROM incidents AS i
        LEFT JOIN users AS u ON u.id = i.created_by
    """
    if clauses:
        incident_query += " WHERE " + " AND ".join(clauses)
    incident_query += " ORDER BY datetime(i.updated_at) DESC, i.id DESC LIMIT 300"

    with get_db() as conn:
        incident_rows = conn.execute(incident_query, parameters).fetchall()
        stats = conn.execute(
            """
            SELECT COUNT(*) AS total_incidents,
                   COALESCE(SUM(CASE WHEN status = 'Open' THEN 1 ELSE 0 END), 0)
                       AS open_incidents,
                   COALESCE(SUM(CASE WHEN status IN (
                       'Investigating', 'Under investigation'
                   ) THEN 1 ELSE 0 END), 0) AS investigating_incidents,
                   COALESCE(SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END), 0)
                       AS resolved_incidents
            FROM incidents
            """
        ).fetchone()

    return render_template(
        "incidents.html",
        user=user,
        incidents=incident_rows,
        incident=None,
        notes=[],
        stats=stats,
        search=search,
        severity_filter=severity_filter,
        status_filter=status_filter,
        severities=INCIDENT_SEVERITIES,
        incident_statuses=INCIDENT_STATUSES,
    )


@app.route("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    with get_db() as conn:
        incident = conn.execute(
            """
            SELECT i.id, i.title, i.description, i.severity, i.status,
                   i.created_at, i.updated_at, i.alert_id,
                   COALESCE(u.full_name, u.username, '—') AS created_by_name
            FROM incidents AS i
            LEFT JOIN users AS u ON u.id = i.created_by
            WHERE i.id = ?
            """,
            (incident_id,),
        ).fetchone()
        if incident is None:
            abort(404)
        notes = conn.execute(
            """
            SELECT n.id, n.note, n.created_at,
                   COALESCE(u.full_name, u.username, 'Former user') AS author_name
            FROM incident_notes AS n
            LEFT JOIN users AS u ON u.id = n.author_id
            WHERE n.incident_id = ?
            ORDER BY datetime(n.created_at), n.id
            """,
            (incident_id,),
        ).fetchall()

    return render_template(
        "incidents.html",
        user=user,
        incidents=[],
        incident=incident,
        notes=notes,
        stats=None,
        search="",
        severity_filter="",
        status_filter="",
        severities=INCIDENT_SEVERITIES,
        incident_statuses=INCIDENT_STATUSES,
    )


@app.route("/incidents/<int:incident_id>/notes", methods=["POST"])
def add_incident_note(incident_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    note = request.form.get("note", "").strip()
    if not note:
        abort(400, description="Investigation note is required.")
    if len(note) > 2000:
        abort(400, description="Investigation notes must be 2,000 characters or fewer.")

    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
        timespec="microseconds"
    )
    with get_db() as conn:
        if conn.execute(
            "SELECT 1 FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone() is None:
            abort(404)
        conn.execute(
            """
            INSERT INTO incident_notes (incident_id, note, author_id, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (incident_id, note, user["id"], now),
        )
        conn.execute(
            "UPDATE incidents SET updated_at = ? WHERE id = ?",
            (now, incident_id),
        )
    flash("Investigation note added.", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/incidents/<int:incident_id>/status", methods=["POST"])
def update_incident_status(incident_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    status = request.form.get("status", "").strip()
    if status not in INCIDENT_STATUSES:
        abort(400, description="Choose a valid incident status.")
    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
        timespec="microseconds"
    )
    with get_db() as conn:
        cursor = conn.execute(
            "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
            (status, now, incident_id),
        )
        if cursor.rowcount == 0:
            abort(404)
    flash(f"Incident #{incident_id} status updated to {status}.", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/incidents/from-alert/<int:alert_id>", methods=["POST"])
def create_incident_from_alert(alert_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))
    if user["role"] not in {"analyst", "admin"}:
        abort(403, description="Your account is not authorized to create incidents from alerts.")

    now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
        timespec="microseconds"
    )
    with get_db() as conn:
        alert = conn.execute(
            """
            SELECT id, alert_type, severity, description
            FROM alerts
            WHERE id = ?
            """,
            (alert_id,),
        ).fetchone()
        if alert is None:
            abort(404)

        existing = conn.execute(
            "SELECT id FROM incidents WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        if existing is not None:
            incident_id = existing["id"]
            created = False
        else:
            severity = (
                "Medium" if alert["severity"] == "Moderate" else alert["severity"]
            )
            cursor = conn.execute(
                """
                INSERT INTO incidents
                    (title, description, severity, status, created_at, updated_at,
                     created_by, alert_id)
                VALUES (?, ?, ?, 'Open', ?, ?, ?, ?)
                ON CONFLICT(alert_id) WHERE alert_id IS NOT NULL DO NOTHING
                """,
                (
                    f"Alert #{alert_id}: {alert['alert_type']}",
                    alert["description"],
                    severity if severity in INCIDENT_SEVERITIES else "Medium",
                    now,
                    now,
                    user["id"],
                    alert_id,
                ),
            )
            if cursor.rowcount:
                incident_id = cursor.lastrowid
                created = True
            else:
                existing = conn.execute(
                    "SELECT id FROM incidents WHERE alert_id = ?", (alert_id,)
                ).fetchone()
                incident_id = existing["id"]
                created = False

    if created:
        flash(f"Incident #{incident_id} created from alert #{alert_id}.", "success")
    else:
        flash(f"Alert #{alert_id} is already linked to incident #{incident_id}.", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/alerts")
def alerts():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))

    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()
    search = request.args.get("q", "").strip()[:100]
    if severity_filter not in {"Low", "Medium", "High", "Critical"}:
        severity_filter = ""
    if status_filter not in {"New", "Acknowledged", "Resolved"}:
        status_filter = ""

    clauses = []
    parameters = []
    if severity_filter:
        if severity_filter == "Medium":
            clauses.append("a.severity IN ('Medium', 'Moderate')")
        else:
            clauses.append("a.severity = ?")
            parameters.append(severity_filter)
    if status_filter:
        clauses.append("a.status = ?")
        parameters.append("Active" if status_filter == "New" else status_filter)
    if search:
        pattern = f"%{search}%"
        clauses.append(
            "(CAST(a.id AS TEXT) LIKE ? OR a.alert_type LIKE ? "
            "OR a.source_ip LIKE ? OR a.description LIKE ?)"
        )
        parameters.extend((pattern, pattern, pattern, pattern))

    alert_query = """
        SELECT a.id, a.alert_type, a.source_ip, a.severity, a.description,
               a.status, a.created_at, i.id AS incident_id
        FROM alerts AS a
        LEFT JOIN incidents AS i ON i.alert_id = a.id
    """
    if clauses:
        alert_query += " WHERE " + " AND ".join(clauses)
    alert_query += " ORDER BY datetime(a.created_at) DESC, a.id DESC LIMIT 300"

    with get_db() as conn:
        alert_rows = conn.execute(alert_query, parameters).fetchall()
        stats = conn.execute(
            """
            SELECT COUNT(*) AS total_alerts,
                   COALESCE(SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), 0)
                       AS critical_alerts,
                   COALESCE(SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END), 0)
                       AS high_alerts,
                   COALESCE(SUM(CASE WHEN status != 'Resolved' THEN 1 ELSE 0 END), 0)
                       AS unresolved_alerts
            FROM alerts
            """
        ).fetchall()
        latest_alert_id = conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM alerts"
        ).fetchone()[0]

    return render_template(
        "alerts.html",
        user=user,
        alerts=alert_rows,
        stats=stats[0],
        severity_filter=severity_filter,
        status_filter=status_filter,
        search=search,
        latest_alert_id=latest_alert_id,
    )


@app.route("/api/alerts/new")
def new_alerts():
    user = authenticated_user()
    if user is None:
        return jsonify(error="authentication_required"), 401

    after_id_value = request.args.get("after_id", "")
    if (
        not after_id_value.isascii()
        or not after_id_value.isdecimal()
        or len(after_id_value) > 18
    ):
        return jsonify(error="invalid_after_id"), 400
    after_id = int(after_id_value)

    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, alert_type, severity, description, status, created_at
            FROM alerts
            WHERE id > ?
            ORDER BY id ASC
            LIMIT 50
            """,
            (after_id,),
        ).fetchall()
        stats = conn.execute(
            """
            SELECT COUNT(*) AS total_alerts,
                   COALESCE(SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), 0)
                       AS critical_alerts,
                   COALESCE(SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END), 0)
                       AS high_alerts,
                   COALESCE(SUM(CASE WHEN status != 'Resolved' THEN 1 ELSE 0 END), 0)
                       AS unresolved_alerts
            FROM alerts
            """
        ).fetchone()

    return jsonify(
        alerts=[dict(row) for row in rows],
        stats=dict(stats),
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def update_alert_status(alert_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))
    if user["role"] not in {"analyst", "admin"}:
        abort(403, description="Your account is not authorized to update alerts.")

    requested_status = request.form.get("status", "").strip()
    if requested_status not in {"Acknowledged", "Resolved"}:
        abort(400, description="Choose a valid alert status.")

    with get_db() as conn:
        alert = conn.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
        if alert is None:
            abort(404)

        current_status = alert["status"]
        allowed_transitions = {
            "Active": {"Acknowledged", "Resolved"},
            "Acknowledged": {"Resolved"},
            "Resolved": set(),
        }
        if requested_status == current_status:
            flash(f"Alert is already {current_status.lower()}.", "success")
            return redirect(url_for("alerts"))
        if requested_status not in allowed_transitions.get(current_status, set()):
            abort(
                400,
                description=f"Cannot change an alert from {current_status} to {requested_status}.",
            )

        conn.execute(
            "UPDATE alerts SET status = ? WHERE id = ? AND status = ?",
            (requested_status, alert_id, current_status),
        )

    flash(f"Alert #{alert_id} marked {requested_status.lower()}.", "success")
    return redirect(url_for("alerts"))


@app.route("/users")
def users():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))
    if user["role"] != "admin":
        abort(403, description="Administrator access is required.")

    search = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "").strip()
    status_filter = request.args.get("status", "").strip()
    if len(search) > 100:
        abort(400, description="Search must be 100 characters or fewer.")
    if role_filter not in {"", "admin", "analyst"}:
        abort(400, description="Choose a valid user role.")
    if status_filter not in {"", "active", "inactive"}:
        abort(400, description="Choose a valid account status.")

    clauses = []
    parameters = []
    if search:
        escaped_search = (
            search.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        pattern = f"%{escaped_search}%"
        clauses.append(
            "(full_name LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' "
            "OR email LIKE ? ESCAPE '\\')"
        )
        parameters.extend((pattern, pattern, pattern))
    if role_filter:
        clauses.append("role = ?")
        parameters.append(role_filter)
    if status_filter:
        clauses.append("is_active = ?")
        parameters.append(1 if status_filter == "active" else 0)

    query = """
        SELECT id, full_name, username, email, role, is_active, created_at
        FROM users
    """
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id"

    with get_db() as conn:
        user_rows = conn.execute(query, parameters).fetchall()

    return render_template(
        "users.html",
        user=user,
        users=user_rows,
        search=search,
        role_filter=role_filter,
        status_filter=status_filter,
    )


@app.route("/users/create", methods=["POST"])
def create_user():
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))
    if user["role"] != "admin":
        abort(403, description="Administrator access is required.")

    full_name = request.form.get("full_name", "").strip()
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not all((full_name, username, email, password)):
        flash("Complete all fields to create the account.", "error")
        return redirect(url_for("users"))
    if len(full_name) > 120 or len(username) > 80 or len(email) > 254:
        flash("One or more fields exceed the allowed length.", "error")
        return redirect(url_for("users"))
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        flash("Enter a valid email address.", "error")
        return redirect(url_for("users"))
    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "error")
        return redirect(url_for("users"))

    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO users
                    (full_name, username, email, password_hash, role,
                     is_active, created_at)
                VALUES (?, ?, ?, ?, 'analyst', 1, ?)
                """,
                (
                    full_name,
                    username,
                    email,
                    generate_password_hash(password),
                    datetime.now(timezone.utc).replace(tzinfo=None).isoformat(
                        timespec="seconds"
                    ),
                ),
            )
    except sqlite3.IntegrityError:
        flash("That username or email is already in use.", "error")
        return redirect(url_for("users"))

    flash(f"Security Analyst account '{username}' created.", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/update", methods=["POST"])
def update_user(user_id):
    user = authenticated_user()
    if user is None:
        return redirect(url_for("home"))
    if user["role"] != "admin":
        abort(403, description="Administrator access is required.")

    requested_role = request.form.get("role", "").strip()
    requested_active = request.form.get("is_active", "").strip()
    if requested_role not in {"admin", "analyst"}:
        abort(400, description="Choose a valid user role.")
    if requested_active not in {"0", "1"}:
        abort(400, description="Choose a valid account status.")

    active_value = int(requested_active)
    with get_db() as conn:
        target = conn.execute(
            "SELECT id, role, is_active FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if target is None:
            abort(404)
        if target["id"] == user["id"] and (
            requested_role != "admin" or active_value != 1
        ):
            abort(400, description="You cannot remove your own administrator access or deactivate your account.")
        if (
            target["role"] == "admin"
            and target["is_active"]
            and (requested_role != "admin" or active_value != 1)
        ):
            active_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()[0]
            if active_admins <= 1:
                abort(400, description="At least one active administrator must remain.")

        conn.execute(
            "UPDATE users SET role = ?, is_active = ? WHERE id = ?",
            (requested_role, active_value, user_id),
        )

    flash(f"User #{user_id} was updated.", "success")
    return redirect(url_for("users"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have logged out successfully.", "success")
    return redirect(url_for("home"))


initialize_database()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )
