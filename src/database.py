"""
Database Module
SQLite persistence for detected phishing domains.
Zero-config, single-file database.
"""

import sqlite3
import json
import logging
import os

from src import config

logger = logging.getLogger("phishing_detector.database")

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS detected_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    matched_brand TEXT,
    heuristic_score REAL,
    ml_probability REAL,
    final_score REAL,
    risk_level TEXT,
    is_phishing BOOLEAN,
    gsb_flagged BOOLEAN DEFAULT 0,
    vt_flagged BOOLEAN DEFAULT 0,
    vt_malicious_count INTEGER DEFAULT 0,
    urlhaus_flagged BOOLEAN DEFAULT 0,
    domain_age_days INTEGER DEFAULT -1,
    cert_issuer TEXT,
    cert_validity_days INTEGER,
    prefilter_signals TEXT,
    features_json TEXT
);
"""

CREATE_INDEXES_SQL = [
    "CREATE INDEX IF NOT EXISTS idx_risk ON detected_domains(risk_level);",
    "CREATE INDEX IF NOT EXISTS idx_date ON detected_domains(detected_at);",
    "CREATE INDEX IF NOT EXISTS idx_phishing ON detected_domains(is_phishing);",
    "CREATE INDEX IF NOT EXISTS idx_domain ON detected_domains(domain);",
]


class Database:
    """SQLite database for storing detection results."""

    def __init__(self, db_path=None):
        self.db_path = db_path or config.DATABASE_PATH
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        logger.info(f"[+] Database initialized at {self.db_path}")

    def _init_schema(self):
        """Create tables and indexes if they don't exist."""
        cursor = self.conn.cursor()
        cursor.execute(CREATE_TABLE_SQL)
        for idx_sql in CREATE_INDEXES_SQL:
            cursor.execute(idx_sql)
        self.conn.commit()

    def insert_detection(self, detection):
        """Insert a detection result.

        Args:
            detection: dict with all fields to store.

        Returns:
            int: The row ID of the inserted record, or None on error.
        """
        sql = """
        INSERT INTO detected_domains (
            domain, matched_brand, heuristic_score, ml_probability,
            final_score, risk_level, is_phishing,
            gsb_flagged, vt_flagged, vt_malicious_count,
            urlhaus_flagged, domain_age_days,
            cert_issuer, cert_validity_days,
            prefilter_signals, features_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        values = (
            detection.get("domain", ""),
            detection.get("matched_brand", ""),
            detection.get("heuristic_score", 0),
            detection.get("ml_probability", -1),
            detection.get("final_score", 0),
            detection.get("risk_level", "LOW"),
            detection.get("is_phishing", False),
            detection.get("gsb_flagged", False),
            detection.get("vt_flagged", False),
            detection.get("vt_malicious_count", 0),
            detection.get("urlhaus_flagged", False),
            detection.get("domain_age_days", -1),
            detection.get("cert_issuer", ""),
            detection.get("cert_validity_days", -1),
            json.dumps(detection.get("prefilter_signals", [])),
            json.dumps(detection.get("features", {})),
        )
        try:
            cursor = self.conn.execute(sql, values)
            self.conn.commit()
            return cursor.lastrowid
        except sqlite3.Error as e:
            logger.error(f"DB insert error: {e}")
            return None

    def get_recent_detections(self, limit=50, risk_level=None):
        """Get recent detections, optionally filtered by risk level."""
        sql = "SELECT * FROM detected_domains"
        params = []
        if risk_level:
            sql += " WHERE risk_level = ?"
            params.append(risk_level)
        sql += " ORDER BY detected_at DESC LIMIT ?"
        params.append(limit)
        cursor = self.conn.execute(sql, params)
        return [dict(row) for row in cursor.fetchall()]

    def get_unflagged_historical_detections(self, hours_from=1440, hours_to=2160, limit=50):
        """Get domains detected within a specific historical window (between X and Y hours ago)
        that were NOT flagged by external sources, sorted by highest ML probability.
        
        Args:
            hours_from: Start of timeframe in hours ago (younger boundary, e.g. 1440 = 60 days ago)
            hours_to: End of timeframe in hours ago (older boundary, e.g. 2160 = 90 days ago)
            limit: Maximum number of domains to return
        """
        sql = """
        SELECT * FROM detected_domains
        WHERE detected_at <= datetime('now', ?)
          AND detected_at >= datetime('now', ?)
          AND (gsb_flagged = 0 AND vt_flagged = 0 AND urlhaus_flagged = 0)
          AND risk_level IN ('SUSPICIOUS', 'HIGHLY-SUSPICIOUS')
        ORDER BY ml_probability DESC, final_score DESC
        LIMIT ?
        """
        modifier_start = f"-{hours_from} hours"
        modifier_end = f"-{hours_to} hours"
        cursor = self.conn.execute(sql, (modifier_start, modifier_end, limit))
        return [dict(row) for row in cursor.fetchall()]

    def update_external_flags(self, domain_id, gsb_flagged, vt_flagged, vt_malicious_count, urlhaus_flagged):
        """Update the external threat intel flags for a previously captured domain."""
        sql = """
        UPDATE detected_domains 
        SET gsb_flagged = ?, vt_flagged = ?, vt_malicious_count = ?, urlhaus_flagged = ?
        WHERE id = ?
        """
        try:
            self.conn.execute(sql, (gsb_flagged, vt_flagged, vt_malicious_count, urlhaus_flagged, domain_id))
            self.conn.commit()
        except sqlite3.Error as e:
            logger.error(f"DB update error: {e}")

    def get_statistics(self):
        """Get summary statistics of all detections."""
        cursor = self.conn.cursor()

        total = cursor.execute(
            "SELECT COUNT(*) FROM detected_domains"
        ).fetchone()[0]

        phishing = cursor.execute(
            "SELECT COUNT(*) FROM detected_domains WHERE is_phishing = 1"
        ).fetchone()[0]

        by_risk = {}
        for row in cursor.execute(
            "SELECT risk_level, COUNT(*) as cnt FROM detected_domains "
            "GROUP BY risk_level ORDER BY cnt DESC"
        ):
            by_risk[row[0]] = row[1]

        return {
            "total_detections": total,
            "phishing_count": phishing,
            "by_risk_level": by_risk,
        }

    def get_confirmed_statistics(self):
        """Cross-tabulate model predictions vs external threat intelligence flags.

        Returns a dict with:
          - total_in_db          : all records
          - model_flagged        : is_phishing = 1 (SUSPICIOUS + HIGHLY-SUSPICIOUS)
          - externally_confirmed : flagged by at least one external API
          - confirmed_by_model   : both is_phishing=1 AND flagged externally
          - model_only           : is_phishing=1 but NOT confirmed externally (potential FP)
          - external_only        : flagged externally but is_phishing=0 (missed by model)
          - gsb_count            : flagged by Google Safe Browsing
          - vt_count             : flagged by VirusTotal
          - urlhaus_count        : flagged by URLhaus
          - confirmed_by_risk    : externally confirmed count per risk level
        """
        c = self.conn.cursor()

        total = c.execute("SELECT COUNT(*) FROM detected_domains").fetchone()[0]

        model_flagged = c.execute(
            "SELECT COUNT(*) FROM detected_domains WHERE is_phishing = 1"
        ).fetchone()[0]

        ext_any = "(gsb_flagged = 1 OR vt_flagged = 1 OR urlhaus_flagged = 1)"

        externally_confirmed = c.execute(
            f"SELECT COUNT(*) FROM detected_domains WHERE {ext_any}"
        ).fetchone()[0]

        confirmed_by_model = c.execute(
            f"SELECT COUNT(*) FROM detected_domains WHERE is_phishing = 1 AND {ext_any}"
        ).fetchone()[0]

        model_only = c.execute(
            f"SELECT COUNT(*) FROM detected_domains WHERE is_phishing = 1 AND NOT {ext_any}"
        ).fetchone()[0]

        external_only = c.execute(
            f"SELECT COUNT(*) FROM detected_domains WHERE is_phishing = 0 AND {ext_any}"
        ).fetchone()[0]

        gsb_count = c.execute(
            "SELECT COUNT(*) FROM detected_domains WHERE gsb_flagged = 1"
        ).fetchone()[0]

        vt_count = c.execute(
            "SELECT COUNT(*) FROM detected_domains WHERE vt_flagged = 1"
        ).fetchone()[0]

        urlhaus_count = c.execute(
            "SELECT COUNT(*) FROM detected_domains WHERE urlhaus_flagged = 1"
        ).fetchone()[0]

        confirmed_by_risk = {}
        for row in c.execute(
            f"SELECT risk_level, COUNT(*) FROM detected_domains "
            f"WHERE {ext_any} GROUP BY risk_level ORDER BY COUNT(*) DESC"
        ):
            confirmed_by_risk[row[0]] = row[1]

        return {
            "total_in_db": total,
            "model_flagged": model_flagged,
            "externally_confirmed": externally_confirmed,
            "confirmed_by_model": confirmed_by_model,
            "model_only": model_only,
            "external_only": external_only,
            "gsb_count": gsb_count,
            "vt_count": vt_count,
            "urlhaus_count": urlhaus_count,
            "confirmed_by_risk": confirmed_by_risk,
        }

    def export_csv(self, filepath):
        """Export all detections to a CSV file."""
        import csv

        cursor = self.conn.execute("SELECT * FROM detected_domains ORDER BY detected_at DESC")
        rows = cursor.fetchall()

        if not rows:
            logger.warning("No detections to export.")
            return

        columns = [desc[0] for desc in cursor.description]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(columns)
            for row in rows:
                writer.writerow(row)

        logger.info(f"[+] Exported {len(rows)} detections to {filepath}")

    def close(self):
        """Close the database connection."""
        self.conn.close()
