"""
Reporter Module
Handles console output (colored alerts), structured logging, and report generation.
"""

import logging
import os
import json
import csv
import threading
from datetime import datetime
from logging.handlers import RotatingFileHandler

from src import config

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False


class Reporter:
    """Generates reports, manages session statistics, and handles logging setup.

    Responsibilities:
      - Configure application-wide logging (file + console)
      - Print colored alerts to the console for detected domains
      - Track detections during a session
      - Export reports to JSON and CSV formats
      - Print session summaries
    """

    # Risk level color mapping (Phish-Hook categories)
    _RISK_COLORS = {
        "HIGHLY-SUSPICIOUS": "RED",
        "SUSPICIOUS": "LIGHTRED_EX",
        "LIKELY": "LIGHTYELLOW_EX",
        "POTENTIAL": "YELLOW",
        "LEGITIMATE": "GREEN",
    }

    _RISK_EMOJIS = {
        "HIGHLY-SUSPICIOUS": "🚨",
        "SUSPICIOUS": "🔥",
        "LIKELY": "⚠️",
        "POTENTIAL": "🔶",
        "LEGITIMATE": "✓",
    }

    def __init__(self):
        """Initialize the reporter with an empty detection list."""
        self.session_start = datetime.now()
        self.detections = []
        self._file_lock = threading.Lock()
        os.makedirs(config.REPORT_DIR, exist_ok=True)

    @staticmethod
    def setup_logging():
        """Configure the application-wide logging (file + console)."""
        os.makedirs(config.LOG_DIR, exist_ok=True)

        root_logger = logging.getLogger("phishing_detector")
        root_logger.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))

        # File handler (rotating)
        log_file = os.path.join(config.LOG_DIR, "phishing_detector.log")
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.DEBUG)
        file_fmt = logging.Formatter(
            "%(asctime)s | %(name)s | %(levelname)s | %(message)s"
        )
        file_handler.setFormatter(file_fmt)

        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        console_handler.setFormatter(console_fmt)

        root_logger.addHandler(file_handler)
        root_logger.addHandler(console_handler)

        return root_logger

    @staticmethod
    def _risk_color(risk_level):
        """Get ANSI color for a risk level."""
        if not HAS_COLORAMA:
            return "", ""
        colors = {
            "HIGHLY-SUSPICIOUS": (Fore.RED + Style.BRIGHT, Style.RESET_ALL),
            "SUSPICIOUS": (Fore.LIGHTRED_EX, Style.RESET_ALL),
            "LIKELY": (Fore.LIGHTYELLOW_EX, Style.RESET_ALL),
            "POTENTIAL": (Fore.YELLOW, Style.RESET_ALL),
            "LEGITIMATE": (Fore.GREEN, Style.RESET_ALL),
        }
        return colors.get(risk_level, (Fore.WHITE, Style.RESET_ALL))

    def _print_alert(self, detection):
        """Print a formatted alert to the console for a detected domain."""
        risk = detection.get("risk_level", "LOW")
        domain = detection.get("domain", "?")
        h_score = detection.get("heuristic_score", 0)
        ml_prob = detection.get("ml_probability", -1)
        final = detection.get("final_score", 0)
        brand = detection.get("matched_brand", "")
        gsb = detection.get("gsb_flagged", False)
        gsb_details = detection.get("gsb_details", [])
        vt = detection.get("vt_flagged", False)
        vt_mal = detection.get("vt_malicious_count", 0)
        vt_stats = detection.get("vt_stats", {})
        urlhaus = detection.get("urlhaus_flagged", False)
        urlhaus_det = detection.get("urlhaus_details", {})
        age = detection.get("domain_age_days", -1)
        cert_issuer = detection.get("cert_issuer", "")
        signals = detection.get("prefilter_signals", [])

        prefix, suffix = self._risk_color(risk)
        risk_emoji = self._RISK_EMOJIS.get(risk, "")

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        print(f"\n{prefix}[{now}] {risk_emoji} {risk} | {domain}{suffix}")
        if brand:
            print(f"  ├── Brand: {brand}")
        print(f"  ├── Heuristic: {h_score}/100 | ML: {ml_prob:.4f} | Final: {final:.4f}")
        if cert_issuer:
            print(f"  ├── Cert issuer: {cert_issuer}")

        def _get_status_str(flagged, details, flagged_msg):
            # details can be a list (GSB) or dict (VT/URLhaus)
            if isinstance(details, list) and len(details) > 0 and isinstance(details[0], dict):
                err = details[0].get("error")
                if err == "rate_limited": return "  rate limit"
                if err == "missing_api_key": return " no API key"
                if err == "request_error": return " API error"
            elif isinstance(details, dict):
                err = details.get("error")
                if err == "rate_limited": return "  rate limit"
                if err == "missing_api_key": return " no API key"
                if err == "request_error" or str(err).startswith("HTTP"): return " API error"
            
            if flagged: return flagged_msg
            return "✓ clean/not found"

        gsb_str = _get_status_str(gsb, gsb_details, " flagged")
        vt_str = _get_status_str(vt, vt_stats, f" {vt_mal} engines")
        uh_str = _get_status_str(urlhaus, urlhaus_det, " blacklisted")

        print(f"  ├── GSB: {gsb_str} | VT: {vt_str} | URLhaus: {uh_str}")
        if age >= 0:
            print(f"  ├── Domain age: {age} days")
        if signals:
            print(f"  └── Signals: {', '.join(signals) if isinstance(signals, list) else signals}")
        else:
            print(f"  └── (no prefilter signals)")

    def add_detection(self, detection):
        """Track a detection for session reporting and print alert."""
        self.detections.append(detection)
        self._print_alert(detection)

        # Log highly-suspicious domains to a dedicated file for easy copy-paste/checking
        if detection.get("risk_level") == "HIGHLY-SUSPICIOUS":
            self._log_to_high_risk_file(detection.get("domain", ""))

    def _log_to_high_risk_file(self, domain):
        """Save high-risk domain to a simple text file for verification queue.
        Thread-safe via self._file_lock.
        """
        try:
            with self._file_lock:
                with open(config.HIGH_RISK_LOG, "a", encoding="utf-8") as f:
                    f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {domain}\n")
        except Exception as e:
            logging.getLogger("phishing_detector.reporter").error(f"Failed to write to high risk log: {e}")

    def get_session_summary(self):
        """Generate a summary of the current session."""
        elapsed = (datetime.now() - self.session_start).total_seconds()
        total = len(self.detections)
        by_risk = {}
        for d in self.detections:
            r = d.get("risk_level", "LOW")
            by_risk[r] = by_risk.get(r, 0) + 1

        elapsed_f: float = float(elapsed)
        return {
            "session_start": self.session_start.isoformat(),
            "duration_seconds": float(f"{elapsed_f:.1f}"),
            "total_flagged": total,
            "by_risk_level": by_risk,
        }

    def print_session_summary(self, stream_stats=None):
        """Print a session summary to console."""
        summary = self.get_session_summary()
        print("\n" + "=" * 60)
        print("  SESSION SUMMARY")
        print("=" * 60)
        if stream_stats:
            print(f"  Total certificates seen: {stream_stats.get('total_certs', '?')}")
            print(f"  Total domains processed: {stream_stats.get('total_domains', '?')}")
        print(f"  Domains flagged:         {summary['total_flagged']}")
        print(f"  Duration:                {summary['duration_seconds']}s")
        by_risk_level = summary.get("by_risk_level", {})
        if isinstance(by_risk_level, dict) and by_risk_level:
            print("  Breakdown by risk:")
            for risk, count in sorted(by_risk_level.items()):
                print(f"    {risk}: {count}")
        print("=" * 60)

    def export_json(self, filepath: str | None = None):
        """Export detections as JSON."""
        if filepath is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = os.path.join(config.REPORT_DIR, f"report_{ts}.json")

        data = {
            "session": self.get_session_summary(),
            "detections": self.detections,
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"\n[+] JSON report saved to {filepath}")

    def export_csv(self, filepath: str | None = None):
        """Export detections as CSV."""
        if filepath is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = os.path.join(config.REPORT_DIR, f"report_{ts}.csv")

        if not self.detections:
            print("[!] No detections to export.")
            return

        # Flatten nested structures for CSV
        flat = []
        for d in self.detections:
            row: dict = {str(k): v for k, v in d.items() if not isinstance(v, (dict, list))}
            row["prefilter_signals"] = json.dumps(d.get("prefilter_signals", []))
            flat.append(row)

        keys = flat[0].keys()
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(flat)
        print(f"[+] CSV report saved to {filepath}")


# ─── module-level function ───

def setup_logging():
    """Module-level convenience function for logging setup."""
    return Reporter.setup_logging()
