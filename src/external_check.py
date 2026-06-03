"""
External Verification Module
Cross-checks suspicious domains against external threat intelligence:
  - Google Safe Browsing API v4
  - VirusTotal API v3
  - WHOIS domain age
Includes rate limiting to respect API quotas.
"""

import time
import logging
import threading
from collections import deque
from datetime import datetime

import requests

from src import config

logger = logging.getLogger("phishing_detector.external_check")


class RateLimiter:
    """Simple sliding-window rate limiter with optional priority bypass."""

    def __init__(self, max_requests, period_seconds=60):
        self.max_requests = max_requests
        self.period = period_seconds
        self.timestamps = deque()
        self._lock = threading.Lock()

    def acquire(self):
        """Try to acquire a rate limit token. Returns True if allowed.
        Thread-safe via self._lock.
        """
        with self._lock:
            now = time.time()
            while self.timestamps and now - self.timestamps[0] > self.period:
                self.timestamps.popleft()
            if len(self.timestamps) < self.max_requests:
                self.timestamps.append(now)
                return True
            return False

    def wait_and_acquire(self, timeout=30):
        """Block until a rate limit token is available (up to timeout seconds).
        Used for high-priority domains that should NOT be silently skipped.
        """
        deadline = time.time() + timeout
        while not self.acquire():
            if time.time() >= deadline:
                return False
            time.sleep(0.5)
        return True


class ExternalVerifier:
    """Cross-checks suspicious domains against external threat intelligence APIs.

    Integrates with:
      - Google Safe Browsing API v4
      - VirusTotal API v3
      - WHOIS domain age lookup

    Each API call is rate-limited to respect free-tier quotas.
    """

    def __init__(self):
        """Initialize rate limiters for each external service."""
        self._vt_limiter = RateLimiter(config.VT_REQUESTS_PER_MINUTE, 60)
        self._gsb_limiter = RateLimiter(config.GSB_REQUESTS_PER_MINUTE, 60)
        self._whois_limiter = RateLimiter(config.WHOIS_REQUESTS_PER_MINUTE, 60)

    def check_google_safe_browsing(self, domain):
        """Check domain against Google Safe Browsing API v4.

        Returns:
            (is_flagged: bool, details: list)
        """
        if not config.GOOGLE_SAFE_BROWSING_API_KEY:
            return False, [{"error": "missing_api_key"}]

        if not self._gsb_limiter.acquire():
            logger.debug("GSB rate limit reached, skipping.")
            return False, [{"error": "rate_limited"}]

        url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {
                "clientId": "phishing-detector",
                "clientVersion": "1.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [
                    {"url": f"http://{domain}"},
                    {"url": f"https://{domain}"},
                ],
            },
        }
        params = {"key": config.GOOGLE_SAFE_BROWSING_API_KEY}

        try:
            resp = requests.post(url, json=payload, params=params, timeout=10)
            resp.raise_for_status()
            matches = resp.json().get("matches", [])
            is_flagged = len(matches) > 0
            if is_flagged:
                logger.info(f"[GSB] {domain} flagged: {len(matches)} match(es)")
            return is_flagged, matches
        except requests.RequestException as e:
            logger.warning(f"[GSB] API error for {domain}: {e}")
            return False, [{"error": "request_error"}]

    def check_virustotal(self, domain):
        """Check domain against VirusTotal API v3.

        Returns:
            (is_flagged: bool, stats: dict)
        """
        if not config.VIRUSTOTAL_API_KEY:
            return False, {"error": "missing_api_key"}

        if not self._vt_limiter.acquire():
            logger.debug("VT rate limit reached, skipping.")
            return False, {"error": "rate_limited"}

        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}

        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get(
                    "last_analysis_stats", {}
                )
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                is_flagged = (malicious + suspicious) > 0
                if is_flagged:
                    logger.info(
                        f"[VT] {domain} flagged: {malicious} malicious, "
                        f"{suspicious} suspicious"
                    )
                return is_flagged, stats
            elif resp.status_code == 404:
                return False, {"note": "domain not found in VT"}
            else:
                logger.warning(f"[VT] API returned {resp.status_code} for {domain}")
                return False, {}
        except requests.RequestException as e:
            logger.warning(f"[VT] API error for {domain}: {e}")
            return False, {"error": "request_error"}

    def check_urlhaus(self, domain):
        """Check domain against URLhaus API.
        
        Returns:
            (is_flagged: bool, details: dict)
        """
        # URLhaus host check doesn't require an API key for basic lookups
        url = config.URLHAUS_API_URL
        payload = {'host': domain}
        headers = {
            'User-Agent': 'PhishingDetector/1.0',
        }
        if config.URLHAUS_API_KEY:
            headers['Auth-Key'] = config.URLHAUS_API_KEY

        try:
            resp = requests.post(url, data=payload, headers=headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                status = data.get("query_status", "")
                if status == "ok":
                    # Host found in URLhaus
                    blacklisted = data.get("blacklisted", "no") == "yes"
                    if blacklisted:
                        logger.info(f"[URLhaus] {domain} is blacklisted!")
                    return blacklisted, data
                return False, {"status": status}
            else:
                return False, {"error": f"HTTP {resp.status_code}"}
        except Exception as e:
            logger.debug(f"[URLhaus] API error for {domain}: {e}")
            return False, {"error": "request_error"}

    def check_domain_age(self, domain):
        """Check domain registration age via WHOIS.

        Returns:
            age in days (int), or -1 if unknown.
        """
        if not self._whois_limiter.acquire():
            logger.debug("WHOIS rate limit reached, skipping.")
            return -1

        try:
            import whois
            w = whois.whois(domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                age_days = (datetime.now() - creation).days
                if age_days < 30:
                    logger.info(
                        f"[WHOIS] {domain} is only {age_days} days old!"
                    )
                return age_days
            else:
                logger.debug(f"[WHOIS] No creation date in record for {domain}")
        except ConnectionError as e:
            logger.warning(f"[WHOIS] Network error for {domain}: {e}")
        except TimeoutError as e:
            logger.warning(f"[WHOIS] Timeout for {domain}: {e}")
        except OSError as e:
            # Socket-level errors (DNS resolution, connection refused, etc.)
            logger.warning(f"[WHOIS] Connection failed for {domain}: {e}")
        except Exception as e:
            # Other errors (parsing failures, unsupported TLD, etc.)
            error_msg = str(e).lower()
            if any(kw in error_msg for kw in ("connect", "timeout", "socket", "network", "getaddrinfo")):
                logger.warning(f"[WHOIS] Network-related error for {domain}: {e}")
            else:
                logger.debug(f"[WHOIS] Lookup failed for {domain} (likely unsupported TLD or no record): {e}")

        return -1

    def verify(self, domain, check_gsb=True, check_vt=True, check_whois=True, check_urlhaus=True, priority=False):
        """Run all external checks on a domain.

        Args:
            domain: Domain to check.
            check_gsb/check_vt/check_whois/check_urlhaus: toggle individual checks.
            priority: If True, use wait_and_acquire for rate limiters instead of
                      silently skipping. Used for HIGHLY-SUSPICIOUS domains.

        Returns:
            dict with results from each source.
        """
        results: dict = {
            "gsb_flagged": False,
            "gsb_details": [],
            "vt_flagged": False,
            "vt_stats": {},
            "vt_malicious_count": 0,
            "urlhaus_flagged": False,
            "domain_age_days": -1,
        }

        if check_gsb:
            if priority:
                self._gsb_limiter.wait_and_acquire()
            flagged, details = self.check_google_safe_browsing(domain)
            results["gsb_flagged"] = flagged
            results["gsb_details"] = details

        if check_vt:
            if priority:
                self._vt_limiter.wait_and_acquire()
            flagged, stats = self.check_virustotal(domain)
            results["vt_flagged"] = flagged
            results["vt_stats"] = stats
            results["vt_malicious_count"] = stats.get("malicious", 0)

        if check_urlhaus:
            flagged, details = self.check_urlhaus(domain)
            results["urlhaus_flagged"] = flagged
            results["urlhaus_details"] = details

        if check_whois:
            results["domain_age_days"] = self.check_domain_age(domain)

        return results


# ─── module-level references ───

_default_verifier = ExternalVerifier()


def verify_external(domain, check_gsb=True, check_vt=True, check_whois=True, check_urlhaus=True):
    """Module-level convenience function using the default verifier instance."""
    return _default_verifier.verify(domain, check_gsb, check_vt, check_whois, check_urlhaus)


def check_google_safe_browsing(domain):
    """Module-level convenience function."""
    return _default_verifier.check_google_safe_browsing(domain)


def check_virustotal(domain):
    """Module-level convenience function."""
    return _default_verifier.check_virustotal(domain)


def check_urlhaus(domain):
    """Module-level convenience function."""
    return _default_verifier.check_urlhaus(domain)


def check_domain_age(domain):
    """Module-level convenience function."""
    return _default_verifier.check_domain_age(domain)
