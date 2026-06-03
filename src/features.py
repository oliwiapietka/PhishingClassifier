"""
Feature Extraction Module
Computes a feature vector (22 features) for each suspicious domain.
Features are used by both the heuristic scorer and the ML classifier.

  - F1_levenshtein_min (float, computed inline)
  - F7_shannon_entropy (float, continuous value)
  - continuous/binary features: subdomain_count, hyphen_count, dot_count,
    vowel_ratio, consonant_cluster_max, special_char_count, brand_keyword_count,
    is_numeric_subdomain, cert_validity_days, is_short_cert
  - F6_suspicious_keywords - pure lexical signal
  - All features trainable offline (no cert_info dependency for binary features)
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

import Levenshtein
import tldextract

try:
    import ahocorasick  # type: ignore[import-not-found]  # pyahocorasick is a C extension without type stubs
    _HAS_AHOCORASICK = True
except ImportError:
    _HAS_AHOCORASICK = False

from src import config
from src.utils import shannon_entropy as _shannon_entropy


class FeatureExtractor:
    """Extracts a 22-dimensional numerical feature vector from a domain.

    Features span structural, linguistic, TLD, brand-matching,
    certificate, and statistical categories. Designed to be
    trainable in both offline (no cert_info) and online (full cert_info)
    contexts without feature mismatch.
    """

    # 22 features - ordered list used as canonical column order for ML
    FEATURE_COLUMNS = [
        "F1_levenshtein_min",       # float [0-1]: normalized similarity to closest brand
        "F2_deeply_nested",         # binary: many subdomain levels (>=3 dots in subdomain)
        "F3_issued_from_free_CA",   # binary: Let's Encrypt / ZeroSSL etc.  (0 offline)
        "F4_suspicious_tld",        # binary: risky TLD (.tk, .xyz, etc.)
        "F5_inner_tld",             # binary: TLD string embedded in subdomain
        "F6_suspicious_keywords",   # binary: login/secure/verify in domain (pure lexical)
        "F7_shannon_entropy",       # float: Shannon entropy of domain base (continuous)
        "F8_hyphens",               # binary: >=2 hyphens
        # --- Additional continuous structural features ---
        "domain_length",            # int: full domain string length
        "digit_ratio",              # float: proportion of digits in full domain
        "subdomain_count",          # int: number of subdomain labels (dots in subdomain)
        "hyphen_count",             # int: total hyphens in full domain (continuous F8)
        "dot_count",                # int: total dots in full domain
        "vowel_ratio",              # float: vowel proportion (low = DGA-like)
        "consonant_cluster_max",    # int: max consecutive consonants (DGA indicator)
        "special_char_count",       # int: non-alnum chars excluding . and -
        "brand_keyword_count",      # int: how many distinct brand keywords in domain
        "is_numeric_subdomain",     # binary: IP-like pattern in subdomain
        # --- Certificate features (0 when no cert_info) ---
        "cert_validity_days",       # int: SSL cert validity period (0 if unknown)
        "is_short_cert",            # binary: cert valid < 90 days (strong indicator)
        # --- Trust signals ---
        "is_whitelisted",           # binary: domain on trusted infra whitelist
        "is_reputable_issuer",      # binary: cert issued by known reputable CA
    ]

    # Vowels for vowel_ratio calculation
    VOWELS = set("aeiouy")

    def __init__(self):
        """Initialize the extractor with an Aho-Corasick automaton for brands."""
        self._brand_automaton = self._build_brand_automaton()

    @staticmethod
    def _build_brand_automaton():
        """Build Aho-Corasick automaton for O(N+M) brand matching."""
        if not _HAS_AHOCORASICK:
            return None
        A = ahocorasick.Automaton()
        for idx, brand in enumerate(config.MONITORED_BRANDS):
            A.add_word(brand.lower(), (idx, brand.lower()))
        A.make_automaton()
        return A

    def _count_brands_in_domain(self, full_domain: str) -> int:
        """Count distinct brand keywords in a domain using Aho-Corasick.
        Falls back to simple iteration if ahocorasick is unavailable."""
        if self._brand_automaton is not None:
            brands_found = set()
            for _, (_, brand) in self._brand_automaton.iter(full_domain):
                brands_found.add(brand)
            return len(brands_found)
        else:
            return sum(1 for brand in config.MONITORED_BRANDS if str(brand) in full_domain)

    @staticmethod
    def shannon_entropy(text: str) -> float:
        """Shannon entropy of a string. High entropy -> random/DGA domain.
        Delegates to src.utils.shannon_entropy for a single implementation."""
        return _shannon_entropy(text)

    @staticmethod
    def is_free_ca(issuer_org: str) -> bool:
        """Check if the issuer is a free Certificate Authority (F3)."""
        if not issuer_org:
            return False
        issuer_lower = issuer_org.lower()
        return any(ca in issuer_lower for ca in config.FREE_CAS)

    @staticmethod
    def has_inner_tld(domain: str) -> bool:
        """Check for popular TLD strings embedded in subdomains (F5).
        E.g. paypal.com.secure-update.tk -> '.com' in subdomain.
        Uses config.INNER_TLDS for easy maintenance.
        """
        ext = tldextract.extract(domain)
        subdomain = ext.subdomain.lower()
        return any(tld in subdomain for tld in config.INNER_TLDS)

    @staticmethod
    def _max_consonant_cluster(text: str) -> int:
        """Find the maximum run of consecutive consonants in text.
        DGA domains often have unpronounceable consonant clusters.
        """
        vowels = FeatureExtractor.VOWELS
        max_run = 0
        current_run = 0
        for ch in text.lower():
            if ch.isalpha() and ch not in vowels:
                current_run += 1
                max_run = max(max_run, current_run)
            else:
                current_run = 0
        return max_run

    @staticmethod
    def _levenshtein_similarity(domain_base: str, brands: list) -> float:
        """Compute normalised minimum Levenshtein similarity to any brand.

        Returns a float in [0, 1]:
          1.0 = domain_base is identical to a brand (skipped - not suspicious)
          High value (~0.8-0.95) = likely typosquat
          Low value = no similarity

        Proportional distance rules (same as prefilter):
          brand < 6 chars: effective_max = 1
          brand < 8 chars: effective_max = 2
          else:            effective_max = LEVENSHTEIN_MAX_DISTANCE (2)
        """
        if not domain_base or not brands:
            return 0.0

        best_sim = 0.0
        max_dist = config.LEVENSHTEIN_MAX_DISTANCE

        for brand in brands:
            brand = str(brand)
            if len(brand) < 6:
                effective_max = min(max_dist, 1)
            elif len(brand) < 8:
                effective_max = min(max_dist, 2)
            else:
                effective_max = max_dist

            # Skip if length difference is too large
            if abs(len(domain_base) - len(brand)) > effective_max + 1:
                continue

            dist = Levenshtein.distance(domain_base, brand)

            # Distance 0 = exact match = legitimate (e.g. paypal.com itself)
            if dist == 0:
                continue

            if dist <= effective_max:
                max_len = max(len(domain_base), len(brand), 1)
                sim = 1.0 - (dist / max_len)
                best_sim = max(best_sim, sim)

        return round(best_sim, 4)

    @staticmethod
    def _cert_validity_days(cert_info: dict) -> int:
        """Extract certificate validity period in days from cert_info.

        Looks for 'not_before' and 'not_after' ISO strings or timestamps.
        Returns 0 if cert_info is missing or parsing fails.
        """
        if not cert_info:
            return 0
        try:
            not_before = cert_info.get("not_before") or cert_info.get("valid_from")
            not_after = cert_info.get("not_after") or cert_info.get("valid_to")

            if not not_before or not not_after:
                return 0

            # Handle both ISO string and Unix timestamp
            if isinstance(not_before, (int, float)):
                dt_before = datetime.fromtimestamp(not_before, tz=timezone.utc)
                dt_after = datetime.fromtimestamp(not_after, tz=timezone.utc)
            else:
                dt_before = datetime.fromisoformat(str(not_before).rstrip("Z"))
                dt_after = datetime.fromisoformat(str(not_after).rstrip("Z"))

            delta = (dt_after - dt_before).days
            return max(0, delta)
        except Exception:
            return 0

    def extract(
        self,
        domain: str,
        cert_info: Optional[dict] = None,
        prefilter_results: Optional[dict] = None,
    ) -> dict:
        """Extract the 22-feature vector from a domain.

        Args:
            domain: Full domain string (e.g. 'secure-login.paypal.tk')
            cert_info: dict with certificate metadata (optional).
                       Keys used: 'issuer_o', 'issuer_cn', 'not_before', 'not_after'
            prefilter_results: dict from prefilter() (optional).
                               Keys used: 'is_whitelisted', 'keywords', 'typosquat_dist'

        Returns:
            dict with all FEATURE_COLUMNS as keys.
        """
        if cert_info is None:
            cert_info = {}
        if prefilter_results is None:
            prefilter_results = {}

        ext = tldextract.extract(domain)
        domain_base = ext.domain.lower()
        subdomain = ext.subdomain.lower()
        full_domain = domain.lower()

        # ── Trust context ──────────────────────────────────────────────
        is_whitelisted = bool(prefilter_results.get("is_whitelisted", False))

        issuer_o = cert_info.get("issuer_o", "")
        issuer_cn = cert_info.get("issuer_cn", "")
        issuer_full = (str(issuer_o) + " " + str(issuer_cn)).lower()
        is_reputable = any(
            ri.lower() in issuer_full for ri in config.REPUTABLE_ISSUERS
        )

        # ── F1: Normalised Levenshtein similarity to brands ────────────
        f1_val = self._levenshtein_similarity(domain_base, config.MONITORED_BRANDS)

        # ── F2: Deeply nested subdomains ───────────────────────────────
        period_count = subdomain.count(".") if subdomain else 0
        threshold = config.INFRA_SUBDOMAIN_THRESHOLD if is_whitelisted else 2
        f2_val = 1 if period_count >= threshold else 0

        # ── F3: Issued from free CA ────────────────────────────────────
        # = 0 during offline training (no cert_info).
        # The model learns from this signal in production (certstream) mode.
        f3_val = 1 if (self.is_free_ca(str(issuer_o)) and not is_whitelisted) else 0

        # ── F4: Suspicious TLD ─────────────────────────────────────────
        tld = f".{ext.suffix}" if ext.suffix else ""
        f4_val = 1 if (tld in config.RISKY_TLDS and not is_whitelisted) else 0

        # ── F5: Inner TLD in subdomain ─────────────────────────────────
        f5_val = 1 if (self.has_inner_tld(domain) and not is_whitelisted) else 0

        # ── F6: Suspicious keywords (pure lexical – login/secure/verify etc.) ─
        has_gen_kw = any(kw in full_domain for kw in config.SUSPICIOUS_KEYWORDS)
        f6_val = 1 if (has_gen_kw and not is_whitelisted and not is_reputable) else 0

        # ── F7: Shannon entropy (continuous) ───────────
        # XGBoost will find the optimal split threshold automatically.
        f7_val = self.shannon_entropy(domain_base)

        # ── F8: Hyphens (binary threshold preserved for compatibility) ──
        hyphen_total = full_domain.count("-")
        f8_val = 1 if hyphen_total >= 2 else 0

        # ── Additional structural features (continuous) ─────────────────
        subdomain_count = period_count  # dots in subdomain = subdomain label depth
        dot_count = full_domain.count(".")
        vowel_count = sum(1 for c in domain_base if c in self.VOWELS)
        vowel_ratio = round(vowel_count / max(len(domain_base), 1), 4)
        consonant_cluster_max = self._max_consonant_cluster(domain_base)
        special_char_count = sum(
            1 for c in full_domain if not c.isalnum() and c not in (".", "-")
        )

        # Brand keyword count - how many distinct monitored brands appear in domain
        # Uses Aho-Corasick automaton for O(N+M) matching, or prefilter results
        brand_keyword_count = len(prefilter_results.get("keywords", [])) or \
            self._count_brands_in_domain(full_domain)

        # IP-like pattern in subdomain (e.g. 192-168-0-1 or similar)
        is_numeric_subdomain = 1 if re.search(r"\d{1,3}[-\.]\d{1,3}", subdomain) else 0

        # digit ratio across full domain
        digit_ratio = round(
            sum(c.isdigit() for c in full_domain) / max(len(full_domain), 1), 4
        )

        # ── Certificate validity features ──────────────────────────────
        validity_days = self._cert_validity_days(cert_info)
        # Research: cert valid for < 90 days is a strong phishing indicator
        is_short_cert = 1 if (0 < validity_days < 90) else 0

        return {
            "F1_levenshtein_min":    f1_val,
            "F2_deeply_nested":      f2_val,
            "F3_issued_from_free_CA": f3_val,
            "F4_suspicious_tld":     f4_val,
            "F5_inner_tld":          f5_val,
            "F6_suspicious_keywords": f6_val,
            "F7_shannon_entropy":    f7_val,
            "F8_hyphens":            f8_val,
            "domain_length":         len(full_domain),
            "digit_ratio":           digit_ratio,
            "subdomain_count":       subdomain_count,
            "hyphen_count":          hyphen_total,
            "dot_count":             dot_count,
            "vowel_ratio":           vowel_ratio,
            "consonant_cluster_max": consonant_cluster_max,
            "special_char_count":    special_char_count,
            "brand_keyword_count":   brand_keyword_count,
            "is_numeric_subdomain":  is_numeric_subdomain,
            "cert_validity_days":    validity_days,
            "is_short_cert":         is_short_cert,
            "is_whitelisted":        int(is_whitelisted),
            "is_reputable_issuer":   int(is_reputable),
        }


# ─── module-level references ───────────────────────────

_default_extractor = FeatureExtractor()

# Module-level constant
FEATURE_COLUMNS = FeatureExtractor.FEATURE_COLUMNS


def extract_features(
    domain: str,
    cert_info: Optional[dict] = None,
    prefilter_results: Optional[dict] = None,
) -> dict:
    """Module-level convenience function using the default extractor instance."""
    return _default_extractor.extract(domain, cert_info, prefilter_results)
