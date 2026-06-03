"""
Prefilter Module
Two-path filtering:
  1. Brand-targeted: keyword matching, typosquatting, homoglyphs, subdomain abuse
  2. General suspicion: entropy, suspicious keywords, risky TLD, domain structure

ALL domains pass through the general suspicion path.
Brand-targeted matches get a bonus signal.
A domain passes the prefilter if ANY path flags it.
"""

import re
import logging

import tldextract
import Levenshtein

try:
    import ahocorasick  # type: ignore[import-not-found]  # pyahocorasick is a C extension without type stubs
    HAS_AHOCORASICK = True
except ImportError:
    HAS_AHOCORASICK = False

try:
    from confusables import is_confusable
    HAS_CONFUSABLES = True
except ImportError:
    HAS_CONFUSABLES = False

from src import config
from src.utils import shannon_entropy as _shannon_entropy

logger = logging.getLogger("phishing_detector.prefilter")


class DomainPrefilter:
    """Two-path domain prefilter for phishing detection.

    Path 1 (Brand-targeted): keyword matching via Aho-Corasick,
        typosquatting via Levenshtein distance, homoglyph detection,
        and subdomain abuse detection.
    Path 2 (General suspicion): entropy, domain length, risky TLD,
        suspicious keywords, subdomain count, IP patterns, hyphens,
        and digit ratio.

    A domain is flagged if ANY path produces a positive result.
    """

    def __init__(self, brands=None):
        """Initialize the prefilter with a list of monitored brands.

        Args:
            brands: list of brand names to monitor. Defaults to config.MONITORED_BRANDS.
        """
        self.brands = brands or config.MONITORED_BRANDS
        self.automaton = self._build_keyword_automaton()

    def _build_keyword_automaton(self):
        """Build an Aho-Corasick automaton for O(n) multi-pattern matching."""
        if not HAS_AHOCORASICK:
            return None
        A = ahocorasick.Automaton()
        for idx, brand in enumerate(self.brands):
            A.add_word(brand.lower(), (idx, brand.lower()))
        A.make_automaton()
        return A

    # ─── Shannon entropy ───

    @staticmethod
    def shannon_entropy(text):
        """Calculate Shannon entropy of a string.
        High entropy = random characters (DGA-style) = suspicious.
        Delegates to src.utils.shannon_entropy for a single implementation."""
        return _shannon_entropy(text)

    # ─── Whitelist checks ───

    @staticmethod
    def is_infra_legitimate(domain, cert_info):
        """Check if domain is a known infra provider with a valid cert.
        E.g. *.azure-api.net with cert 'Microsoft Corporation' is trusted."""
        domain_lower = domain.lower()
        if not cert_info:
            return False

        issuer_o = cert_info.get("issuer_o", "").lower()
        issuer_cn = cert_info.get("issuer_cn", "").lower()
        issuer_full = issuer_o + " " + issuer_cn

        for suffix, trusted_issuers in config.TRUSTED_INFRA_MAP.items():
            if domain_lower.endswith(suffix):
                # Check if issuer matches one of the trusted issuers for this suffix
                if any(t.lower() in issuer_full for t in trusted_issuers):
                    return True
        return False

    @staticmethod
    def is_brand_cert_legitimate(brand, cert_info):
        """Check if the cert issuer matches the brand's trusted CA.
        E.g. domain with 'amazon' + cert issued by 'Amazon' = legitimate."""
        if not cert_info or not brand:
            return False
        issuer = cert_info.get("issuer_o", "").lower()
        if not issuer:
            return False
        trusted = config.BRAND_TRUSTED_ISSUERS.get(brand.lower(), [])
        return any(t in issuer for t in trusted)

    # ─── Path 1: Brand-targeted checks ───

    @staticmethod
    def _is_hex_context(domain, brand, start_pos):
        """Check if the brand match is embedded inside a hex/UUID-like string.
        E.g. 'b3f0-081866162b75' contains 'chase' but it's hex, not a brand.
        
        Requires actual hex digits (0-9) in the surrounding context —
        pure alpha chars (a-f) with hyphens alone are NOT sufficient
        to classify as hex (prevents FP on e.g. 'paypal-secure-login')."""
        hex_chars = set('0123456789abcdef-')
        # Check 4 chars before and after the brand match
        context_start = max(0, start_pos - 4)
        context_end = min(len(domain), start_pos + len(brand) + 4)
        context = domain[context_start:context_end].lower()
        # Strip the brand itself from the context
        non_brand = context.replace(brand, '', 1)
        if len(non_brand) == 0:
            return False
        # Must contain at least one actual digit to be considered hex/UUID
        if not any(c.isdigit() for c in non_brand):
            return False
        if sum(c in hex_chars for c in non_brand) / len(non_brand) > 0.7:
            return True
        return False

    def keyword_match(self, domain):
        """Check if domain contains any monitored brand name.
        Uses Aho-Corasick if available, else simple substring search.
        Filters out matches inside hex/UUID-like contexts."""
        domain_lower = domain.lower()
        matches = []

        if self.automaton is not None and HAS_AHOCORASICK:
            for end_pos, (_, brand) in self.automaton.iter(domain_lower):
                start_pos = end_pos - len(brand) + 1
                if not self._is_hex_context(domain_lower, brand, start_pos):
                    matches.append(brand)
        else:
            for brand in self.brands:
                pos = domain_lower.find(brand)
                if pos >= 0 and not self._is_hex_context(domain_lower, brand, pos):
                    matches.append(brand)

        # Exclude exact matches of the brand as the main domain
        # (e.g. "paypal.com" itself is legitimate, not phishing)
        ext = tldextract.extract(domain)
        matches = [m for m in matches if m != ext.domain.lower()]

        return list(set(matches))

    def check_typosquatting(self, domain, max_dist=None):
        """Check if domain base is a typosquat of a known brand
        using Levenshtein distance.

        Uses proportional distance: short brands (< 6 chars) require
        max distance of 1 to prevent false matches (e.g. azure ↔ apple).
        """
        if max_dist is None:
            max_dist = config.LEVENSHTEIN_MAX_DISTANCE

        ext = tldextract.extract(domain)
        domain_base = ext.domain.lower()

        best_brand = None
        best_dist = max_dist + 1

        for brand in self.brands:
            # Proportional distance: shorter brands need stricter matching
            if len(brand) < 6:
                effective_max = min(max_dist, 1)
            elif len(brand) < 8:
                effective_max = min(max_dist, 2)
            else:
                effective_max = max_dist

            # Skip if domain length is very different from brand
            if abs(len(domain_base) - len(brand)) > effective_max:
                continue

            dist = Levenshtein.distance(domain_base, brand)
            if 0 < dist <= effective_max and dist < best_dist:
                best_brand = brand
                best_dist = dist

        return best_brand, best_dist if best_brand else None

    def check_homoglyphs(self, domain):
        """Detect Unicode homoglyph attacks (e.g. Cyrillic 'а' instead of Latin 'a').
        Uses confusables.is_confusable(str1, str2) to compare domain with brands."""
        if not HAS_CONFUSABLES:
            return False, None

        ext = tldextract.extract(domain)
        domain_base = ext.domain.lower()

        for brand in self.brands:
            if brand == domain_base:
                continue
            try:
                if is_confusable(domain_base, brand):
                    return True, brand
            except Exception:
                continue

        return False, None

    def check_subdomain_abuse(self, domain):
        """Detect brand name used as subdomain of a foreign domain.
        E.g. paypal.evil-site.com -> brand 'paypal' is in subdomain, not main domain."""
        ext = tldextract.extract(domain)
        if not ext.subdomain:
            return None

        subdomain_parts = ext.subdomain.lower().split(".")
        main_domain = ext.domain.lower()

        for part in subdomain_parts:
            for brand in self.brands:
                if str(brand) in str(part) and str(brand) != str(main_domain):
                    return str(brand)
        return None

    # ─── Path 2: General suspicion checks (no brand needed) ───

    def general_suspicion_score(self, domain):
        """Score a domain for general phishing indicators (brand-independent).
        Returns (score: int, reasons: list[str]).
        Each positive signal adds 1 to score."""
        ext = tldextract.extract(domain)
        domain_base = ext.domain.lower()
        full_domain = domain.lower()
        signals = []
        score = 0

        # 1. High entropy -> DGA or random domain
        entropy = self.shannon_entropy(domain_base)
        if entropy >= config.ENTROPY_SUSPICION_THRESHOLD:
            score += 1
            signals.append(f"high_entropy={entropy:.2f}")

        # 2. Very long domain
        if len(full_domain) >= config.MIN_DOMAIN_LENGTH_SUSPICION:
            score += 1
            signals.append(f"long_domain={len(full_domain)}")

        # 3. Risky TLD
        tld = f".{ext.suffix}" if ext.suffix else ""
        if tld in config.RISKY_TLDS:
            score += 1
            signals.append(f"risky_tld={tld}")

        # 4. Suspicious keywords (login, secure, verify, etc.)
        for kw in config.SUSPICIOUS_KEYWORDS:
            if kw in full_domain:
                score += 1
                signals.append(f"suspicious_kw={kw}")
                break  # Count once

        # 5. Many subdomains (>=3 dots total)
        dot_count = full_domain.count(".")
        if dot_count >= 3:
            score += 1
            signals.append(f"many_subdomains={dot_count}")

        # 6. Contains IP-like patterns
        if re.search(r'\d{1,3}[-\.]\d{1,3}[-\.]\d{1,3}', full_domain):
            score += 1
            signals.append("ip_pattern")

        # 7. Excessive hyphens
        if domain_base.count("-") >= 3:
            score += 1
            signals.append(f"many_hyphens={domain_base.count('-')}")

        # 8. High digit ratio
        digit_count = sum(c.isdigit() for c in domain_base)
        if len(domain_base) > 0 and digit_count / len(domain_base) > 0.3:
            score += 1
            signals.append(f"high_digit_ratio={digit_count}/{len(domain_base)}")

        return score, signals

    # ─── Main prefilter function ───

    def prefilter(self, domain, cert_info=None):
        """Run all prefilter checks on a domain.

        Returns:
            None if domain is NOT suspicious,
            dict with prefilter results if domain IS suspicious.

        A domain is flagged if:
          - It is NOT on the trusted infrastructure whitelist, AND
          - Any brand-targeted check matched (and cert issuer doesn't match), OR
          - General suspicion score >= GENERAL_SUSPICION_SCORE_MIN
        """
        result = {
            "domain": domain,
            "is_whitelisted": False,
            "keywords": [],
            "typosquat_brand": None,
            "typosquat_dist": None,
            "is_homoglyph": False,
            "homoglyph_brand": None,
            "subdomain_abuse": None,
            "general_score": 0,
            "general_signals": [],
            "is_brand_targeted": False,
        }

        # ─── Step 0: Trusted infrastructure whitelist ───
        if self.is_infra_legitimate(domain, cert_info):
            result["is_whitelisted"] = True
            return result

        # ─── Path 1: Brand-targeted ───
        # Keyword match (Aho-Corasick)
        kw_matches = self.keyword_match(domain)
        if kw_matches:
            result["keywords"] = kw_matches
            result["is_brand_targeted"] = True

        # Typosquatting
        typo_brand, typo_dist = self.check_typosquatting(domain)
        if typo_brand:
            result["typosquat_brand"] = typo_brand
            result["typosquat_dist"] = typo_dist
            result["is_brand_targeted"] = True

        # Homoglyphs
        is_homo, homo_brand = self.check_homoglyphs(domain)
        if is_homo:
            result["is_homoglyph"] = True
            result["homoglyph_brand"] = homo_brand
            result["is_brand_targeted"] = True

        # Subdomain abuse
        sub_brand = self.check_subdomain_abuse(domain)
        if sub_brand:
            result["subdomain_abuse"] = sub_brand
            result["is_brand_targeted"] = True

        # ─── Cert issuer verification (reduces false positives) ───
        # If brand matched and cert is issued by the brand's own CA -> legitimate
        if result["is_brand_targeted"] and cert_info:
            matched_brand = (
                (result["keywords"][0] if result["keywords"] else None)
                or result["typosquat_brand"]
                or result.get("subdomain_abuse")
            )
            if matched_brand and self.is_brand_cert_legitimate(matched_brand, cert_info):
                return None  # Legitimate: brand's own cert issuer

        # ─── Path 2: General suspicion ───
        gen_score, gen_signals = self.general_suspicion_score(domain)
        result["general_score"] = gen_score
        result["general_signals"] = gen_signals

        # ─── Decision: pass or reject ───
        if result["is_brand_targeted"]:
            return result
        if gen_score >= config.GENERAL_SUSPICION_SCORE_MIN:
            return result

        return None  # Not suspicious


# ─── module-level function and references ───

_default_prefilter = DomainPrefilter()

def prefilter_domain(domain, cert_info=None):
    """Module-level convenience function using the default prefilter instance."""
    return _default_prefilter.prefilter(domain, cert_info)

def shannon_entropy(text):
    """Module-level convenience function."""
    return DomainPrefilter.shannon_entropy(text)

def keyword_match(domain, automaton=None):
    """Module-level convenience function."""
    return _default_prefilter.keyword_match(domain)

def check_typosquatting(domain, brands=None, max_dist=None):
    """Module-level convenience function."""
    return _default_prefilter.check_typosquatting(domain, max_dist)

def check_subdomain_abuse(domain, brands=None):
    """Module-level convenience function."""
    return _default_prefilter.check_subdomain_abuse(domain)

def general_suspicion_score(domain):
    """Module-level convenience function."""
    return _default_prefilter.general_suspicion_score(domain)

# Expose automaton
_brand_automaton = _default_prefilter.automaton
