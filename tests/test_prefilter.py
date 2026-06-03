"""
Tests for the prefilter module.
"""

import os
import sys

from src.prefilter import (
    keyword_match,
    check_typosquatting,
    check_subdomain_abuse,
    general_suspicion_score,
    prefilter_domain,
    shannon_entropy,
    _brand_automaton,
)


def test_keyword_match_positive():
    """Domain containing a brand name should match."""
    matches = keyword_match("paypal-login.tk", _brand_automaton)
    assert "paypal" in matches, f"Expected 'paypal' in {matches}"
    print("  ✓ test_keyword_match_positive")


def test_keyword_match_negative():
    """Legitimate domain should not match."""
    matches = keyword_match("stackoverflow.com", _brand_automaton)
    assert len(matches) == 0, f"Expected no matches, got {matches}"
    print("  ✓ test_keyword_match_negative")


def test_keyword_match_excludes_exact():
    """Exact brand domain (paypal.com) should NOT be flagged."""
    matches = keyword_match("paypal.com", _brand_automaton)
    assert "paypal" not in matches, "paypal.com itself should not be flagged"
    print("  ✓ test_keyword_match_excludes_exact")


def test_typosquatting_detection():
    """Typosquatted domain should be detected."""
    brand, dist = check_typosquatting("paypa1.com")
    assert brand == "paypal", f"Expected 'paypal', got '{brand}'"
    assert dist == 1, f"Expected distance 1, got {dist}"
    print("  ✓ test_typosquatting_detection")


def test_typosquatting_negative():
    """Normal domain should not match typosquatting."""
    brand, dist = check_typosquatting("stackoverflow.com")
    assert brand is None, f"Expected None, got '{brand}'"
    print("  ✓ test_typosquatting_negative")


def test_subdomain_abuse():
    """Brand in subdomain of foreign domain should be detected."""
    result = check_subdomain_abuse("paypal.evil-site.com")
    assert result == "paypal", f"Expected 'paypal', got '{result}'"
    print("  ✓ test_subdomain_abuse")


def test_subdomain_abuse_negative():
    """Brand as main domain (not subdomain) should NOT be flagged."""
    result = check_subdomain_abuse("www.paypal.com")
    assert result is None, f"Expected None, got '{result}'"
    print("  ✓ test_subdomain_abuse_negative")


def test_general_suspicion_high():
    """Domain with many suspicious signals should score high."""
    score, signals = general_suspicion_score(
        "secure-login-verify.abc123.xyz"
    )
    assert score >= 2, f"Expected score >= 2, got {score}. Signals: {signals}"
    print(f"  ✓ test_general_suspicion_high (score={score}, signals={signals})")


def test_general_suspicion_low():
    """Normal domain should score low."""
    score, signals = general_suspicion_score("google.com")
    assert score <= 1, f"Expected score <= 1, got {score}. Signals: {signals}"
    print(f"  ✓ test_general_suspicion_low (score={score})")


def test_entropy_high_for_random():
    """Random strings should have high entropy."""
    entropy = shannon_entropy("a8dk3jf9x2m")
    assert entropy > 3.0, f"Expected entropy > 3.0, got {entropy}"
    print(f"  ✓ test_entropy_high_for_random (entropy={entropy})")


def test_entropy_low_for_words():
    """Natural words should have lower entropy."""
    entropy = shannon_entropy("google")
    assert entropy < 3.0, f"Expected entropy < 3.0, got {entropy}"
    print(f"  ✓ test_entropy_low_for_words (entropy={entropy})")


def test_prefilter_phishing_domain():
    """Known phishing-like domain should pass prefilter."""
    result = prefilter_domain("paypal-secure-login.xyz")
    assert result is not None, "Expected domain to be flagged"
    assert result["is_brand_targeted"] is True
    print("  ✓ test_prefilter_phishing_domain")


def test_prefilter_benign_domain():
    """Benign domain should be rejected by prefilter."""
    result = prefilter_domain("google.com")
    assert result is None, f"Expected None, got {result}"
    print("  ✓ test_prefilter_benign_domain")


def run_all():
    print("\n" + "=" * 50)
    print("  PREFILTER TESTS")
    print("=" * 50)
    tests = [
        test_keyword_match_positive,
        test_keyword_match_negative,
        test_keyword_match_excludes_exact,
        test_typosquatting_detection,
        test_typosquatting_negative,
        test_subdomain_abuse,
        test_subdomain_abuse_negative,
        test_general_suspicion_high,
        test_general_suspicion_low,
        test_entropy_high_for_random,
        test_entropy_low_for_words,
        test_prefilter_phishing_domain,
        test_prefilter_benign_domain,
    ]
    results = {"passed": 0, "failed": 0}
    for test in tests:
        try:
            test()
            results["passed"] += 1
        except AssertionError as e:
            print(f"  ✗ {test.__name__}: {e}")
            results["failed"] += 1
        except Exception as e:
            print(f"  ✗ {test.__name__}: EXCEPTION: {e}")
            results["failed"] += 1

    print(f"\nResults: {results['passed']} passed, {results['failed']} failed")
    return results["failed"] == 0


if __name__ == "__main__":
    success = run_all()
    sys.exit(0 if success else 1)
