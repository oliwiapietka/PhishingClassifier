"""
Shared utility functions for the phishing detection system.
Centralised implementations to avoid code duplication across modules.
"""

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string.

    High entropy -> random/DGA-like domain name.
    Returns a float rounded to 4 decimal places for consistency.
    """
    if not text:
        return 0.0
    counts = Counter(text.lower())
    length = len(text)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )
    return round(entropy, 4)
