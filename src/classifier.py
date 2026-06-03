"""
Classifier Module
Hybrid decision engine: heuristic scoring + ML (Random Forest).
"""

import os
import logging

import numpy as np
import pandas as pd
import joblib

from src import config
from src.features import FEATURE_COLUMNS

logger = logging.getLogger("phishing_detector.classifier")


# ─── Heuristic Scoring Engine (Phish-Hook Based) ───

def heuristic_score(features):
    """Calculate a rule-based heuristic score (0-100) based on Phish-Hook F1-F8.

    F1 and F7 are continuous floats - we apply thresholds from config.
    """
    score = 0
    positive_features = 0

    # F1: Levenshtein similarity - (float, >= threshold = suspicious)
    f1_val = features.get("F1_levenshtein_min", 0)
    if f1_val >= config.HEURISTIC_F1_LEVENSHTEIN_THRESHOLD:
        score += 20
        positive_features += 1

    # F2, F3, F4, F5, F6, F8 - binary
    binary_weights = {
        "F2_deeply_nested": 10,
        "F3_issued_from_free_CA": 10,
        "F4_suspicious_tld": 15,
        "F5_inner_tld": 15,
        "F6_suspicious_keywords": 20,
        "F8_hyphens": 10,
    }
    for f_name, weight in binary_weights.items():
        if features.get(f_name, 0) > 0:
            score += weight
            positive_features += 1

    # F7: Shannon entropy - (float, >= threshold = suspicious)
    f7_val = features.get("F7_shannon_entropy", 0)
    if f7_val >= config.HEURISTIC_F7_ENTROPY_THRESHOLD:
        score += 10
        positive_features += 1

    # Bonus points for structural extras
    if features.get("domain_length", 0) > config.HEURISTIC_DOMAIN_LENGTH_THRESHOLD:
        score += 5
    if features.get("digit_ratio", 0) > config.HEURISTIC_DIGIT_RATIO_THRESHOLD:
        score += 5
    if features.get("subdomain_count", 0) >= config.HEURISTIC_SUBDOMAIN_COUNT_THRESHOLD:
        score += 5
    if features.get("is_short_cert", 0) > 0:
        score += 5
    if features.get("brand_keyword_count", 0) >= config.HEURISTIC_BRAND_KEYWORD_THRESHOLD:
        score += 5

    return min(score, 100), positive_features


# ─── Risk Level Categorization (Phish-Hook 5-Level Scale) ───

def categorize_risk(final_score, positive_count):
    """Map score and feature count to Phish-Hook's 5 categories.
    Based on Section 4.3 of the paper.
    """
    if positive_count >= 5 or final_score >= 0.85:
        return "HIGHLY-SUSPICIOUS"
    elif positive_count == 4 or final_score >= 0.70:
        return "SUSPICIOUS"
    elif positive_count == 3 or final_score >= 0.50:
        return "LIKELY"
    elif positive_count == 2 or final_score >= 0.30:
        return "POTENTIAL"
    else:
        return "LEGITIMATE"


# ─── Hybrid Classifier ───

class PhishingClassifier:
    """Hybrid Phish-Hook based decision engine."""

    def __init__(self):
        self.model = None
        self.ml_available = False
        self._load_model()

    def _load_model(self):
        """Try to load a pre-trained ML model and its active feature list."""
        model_path = config.MODEL_PATH
        features_path = os.path.join(os.path.dirname(model_path), "active_features.pkl")

        if os.path.exists(model_path):
            try:
                self.model = joblib.load(model_path)
                
                # Load active features list to avoid feature mismatch
                if os.path.exists(features_path):
                    self.active_features = joblib.load(features_path)
                    logger.info(f"[*] Loaded active features list: {len(self.active_features)} metrics")
                else:
                    # Fallback: use the full canonical feature list from features.py
                    self.active_features = list(FEATURE_COLUMNS)
                
                self.ml_available = True
                logger.info(f"[+] ML model loaded from {model_path}")
            except Exception as e:
                logger.warning(f"[!] Failed to load ML model: {e}")
                self.ml_available = False
        else:
            logger.info(
                "[*] No ML model found. Running in heuristic-only mode. "
                "Train a model with: python main.py --mode prepare && python main.py --mode train"
            )

    def classify(self, features):
        """Classify a domain using hybrid Phish-Hook + ML approach.

        Args:
            features: dict of extracted features (F1-F8 + extras)

        Returns:
            dict with detailed classification results.
        """
        h_raw, pos_count = heuristic_score(features)
        h_score = h_raw / 100.0
        is_whitelisted = features.get("is_whitelisted", False)
        is_reputable = features.get("is_reputable_issuer", False)

        if is_whitelisted:
            # Bypass classification for trusted infrastructure (Strong Whitelist)
            ml_proba = 0.0
            final_score = 0.0
            risk_level = "LEGITIMATE"
        elif self.ml_available:
            try:
                # Build feature vector as DataFrame - preserves column names expected by
                # RandomForest and LightGBM base learners inside the stacking ensemble.
                feature_vector = pd.DataFrame(
                    [[features.get(col, 0) for col in self.active_features]],
                    columns=self.active_features,
                )
                ml_proba = self.model.predict_proba(feature_vector)[0][1]

                # APPLY DAMPENING: If it's a reputable issuer, lower the ML suspicion
                # (Addresses 'Uncanny Valley' and 'DGA false positives' for big tech)
                if is_reputable:
                    ml_proba *= config.ML_DAMPENING_FACTOR

                # Weighted combination
                final_score = (
                    config.HEURISTIC_WEIGHT * h_score
                    + config.ML_WEIGHT * ml_proba
                )
                risk_level = categorize_risk(final_score, pos_count)
            except Exception as e:
                logger.debug(f"ML classification failed (likely feature mismatch): {e}")
                ml_proba = -1.0
                final_score = h_score
                risk_level = categorize_risk(final_score, pos_count)
        else:
            # Heuristic-only mode
            ml_proba = -1.0
            final_score = h_score
            risk_level = categorize_risk(final_score, pos_count)

        return {
            "heuristic_score": h_raw,
            "ml_probability": float(f"{float(ml_proba):.4f}"),
            "final_score": float(f"{float(final_score):.4f}"),
            "is_phishing": risk_level in ["SUSPICIOUS", "HIGHLY-SUSPICIOUS"],
            "risk_level": risk_level,
            "positive_features_count": pos_count,
            "is_whitelisted": is_whitelisted,
            "is_reputable_issuer": is_reputable
        }

