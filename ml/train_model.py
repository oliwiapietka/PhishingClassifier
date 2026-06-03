"""
ML Model Training Script
===========================================================================
Stacking ensemble (XGBoost + Random Forest + LightGBM -> Logistic Regression)
with Optuna hyperparameter optimisation, SMOTEENN balancing, and SHAP analysis.

Architecture:
  Layer 0 (base learners):
    - XGBoost  (gradient boosting - primary learner)
    - Random Forest (bagging - diversity via bootstrap)
    - LightGBM (fast GBDT - optional, if installed)
  Layer 1 (meta-classifier):
    - Logistic Regression (well-calibrated probabilities, interpretable)

Optimisation:
  - Optuna (TPE sampler) - 50 trials per base model
  - Fallback: RandomizedSearchCV (30 iterations) if optuna not installed

Balancing:
  - SMOTEENN on training split only (SMOTE + Edited Nearest Neighbors)
  - Preserves test split integrity (no data leakage)

Explainability (XAI):
  - SHAP summary plot saved to ml/reports/shap_summary.png (optional)
"""
from __future__ import annotations


import os
import logging
import warnings

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, StackingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    precision_recall_curve,
    average_precision_score,
)
import xgboost as xgb

from src import config
from src.features import FEATURE_COLUMNS

warnings.filterwarnings("ignore", category=UserWarning)
logger = logging.getLogger("phishing_detector.train")

# ── Optional dependencies ──────────────────────────────────────────────────

try:
    import lightgbm as lgb
    HAS_LIGHTGBM = True
except ImportError:
    HAS_LIGHTGBM = False
    logger.info("[*] LightGBM not installed - using XGBoost + RF ensemble only.")

try:
    import optuna
    optuna.logging.set_verbosity(optuna.logging.WARNING)
    HAS_OPTUNA = True
except ImportError:
    HAS_OPTUNA = False
    logger.info("[*] Optuna not installed - using RandomizedSearchCV fallback.")

try:
    from imblearn.combine import SMOTEENN
    HAS_IMBALANCED = True
except ImportError:
    HAS_IMBALANCED = False
    logger.info("[*] imbalanced-learn not installed - skipping SMOTEENN balancing.")

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False
    logger.info("[*] SHAP not installed - skipping explainability report.")


# ── Data preparation ───────────────────────────────────────────────────────

def _load_and_prepare(dataset_path: str) -> tuple:
    """Load dataset, validate, and split into train/test.
    
    Returns:
        (X_train, X_test, y_train, y_test, active_features)
        where active_features is the ordered list of feature columns used.
    """
    df = pd.read_csv(dataset_path)
    logger.info(f"[*] Loaded {len(df)} samples from {dataset_path}")
    logger.info(f"    Phishing: {int(df['is_phishing'].sum())}")
    logger.info(f"    Benign:   {int((df['is_phishing'] == 0).sum())}")

    # Select only feature columns (exclude domain, label)
    active_features = [c for c in FEATURE_COLUMNS if c in df.columns]

    missing_cols = [c for c in FEATURE_COLUMNS if c not in df.columns]
    if missing_cols:
        logger.warning(f"[!] Feature columns missing from dataset (filling with 0): {missing_cols}")
        for col in missing_cols:
            df[col] = 0
        active_features = FEATURE_COLUMNS  # Use all, including newly zeroed cols

    X = df[active_features].fillna(0).replace([np.inf, -np.inf], 0)
    y = df["is_phishing"]

    # Stratified split - preserves class ratio in both sets
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    logger.info(f"[*] Train: {len(X_train)} | Test: {len(X_test)}")

    return X_train, X_test, y_train, y_test, active_features


def _apply_smoteenn(
    X_train: pd.DataFrame, y_train: pd.Series
) -> tuple[pd.DataFrame, pd.Series]:
    """Apply SMOTEENN to the training set for class balancing.
    
    SMOTEENN = SMOTE (synthetic minority oversampling) +
               Edited Nearest Neighbors (noise sample removal).
    
    Conservative settings used to avoid overfitting to synthetic samples.
    Applied ONLY on training data - test set remains untouched.
    """
    if not HAS_IMBALANCED:
        logger.info("[*] Skipping SMOTEENN (imbalanced-learn not installed).")
        return X_train, y_train

    n_pos = int(y_train.sum())
    n_neg = int(len(y_train) - n_pos)

    if abs(n_pos - n_neg) / max(n_pos + n_neg, 1) < 0.1:
        logger.info("[*] Classes are already balanced - skipping SMOTEENN.")
        return X_train, y_train

    logger.info(
        f"[*] Applying SMOTEENN (train before: {n_pos} phishing, {n_neg} benign)..."
    )
    try:
        smoteenn = SMOTEENN(random_state=42)
        X_res, y_res = smoteenn.fit_resample(X_train, y_train)
        logger.info(
            f"[+] SMOTEENN done: {int(y_res.sum())} phishing, "
            f"{int((y_res == 0).sum())} benign (total {len(y_res)})"
        )
        return pd.DataFrame(X_res, columns=X_train.columns), pd.Series(y_res)
    except Exception as e:
        logger.warning(f"[!] SMOTEENN failed: {e}. Continuing without balancing.")
        return X_train, y_train


# ── Hyperparameter Optimisation ────────────────────────────────────────────

def _tune_xgboost_optuna(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_trials: int = 50,
) -> xgb.XGBClassifier:
    """Tune XGBoost hyperparameters with Optuna TPE sampler."""
    n_pos = int(y_train.sum())
    n_neg = int(len(y_train) - n_pos)
    scale_weight = n_neg / max(n_pos, 1)

    def objective(trial: "optuna.Trial") -> float:
        params = {
            "max_depth": trial.suggest_int("max_depth", 3, 7),
            "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
            "n_estimators": trial.suggest_int("n_estimators", 100, 500),
            "min_child_weight": trial.suggest_int("min_child_weight", 1, 7),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
            "gamma": trial.suggest_float("gamma", 0.0, 2.0),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-3, 2.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 0.5, 5.0),
        }
        model = xgb.XGBClassifier(
            tree_method="hist",
            device="cpu",
            random_state=42,
            eval_metric="logloss",
            n_jobs=-1,
            scale_pos_weight=scale_weight,
            **params,
        )
        cv = StratifiedKFold(n_splits=4, shuffle=True, random_state=42)
        scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="roc_auc", n_jobs=-1)
        return scores.mean()

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=42))
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)

    logger.info(f"[+] XGBoost Optuna best ROC-AUC: {study.best_value:.4f}")
    logger.info(f"    Best params: {study.best_params}")

    best_model = xgb.XGBClassifier(
        tree_method="hist",
        device="cpu",
        random_state=42,
        eval_metric="logloss",
        n_jobs=-1,
        scale_pos_weight=scale_weight,
        **study.best_params,
    )
    return best_model


def _tune_rf_optuna(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_trials: int = 30,
) -> RandomForestClassifier:
    """Tune Random Forest hyperparameters with Optuna."""

    def objective(trial: "optuna.Trial") -> float:
        params = {
            "n_estimators": trial.suggest_int("n_estimators", 100, 500),
            "max_depth": trial.suggest_int("max_depth", 5, 30),
            "min_samples_split": trial.suggest_int("min_samples_split", 2, 10),
            "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 5),
            "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", None]),
            "class_weight": trial.suggest_categorical("class_weight", ["balanced", None]),
        }
        model = RandomForestClassifier(random_state=42, n_jobs=-1, **params)
        cv = StratifiedKFold(n_splits=4, shuffle=True, random_state=42)
        scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="roc_auc", n_jobs=-1)
        return scores.mean()

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=42))
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)

    logger.info(f"[+] Random Forest Optuna best ROC-AUC: {study.best_value:.4f}")
    best_model = RandomForestClassifier(random_state=42, n_jobs=-1, **study.best_params)
    return best_model


def _tune_lgbm_optuna(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    n_trials: int = 30,
) -> "lgb.LGBMClassifier":
    """Tune LightGBM hyperparameters with Optuna."""
    n_pos = int(y_train.sum())
    n_neg = int(len(y_train) - n_pos)
    scale_weight = n_neg / max(n_pos, 1)

    def objective(trial: "optuna.Trial") -> float:
        params = {
            "n_estimators": trial.suggest_int("n_estimators", 100, 500),
            "max_depth": trial.suggest_int("max_depth", 3, 10),
            "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
            "num_leaves": trial.suggest_int("num_leaves", 20, 100),
            "min_child_samples": trial.suggest_int("min_child_samples", 10, 50),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-3, 2.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 0.5, 5.0),
        }
        model = lgb.LGBMClassifier(
            random_state=42,
            n_jobs=-1,
            scale_pos_weight=scale_weight,
            verbose=-1,
            **params,
        )
        cv = StratifiedKFold(n_splits=4, shuffle=True, random_state=42)
        scores = cross_val_score(model, X_train, y_train, cv=cv, scoring="roc_auc", n_jobs=-1)
        return scores.mean()

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=42))
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)

    logger.info(f"[+] LightGBM Optuna best ROC-AUC: {study.best_value:.4f}")
    best_model = lgb.LGBMClassifier(
        random_state=42, n_jobs=-1,
        scale_pos_weight=scale_weight, verbose=-1,
        **study.best_params
    )
    return best_model


def _tune_xgboost_random(
    X_train: pd.DataFrame, y_train: pd.Series
) -> xgb.XGBClassifier:
    """Fallback: tune XGBoost with RandomizedSearchCV (if Optuna not installed)."""
    from sklearn.model_selection import RandomizedSearchCV

    n_pos = int(y_train.sum())
    n_neg = int(len(y_train) - n_pos)
    scale_weight = n_neg / max(n_pos, 1)

    base = xgb.XGBClassifier(
        tree_method="hist", device="cpu", random_state=42,
        eval_metric="logloss", n_jobs=-1, scale_pos_weight=scale_weight,
    )
    param_grid = {
        "max_depth": [3, 4, 5, 6, 7],
        "learning_rate": [0.01, 0.05, 0.1, 0.15, 0.2],
        "n_estimators": [100, 200, 300, 400],
        "min_child_weight": [1, 3, 5, 7],
        "subsample": [0.7, 0.8, 0.9, 1.0],
        "colsample_bytree": [0.6, 0.7, 0.8, 0.9],
        "gamma": [0.0, 0.1, 0.5, 1.0],
        "reg_alpha": [0.01, 0.1, 0.5, 1.0],
        "reg_lambda": [0.5, 1.0, 2.0, 5.0],
    }
    rs = RandomizedSearchCV(
        base, param_grid, n_iter=30, scoring="roc_auc",
        cv=4, random_state=42, n_jobs=-1, verbose=0,
    )
    rs.fit(X_train, y_train)
    logger.info(f"[+] XGBoost RandomSearch best ROC-AUC: {rs.best_score_:.4f}")
    return rs.best_estimator_


# ── Model building ─────────────────────────────────────────────────────────

def _build_stacking_ensemble(
    X_train: pd.DataFrame, y_train: pd.Series, n_optuna_trials: int = 50
) -> StackingClassifier:
    """Build stacking ensemble with Optuna-tuned base learners.
    
    Architecture:
      Layer 0: XGBoost + Random Forest [+ LightGBM if available]
      Layer 1: Logistic Regression (meta-classifier)
    
    The meta-LR provides:
      (a) Well-calibrated probability outputs
      (b) Learned weighting of base models
      (c) Interpretable coefficients ("XGB contributes X, RF contributes Y")
    """
    logger.info("[*] Tuning base learners...")

    # Adjust trial count based on dataset size (fewer trials for large datasets)
    n_samples = len(X_train)
    if n_samples > 30_000:
        n_optuna_trials = max(20, n_optuna_trials // 2)
        logger.info(f"    Large dataset detected ({n_samples} samples) - using {n_optuna_trials} Optuna trials.")

    # - XGBoost -
    logger.info("[*] Tuning XGBoost...")
    if HAS_OPTUNA:
        xgb_model = _tune_xgboost_optuna(X_train, y_train, n_trials=n_optuna_trials)
    else:
        xgb_model = _tune_xgboost_random(X_train, y_train)

    # - Random Forest -
    logger.info("[*] Tuning Random Forest...")
    if HAS_OPTUNA:
        rf_model = _tune_rf_optuna(X_train, y_train, n_trials=max(15, n_optuna_trials // 2))
    else:
        rf_model = RandomForestClassifier(
            n_estimators=300, max_depth=20, class_weight="balanced",
            random_state=42, n_jobs=-1,
        )

    # - LightGBM (optional) -
    estimators = [("xgb", xgb_model), ("rf", rf_model)]

    if HAS_LIGHTGBM:
        logger.info("[*] Tuning LightGBM...")
        if HAS_OPTUNA:
            lgbm_model = _tune_lgbm_optuna(X_train, y_train, n_trials=max(15, n_optuna_trials // 2))
        else:
            n_pos = int(y_train.sum())
            n_neg = int(len(y_train) - n_pos)
            lgbm_model = lgb.LGBMClassifier(
                n_estimators=300, random_state=42, n_jobs=-1,
                scale_pos_weight=n_neg / max(n_pos, 1), verbose=-1,
            )
        estimators.append(("lgbm", lgbm_model))

    # - Meta-classifier: Logistic Regression -
    # `passthrough=False` - meta-LR sees only base model probabilities, not raw features.
    # Each base model's contribution is weighted by LR.
    meta_clf = LogisticRegression(
        max_iter=2000,
        C=1.0,
        solver="lbfgs",
        random_state=42,
        class_weight="balanced",
    )

    stacking = StackingClassifier(
        estimators=estimators,
        final_estimator=meta_clf,
        stack_method="predict_proba",
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
        passthrough=False,
        n_jobs=-1,
    )

    logger.info(
        f"[*] Building stacking ensemble: {[name for name, _ in estimators]} -> LogisticRegression"
    )
    stacking.fit(X_train, y_train)
    logger.info("[+] Stacking ensemble trained.")

    return stacking


# ── Evaluation & reporting ─────────────────────────────────────────────────

def _evaluate_model(
    model,
    X_train: pd.DataFrame,
    X_test: pd.DataFrame,
    y_train: pd.Series,
    y_test: pd.Series,
    active_features: list[str],
) -> None:
    """Print detailed evaluation metrics for the trained model."""
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 65)
    print("  CLASSIFICATION REPORT (Stacking Ensemble)")
    print("=" * 65)
    print(classification_report(y_test, y_pred, target_names=["Benign", "Phishing"]))

    cm = confusion_matrix(y_test, y_pred)
    print("Confusion Matrix:")
    print(f"  TN={cm[0][0]:5d}  FP={cm[0][1]:5d}  ← False Alarms")
    print(f"  FN={cm[1][0]:5d}  TP={cm[1][1]:5d}  ← Missed Phish")

    try:
        auc = roc_auc_score(y_test, y_proba)
        ap = average_precision_score(y_test, y_proba)
        print(f"\nROC AUC Score:              {auc:.4f}")
        print(f"Average Precision (PR-AUC): {ap:.4f}")
    except ValueError:
        pass

    # Optimal threshold analysis via Precision-Recall curve
    try:
        precisions, recalls, thresholds = precision_recall_curve(y_test, y_proba)
        f1_scores = 2 * precisions * recalls / np.maximum(precisions + recalls, 1e-9)
        best_idx = np.argmax(f1_scores[:-1])
        best_thresh = thresholds[best_idx]
        best_f1 = f1_scores[best_idx]
        print(f"\nOptimal Decision Threshold: {best_thresh:.3f} (F1={best_f1:.4f})")
        print(f"  At this threshold - Precision: {precisions[best_idx]:.4f}, "
              f"Recall: {recalls[best_idx]:.4f}")
    except Exception:
        pass

    # Cross-validation on full dataset
    print("\n[*] Running 5-fold cross-validation (ROC-AUC)...")
    # For speed, use all features but subsample if dataset is large
    X_all = pd.concat([X_train, X_test])
    y_all = pd.concat([y_train, y_test])
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(model, X_all, y_all, cv=cv, scoring="roc_auc", n_jobs=-1)
    print(f"    ROC-AUC: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # Feature importance from XGBoost base model
    try:
        xgb_model = model.named_estimators_["xgb"]
        importances = pd.Series(
            xgb_model.feature_importances_, index=active_features
        ).sort_values(ascending=False)
        print("\n[*] XGBoost Feature Importance (top 10):")
        for feat, imp in importances.head(10).items():
            bar = "█" * int(imp * 60)
            print(f"    {feat:35s} {imp:.4f} {bar}")
    except Exception:
        pass


def _generate_shap_report(
    model,
    X_test: pd.DataFrame,
    active_features: list[str],
    reports_dir: str,
) -> None:
    """Generate SHAP summary plot for model interpretability (XAI).
    
    Uses SHAP TreeExplainer on the XGBoost base model for speed.
    Saves plot to ml/reports/shap_summary.png.
    """
    if not HAS_SHAP:
        return

    try:
        import matplotlib
        matplotlib.use("Agg")  # Non-interactive backend
        import matplotlib.pyplot as plt

        logger.info("[*] Generating SHAP explainability report...")
        xgb_model = model.named_estimators_["xgb"]

        # Subsample for speed (max 2000 samples)
        sample = X_test if len(X_test) <= 2000 else X_test.sample(2000, random_state=42)

        explainer = shap.TreeExplainer(xgb_model)
        shap_values = explainer.shap_values(sample)

        os.makedirs(reports_dir, exist_ok=True)
        output_path = os.path.join(reports_dir, "shap_summary.png")

        plt.figure(figsize=(12, 8))
        shap.summary_plot(shap_values, sample, feature_names=active_features, show=False)
        plt.tight_layout()
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close()

        logger.info(f"[+] SHAP summary plot saved to {output_path}")
    except Exception as e:
        logger.warning(f"[!] SHAP report generation failed: {e}")


# ── Main training function ────────────────────────────────────────────────

def train(dataset_path: str | None = None) -> None:
    """Train the stacking ensemble model and save to config.MODEL_PATH.
    
    Steps:
      1. Load dataset and validate
      2. Train/test split (stratified 80/20)
      3. SMOTEENN balancing on training set
      4. Optuna HPO for each base learner
      5. Build and train stacking ensemble
      6. Evaluate on hold-out test set
      7. SHAP report (if shap installed)
      8. Save model + active_features.pkl
    """
    if dataset_path is None:
        dataset_path = os.path.join(config.DATASET_DIR, "training_data.csv")

    if not os.path.exists(dataset_path):
        logger.error(
            f"[!] Training data not found at {dataset_path}\n"
            "    Run first: python main.py --mode prepare"
        )
        return

    logger.info("=" * 65)
    logger.info("  ML MODEL TRAINING - Stacking Ensemble + Optuna HPO")
    logger.info(f"  LightGBM: {'✓' if HAS_LIGHTGBM else '✗'}  "
                f"Optuna: {'✓' if HAS_OPTUNA else '✗ (RandomSearch fallback)'}  "
                f"SMOTEENN: {'✓' if HAS_IMBALANCED else '✗'}  "
                f"SHAP: {'✓' if HAS_SHAP else '✗'}")
    logger.info("=" * 65)

    # 1. Load & split
    X_train, X_test, y_train, y_test, active_features = _load_and_prepare(dataset_path)

    # 2. SMOTEENN balancing (train only)
    X_train_bal, y_train_bal = _apply_smoteenn(X_train, y_train)

    # 3. Build and train stacking ensemble
    n_trials = getattr(config, "OPTUNA_N_TRIALS", 50)
    model = _build_stacking_ensemble(X_train_bal, y_train_bal, n_optuna_trials=n_trials)

    # 4. Evaluate
    _evaluate_model(model, X_train_bal, X_test, y_train_bal, y_test, active_features)

    # 5. SHAP report (optional)
    reports_dir = os.path.join(os.path.dirname(config.MODEL_PATH), "reports")
    _generate_shap_report(model, X_test, active_features, reports_dir)

    # 6. Save model
    os.makedirs(os.path.dirname(config.MODEL_PATH), exist_ok=True)
    joblib.dump(model, config.MODEL_PATH)
    print(f"\n[+] Model saved to {config.MODEL_PATH}")

    # Save active features list - CRITICAL for correct inference
    features_path = os.path.join(os.path.dirname(config.MODEL_PATH), "active_features.pkl")
    joblib.dump(active_features, features_path)
    print(f"[+] Active features list saved to {features_path}")
    print(f"    ({len(active_features)} features: {active_features})")
    print("=" * 65)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    train()