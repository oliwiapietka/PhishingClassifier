# Technical Documentation — Phishing Domain Detection via Certificate Transparency Logs

> **Project**: Analysis of CT Logs to Detect Phishing Websites  
> **Language**: Python 3.10+  
> **Entry Point**: `main.py`

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [High-Level Architecture](#2-high-level-architecture)
3. [Operating Modes](#3-operating-modes)
4. [Module Reference](#4-module-reference)
5. [Data Flow Diagrams](#5-data-flow-diagrams)
6. [Machine Learning System](#6-machine-learning-system)
7. [External API Integration](#7-external-api-integration)
8. [Database Schema](#8-database-schema)
9. [Configuration Reference](#9-configuration-reference)
10. [Dependencies](#10-dependencies)
11. [Installation & Usage](#11-installation--usage)
12. [Limitations & Future Work](#12-limitations--future-work)

---

## 1. Problem Statement

Phishing attacks remain one of the most prevalent and damaging forms of cybercrime, targeting individuals and organisations across sectors. Attackers have evolved their tactics significantly: beyond simple lookalike pages, modern phishing campaigns systematically exploit Certificate Transparency (CT) logs to quickly and cheaply provision HTTPS certificates for fraudulent domains. By registering domains that closely mimic trusted brands (e.g., `paypal-secure-login.xyz`, `secure.update.bankofamerica.tk`) and immediately obtaining a TLS certificate, attackers can present a convincing padlock icon in the browser, eroding user vigilance.

The **core challenge** this project addresses is **early-stage, automated detection of newly registered phishing domains in near real-time**, specifically by:

1. Monitoring the global Certificate Transparency log stream — a public, append-only ledger of all newly issued TLS/SSL certificates — to intercept suspicious domain names at the moment of certificate issuance, often **before** the domain even resolves to an active IP address.
2. Applying multi-layered detection logic (string similarity metrics, linguistic analysis, ML classification) to distinguish genuine phishing domains from the enormous volume of benign certificate issuances.
3. Cross-validating predictions against real-world threat intelligence databases to measure and demonstrate **zero-day detection capability**.

Key attack patterns detected:
- **Typosquatting** — substituting, adding, or removing characters from a brand name (e.g., `paypalaa.com`).
- **Keyword stuffing** — embedding brand names alongside action words (e.g., `secure-login-amazon.xyz`).
- **Subdomain abuse** — placing the brand name in a subdomain (e.g., `paypal.com.secure-update.tk`).
- **Homoglyph attacks** — using visually similar Unicode characters to impersonate a brand.
- **DGA domains** — algorithmically generated random-looking domains that host short-lived phishing pages.

---

## 2. High-Level Architecture

The system is structured as a modular Python application with clear separation between the **offline training pipeline** and the **real-time streaming pipeline**.

```
OFFLINE PIPELINE (one-time setup)
  PhishTank / OpenPhish / URLhaus ──┐
                                    ├─► prepare_dataset.py ─► training_data.csv
  Tranco Top 1M / Cisco Umbrella ──┘           │
                                               ▼
                                      train_model.py
                                       ├─ SMOTEENN balancing
                                       ├─ Optuna HPO (XGB + RF + LGBM)
                                       ├─ StackingClassifier (LR meta)
                                       └─► model.pkl + active_features.pkl

REAL-TIME PIPELINE (continuous)
  CT Log Stream (CertStream WebSocket)
         │
         ▼
  stream.py (CertstreamListener)
    ├─ parse certificate event
    └─ extract FQDNs + cert_info
         │
         ▼
  prefilter.py (DomainPrefilter) ─── rejects benign / whitelisted domains
    ├─ Path 1: Brand targeting (Aho-Corasick + Levenshtein + homoglyphs)
    └─ Path 2: General suspicion (entropy, TLD, length, hyphens...)
         │
         ▼
  features.py (FeatureExtractor) ─── 22-dimensional numerical vector
         │
         ▼
  classifier.py (PhishingClassifier)
    ├─ heuristic_score()   ─── rule-based 0-100 score
    └─ model.predict_proba() ── stacking ensemble ML probability
         │  Hybrid: final_score = 0.4 x heuristic + 0.6 x ml_proba
         ▼
  Risk Level: LEGITIMATE / POTENTIAL / LIKELY / SUSPICIOUS / HIGHLY-SUSPICIOUS
         │
    POTENTIAL+ → saved to SQLite
    SUSPICIOUS / HIGHLY-SUSPICIOUS → async external verification
         │
         └──► ThreadPoolExecutor ──► GSB + VT + URLhaus APIs
                        │
                        ▼
              database.py + reporter.py (console + CSV)
```

---

## 3. Operating Modes

| Mode | Command | Description |
|---|---|---|
| `stream` | `python main.py` | Default. Connects to CT log stream and processes domains indefinitely (or for `-d SECONDS`). |
| `prepare` | `python main.py --mode prepare` | Downloads training data from external sources and builds a labelled feature CSV. |
| `train` | `python main.py --mode train` | Trains the stacking ensemble model on the prepared dataset. |
| `report` | `python main.py --mode report` | Queries the SQLite database and exports a CSV summary of all detections. |
| `recheck` | `python main.py --mode recheck --hours-from 1440 --hours-to 2160` | Re-validates historical detections against external threat APIs to measure zero-day detection rate. |

---

## 4. Module Reference

### 4.1 Configuration — `src/config.py`

The central configuration file. All tunable parameters are defined here and consumed by all other modules. API keys are loaded from the `.env` file via `python-dotenv`.

**Key configuration groups:**

| Group | Key Variables | Purpose |
|---|---|---|
| API Keys | `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY` | Loaded from `.env`; not hard-coded. |
| CertStream | `CERTSTREAM_URL` | WebSocket URL for the CT log provider. |
| Brands | `MONITORED_BRANDS` | 180+ brand names used in Aho-Corasick automaton and Levenshtein checks. |
| Whitelist | `TRUSTED_INFRA_MAP`, `BRAND_TRUSTED_ISSUERS` | Domain suffix to allowed issuers mapping. |
| Keywords | `SUSPICIOUS_KEYWORDS` | Terms like `login`, `verify`, `billing` used in lexical checks. |
| Thresholds | `ENTROPY_SUSPICION_THRESHOLD`, `LEVENSHTEIN_MAX_DISTANCE`, `GENERAL_SUSPICION_SCORE_MIN` | Prefilter decision boundaries. |
| Hybrid weights | `HEURISTIC_WEIGHT` (0.4), `ML_WEIGHT` (0.6) | Weights for the score fusion formula. |
| ML paths | `MODEL_PATH`, `DATASET_DIR` | File system paths for serialised model and training data. |
| Rate limits | `VT_REQUESTS_PER_MINUTE` (4), `GSB_REQUESTS_PER_MINUTE` (100), `URLHAUS_REQUESTS_PER_MINUTE` (20) | Per-API rate limit caps. |
| Async pool | `EXTERNAL_CHECK_WORKERS` (4), `EXTERNAL_CHECK_QUEUE_SIZE` (200) | Thread pool size and queue depth. |
| TLDs | `RISKY_TLDS`, `INNER_TLDS` | Lists of TLD strings for feature computation. |
| CAs | `FREE_CAS`, `REPUTABLE_ISSUERS` | CA classification lists for F3 and dampening logic. |

---

### 4.2 CT Log Ingestion — `src/stream.py`

**Class**: `CertstreamListener`

Establishes a persistent WebSocket connection to the CertStream service and parses incoming certificate update events.

**Key methods:**

| Method | Description |
|---|---|
| `__init__(pipeline_callback, stats)` | Stores the callback function invoked for each domain; accepts a mutable `stats` dict for live throughput tracking. |
| `_on_message(message, context)` | Filters for `certificate_update` events, extracts all FQDNs from `leaf_cert.all_domains`, strips wildcard prefixes (`*.`), and calls `pipeline_callback(domain, cert_info)` for each valid domain. |
| `start(duration=0)` | Begins listening. If `duration > 0`, runs the listener in a daemon thread and blocks using `threading.Event.wait()`. Otherwise runs the blocking `certstream.listen_for_events()` indefinitely. |

**`cert_info` dict structure passed downstream:**

```python
{
    "issuer_cn": str,    # Certificate CN field (e.g., "R3" for Let's Encrypt)
    "issuer_o":  str,    # Organisation field (e.g., "Let's Encrypt")
    "not_before": float | str,  # Unix timestamp or ISO string
    "not_after":  float | str,
}
```

---

### 4.3 Pre-filter Engine — `src/prefilter.py`

**Class**: `DomainPrefilter`

A two-path gating engine acting as the first line of defence. Its primary goal is to rapidly discard the vast majority of benign CT log entries before the more expensive feature extraction and ML inference stages.

#### Path 1: Brand-Targeted Detection

**`keyword_match(domain)`**
- Uses an **Aho-Corasick automaton** (built from `config.MONITORED_BRANDS`) for O(N+M) multi-pattern search. Falls back to a simple substring loop if `pyahocorasick` is not installed.
- Applies `_is_hex_context()` to suppress false positives where a brand name appears as a substring of a hexadecimal or UUID-like string. Requires at least one digit in the surrounding context.
- Excludes exact matches where the brand *is* the registered domain (e.g., `paypal.com` itself is not a phishing match for brand `paypal`).

**`check_typosquatting(domain, max_dist=None)`**
- Extracts the second-level domain using `tldextract`.
- Computes Levenshtein edit distance between the SLD and every monitored brand.
- Applies proportional distance caps:
  - Brand length < 6 chars: `effective_max = 1`
  - Brand length < 8 chars: `effective_max = 2`
  - Otherwise: `effective_max = LEVENSHTEIN_MAX_DISTANCE` (default: 2)
- Returns `(best_brand, best_distance)` for the closest typosquat match.

**`check_homoglyphs(domain)`**
- Requires the `confusables` library.
- Uses `confusables.is_confusable()` to detect visually similar Unicode substitutions (e.g., Cyrillic `а` replacing Latin `a`).

**`check_subdomain_abuse(domain)`**
- Checks if any subdomain label contains a monitored brand name while the brand is *not* the registered domain.
- Example: `paypal.secure-update.tk` has `paypal` in a subdomain, not as the main domain.

**`is_brand_cert_legitimate(brand, cert_info)`**
- If a brand was matched, cross-references the certificate's `issuer_o` against `config.BRAND_TRUSTED_ISSUERS[brand]`.
- If the issuer matches the brand's own CA, the domain is returned as `None` (legitimate).

**`is_infra_legitimate(domain, cert_info)`**
- Checks whether the domain suffix matches any entry in `config.TRUSTED_INFRA_MAP` AND the certificate issuer matches the allowed CA for that infrastructure.
- Example: `*.azure-api.net` with issuer `Microsoft Corporation` is trusted.

#### Path 2: General Suspicion Scoring

Brand-independent scoring of structural and statistical anomalies. Each positive signal adds 1 to the score. A domain passes if the score reaches `GENERAL_SUSPICION_SCORE_MIN` (default: 3).

| Signal | Threshold | Rationale |
|---|---|---|
| High entropy | Shannon entropy >= 3.8 | Indicates algorithmically generated domain (DGA). |
| Long domain | Full domain >= 25 chars | Phishing domains embed multiple keywords, making them verbose. |
| Risky TLD | In `config.RISKY_TLDS` | Free or cheap TLDs heavily exploited by phishing campaigns. |
| Suspicious keyword | In `config.SUSPICIOUS_KEYWORDS` | `login`, `verify`, `billing`, `secure`, etc. |
| Many subdomains | >= 3 dots in full domain | Deep nesting to obscure the actual registered domain. |
| IP-like pattern | Regex `\d{1,3}[-\.]\d{1,3}[-\.]\d{1,3}` | Embedded IP octets to confuse users. |
| Excessive hyphens | >= 3 hyphens in SLD | Hyphen-heavy names are a classic phishing marker. |
| High digit ratio | Digits / total chars > 0.3 | Common in auto-generated or obfuscated domains. |

**Decision logic:**
```
IF is_infra_legitimate                          -> return whitelisted (discard)
ELIF any brand-targeted check fires
    AND issuer does NOT match brand CA          -> return as suspicious
ELIF general_score >= GENERAL_SUSPICION_SCORE_MIN -> return as suspicious
ELSE                                            -> return None (not suspicious, discard)
```

---

### 4.4 Feature Extraction — `src/features.py`

**Class**: `FeatureExtractor`

Converts a domain string and its optional certificate metadata into a **22-dimensional numerical feature vector** consumed by both the heuristic scorer and the ML model.

**Full Feature Vector Definition:**

| Feature Name | Type | Description |
|---|---|---|
| `F1_levenshtein_min` | float [0-1] | Normalised Levenshtein similarity to the closest monitored brand. Value ~0.8-0.95 indicates likely typosquat. |
| `F2_deeply_nested` | binary | 1 if subdomain has >= 2 dot-separated labels (deep nesting). |
| `F3_issued_from_free_CA` | binary | 1 if issuer matches a free CA (Let's Encrypt, ZeroSSL, etc.). Always 0 in offline training. |
| `F4_suspicious_tld` | binary | 1 if the TLD suffix is in `config.RISKY_TLDS`. |
| `F5_inner_tld` | binary | 1 if a common TLD string (.com, .net, .org) appears embedded within the subdomain. |
| `F6_suspicious_keywords` | binary | 1 if any `SUSPICIOUS_KEYWORDS` term appears in the full domain (and issuer is not reputable). |
| `F7_shannon_entropy` | float | Shannon entropy of the second-level domain. High entropy (> 3.8) correlates with DGA/random domains. |
| `F8_hyphens` | binary | 1 if the full domain contains >= 2 hyphen characters. |
| `domain_length` | int | Total character count of the full domain string. |
| `digit_ratio` | float | Proportion of digit characters in the full domain. |
| `subdomain_count` | int | Number of dot-separated labels in the subdomain portion. |
| `hyphen_count` | int | Total hyphen count across the full domain (continuous analogue of F8). |
| `dot_count` | int | Total dot count in the full domain. |
| `vowel_ratio` | float | Fraction of vowel characters (a,e,i,o,u,y) in the SLD. Low ratio signals unpronounceable DGA names. |
| `consonant_cluster_max` | int | Length of the longest consecutive consonant run in the SLD. |
| `special_char_count` | int | Count of non-alphanumeric characters excluding `.` and `-`. |
| `brand_keyword_count` | int | Number of distinct monitored brands found in the full domain via Aho-Corasick. |
| `is_numeric_subdomain` | binary | 1 if the subdomain contains an IP-address-like pattern (e.g., `192-168`). |
| `cert_validity_days` | int | SSL certificate validity period in days (0 if no cert_info). |
| `is_short_cert` | binary | 1 if 0 < `cert_validity_days` < 90. Short-lived certs strongly associated with phishing. |
| `is_whitelisted` | binary | 1 if the domain passed the trusted infrastructure whitelist check. |
| `is_reputable_issuer` | binary | 1 if the certificate issuer belongs to `config.REPUTABLE_ISSUERS`. |

**Shannon entropy formula:**
```
H(X) = -sum( p(x) * log2(p(x)) )
```
Where `p(x)` is the probability of each unique character in the domain string.

**Normalised Levenshtein similarity (F1):**
```
similarity = 1.0 - (edit_distance / max(len(domain_base), len(brand)))
```
Only brands within the effective Levenshtein distance threshold contribute. Exact matches (distance=0) are excluded.

---

### 4.5 Hybrid Classifier — `src/classifier.py`

**Class**: `PhishingClassifier`

Combines a deterministic heuristic engine and the trained ML stacking ensemble into a single classification interface.

#### Heuristic Scoring Engine (`heuristic_score()`)

Computes a rule-based score between 0 and 100:

| Feature | Weight | Type |
|---|---|---|
| F1 Levenshtein similarity >= 0.6 | +20 | Continuous threshold |
| F2 Deeply nested | +10 | Binary |
| F3 Free CA | +10 | Binary |
| F4 Suspicious TLD | +15 | Binary |
| F5 Inner TLD | +15 | Binary |
| F6 Suspicious keywords | +20 | Binary |
| F8 Hyphens >= 2 | +10 | Binary |
| F7 Shannon entropy >= 3.8 | +10 | Continuous threshold |
| Bonus: domain length > 30 | +5 | Structural bonus |
| Bonus: digit ratio > 0.3 | +5 | Structural bonus |
| Bonus: subdomain count >= 3 | +5 | Structural bonus |
| Bonus: is_short_cert | +5 | Cert bonus |
| Bonus: brand_keyword_count >= 2 | +5 | Brand bonus |

#### Hybrid Score Fusion

```python
final_score = (HEURISTIC_WEIGHT * h_score/100) + (ML_WEIGHT * ml_probability)
# Default: HEURISTIC_WEIGHT=0.4, ML_WEIGHT=0.6
```

**Reputable issuer dampening**: If `is_reputable_issuer` is True, the ML probability is multiplied by `ML_DAMPENING_FACTOR` (0.2) before fusion. This 80% reduction prevents over-alerting on legitimate cloud infrastructure.

**Whitelist bypass**: If `is_whitelisted` is True, all scores are forced to 0.0 and risk level to `LEGITIMATE`.

#### Risk Level Categorisation

| Risk Level | Final Score | OR Positive Feature Count |
|---|---|---|
| `HIGHLY-SUSPICIOUS` | >= 0.85 | OR >= 5 |
| `SUSPICIOUS` | >= 0.70 | OR 4 |
| `LIKELY` | >= 0.50 | OR 3 |
| `POTENTIAL` | >= 0.30 | OR 2 |
| `LEGITIMATE` | < 0.30 | AND <= 1 |

**Classification output dict:**
```python
{
    "heuristic_score": int,          # 0-100
    "ml_probability": float,         # 0.0-1.0 (or -1.0 if no ML model)
    "final_score": float,            # Fused score
    "is_phishing": bool,             # True for SUSPICIOUS / HIGHLY-SUSPICIOUS
    "risk_level": str,               # One of the 5 levels
    "positive_features_count": int,
    "is_whitelisted": bool,
    "is_reputable_issuer": bool
}
```

---

### 4.6 External Threat Intelligence — `src/external_check.py`

**Class**: `ExternalVerifier`

Performs cross-validation of suspicious domains against three external threat intelligence APIs. All operations are individually rate-limited via sliding-window `RateLimiter` instances.

#### `RateLimiter`

A thread-safe sliding-window rate limiter backed by a `collections.deque` of request timestamps and a `threading.Lock`.

- `acquire()` — non-blocking; returns `True` if a slot is available within the 60-second window.
- `wait_and_acquire(timeout=30)` — blocking; polls every 0.5s until a slot is available or timeout is exceeded. Used for `HIGHLY-SUSPICIOUS` priority domains.

#### `check_google_safe_browsing(domain)`
Submits both `http://` and `https://` variants to the GSB v4 `threatMatches:find` endpoint. Checks for: `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`. Rate limit: 100 req/min.

#### `check_virustotal(domain)`
Queries the VT v3 domain report endpoint. Extracts `last_analysis_stats.malicious + suspicious` counts. Returns `is_flagged = True` if either count > 0. Rate limit: 4 req/min (free tier).

#### `check_urlhaus(domain)`
POSTs to URLhaus host lookup API. Returns `True` if response contains `"blacklisted": "yes"`. No API key required for basic lookups. Rate limit: 20 req/min.

#### `check_domain_age(domain)`
Performs a WHOIS lookup using `python-whois`. Returns the domain age in days. Returns -1 on any failure. Rate limit: 10 req/min.

#### `verify(domain, priority=False)`
Orchestrates all four checks. When `priority=True`, uses `wait_and_acquire()` to guarantee the check is performed. Returns a consolidated dict with `gsb_flagged`, `vt_flagged`, `vt_malicious_count`, `urlhaus_flagged`, `domain_age_days`.

---

### 4.7 Database Layer — `src/database.py`

**Class**: `Database`

A zero-configuration SQLite persistence layer. The database file is auto-created at `data/phishing_detector.db`.

**Key methods:**

| Method | Description |
|---|---|
| `insert_detection(detection)` | Inserts a new detection record. Serialises `prefilter_signals` (list) and `features` (dict) as JSON strings. Returns the row ID. |
| `get_recent_detections(limit, risk_level)` | Returns the N most recent detections, optionally filtered by risk level. |
| `get_unflagged_historical_detections(hours_from, hours_to, limit)` | Used by recheck mode. Returns `SUSPICIOUS`/`HIGHLY-SUSPICIOUS` domains from the specified historical window not yet flagged by any external API. Ordered by `ml_probability DESC`. |
| `update_external_flags(domain_id, ...)` | Updates the GSB/VT/URLhaus flag columns for a stored record. |
| `get_statistics()` | Returns aggregate counts: total detections, phishing count, breakdown by risk level. |
| `export_csv(filepath)` | Dumps all detection records to a CSV file. |

The `Connection` is initialised with `check_same_thread=False` for safe access from worker threads.

---

### 4.8 Reporter — `src/reporter.py`

**Class**: `Reporter`

Handles all human-facing output: formatted console alerts, session summaries, and serialised report exports.

**Logging setup** (`setup_logging()`):
- `RotatingFileHandler`: 10 MB per file, 5 backup files, at `logs/phishing_detector.log`, DEBUG level.
- `StreamHandler`: INFO level for console output.
- Both attach to the `phishing_detector` root logger.

**Console alert format** (with `colorama` ANSI colouring):
```
[2026-06-12 10:15:32] HIGHLY-SUSPICIOUS | secure-login-paypal.xyz
  |-- Brand: paypal, login
  |-- Heuristic: 85/100 | ML: 0.9421 | Final: 0.9053
  |-- Cert issuer: Let's Encrypt
  |-- GSB: flagged | VT: 3 engines | URLhaus: clean
  |-- Domain age: 2 days
  `-- Signals: suspicious_kw=login, risky_tld=.xyz
```

`HIGHLY-SUSPICIOUS` domains are additionally appended to `reports/high_risk_domains.txt` (thread-safe via `threading.Lock`). `export_json()` and `export_csv()` write timestamped report files to `reports/`.

---

### 4.9 Dataset Preparation — `ml/prepare_dataset.py`

Assembles a balanced, labelled training dataset from multiple external sources and computes the 22-feature vector for each domain.

#### Phishing Domain Sources (in priority order)

| Source | Function | URL |
|---|---|---|
| PhishTank | `download_phishtank_domains()` | `data.phishtank.com/data/online-valid.csv.gz` |
| OpenPhish | `download_openphish_domains()` | `openphish.com/feed.txt` |
| URLhaus | `download_urlhaus_domains()` | `urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/` |
| Synthetic | `_generate_synthetic_phishing()` | Fallback only; generated locally. |

**Synthetic phishing patterns:**
- `typosquat` — randomly mutates one character of a monitored brand.
- `keyword_stuff` — brand + separator + suspicious keyword.
- `subdomain_abuse` — brand as a subdomain of a random SLD.
- `random_dga` — 12-22 character alphanumeric random string on a risky TLD.
- `hyphen_heavy` — three components joined by hyphens.
- `combo` — brand + two suspicious keywords.

#### Benign Domain Sources

| Source | Target Size |
|---|---|
| Tranco Top 1M | 50% of `TRAINING_BENIGN_COUNT` |
| Cisco Umbrella | ~17% |
| Technical benign (generated) | ~33% |

**Technical benign** generation creates realistic cloud/PaaS patterns (UUID-based subdomains, multi-env slugs, semver release names on AWS/Azure/GCP bases) to prevent false positives on legitimate DevOps infrastructure.

#### Post-Processing Pipeline

1. **Cross-class deduplication**: Removes domains appearing in both classes. Kept in phishing set (conservative).
2. **Feature extraction**: `extract_features(domain, cert_info={}, prefilter_result)` for each domain. `cert_info={}` means certificate-dependent features are 0 in training.
3. **Feature quality validation**: Warns on columns with near-zero variance (std < 0.01) and logs the class ratio.
4. **Output**: Saved to `ml/datasets/training_data.csv`.

---

### 4.10 Model Training — `ml/train_model.py`

Trains the stacking ensemble and serialises it to `ml/model.pkl`.

#### Training Pipeline (`train()`)

```
1. _load_and_prepare()         -- Reads CSV, validates columns, stratified 80/20 split
2. _apply_smoteenn()           -- SMOTEENN on training set ONLY (no leakage)
3. _build_stacking_ensemble()  -- Optuna HPO for each base learner, then StackingClassifier.fit()
4. _evaluate_model()           -- classification_report, confusion matrix, ROC-AUC, PR-AUC,
                                   5-fold CV, XGBoost feature importance
5. _generate_shap_report()     -- SHAP TreeExplainer on XGBoost; saves shap_summary.png
6. joblib.dump()               -- model.pkl + active_features.pkl
```

#### Hyperparameter Search Spaces

**XGBoost (50 Optuna trials):**
`max_depth` [3-7], `learning_rate` [0.01-0.3 log], `n_estimators` [100-500], `min_child_weight` [1-7], `subsample` [0.6-1.0], `colsample_bytree` [0.6-1.0], `gamma` [0.0-2.0], `reg_alpha` [0.001-2.0 log], `reg_lambda` [0.5-5.0].

**Random Forest (25 trials):**
`n_estimators` [100-500], `max_depth` [5-30], `min_samples_split` [2-10], `min_samples_leaf` [1-5], `max_features` [sqrt/log2/None], `class_weight` [balanced/None].

**LightGBM (25 trials):**
`n_estimators`, `max_depth`, `learning_rate`, `num_leaves`, `min_child_samples`, `subsample`, `colsample_bytree`, `reg_alpha`, `reg_lambda`.

All base learners tuned with **4-fold StratifiedKFold** and **ROC-AUC** as the objective.

#### Stacking Ensemble Configuration

```python
StackingClassifier(
    estimators=[("xgb", xgb_model), ("rf", rf_model), ("lgbm", lgbm_model)],
    final_estimator=LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced"),
    stack_method="predict_proba",   # base models output probabilities
    cv=StratifiedKFold(n_splits=5),
    passthrough=False,              # meta-LR sees ONLY base model probabilities
    n_jobs=-1
)
```

`passthrough=False` is critical: the Logistic Regression meta-classifier receives only the probability outputs of the base learners, forcing it to learn optimal combination weights rather than memorising training data.

---

### 4.11 Main Orchestrator — `main.py`

Wires all modules and manages the application lifecycle.

#### `build_pipeline(classifier, db, reporter)` returns a `pipeline(domain, cert_info)` closure:

```
Step 1: prefilter_domain(domain, cert_info)     -> pf_result or None (discard if None)
Step 2: extract_features(domain, cert_info, pf_result) -> 22-dim feature dict
Step 3: classifier.classify(features)           -> risk_level, final_score, ml_probability
Step 4: if risk_level < POTENTIAL               -> discard
Step 5: Collect matched brands from pf_result
Step 6: Build detection dict
Step 7: db.insert_detection(detection)          -> domain_id
Step 8: reporter.add_detection(detection)       -> console alert
Step 9: if risk_level in (SUSPICIOUS, HIGHLY-SUSPICIOUS):
          executor.submit(_run_external_and_update, domain, detection, domain_id, priority)
```

The `ThreadPoolExecutor` and `pending_queue` are exposed as attributes on the `pipeline` closure so `run_stream()` can call `executor.shutdown(wait=True)` for graceful shutdown.

#### `run_recheck(hours_from, hours_to)`

Implements the automated feedback loop:
1. Queries `db.get_unflagged_historical_detections(hours_from, hours_to, limit=100)`.
2. For each domain: calls `verify_external(domain)` synchronously.
3. If any API now flags the domain: updates the database and counts as a "validation success" (zero-day confirmation).

---

## 5. Data Flow Diagrams

### 5.1 Real-Time Streaming Pipeline

```
CertStream WebSocket
        |
        v
CertstreamListener._on_message()
        |
        +-- Extract FQDNs from leaf_cert.all_domains
        +-- Strip wildcard prefix (*.)
        `-- for each domain -> pipeline(domain, cert_info)
                |
                v
        DomainPrefilter.prefilter(domain, cert_info)
                |
          Whitelist? YES -> return None (discard)
                |  NO
          Brand-targeted checks (Aho-Corasick, Levenshtein, homoglyphs, subdomain abuse)
                |
          Brand cert match? YES -> return None (legitimate)
                |  NO
          General suspicion score >= 3? NO -> return None
                |  YES
                v
        FeatureExtractor.extract() -> 22-dim vector
                |
                v
        PhishingClassifier.classify()
          |-- heuristic_score() -> h_score, pos_count
          |-- model.predict_proba(X) -> ml_prob
          |-- if reputable_issuer: ml_prob *= 0.2
          |-- final_score = 0.4*(h_score/100) + 0.6*ml_prob
          `-- categorize_risk() -> risk_level
                |
          risk_level < POTENTIAL? -> discard
                |
                v
        db.insert_detection() + reporter.add_detection()
                |
          risk_level in (SUSPICIOUS, HIGHLY-SUSPICIOUS)?
                |  YES
                v
        ThreadPoolExecutor.submit(_run_external_and_update)  [async]
                |
                v
        ExternalVerifier.verify()
          |-- GSB API  (100 req/min)
          |-- VT API   (4 req/min)
          |-- URLhaus  (20 req/min)
          `-- WHOIS    (10 req/min)
                |
                v
        db.update_external_flags(domain_id, ...)
```

### 5.2 Offline Training Pipeline

```
External Sources                   Local Generation
-----------------                  ----------------
PhishTank (.csv.gz)                Synthetic phishing (fallback)
OpenPhish (feed.txt)     ------>   Technical benign (cloud domains)
URLhaus (JSON API)
Tranco Top 1M
Cisco Umbrella
        |
        v
prepare_dataset.py
  |-- _deduplicate_classes()
  |-- for each domain: extract_features(domain, cert_info={})
  `-- _validate_features()
        |
        v
ml/datasets/training_data.csv
        |
        v
train_model.py
  |-- train_test_split(stratify=y, test_size=0.2)
  |-- SMOTEENN(X_train, y_train)  [training set ONLY]
  |-- _tune_xgboost_optuna(50 trials)
  |-- _tune_rf_optuna(25 trials)
  |-- _tune_lgbm_optuna(25 trials)
  |-- StackingClassifier.fit()
  |-- _evaluate_model()
  |-- _generate_shap_report()
  `-- joblib.dump(model) + joblib.dump(active_features)
        |
        v
ml/model.pkl  +  ml/active_features.pkl
```

---

## 6. Machine Learning System

### 6.1 Feature Vector (22 dimensions)

See the complete feature table in Section 4.4. The feature vector mixes **binary flags** (F2-F6, F8) and **continuous floats** (F1, F7, domain_length, ratios). This heterogeneity is well-suited to tree-based models that can split both types efficiently.

### 6.2 Stacking Ensemble Architecture

The system uses **generalised stacking** (Wolpert, 1992):

```
Layer 0 - Base Learners (diverse algorithms):
  XGBoost        RandomForest       LightGBM
 (gradient       (bagging,          (histogram
  boosting)       bootstrap)         GBDT, fast)
     |               |                   |
     P(phish|x)      P(phish|x)         P(phish|x)
     `---------------+-----------------'
                     |
                     v  [p_xgb, p_rf, p_lgbm]
               Layer 1 - Meta-Classifier:
               Logistic Regression (calibrated probability)
                     |
                     v
               Final ML probability
```

**Why stacking?**
- **Diversity**: XGBoost (gradient boosting on residuals), Random Forest (bagging with independent trees), and LightGBM (leaf-wise GBDT) capture different aspects of the feature space.
- **Calibration**: Logistic Regression produces well-calibrated probabilities, critical for the hybrid score fusion formula.
- **Leakage prevention**: scikit-learn's `StackingClassifier` uses k-fold out-of-fold predictions to train the meta-learner, preventing base models from memorising training labels.

### 6.3 Hyperparameter Optimisation with Optuna

Optuna uses the **Tree-Parzen Estimator (TPE)** sampler — a Bayesian optimisation algorithm that models the hyperparameter space probabilistically and samples from high-performing regions preferentially. This significantly outperforms random search with the same budget of trials.

Key settings:
- `direction="maximize"`, `scoring="roc_auc"`.
- `TPESampler(seed=42)` for reproducibility.
- 4-fold `StratifiedKFold` within each trial.
- `n_jobs=-1` for parallel cross-validation within each trial.

If Optuna is not installed, the system falls back to `RandomizedSearchCV` (30 iterations for XGBoost) and default parameters for RF and LightGBM.

### 6.4 Class Balancing — SMOTEENN

**SMOTE** (Synthetic Minority Over-sampling Technique): Generates synthetic phishing samples by interpolating between existing phishing examples in feature space. For each minority-class sample, SMOTE selects k nearest neighbours from the same class and creates new points along the connecting line segments.

**ENN** (Edited Nearest Neighbors): After oversampling, ENN removes samples whose class labels disagree with the majority of their k nearest neighbours, cleaning noisy boundary examples.

SMOTEENN is applied **exclusively to the training split**. The test set remains untouched to ensure unbiased evaluation.

### 6.5 Heuristic Scoring Engine

See Section 4.5 for the full scoring table. The heuristic score is a weighted linear combination of binary and thresholded features, capped at 100. Benefits:
1. **Human-interpretable** scoring for analyst investigation.
2. **Fallback classification** when no ML model is available.

### 6.6 Hybrid Score Fusion

```
final_score = 0.4 x (heuristic_score / 100) + 0.6 x ml_probability
```

The ML component carries a higher weight (0.6) because the stacking ensemble captures complex non-linear patterns that the heuristic linear model misses. The heuristic component (0.4) serves as an anchor preventing the ML model from being overridden entirely by noise.

### 6.7 Risk Level Categorisation

`categorize_risk()` implements a dual-threshold system using both `final_score` and `positive_features_count`. A domain with many moderately suspicious signals can be escalated even if the final score is below threshold, and vice versa. This makes classification more robust against edge cases.

---

## 7. External API Integration

### 7.1 Google Safe Browsing API v4
- **Endpoint**: `POST https://safebrowsing.googleapis.com/v4/threatMatches:find`
- **Auth**: API key via query parameter `?key=GSB_API_KEY`
- **Threat types**: `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`
- **Variants submitted**: Both `http://domain` and `https://domain`

### 7.2 VirusTotal API v3
- **Endpoint**: `GET https://www.virustotal.com/api/v3/domains/{domain}`
- **Auth**: `x-apikey: VT_API_KEY` header
- **Data extracted**: `data.attributes.last_analysis_stats` — `malicious + suspicious` counts
- **Rate limit**: 4 requests/minute (free tier)

### 7.3 URLhaus API
- **Endpoint**: `POST https://urlhaus-api.abuse.ch/v1/host/`
- **Payload**: `{host: domain}`
- **Auth**: Optional `Auth-Key` header
- **No API key required** for basic lookups
- **Flagging**: Response contains `"blacklisted": "yes"`

### 7.4 WHOIS Domain Age
- **Library**: `python-whois`
- **Extracted field**: `creation_date` — domain age in days
- **Purpose**: New domains (<30 days) are a strong phishing indicator

### 7.5 Rate Limiting

The sliding-window implementation:
```
acquire():
  remove timestamps older than period (60s)
  if len(timestamps) < max_requests:
    append now -> return True
  else:
    return False (rate limited)
```

For `HIGHLY-SUSPICIOUS` priority domains, `wait_and_acquire(timeout=30)` blocks and retries every 0.5s, guaranteeing the check is executed. For `SUSPICIOUS` domains, `acquire()` is used — if exhausted, the external check is silently skipped.

---

## 8. Database Schema

```sql
CREATE TABLE detected_domains (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    domain            TEXT NOT NULL,
    detected_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    matched_brand     TEXT,              -- Comma-separated brand names matched
    heuristic_score   REAL,              -- 0-100 raw heuristic score
    ml_probability    REAL,              -- 0.0-1.0 (-1.0 if no ML model)
    final_score       REAL,              -- Fused final score
    risk_level        TEXT,              -- LEGITIMATE/POTENTIAL/LIKELY/SUSPICIOUS/HIGHLY-SUSPICIOUS
    is_phishing       BOOLEAN,           -- 1 if SUSPICIOUS or HIGHLY-SUSPICIOUS
    gsb_flagged       BOOLEAN DEFAULT 0,
    vt_flagged        BOOLEAN DEFAULT 0,
    vt_malicious_count INTEGER DEFAULT 0,
    urlhaus_flagged   BOOLEAN DEFAULT 0,
    domain_age_days   INTEGER DEFAULT -1,-- -1 if unknown
    cert_issuer       TEXT,              -- issuer_o from cert_info
    cert_validity_days INTEGER,          -- SSL cert validity in days
    prefilter_signals TEXT,              -- JSON array of general_signals
    features_json     TEXT               -- JSON object of full 22-feature vector
);

-- Performance indexes
CREATE INDEX idx_risk     ON detected_domains(risk_level);
CREATE INDEX idx_date     ON detected_domains(detected_at);
CREATE INDEX idx_phishing ON detected_domains(is_phishing);
CREATE INDEX idx_domain   ON detected_domains(domain);
```

---

## 9. Configuration Reference

| Constant | Default | Effect |
|---|---|---|
| `LEVENSHTEIN_MAX_DISTANCE` | 2 | Maximum edit distance for typosquat detection. |
| `ENTROPY_SUSPICION_THRESHOLD` | 3.8 | Shannon entropy above which a domain is marked suspicious. |
| `MIN_DOMAIN_LENGTH_SUSPICION` | 25 | Minimum domain length to trigger length-based suspicion. |
| `GENERAL_SUSPICION_SCORE_MIN` | 3 | Minimum score to pass Path 2 of the prefilter. |
| `HEURISTIC_WEIGHT` | 0.4 | Weight of heuristic score in the hybrid fusion. |
| `ML_WEIGHT` | 0.6 | Weight of ML probability in the hybrid fusion. |
| `ML_DAMPENING_FACTOR` | 0.2 | Multiplier applied to ML probability when issuer is reputable. |
| `HEURISTIC_F1_LEVENSHTEIN_THRESHOLD` | 0.6 | Normalised Levenshtein similarity above which F1 fires. |
| `HEURISTIC_F7_ENTROPY_THRESHOLD` | 3.8 | Entropy above which F7 fires in the heuristic scorer. |
| `TRAINING_PHISHING_COUNT` | 20,000 | Target phishing samples for training data. |
| `TRAINING_BENIGN_COUNT` | 20,000 | Target benign samples for training data. |
| `OPTUNA_N_TRIALS` | 50 | Number of Optuna HPO trials for XGBoost. |
| `EXTERNAL_CHECK_WORKERS` | 4 | Thread pool size for async external checks. |
| `EXTERNAL_CHECK_QUEUE_SIZE` | 200 | Maximum pending external check jobs. |
| `VT_REQUESTS_PER_MINUTE` | 4 | VirusTotal free tier rate limit. |
| `GSB_REQUESTS_PER_MINUTE` | 100 | Google Safe Browsing rate limit. |
| `INFRA_SUBDOMAIN_THRESHOLD` | 6 | Whitelisted infra: alert only if dot count exceeds this. |

---

## 10. Dependencies

| Package | Min Version | Purpose |
|---|---|---|
| `certstream` | 1.11 | WebSocket client for CT log stream |
| `python-Levenshtein` | 0.21 | Fast C extension for edit distance |
| `tldextract` | 5.1 | Accurate public suffix-aware domain parsing |
| `requests` | 2.31 | HTTP client for external API calls |
| `python-whois` | 0.9 | WHOIS domain age lookup |
| `confusables` | 1.2 | Unicode homoglyph detection |
| `colorama` | 0.4 | Cross-platform ANSI terminal colours |
| `pandas` | 2.1 | Dataset manipulation and CSV I/O |
| `numpy` | 1.26 | Numerical operations |
| `scikit-learn` | 1.4 | StackingClassifier, LogisticRegression, metrics |
| `xgboost` | 2.0 | Primary gradient boosting base learner |
| `lightgbm` | 4.0 | Secondary GBDT base learner (optional) |
| `optuna` | 3.5 | Bayesian hyperparameter optimisation (TPE) |
| `imbalanced-learn` | 0.12 | SMOTEENN class balancing |
| `shap` | 0.45 | SHAP model explainability plots |
| `matplotlib` | 3.8 | SHAP plot rendering |
| `pyahocorasick` | 2.0 | C extension for Aho-Corasick automaton |
| `python-dotenv` | 1.2.2 | `.env` file loading for API keys |
| `joblib` | 1.3 | Model serialisation/deserialisation |

---

## 11. Installation & Usage

### Prerequisites

- Python 3.10+
- A local or remote CertStream server (default: `ws://localhost:8080/`)
- API keys in `.env` file:

```env
GSB_API_KEY=<your Google Safe Browsing API key>
VT_API_KEY=<your VirusTotal API key>
URLHAUS_API_KEY=<optional>
```

### Installation

```bash
# Create virtual environment
python -m venv .venv
.venv\Scripts\activate   # Windows

# Install all dependencies
pip install -r requirements.txt
```

### Usage Workflow

```bash
# Step 1: Download training data and build feature dataset
python main.py --mode prepare

# Step 2: Train the ML model
python main.py --mode train

# Step 3: Start real-time monitoring
python main.py                          # Indefinitely
python main.py --mode stream -d 120     # 2 minutes

# Step 4: Generate DB report
python main.py --mode report

# Step 5: Recheck historical detections (60-90 days old window)
python main.py --mode recheck --hours-from 1440 --hours-to 2160
```

---

## 12. Limitations & Future Work

### Current Limitations

1. **Domain-only analysis**: The system analyses only the domain string and certificate metadata. It cannot verify whether the domain is actually serving a phishing page.

2. **Infrastructure noise**: Cloud-native naming conventions (UUIDs in subdomains, high-entropy identifiers, technical keywords like `auth`, `api`, `update`) share many lexical features with phishing domains, leading to false positives on legitimate DevOps infrastructure.

3. **Class imbalance in production**: The real-world ratio of benign to phishing CT log entries is dramatically higher than in training data, meaning production recall will be lower than validation metrics suggest.

4. **Static brand list**: The `MONITORED_BRANDS` list requires manual curation. Emerging brands targeted by attackers may be missed.

5. **CertStream dependency**: Requires a functioning CertStream connection. The current config default (`ws://localhost:8080/`) requires a self-hosted CertStream instance.

### Proposed Future Enhancements

- **Active probing module**: For high-risk domains, perform DNS resolution and HTTP content analysis (form detection, login page recognition) to confirm live phishing pages.
- **NLP content analysis**: Analyse page titles and metadata fetched via HTTP to improve accuracy.
- **Streaming model updates**: Implement online learning to update model weights as new confirmed phishing examples are validated by external APIs.
- **WHOIS enrichment**: Add registrar data and ASN information as additional features.
- **Graph-based detection**: Model relationships between domains sharing the same IP, registrar, or certificate issuer to detect phishing infrastructure clusters.
