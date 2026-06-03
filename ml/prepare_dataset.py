"""
Dataset Preparation Script
====================================================
Multi-source phishing domain collection + SMOTEENN balancing.

Sources (phishing):
  1. PhishTank         - primary real phishing feed
  2. OpenPhish         - secondary real phishing feed (free tier)
  3. URLhaus (abuse.ch)- malware/phishing URL feed
  4. Synthetic         - fallback only (when all sources fail)

Sources (benign):
  1. Tranco top 1M    - primary legitimate domains
  2. Cisco Umbrella   - secondary legitimate domains (dywersification)
  3. Technical benign - realistic cloud/PaaS/SaaS domains (anti-FP)

Post-processing:
  - Cross-class deduplication (remove domains appearing in both sets)
  - SMOTEENN balancing on training split (SMOTE oversampling + ENN noise removal)
  - Feature quality validation (warn on near-zero variance columns)
"""
from __future__ import annotations

import io
import csv
import gzip
import logging
import os
import random
import re
import string
import uuid

import numpy as np
import pandas as pd
import requests
import tldextract

from src import config
from src.features import extract_features, FEATURE_COLUMNS
from src.prefilter import prefilter_domain

logger = logging.getLogger("phishing_detector.prepare_dataset")


# ─── Phishing domain sources ───────────────────────────────────────────────

def download_phishtank_domains(max_domains: int | None = None) -> list[str]:
    """Download real phishing domains from PhishTank (CSV/gzip)."""
    if max_domains is None:
        max_domains = config.TRAINING_PHISHING_COUNT

    domains: set[str] = set()
    headers = {"User-Agent": "Mozilla/5.0 phishing-research-tool/2.0"}

    for url in [
        "http://data.phishtank.com/data/online-valid.csv.gz",
        "https://data.phishtank.com/data/online-valid.csv.gz",
        "http://data.phishtank.com/data/online-valid.csv",
    ]:
        try:
            logger.info(f"[*] Downloading PhishTank from {url}...")
            resp = requests.get(url, headers=headers, timeout=60, stream=True)
            if resp.status_code != 200:
                continue

            content_raw = resp.content
            # Decompress if gzip
            if url.endswith(".gz"):
                with gzip.GzipFile(fileobj=io.BytesIO(content_raw)) as gz:
                    content = gz.read().decode("utf-8", errors="ignore")
            else:
                content = content_raw.decode("utf-8", errors="ignore")

            lines = content.strip().split("\n")
            reader = csv.DictReader(lines)
            for row in reader:
                phish_url = row.get("url", "")
                domain = _url_to_domain(phish_url)
                if domain:
                    domains.add(domain)
                    if len(domains) >= max_domains:
                        break

            logger.info(f"[+] PhishTank: {len(domains)} domains")
            if domains:
                break  # Success - stop trying fallback URLs

        except Exception as e:
            logger.warning(f"[!] PhishTank error ({url}): {e}")

    return list(domains)


def download_openphish_domains(max_domains: int = 5000) -> list[str]:
    """Download phishing URLs from OpenPhish free feed.
    
    OpenPhish free tier: https://openphish.com/feed.txt
    One URL per line, updated every ~12h.
    """
    domains: set[str] = set()
    url = getattr(config, "OPENPHISH_URL", "https://openphish.com/feed.txt")

    try:
        logger.info(f"[*] Downloading OpenPhish feed from {url}...")
        resp = requests.get(url, timeout=30, headers={"User-Agent": "research-tool/1.0"})
        if resp.status_code == 200:
            for line in resp.text.strip().split("\n"):
                line = line.strip()
                if line.startswith("http"):
                    domain = _url_to_domain(line)
                    if domain:
                        domains.add(domain)
                        if len(domains) >= max_domains:
                            break
            logger.info(f"[+] OpenPhish: {len(domains)} domains")
        else:
            logger.warning(f"[!] OpenPhish returned HTTP {resp.status_code}")
    except Exception as e:
        logger.warning(f"[!] OpenPhish download error: {e}")

    return list(domains)


def download_urlhaus_domains(max_domains: int = 3000) -> list[str]:
    """Download recent phishing/malware URLs from URLhaus (abuse.ch).
    
    Uses the JSON API - no authentication needed.
    Filters only 'online' entries to reduce noise.
    """
    domains: set[str] = set()
    url = getattr(config, "URLHAUS_URL", "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/")

    try:
        logger.info(f"[*] Downloading URLhaus feed from {url}...")
        resp = requests.post(
            url,
            data={"limit": "1000"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        if resp.status_code == 200:
            data = resp.json()
            urls_list = data.get("urls", [])
            for entry in urls_list:
                # Filter only currently online/active entries
                if entry.get("url_status") in ("online", "unknown"):
                    phish_url = entry.get("url", "")
                    domain = _url_to_domain(phish_url)
                    if domain:
                        domains.add(domain)
                        if len(domains) >= max_domains:
                            break
            logger.info(f"[+] URLhaus: {len(domains)} domains")
        else:
            logger.warning(f"[!] URLhaus returned HTTP {resp.status_code}")
    except Exception as e:
        logger.warning(f"[!] URLhaus download error: {e}")

    return list(domains)


def _url_to_domain(url: str) -> str | None:
    """Extract clean FQDN from a URL string. Returns None if invalid."""
    if not url or len(url) < 4:
        return None
    try:
        ext = tldextract.extract(url)
        parts = [ext.subdomain, ext.domain, ext.suffix]
        fqdn = ".".join(p for p in parts if p).strip(".")
        # Minimal sanity checks
        if len(fqdn) > 4 and "." in fqdn and not re.search(r"\s", fqdn):
            return fqdn.lower()
    except Exception:
        pass
    return None


def _generate_synthetic_phishing(count: int = 2000) -> list[str]:
    """Generate synthetic phishing-like domains - fallback only.
    
    Uses realistic patterns observed in real phishing campaigns:
    typosquat, keyword stuffing, subdomain abuse, DGA-like, hyphen-heavy.
    """
    brands = config.MONITORED_BRANDS
    risky_tlds = [".xyz", ".top", ".tk", ".ml", ".site", ".online", ".club", ".icu",
                  ".pw", ".gq", ".ga", ".cf", ".work", ".win", ".bid"]
    suspicious_words = ["login", "secure", "verify", "update", "account", "confirm",
                        "signin", "recover", "support", "billing", "invoice", "alert"]

    domains: set[str] = set()
    rng = random.Random(42)

    for _ in range(count * 3):  # Over-generate then truncate
        if len(domains) >= count:
            break
        pattern = rng.choice(["typosquat", "keyword_stuff", "subdomain_abuse",
                               "random_dga", "hyphen_heavy", "combo"])
        brand = str(rng.choice(brands))
        tld = str(rng.choice(risky_tlds))

        if pattern == "typosquat":
            idx = rng.randint(0, max(len(brand) - 1, 0))
            char = rng.choice(string.ascii_lowercase)
            variant = brand[:idx] + char + brand[idx + 1:]
            if variant != brand:
                domains.add(f"{variant}{tld}")

        elif pattern == "keyword_stuff":
            kw = rng.choice(suspicious_words)
            sep = rng.choice(["-", ".", ""])
            order = rng.choice(["bk", "kb"])  # brand-keyword or keyword-brand
            if order == "bk":
                domains.add(f"{brand}{sep}{kw}{tld}")
            else:
                domains.add(f"{kw}{sep}{brand}{tld}")

        elif pattern == "subdomain_abuse":
            fake_sld = "".join(rng.choices(string.ascii_lowercase, k=rng.randint(5, 10)))
            depth = rng.randint(1, 3)
            subdomain_parts = [brand] + [
                "".join(rng.choices(string.ascii_lowercase, k=4)) for _ in range(depth - 1)
            ]
            domains.add(f"{'.'.join(subdomain_parts)}.{fake_sld}{tld}")

        elif pattern == "random_dga":
            length = rng.randint(12, 22)
            name = "".join(rng.choices(string.ascii_lowercase + string.digits, k=length))
            domains.add(f"{name}{tld}")

        elif pattern == "hyphen_heavy":
            kw = rng.choice(suspicious_words)
            num = "".join(rng.choices(string.digits, k=3))
            parts = rng.sample([brand, kw, num], 3)
            domains.add(f"{'-'.join(parts)}{tld}")

        elif pattern == "combo":
            kw1, kw2 = rng.sample(suspicious_words, 2)
            domains.add(f"{brand}-{kw1}-{kw2}{tld}")

    return list(domains)[:count]


# ─── Benign domain sources ──────────────────────────────────────────────────

def download_tranco_domains(max_domains: int | None = None) -> list[str]:
    """Download legitimate top domains from Tranco Top 1M list."""
    if max_domains is None:
        max_domains = config.TRAINING_BENIGN_COUNT // 2

    domains: list[str] = []
    url = "https://tranco-list.eu/download/X5XQN/1000000"

    try:
        logger.info(f"[*] Downloading Tranco list from {url}...")
        resp = requests.get(url, timeout=60)
        if resp.status_code == 200:
            for line in resp.text.strip().split("\n"):
                parts = line.strip().split(",")
                if len(parts) >= 2:
                    domain = parts[1].strip()
                    if domain and "." in domain:
                        domains.append(domain.lower())
            logger.info(f"[+] Tranco: {len(domains)} raw domains")
        else:
            raise ValueError(f"HTTP {resp.status_code}")
    except Exception as e:
        logger.warning(f"[!] Tranco download failed: {e}. Using fallback list.")
        domains = _fallback_benign_domains()

    random.seed(42)
    if len(domains) > max_domains:
        domains = random.sample(domains, max_domains)

    return domains


def download_umbrella_domains(max_domains: int = 5000) -> list[str]:
    """Download legitimate domains from Cisco Umbrella Top 1M list."""
    domains: list[str] = []
    url = getattr(
        config,
        "UMBRELLA_URL",
        "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
    )

    try:
        logger.info(f"[*] Downloading Cisco Umbrella list from {url}...")
        resp = requests.get(url, timeout=60)
        if resp.status_code == 200:
            import zipfile
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                fname = zf.namelist()[0]
                with zf.open(fname) as f:
                    reader = csv.reader(io.TextIOWrapper(f))
                    for row in reader:
                        if len(row) >= 2:
                            domain = row[1].strip().lower()
                            if domain and "." in domain:
                                domains.append(domain)
                                if len(domains) >= max_domains:
                                    break
            logger.info(f"[+] Umbrella: {len(domains)} domains")
        else:
            logger.warning(f"[!] Umbrella returned HTTP {resp.status_code}")
    except Exception as e:
        logger.warning(f"[!] Umbrella download error: {e}")

    return domains


def _generate_technical_benign(count: int = 3000) -> list[str]:
    """Generate realistic cloud/PaaS/SaaS domains that should NOT be flagged.
    
    These prevent false positives for legitimate infrastructure that may
    look suspicious (high entropy, many subdomains, tech keywords).
    """
    domains: set[str] = set()
    rng = random.Random(42)

    cloud_bases = [
        "azure-api.net", "cloud.goog", "amazonaws.com", "workers.dev",
        "pages.dev", "cloudfront.net", "herokuapp.com", "azurewebsites.net",
        "sslip.io", "nip.io", "elb.amazonaws.com", "s3.amazonaws.com",
        "blob.core.windows.net", "database.windows.net", "servicebus.windows.net",
    ]
    tech_keywords = ["api", "dev", "staging", "prod", "test", "auth", "admin",
                     "pipeline", "gateway", "proxy", "webhook", "callback"]

    for _ in range(count * 2):
        if len(domains) >= count:
            break
        base = rng.choice(cloud_bases)
        pattern = rng.choice(["uuid", "geo", "multi_env", "semver"])
        kw = rng.choice(tech_keywords)

        if pattern == "uuid":
            guid = str(uuid.uuid4())
            domains.add(f"{kw}-{guid[:8]}.{base}")

        elif pattern == "geo":
            geo = rng.choice(["us-east-1", "europe-west2", "ap-south-1", "us-central1"])
            svc = rng.choice(["kafka", "secrets", "airflow", "redis", "postgres"])
            domains.add(f"{kw}-{svc}.{geo}.{base}")

        elif pattern == "multi_env":
            app = "".join(rng.choices(string.ascii_lowercase, k=6))
            env = rng.choice(["dev", "staging", "qa", "sandbox", "preprod"])
            domains.add(f"{kw}.{env}.{app}.{base}")

        elif pattern == "semver":
            ver = f"v{rng.randint(1, 5)}-{rng.randint(0, 20)}-{rng.randint(0, 5)}"
            app = "".join(rng.choices(string.ascii_lowercase, k=5))
            domains.add(f"{app}-{ver}.{base}")

    return list(domains)[:count]


def _fallback_benign_domains() -> list[str]:
    """Minimal fallback list of universally-known legitimate domains."""
    base = [
        "google.com", "youtube.com", "facebook.com", "amazon.com",
        "wikipedia.org", "twitter.com", "instagram.com", "linkedin.com",
        "reddit.com", "netflix.com", "microsoft.com", "apple.com",
        "github.com", "stackoverflow.com", "medium.com", "twitch.tv",
        "dropbox.com", "zoom.us", "salesforce.com", "adobe.com",
        "oracle.com", "ibm.com", "cisco.com", "wordpress.org",
        "python.org", "nodejs.org", "docker.com", "cloudflare.com",
        "fastly.net", "akamai.com", "bbc.com", "cnn.com",
        "reuters.com", "nytimes.com", "harvard.edu", "mit.edu",
        "who.int", "un.org", "europa.eu", "nasa.gov",
    ]
    # Repeat to reach usable count
    return (base * 300)[:12000]


# ─── Dataset assembly & feature extraction ─────────────────────────────────

def _deduplicate_classes(
    phishing: list[str], benign: list[str]
) -> tuple[list[str], list[str]]:
    """Remove any domain that appears in BOTH phishing and benign sets.
    
    Cross-class duplicates introduce label noise and hurt model accuracy.
    We keep the domain in the PHISHING class (conservative approach).
    """
    benign_set = set(benign)
    phishing_set = set(phishing)
    overlap = phishing_set & benign_set
    if overlap:
        logger.warning(
            f"[!] Found {len(overlap)} cross-class duplicates - removing from benign set."
        )
        benign = [d for d in benign if d not in overlap]
    return phishing, benign


def prepare_dataset(
    phishing_count: int | None = None,
    benign_count: int | None = None,
) -> str:
    """Prepare the training dataset with multi-source collection.
    
    Data flow:
      1. Collect phishing domains (PhishTank + OpenPhish + URLhaus + synthetic fallback)
      2. Collect benign domains (Tranco + Umbrella + technical)
      3. Cross-class deduplication
      4. Feature extraction for all domains
      5. Save CSV to DATASET_DIR/training_data.csv
    
    SMOTEENN balancing is applied in train_model.py (on training split only).
    
    Returns:
        Path to the saved CSV file.
    """
    if phishing_count is None:
        phishing_count = config.TRAINING_PHISHING_COUNT
    if benign_count is None:
        benign_count = config.TRAINING_BENIGN_COUNT

    logger.info("=" * 65)
    logger.info("  DATASET PREPARATION (multi-source)")
    logger.info(f"  Target: {phishing_count} phishing + {benign_count} benign")
    logger.info("=" * 65)

    # ── Phishing domains ──────────────────────────────────────────────
    phishing_domains: set[str] = set()

    # Source 1: PhishTank
    pt = download_phishtank_domains(max_domains=phishing_count)
    phishing_domains.update(pt)
    logger.info(f"    After PhishTank: {len(phishing_domains)}")

    # Source 2: OpenPhish (if still need more)
    if len(phishing_domains) < phishing_count:
        op = download_openphish_domains(max_domains=phishing_count - len(phishing_domains))
        phishing_domains.update(op)
        logger.info(f"    After OpenPhish: {len(phishing_domains)}")

    # Source 3: URLhaus
    if len(phishing_domains) < phishing_count:
        uh = download_urlhaus_domains(max_domains=phishing_count - len(phishing_domains))
        phishing_domains.update(uh)
        logger.info(f"    After URLhaus: {len(phishing_domains)}")

    # Source 4: Synthetic fallback
    if len(phishing_domains) < phishing_count // 2:
        logger.info("[*] Not enough real phishing domains - using synthetic fallback...")
        synthetic = _generate_synthetic_phishing(phishing_count - len(phishing_domains))
        phishing_domains.update(synthetic)
        logger.info(f"    After synthetic fallback: {len(phishing_domains)}")

    phishing_list = list(phishing_domains)[:phishing_count]

    # ── Benign domains ────────────────────────────────────────────────
    benign_domains: list[str] = []

    tranco_target = benign_count // 2
    umbrella_target = benign_count // 6
    technical_target = benign_count - tranco_target - umbrella_target

    tranco = download_tranco_domains(max_domains=tranco_target)
    benign_domains.extend(tranco)
    logger.info(f"    Tranco: {len(tranco)}")

    umbrella = download_umbrella_domains(max_domains=umbrella_target)
    benign_domains.extend(umbrella)
    logger.info(f"    Umbrella: {len(umbrella)}")

    technical = _generate_technical_benign(count=technical_target)
    benign_domains.extend(technical)
    logger.info(f"    Technical benign: {len(technical)}")

    random.seed(42)
    random.shuffle(benign_domains)
    benign_list = benign_domains[:benign_count]

    # ── Cross-class deduplication ──────────────────────────────────────
    phishing_list, benign_list = _deduplicate_classes(phishing_list, benign_list)

    logger.info(f"[*] Processing {len(phishing_list)} phishing + {len(benign_list)} benign domains...")

    # ── Feature extraction ────────────────────────────────────────────
    rows: list[dict] = []

    for domain in phishing_list:
        try:
            pf_result = prefilter_domain(domain) or {}
            features = extract_features(domain, {}, pf_result)
            features["is_phishing"] = 1
            features["domain"] = domain
            rows.append(features)
        except Exception as e:
            logger.debug(f"Error processing phishing domain {domain}: {e}")

    for domain in benign_list:
        try:
            pf_result = prefilter_domain(domain) or {}
            features = extract_features(domain, {}, pf_result)
            features["is_phishing"] = 0
            features["domain"] = domain
            rows.append(features)
        except Exception as e:
            logger.debug(f"Error processing benign domain {domain}: {e}")

    df = pd.DataFrame(rows)

    # ── Feature quality check ─────────────────────────────────────────
    _validate_features(df)

    # ── Save ──────────────────────────────────────────────────────────
    os.makedirs(config.DATASET_DIR, exist_ok=True)
    output_path = os.path.join(config.DATASET_DIR, "training_data.csv")
    df.to_csv(output_path, index=False)

    logger.info(f"[+] Dataset saved to {output_path}")
    logger.info(f"    Total samples: {len(df)}")
    logger.info(f"    Phishing:      {df['is_phishing'].sum()}")
    logger.info(f"    Benign:        {(df['is_phishing'] == 0).sum()}")
    logger.info("=" * 65)

    return output_path


def _validate_features(df: pd.DataFrame) -> None:
    """Warn about near-zero variance features and check for label noise.
    
    Near-zero variance features add noise without contributing to model
    quality - they should be investigated.
    """
    from src.features import FEATURE_COLUMNS
    feature_cols = [c for c in FEATURE_COLUMNS if c in df.columns]
    feature_data = df[feature_cols]

    low_var_cols = []
    for col in feature_cols:
        series = feature_data[col].fillna(0)
        if series.std() < 0.01:
            low_var_cols.append((col, series.mean()))

    if low_var_cols:
        logger.warning(
            "[!] Low-variance features detected (consider investigating):"
        )
        for col, mean in low_var_cols:
            logger.warning(f"    {col}: std≈0, mean={mean:.4f}")

    # Check phishing/benign overlap
    total = len(df)
    phishing_count = int(df["is_phishing"].sum())
    benign_count = total - phishing_count
    ratio = phishing_count / max(benign_count, 1)
    logger.info(
        f"[*] Class balance - Phishing: {phishing_count}, Benign: {benign_count}, "
        f"Ratio: {ratio:.2f}:1"
    )
    if ratio > 3 or ratio < 0.33:
        logger.warning(
            "[!] Highly imbalanced dataset detected. "
            "SMOTEENN in train_model.py will address this."
        )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    prepare_dataset()