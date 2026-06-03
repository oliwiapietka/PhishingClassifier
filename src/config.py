"""
Phishing Detection System - Configuration
All tunable parameters, API keys, and constants.
"""

import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ─────────────────────────────────────────────
# API Keys (set via environment variables)
# ─────────────────────────────────────────────
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GSB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VT_API_KEY", "")
URLHAUS_API_KEY = os.getenv("URLHAUS_API_KEY", "")

# ─────────────────────────────────────────────
# Certstream
# ─────────────────────────────────────────────
# CERTSTREAM_URL = "wss://certstream.calidog.io/"
CERTSTREAM_URL = "ws://localhost:8080/"

# ─────────────────────────────────────────────
# Monitored brands
# Sources: Tranco/Alexa Top 10k, PhishTank/OpenPhish
# most-targeted brands, global banking directories.
# All lowercase — Aho-Corasick matching is case-insensitive
# via .lower() before lookup.
# ─────────────────────────────────────────────
MONITORED_BRANDS = [
    # ── Big Tech / FAANG+ ──────────────────────────────────────────
    "google", "microsoft", "apple", "amazon", "meta",
    "facebook", "instagram", "whatsapp", "messenger",
    "netflix", "youtube", "twitter", "tiktok", "snapchat",
    "linkedin", "pinterest", "reddit", "discord", "telegram",
    "signal", "skype", "zoom", "teams", "slack",

    # ── Email & Productivity ───────────────────────────────────────
    "outlook", "office365", "onedrive", "sharepoint",
    "gmail", "icloud", "protonmail", "yahoo", "aol",
    "hotmail", "live", "msn",

    # ── E-commerce & Marketplaces ──────────────────────────────────
    "ebay", "aliexpress", "alibaba", "shopify", "etsy",
    "walmart", "target", "bestbuy", "costco", "homedepot",
    "ikea", "zalando", "allegro", "cdiscount", "rakuten",
    "mercadolibre", "flipkart", "lazada", "shein", "temu",

    # ── Payment & Fintech ─────────────────────────────────────────
    "paypal", "stripe", "square", "venmo", "cashapp",
    "wise", "revolut", "klarna", "afterpay", "affirm",
    "zelle", "plaid", "adyen", "worldpay", "payoneer",
    "skrill", "neteller", "paysafecard", "moneygram", "westernunion",

    # ── Crypto / DeFi ─────────────────────────────────────────────
    "coinbase", "binance", "kraken", "bitfinex", "bitstamp",
    "blockchain", "metamask", "trustwallet", "ledger", "trezor",
    "crypto", "kucoin", "gemini", "okx", "bybit",
    "opensea", "uniswap", "pancakeswap", "phantom",

    # ── US / Global Banks ─────────────────────────────────────────
    "bankofamerica", "wellsfargo", "chase", "jpmorgan",
    "citibank", "capitalone", "usbank", "pnc",
    "goldmansachs", "morganstanley", "americanexpress", "amex",
    "discover", "schwab", "fidelity", "vanguard", "tdbank",
    "regions", "truist", "ally", "suntrust",

    # ── European Banks ────────────────────────────────────────────
    "hsbc", "barclays", "lloyds", "natwest", "santander",
    "deutschebank", "commerzbank", "postbank",
    "bnpparibas", "societegenerale", "creditagricole",
    "lacaixa", "caixabank", "bbva",
    "unicredit", "intesasanpaolo",
    "ingbank", "rabobank", "abn", "abnamro",
    "nordea", "danske", "handelsbanken", "swedbank",
    "creditsuisse", "ubs",
    "pkobp", "mbank", "pekao", "ingbank", "santander",
    "millennium", "bnpparibas", "aliorbank", "getinbank",

    # ── Asian / APAC Banks ────────────────────────────────────────
    "icbc", "ccb", "boc", "abc",
    "dbs", "ocbc", "uob",
    "mitsubishi", "mizuho", "sumitomo",
    "commonwealthbank", "anz", "westpac", "nab",

    # ── Cloud & Hosting ───────────────────────────────────────────
    "dropbox", "box", "wetransfer",
    "godaddy", "namecheap", "cloudflare", "heroku",
    "digitalocean", "ovh", "ionos", "bluehost",
    "cpanel", "plesk", "wordpress",

    # ── Delivery & Logistics ──────────────────────────────────────
    "fedex", "ups", "dhl", "usps",
    "royalmail", "laposte", "dpd", "hermes",
    "inpost", "poczta",

    # ── Telecom ───────────────────────────────────────────────────
    "tmobile", "verizon", "att",
    "vodafone", "orange", "telefonica", "movistar",
    "play", "plus", "tmobile",
    "bt", "ee", "three", "o2",

    # ── Streaming & Gaming ────────────────────────────────────────
    "spotify", "hulu", "disneyplus", "disney",
    "hbomax", "peacock", "paramount", "primevideo",
    "steam", "epicgames", "roblox", "playstation", "xbox",
    "twitch", "origin", "battlenet", "ea",

    # ── Government & Tax (common phishing targets) ────────────────
    "irs", "hmrc", "gov", "gouv",
    "servicecanada", "ato", "cra",

    # ── Travel ────────────────────────────────────────────────────
    "booking", "airbnb", "expedia", "tripadvisor",
    "ryanair", "easyjet", "lufthansa", "united", "delta",

    # ── Insurance & Health ────────────────────────────────────────
    "aetna", "cigna", "unitedhealthcare", "kaiser",
    "allianz", "axabanque", "axa",

    # ── Other high-value targets (PhishTank / OpenPhish frequent) ─
    "docusign", "adobe", "salesforce", "intuit",
    "quickbooks", "turbotax", "zendesk", "atlassian",
    "jira", "confluence", "github", "gitlab", "bitbucket",
    "notion", "trello", "asana", "monday",
    "webmail", "cpanel", "roundcube", "zimbra", "horde",
    "squarespace", "wix", "weebly",
]

# ─────────────────────────────────────────────
# Trusted infrastructure domains (whitelist)
# Domains ending with these suffixes are skipped by the prefilter.
# These are large cloud/CDN providers whose subdomains are NOT phishing.
# ─────────────────────────────────────────────
TRUSTED_INFRA_DOMAINS = [
    ".amazonaws.com", ".aws.amazon.com", ".aws.dev",
    ".azure.com", ".azure.net", ".microsoft.com",
    ".windows.net", ".msedge.net", ".sharepoint.com",
    ".google.com", ".googleapis.com", ".gstatic.com",
    ".googleusercontent.com", ".cloud.google.com",
    ".cloudflare.com", ".cloudfront.net",
    ".akamai.com", ".akamaiedge.net", ".akamaihd.net",
    ".fastly.net", ".cdn.cloudflare.net",
    ".github.com", ".github.io", ".gitlab.com",
    ".apple.com", ".icloud.com",
    ".facebook.com", ".fbcdn.net", ".instagram.com",
    ".netflix.com", ".paypal.com",
    ".linkedin.com", ".whatsapp.com", ".whatsapp.net",
]

# ─────────────────────────────────────────────
# Brand <-> Trusted Certificate Issuer mapping
# If a domain matches a brand AND the cert issuer matches
# the brand's trusted issuer, it is a legitimate domain.
# ─────────────────────────────────────────────
BRAND_TRUSTED_ISSUERS = {
    "amazon":      ["amazon"],
    "microsoft":   ["microsoft", "digicert"],
    "google":      ["google trust services", "google"],
    "apple":       ["apple", "digicert"],
    "facebook":    ["digicert", "meta"],
    "instagram":   ["digicert", "meta"],
    "paypal":      ["digicert", "symantec", "verisign"],
    "netflix":     ["digicert", "globalsign"],
    "linkedin":    ["digicert", "microsoft"],
    "coinbase":    ["cloudflare", "digicert"],
}

# ─────────────────────────────────────────────
# Suspicious keywords in domains (login pages etc.)
# ─────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    # Generic / Action
    "login", "signin", "sign-in", "log-in", "secure", "security", "verify", "verification",
    "account", "update", "confirm", "authenticate", "credential", "suspend", "alert",
    "locked", "unlock", "recover", "restore", "support", "helpdesk", "manage", "invoice",
    "billing", "purchase", "authorize", "validation", "activity", "webscr",
    # Crypto / financial action keywords
    "wallet", "moneygram", "westernunion",
]

# ─────────────────────────────────────────────
# Thresholds
# ─────────────────────────────────────────────
# Prefilter: general suspicion thresholds
ENTROPY_SUSPICION_THRESHOLD = 3.8       # Shannon entropy above this -> suspicious
MIN_DOMAIN_LENGTH_SUSPICION = 25        # Very long domains -> suspicious
GENERAL_SUSPICION_SCORE_MIN = 3         # Min "quick signals" to pass general filter (raised to reduce FP)

# Classifier thresholds
HEURISTIC_ALERT_THRESHOLD = 65          # Heuristic score (0-100) to flag
ML_CONFIDENCE_THRESHOLD = 0.70          # ML probability threshold
FINAL_SCORE_THRESHOLD = 0.65            # Combined score threshold

# Heuristic scoring thresholds (used in classifier.py heuristic_score)
HEURISTIC_F1_LEVENSHTEIN_THRESHOLD = 0.6   # Levenshtein similarity >= this -> suspicious
HEURISTIC_F7_ENTROPY_THRESHOLD = 3.8       # Shannon entropy >= this -> suspicious
HEURISTIC_DOMAIN_LENGTH_THRESHOLD = 30     # Domain length > this -> bonus score
HEURISTIC_DIGIT_RATIO_THRESHOLD = 0.3      # Digit ratio > this -> bonus score
HEURISTIC_SUBDOMAIN_COUNT_THRESHOLD = 3    # Subdomain count >= this -> bonus score
HEURISTIC_BRAND_KEYWORD_THRESHOLD = 2      # Brand keyword count >= this -> bonus score

# Hybrid weights
HEURISTIC_WEIGHT = 0.4
ML_WEIGHT = 0.6

# Typosquatting
LEVENSHTEIN_MAX_DISTANCE = 2

# Pipeline: minimum risk levels to store in DB
# Domains at or above this level are saved (even if not flagged as phishing)
SAVABLE_RISK_LEVELS = ["POTENTIAL", "LIKELY", "SUSPICIOUS", "HIGHLY-SUSPICIOUS"]

# ─────────────────────────────────────────────
# Rate limiting (requests per minute)
# ─────────────────────────────────────────────
VT_REQUESTS_PER_MINUTE = 4             # VirusTotal free tier
GSB_REQUESTS_PER_MINUTE = 100
URLHAUS_REQUESTS_PER_MINUTE = 20           # URLhaus free host lookup
WHOIS_REQUESTS_PER_MINUTE = 10

# ─────────────────────────────────────────────
# Async external verification
# ─────────────────────────────────────────────
EXTERNAL_CHECK_WORKERS = 4              # ThreadPoolExecutor max workers
EXTERNAL_CHECK_QUEUE_SIZE = 200         # Max pending external checks

# Priority queue risk level weights (higher = checked sooner)
RISK_PRIORITY = {
    "HIGHLY-SUSPICIOUS": 0,   # highest priority (lowest number)
    "SUSPICIOUS": 1,
    "LIKELY": 2,
    "POTENTIAL": 3,
}

# ─────────────────────────────────────────────
# Risky TLDs
# ─────────────────────────────────────────────
RISKY_TLDS = [
    # Paper-identified
    ".ga", ".gdn", ".bid", ".country", ".kim", ".center", ".click", ".club",
    ".download", ".gb", ".gq", ".info", ".loan", ".men", ".ml", ".mom",
    ".online", ".party", ".pw", ".racing", ".ren", ".review", ".science",
    ".stream", ".study", ".tech", ".tk", ".top", ".vip", ".win", ".work",
    ".xin", ".xyz", ".cf",
    # Commonly seen today
    ".site", ".icu", ".buzz", ".rest", ".fit", ".shop", ".dev", ".app",
]

# ─────────────────────────────────────────────
# Inner TLDs (embedded in subdomains to mimic legitimate sites)
# E.g. paypal.com.secure-update.tk -> '.com' in subdomain
# ─────────────────────────────────────────────
INNER_TLDS = [".com", ".net", ".org", ".gov", "-com", "-net", "-org"]

# ─────────────────────────────────────────────
# Free Certificate Authorities (commonly abused)
# ─────────────────────────────────────────────
FREE_CAS = [
    "let's encrypt", "letsencrypt", "zerossl",
    "buypass", "ssl.com", "google trust services",
]

# ─────────────────────────────────────────────
# Trusted Infrastructure & Whitelisting
# ─────────────────────────────────────────────
# Mapping of infrastructure suffixes to allowed certificate organization names (issuer_o)
TRUSTED_INFRA_MAP = {
    "azure-api.net": ["Microsoft Corporation", "DigiCert Inc"],
    "windows.net": ["Microsoft Corporation", "DigiCert Inc"],
    "azurewebsites.net": ["Microsoft Corporation", "DigiCert Inc"],
    "cloudapp.azure.com": ["Microsoft Corporation", "DigiCert Inc"],
    "windows-int.net": ["Microsoft Corporation", "DigiCert Inc"],
    "amazonaws.com": ["Amazon", "DigiCert Inc", "Amazon.com, Inc.", "Amazon Data Services"],
    "googleusercontent.com": ["Google Trust Services", "Google"],
    "appspot.com": ["Google Trust Services", "Google"],
    "github.io": ["GitHub, Inc.", "DigiCert Inc", "Let's Encrypt"],
    "gitlab.io": ["GitLab", "DigiCert Inc", "Let's Encrypt"],
    "herokuapp.com": ["Salesforce.com, Inc.", "DigiCert Inc", "Let's Encrypt"],
    "goog": ["Google Trust Services", "Google"],
    "google": ["Google Trust Services", "Google"],
    "google.com": ["Google Trust Services", "Google"],
    "googleapis.com": ["Google Trust Services", "Google"],
    "sourcemanager.dev": ["Google Trust Services", "Google"],
    "core.windows.net": ["Microsoft Corporation", "DigiCert Inc"],
    "snowflake.app": ["Let's Encrypt", "DigiCert Inc", "Snowflake"],
    "snowflakecomputing.com": ["DigiCert Inc", "Let's Encrypt", "Snowflake"],
}

# Domains in cloud/hosting environments often have many subdomains natively.
# We only alert on these if the dot count exceeds this threshold.
INFRA_SUBDOMAIN_THRESHOLD = 6

# Legacy list for simple suffix checks
TRUSTED_INFRA_DOMAINS = list(TRUSTED_INFRA_MAP.keys())

# ─────────────────────────────────────────────
# Training Dataset Settings
# ─────────────────────────────────────────────
TRAINING_PHISHING_COUNT = 20000
TRAINING_BENIGN_COUNT = 20000

# ─────────────────────────────────────────────
# External Data Source URLs
# ─────────────────────────────────────────────
OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/host/"  # For real-time check
UMBRELLA_URL = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

# ─────────────────────────────────────────────
# Optuna Hyperparameter Optimisation Settings
# ─────────────────────────────────────────────
OPTUNA_N_TRIALS = 50          # Number of HPO trials per base model
OPTUNA_METRIC = "roc_auc"     # Optimisation objective

# ─────────────────────────────────────────────
# Contextual Triage (Reliability Factors)
# ─────────────────────────────────────────────
# Trusted CAs that shouldn't be penalized by the ML model for 'noise' in subdomains/keywords
REPUTABLE_ISSUERS = [
    "Microsoft Corporation",
    "Amazon",
    "Google",
    "DigiCert Inc",
    "Entrust, Inc.",
    "GlobalSign",
    "Sectigo Limited",
    "GoDaddy.com, Inc.",
    "Apple Inc.",
    "Facebook",
    "PayPal, Inc."
]

# If a reputable issuer is found, we multiply the ML probability by this factor
# 0.2 means an 80% reduction in ML suspicion score
ML_DAMPENING_FACTOR = 0.2

# ─────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────
# BASE_DIR points to the src/ directory (where this file lives)
_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
# PROJECT_DIR is one level up (the actual project root)
BASE_DIR = os.path.dirname(_SRC_DIR)

DATABASE_PATH = os.path.join(BASE_DIR, "data", "phishing_detector.db")
MODEL_PATH = os.path.join(BASE_DIR, "ml", "model.pkl")
LOG_DIR = os.path.join(BASE_DIR, "logs")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
HIGH_RISK_LOG = os.path.join(REPORT_DIR, "high_risk_domains.txt")
DATASET_DIR = os.path.join(BASE_DIR, "ml", "datasets")

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
LOG_LEVEL = "INFO"
LOG_MAX_BYTES = 10 * 1024 * 1024        # 10 MB per log file
LOG_BACKUP_COUNT = 5
