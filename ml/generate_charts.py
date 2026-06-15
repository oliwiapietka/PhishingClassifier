"""
Chart Generator - Phishing Detection System
============================================================
Reads directly from the SQLite database and produces a set of
PNG charts in reports/charts/.

Charts produced:
  01_risk_overview.png            - Risk level bar + pie chart
  02_score_distributions.png      - ML prob / heuristic / final score histograms
  03_scatter_ml_vs_heuristic.png  - Scatter coloured by risk level
  04_timeline.png                 - Detections over time
  05_top_brands.png               - Most frequently matched brands
  06_top_tlds.png                 - TLD distribution (risky highlighted)
  07_cert_issuers.png             - Certificate issuer distribution
  08_cert_validity.png            - Cert validity days histogram + 90-day line
  09_feature_means.png            - Mean feature values phishing vs benign
  10_verification.png             - Model vs external API confirmation
  11_final_score_thresholds.png   - Final score with risk threshold lines

Usage:
  python main.py --mode charts
  python -m ml.generate_charts           (standalone)
"""
from __future__ import annotations

import json
import logging
import os
from collections import Counter

import matplotlib
matplotlib.use("Agg")  # Non-interactive backend - must be before pyplot import
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import tldextract

from src import config
from src.features import FEATURE_COLUMNS

logger = logging.getLogger("phishing_detector.charts")

# ── Aesthetics ────────────────────────────────────────────────────────────────

RISK_ORDER = [
    "HIGHLY-SUSPICIOUS",
    "SUSPICIOUS",
    "LIKELY",
    "POTENTIAL",
    "LEGITIMATE",
]

RISK_COLORS = {
    "HIGHLY-SUSPICIOUS": "#C53030",
    "SUSPICIOUS":        "#DD6B20",
    "LIKELY":            "#D69E2E",
    "POTENTIAL":         "#38A169",
    "LEGITIMATE":        "#3182CE",
}

BG_DARK  = "#0F1117"
BG_PANEL = "#1A1D2E"
GRID_CLR = "#2D3250"
TEXT_CLR = "#E2E8F0"
MUTED    = "#A0AEC0"

PHISH_COLOR  = "#E53E3E"
BENIGN_COLOR = "#4299E1"


def _apply_dark_style() -> None:
    """Set global matplotlib rcParams for dark-themed charts."""
    plt.rcParams.update({
        "figure.facecolor":  BG_DARK,
        "axes.facecolor":    BG_PANEL,
        "axes.edgecolor":    GRID_CLR,
        "axes.labelcolor":   TEXT_CLR,
        "text.color":        TEXT_CLR,
        "xtick.color":       MUTED,
        "ytick.color":       MUTED,
        "grid.color":        GRID_CLR,
        "grid.linewidth":    0.6,
        "axes.grid":         True,
        "axes.grid.axis":    "y",
        "legend.facecolor":  BG_PANEL,
        "legend.edgecolor":  GRID_CLR,
        "font.family":       "DejaVu Sans",
        "font.size":         10,
    })


def _title(ax: plt.Axes, text: str) -> None:
    ax.set_title(text, fontsize=13, fontweight="bold", color=TEXT_CLR, pad=10)


def _save(fig: plt.Figure, output_dir: str, name: str) -> None:
    path = os.path.join(output_dir, name)
    fig.savefig(path, dpi=150, bbox_inches="tight", facecolor=BG_DARK)
    plt.close(fig)
    logger.info(f"  [+] {name}")


# ── Data loading ──────────────────────────────────────────────────────────────

def _load_df(db_path: str) -> pd.DataFrame:
    """Load all detections from SQLite into a DataFrame."""
    import sqlite3
    conn = sqlite3.connect(db_path)
    df = pd.read_sql_query(
        "SELECT * FROM detected_domains ORDER BY detected_at", conn
    )
    conn.close()

    df["detected_at"] = pd.to_datetime(df["detected_at"], errors="coerce")

    def _parse_features(x):
        try:
            return json.loads(x) if x and x not in ("null", "", "{}") else {}
        except Exception:
            return {}

    df["_features"] = df["features_json"].apply(_parse_features)
    logger.info(f"[+] Loaded {len(df)} records from database")
    return df


def _tld(domain: str) -> str:
    try:
        ext = tldextract.extract(str(domain))
        return f".{ext.suffix}" if ext.suffix else "(none)"
    except Exception:
        return "(none)"


# ── Chart 01: Risk level overview ─────────────────────────────────────────────

def chart_risk_overview(df: pd.DataFrame, output_dir: str) -> None:
    counts = {r: int((df["risk_level"] == r).sum()) for r in RISK_ORDER}
    counts = {k: v for k, v in counts.items() if v > 0}
    if not counts:
        return

    labels = list(counts.keys())
    values = list(counts.values())
    colors = [RISK_COLORS[l] for l in labels]

    fig, (ax_bar, ax_pie) = plt.subplots(1, 2, figsize=(15, 6))
    fig.suptitle("Risk Level Distribution", fontsize=16, fontweight="bold", y=1.01)

    # Horizontal bar
    bars = ax_bar.barh(labels[::-1], values[::-1], color=colors[::-1],
                       edgecolor="none", height=0.6)
    for bar, v in zip(bars, values[::-1]):
        ax_bar.text(
            bar.get_width() + max(values) * 0.015,
            bar.get_y() + bar.get_height() / 2,
            str(v), va="center", fontsize=11, fontweight="bold", color=TEXT_CLR
        )
    _title(ax_bar, "Detections by risk level")
    ax_bar.set_xlabel("Number of domains")
    ax_bar.set_xlim(0, max(values) * 1.2)
    ax_bar.set_facecolor(BG_PANEL)
    ax_bar.grid(True, axis="x", color=GRID_CLR, linewidth=0.6)
    ax_bar.grid(False, axis="y")

    # Pie
    wedges, texts, autotexts = ax_pie.pie(
        values, labels=labels, colors=colors, autopct="%1.1f%%",
        startangle=90, pctdistance=0.78,
        wedgeprops=dict(edgecolor=BG_DARK, linewidth=2)
    )
    for t in texts + autotexts:
        t.set_color(TEXT_CLR)
        t.set_fontsize(9)
    _title(ax_pie, "Proportion of risk levels")
    ax_pie.set_facecolor(BG_DARK)

    plt.tight_layout()
    _save(fig, output_dir, "01_risk_overview.png")


# ── Chart 02: Score distributions ─────────────────────────────────────────────

def chart_score_distributions(df: pd.DataFrame, output_dir: str) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    fig.suptitle("Score Distributions: Phishing vs. Benign", fontsize=15, fontweight="bold")

    specs = [
        ("heuristic_score",  "Heuristic Score (0-100)", (0, 100), 30),
        ("ml_probability",   "ML Probability (0-1)",    (0, 1),   40),
        ("final_score",      "Final Score (0-1)",        (0, 1),   40),
    ]
    for ax, (col, title, xrange, bins) in zip(axes, specs):
        for flag, label, color in [
            (1, "Phishing (is_phishing=1)", PHISH_COLOR),
            (0, "Benign (is_phishing=0)",   BENIGN_COLOR),
        ]:
            sub = df[df["is_phishing"] == flag][col].dropna()
            sub = sub[(sub >= xrange[0]) & (sub <= xrange[1])]
            if sub.empty:
                continue
            ax.hist(sub, bins=bins, range=xrange, alpha=0.65, color=color,
                    label=label, density=True, edgecolor="none")
        _title(ax, title)
        ax.set_xlabel(col)
        ax.set_ylabel("Density")
        ax.set_facecolor(BG_PANEL)
        ax.legend(fontsize=8)

    plt.tight_layout()
    _save(fig, output_dir, "02_score_distributions.png")


# ── Chart 03: ML probability vs heuristic scatter ─────────────────────────────

def chart_scatter(df: pd.DataFrame, output_dir: str) -> None:
    fig, ax = plt.subplots(figsize=(10, 8))
    _title(ax, "Heuristic Score vs. ML Probability")
    ax.set_facecolor(BG_PANEL)

    for risk in RISK_ORDER:
        sub = df[df["risk_level"] == risk].copy()
        sub = sub[(sub["ml_probability"] >= 0) & sub["heuristic_score"].notna()]
        if sub.empty:
            continue
        ax.scatter(
            sub["heuristic_score"], sub["ml_probability"],
            c=RISK_COLORS[risk], label=risk,
            alpha=0.5, s=18, edgecolors="none"
        )

    ax.axhline(0.70, color="#718096", lw=1.2, ls="--", alpha=0.7,
               label="SUSPICIOUS boundary (0.70)")
    ax.axhline(0.85, color="#A0AEC0", lw=1.2, ls=":",  alpha=0.7,
               label="HIGHLY-SUSPICIOUS boundary (0.85)")
    ax.set_xlabel("Heuristic Score (0-100)")
    ax.set_ylabel("ML Probability")
    ax.set_xlim(-2, 102)
    ax.set_ylim(-0.05, 1.05)
    ax.legend(fontsize=8, loc="upper left", markerscale=1.5)

    plt.tight_layout()
    _save(fig, output_dir, "03_scatter_ml_vs_heuristic.png")


# ── Chart 04: Detection timeline ──────────────────────────────────────────────

def chart_timeline(df: pd.DataFrame, output_dir: str) -> None:
    df2 = df.dropna(subset=["detected_at"]).copy()
    if df2.empty:
        return

    # Determine best granularity
    span_hours = (df2["detected_at"].max() - df2["detected_at"].min()).total_seconds() / 3600
    if span_hours <= 4:
        freq, label = "10min", "10-minute intervals"
    elif span_hours <= 48:
        freq, label = "h", "Hours"
    else:
        freq, label = "D", "Days"

    df2["period"] = df2["detected_at"].dt.floor(freq)
    grouped = (
        df2.groupby(["period", "risk_level"])
        .size()
        .unstack(fill_value=0)
        .reindex(columns=RISK_ORDER, fill_value=0)
    )
    # Keep only columns with data
    grouped = grouped[[c for c in RISK_ORDER if c in grouped.columns and grouped[c].sum() > 0]]

    if grouped.empty:
        return

    fig, ax = plt.subplots(figsize=(14, 6))
    _title(ax, f"Detections Over Time ({label})")
    ax.set_facecolor(BG_PANEL)

    bottom = np.zeros(len(grouped))
    for risk in [c for c in RISK_ORDER if c in grouped.columns]:
        vals = grouped[risk].values.astype(float)
        ax.bar(range(len(grouped)), vals, bottom=bottom,
               color=RISK_COLORS[risk], label=risk, edgecolor="none", width=0.8)
        bottom += vals

    # X-axis labels
    step = max(1, len(grouped) // 10)
    tick_pos = list(range(0, len(grouped), step))
    tick_labels = [str(grouped.index[i])[:16] for i in tick_pos]
    ax.set_xticks(tick_pos)
    ax.set_xticklabels(tick_labels, rotation=30, ha="right", fontsize=8)

    ax.set_ylabel("Number of detections")
    ax.set_xlabel(label)
    ax.legend(fontsize=9, loc="upper right")
    ax.grid(True, axis="y", color=GRID_CLR)
    ax.grid(False, axis="x")

    plt.tight_layout()
    _save(fig, output_dir, "04_timeline.png")


# ── Chart 05: Top matched brands ──────────────────────────────────────────────

def chart_top_brands(df: pd.DataFrame, output_dir: str) -> None:
    brands: list[str] = []
    for val in df["matched_brand"].dropna():
        brands.extend(b.strip() for b in str(val).split(",") if b.strip())

    if not brands:
        logger.info("  No brand data - skipping chart_top_brands.")
        return

    top = Counter(brands).most_common(20)
    labels = [item[0] for item in top][::-1]
    values = [item[1] for item in top][::-1]
    cmap = plt.colormaps.get_cmap("YlOrRd")
    colors = [cmap(0.3 + 0.7 * i / max(len(labels) - 1, 1)) for i in range(len(labels))]

    fig, ax = plt.subplots(figsize=(12, 8))
    _title(ax, "Top 20 Matched Brands")
    ax.set_facecolor(BG_PANEL)
    bars = ax.barh(labels, values, color=colors, edgecolor="none", height=0.7)
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.01,
                bar.get_y() + bar.get_height() / 2,
                str(v), va="center", fontsize=9, color=TEXT_CLR)
    ax.set_xlabel("Number of detections")
    ax.set_xlim(0, max(values) * 1.2)
    ax.grid(True, axis="x", color=GRID_CLR)
    ax.grid(False, axis="y")

    plt.tight_layout()
    _save(fig, output_dir, "05_top_brands.png")


# ── Chart 06: TLD distribution ────────────────────────────────────────────────

def chart_top_tlds(df: pd.DataFrame, output_dir: str) -> None:
    tlds = [_tld(d) for d in df["domain"].dropna()]
    top = Counter(tlds).most_common(20)
    labels = [item[0] for item in top][::-1]
    values = [item[1] for item in top][::-1]

    risky = set(config.RISKY_TLDS)
    colors = [PHISH_COLOR if l in risky else BENIGN_COLOR for l in labels]

    fig, ax = plt.subplots(figsize=(12, 7))
    _title(ax, "Top TLDs in Detected Domains  (red = risky TLD)")
    ax.set_facecolor(BG_PANEL)
    bars = ax.barh(labels, values, color=colors, edgecolor="none", height=0.7)
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.01,
                bar.get_y() + bar.get_height() / 2,
                str(v), va="center", fontsize=9, color=TEXT_CLR)
    ax.set_xlabel("Count")
    ax.set_xlim(0, max(values) * 1.2)
    ax.grid(True, axis="x", color=GRID_CLR)
    ax.grid(False, axis="y")

    legend_elements = [
        mpatches.Patch(facecolor=PHISH_COLOR,  label="Risky TLD (in config.RISKY_TLDS)"),
        mpatches.Patch(facecolor=BENIGN_COLOR, label="Standard TLD"),
    ]
    ax.legend(handles=legend_elements, fontsize=9)

    plt.tight_layout()
    _save(fig, output_dir, "06_top_tlds.png")


# ── Chart 07: Certificate issuers ─────────────────────────────────────────────

def chart_cert_issuers(df: pd.DataFrame, output_dir: str) -> None:
    issuers = df["cert_issuer"].dropna()
    issuers = issuers[issuers.str.strip() != ""]
    if issuers.empty:
        return

    top = Counter(issuers).most_common(15)
    labels = [item[0][:50] for item in top][::-1]
    values = [item[1] for item in top][::-1]
    cmap = plt.colormaps.get_cmap("Blues")
    colors = [cmap(0.35 + 0.55 * i / max(len(labels) - 1, 1)) for i in range(len(labels))]

    fig, ax = plt.subplots(figsize=(13, 7))
    _title(ax, "Certificate Issuers of Detected Domains")
    ax.set_facecolor(BG_PANEL)
    bars = ax.barh(labels, values, color=colors, edgecolor="none", height=0.7)
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + max(values) * 0.01,
                bar.get_y() + bar.get_height() / 2,
                str(v), va="center", fontsize=9, color=TEXT_CLR)
    ax.set_xlabel("Count")
    ax.set_xlim(0, max(values) * 1.2)
    ax.grid(True, axis="x", color=GRID_CLR)
    ax.grid(False, axis="y")

    plt.tight_layout()
    _save(fig, output_dir, "07_cert_issuers.png")


# ── Chart 08: Cert validity histogram ─────────────────────────────────────────

def chart_cert_validity(df: pd.DataFrame, output_dir: str) -> None:
    valid = df[(df["cert_validity_days"] > 0) & (df["cert_validity_days"] < 400)].copy()
    if valid.empty:
        return

    fig, ax = plt.subplots(figsize=(12, 6))
    _title(ax, "Certificate Validity Period (days)")
    ax.set_facecolor(BG_PANEL)

    for flag, label, color in [
        (1, "Phishing (is_phishing=1)", PHISH_COLOR),
        (0, "Benign (is_phishing=0)",   BENIGN_COLOR),
    ]:
        sub = valid[valid["is_phishing"] == flag]["cert_validity_days"]
        if sub.empty:
            continue
        ax.hist(sub, bins=40, range=(0, 400), alpha=0.65,
                color=color, label=label, density=True, edgecolor="none")

    ax.axvline(90, color="#F6E05E", lw=2, ls="--",
               label="90-day threshold (is_short_cert)")
    ax.set_xlabel("Validity days")
    ax.set_ylabel("Density")
    ax.legend(fontsize=9)
    ax.set_xlim(0, 400)

    plt.tight_layout()
    _save(fig, output_dir, "08_cert_validity.png")


# ── Chart 09: Feature means ───────────────────────────────────────────────────

def chart_feature_means(df: pd.DataFrame, output_dir: str) -> None:
    rows = []
    for _, row in df.iterrows():
        feats = row["_features"]
        if isinstance(feats, dict) and feats:
            feats = dict(feats)
            feats["is_phishing"] = int(row["is_phishing"])
            rows.append(feats)

    if not rows:
        return

    feat_df = pd.DataFrame(rows)
    cols = [c for c in FEATURE_COLUMNS if c in feat_df.columns]
    if not cols:
        return

    phish_means  = feat_df[feat_df["is_phishing"] == 1][cols].mean()
    benign_means = feat_df[feat_df["is_phishing"] == 0][cols].mean()

    # Normalise each feature to [0, 1] relative to its max across both groups
    combined = pd.DataFrame({"phishing": phish_means, "benign": benign_means})
    max_vals = combined.max(axis=1).replace(0, 1)
    norm = combined.div(max_vals, axis=0)

    x = np.arange(len(cols))
    width = 0.38

    fig, ax = plt.subplots(figsize=(17, 7))
    _title(ax, "Mean Feature Values: Phishing vs. Benign (normalised 0-1)")
    ax.set_facecolor(BG_PANEL)
    ax.bar(x - width / 2, norm["phishing"], width, label="Phishing",
           color=PHISH_COLOR,  alpha=0.85, edgecolor="none")
    ax.bar(x + width / 2, norm["benign"],   width, label="Benign",
           color=BENIGN_COLOR, alpha=0.85, edgecolor="none")

    ax.set_xticks(x)
    ax.set_xticklabels(cols, rotation=45, ha="right", fontsize=7.5)
    ax.set_ylabel("Normalised mean value")
    ax.set_ylim(0, 1.18)
    ax.legend(fontsize=11)

    plt.tight_layout()
    _save(fig, output_dir, "09_feature_means.png")


# ── Chart 10: Model vs external verification ──────────────────────────────────

def chart_verification(df: pd.DataFrame, output_dir: str) -> None:
    ext_any = (
        (df["gsb_flagged"] == 1) |
        (df["vt_flagged"]  == 1) |
        (df["urlhaus_flagged"] == 1)
    )
    model_and_ext = int(((df["is_phishing"] == 1) &  ext_any).sum())
    model_only    = int(((df["is_phishing"] == 1) & ~ext_any).sum())
    ext_only      = int(((df["is_phishing"] == 0) &  ext_any).sum())
    neither       = int(((df["is_phishing"] == 0) & ~ext_any).sum())

    categories = [
        "Model AND\nexternal API\n(true positives)",
        "Model ONLY\n(unconfirmed yet)",
        "External API ONLY\n(missed by model)",
        "Neither\nflagged",
    ]
    values = [model_and_ext, model_only, ext_only, neither]
    colors = ["#38A169", PHISH_COLOR, "#DD6B20", "#718096"]

    fig, ax = plt.subplots(figsize=(11, 7))
    _title(ax, "Model Predictions vs. External API Confirmation")
    ax.set_facecolor(BG_PANEL)

    bars = ax.bar(categories, values, color=colors,
                  edgecolor=BG_DARK, linewidth=1.5, width=0.55)
    for bar, v in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(values) * 0.015,
            str(v), ha="center", va="bottom",
            fontsize=13, fontweight="bold", color=TEXT_CLR
        )
    ax.set_ylabel("Number of domains")
    ax.set_ylim(0, max(values) * 1.18)
    ax.grid(True, axis="y", color=GRID_CLR)
    ax.grid(False, axis="x")

    plt.tight_layout()
    _save(fig, output_dir, "10_verification.png")


# ── Chart 11: Final score with risk thresholds ────────────────────────────────

def chart_final_score_thresholds(df: pd.DataFrame, output_dir: str) -> None:
    scores = df["final_score"].dropna()
    if scores.empty:
        return

    fig, ax = plt.subplots(figsize=(12, 6))
    _title(ax, "Final Score Distribution with Risk Thresholds")
    ax.set_facecolor(BG_PANEL)

    ax.hist(scores, bins=60, range=(0, 1),
            color=BENIGN_COLOR, alpha=0.75, edgecolor="none", density=True)

    thresholds = [
        (0.30, RISK_COLORS["POTENTIAL"],         "POTENTIAL (0.30)"),
        (0.50, RISK_COLORS["LIKELY"],            "LIKELY (0.50)"),
        (0.70, RISK_COLORS["SUSPICIOUS"],        "SUSPICIOUS (0.70)"),
        (0.85, RISK_COLORS["HIGHLY-SUSPICIOUS"], "HIGHLY-SUSPICIOUS (0.85)"),
    ]
    for val, color, label in thresholds:
        ax.axvline(val, color=color, lw=1.8, ls="--", label=label)

    ax.set_xlabel("Final Score")
    ax.set_ylabel("Density")
    ax.set_xlim(0, 1)
    ax.legend(fontsize=9)

    plt.tight_layout()
    _save(fig, output_dir, "11_final_score_thresholds.png")


# ── Main entry point ──────────────────────────────────────────────────────────

CHART_FUNCTIONS = [
    chart_risk_overview,
    chart_score_distributions,
    chart_scatter,
    chart_timeline,
    chart_top_brands,
    chart_top_tlds,
    chart_cert_issuers,
    chart_cert_validity,
    chart_feature_means,
    chart_verification,
    chart_final_score_thresholds,
]


def generate_charts(output_dir: str | None = None) -> str:
    """Generate all charts from the SQLite database.

    Args:
        output_dir: Directory to save PNG files. Defaults to reports/charts/.

    Returns:
        Path to the output directory.
    """
    if output_dir is None:
        output_dir = os.path.join(config.REPORT_DIR, "charts")
    os.makedirs(output_dir, exist_ok=True)

    db_path = config.DATABASE_PATH
    if not os.path.exists(db_path):
        logger.error(
            f"[!] Database not found at {db_path}. "
            "Run --mode stream first to collect data."
        )
        return output_dir

    df = _load_df(db_path)
    if df.empty:
        logger.warning("[!] Database is empty - no charts to generate.")
        return output_dir

    _apply_dark_style()

    logger.info(f"[*] Generating {len(CHART_FUNCTIONS)} charts -> {output_dir}")
    success = 0
    for fn in CHART_FUNCTIONS:
        try:
            fn(df, output_dir)
            success += 1
        except Exception as e:
            logger.warning(f"[!] {fn.__name__} failed: {e}")

    logger.info(f"[+] Done. {success}/{len(CHART_FUNCTIONS)} charts saved to {output_dir}")
    return output_dir


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    generate_charts()
