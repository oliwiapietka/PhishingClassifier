"""
Phishing Domain Detector - Main Entry Point

Usage:
    python main.py                       # Start real-time stream (indefinite)
    python main.py --mode stream -d 60   # Stream for 60 seconds
    python main.py --mode train          # Train/retrain the ML model
    python main.py --mode report         # Generate report from database
    python main.py --mode prepare        # Prepare training dataset
"""

import argparse
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import queue

import os
from src import config

from src.reporter import setup_logging, Reporter
from src.database import Database
from src.classifier import PhishingClassifier
from src.prefilter import prefilter_domain
from src.features import extract_features
from src.external_check import verify_external, ExternalVerifier
from src.stream import CertstreamListener


logger = logging.getLogger("phishing_detector.main")


def build_pipeline(classifier, db, reporter):
    """Build the main processing pipeline as a callback function.

    Returns a function(domain, cert_info) that:
      1. Prefilters the domain
      2. Extracts features
      3. Classifies (heuristic + ML)
      4. Queues external checks asynchronously (for HIGH/CRITICAL only)
      5. Stores in DB and reports

    All domains with risk >= POTENTIAL are saved to the DB for later
    recheck, even if not flagged as is_phishing.
    """
    # Shared ExternalVerifier — ensures cumulative rate limiting across threads
    verifier = ExternalVerifier()
    
    pending_queue = queue.Queue(maxsize=config.EXTERNAL_CHECK_QUEUE_SIZE)
    executor = ThreadPoolExecutor(max_workers=config.EXTERNAL_CHECK_WORKERS)

    def _run_external_and_update(domain, detection_record, domain_id, priority=False):
        """Worker: run external checks and update the DB record."""
        try:
            # Use the shared verifier instance for correctly tracked rate limits
            ext_results = verifier.verify(domain, priority=priority)
            detection_record.update(ext_results)
            db.update_external_flags(
                domain_id=domain_id,
                gsb_flagged=ext_results.get("gsb_flagged", False),
                vt_flagged=ext_results.get("vt_flagged", False),
                vt_malicious_count=ext_results.get("vt_malicious_count", 0),
                urlhaus_flagged=ext_results.get("urlhaus_flagged", False),
            )
        except Exception as e:
            logger.debug(f"External check failed for {domain}: {e}")

    def pipeline(domain, cert_info):
        # Step 1: Prefilter
        pf_result = prefilter_domain(domain, cert_info)
        if pf_result is None:
            return  # not suspicious

        # Step 2: Extract features
        features = extract_features(domain, cert_info, pf_result)

        # Step 3: Classify
        classification = classifier.classify(features)
        risk_level = classification["risk_level"]

        # Only store domains at or above the POTENTIAL threshold
        if risk_level not in config.SAVABLE_RISK_LEVELS:
            return

        # Determine matched brand — join ALL detected keywords/brands
        brand_parts = []
        if pf_result.get("keywords"):
            brand_parts.extend(pf_result["keywords"])
        if pf_result.get("typosquat_brand"):
            brand_parts.append(pf_result["typosquat_brand"])
        if pf_result.get("subdomain_abuse"):
            brand_parts.append(pf_result["subdomain_abuse"])
        # Deduplicate while preserving order
        seen = set()
        unique_brands = []
        for b in brand_parts:
            if b not in seen:
                seen.add(b)
                unique_brands.append(b)
        matched_brand = ", ".join(unique_brands)

        # Default external results (will be updated async for high-risk)
        ext_results = {"gsb_flagged": False, "vt_flagged": False,
                       "vt_malicious_count": 0, "urlhaus_flagged": False,
                       "domain_age_days": -1}

        # Build detection record
        detection = {
            "domain": domain,
            "matched_brand": matched_brand,
            "heuristic_score": classification["heuristic_score"],
            "ml_probability": classification["ml_probability"],
            "final_score": classification["final_score"],
            "risk_level": risk_level,
            "is_phishing": classification["is_phishing"],
            "cert_issuer": cert_info.get("issuer_o", ""),
            "cert_validity_days": features.get("cert_validity_days", -1),
            "prefilter_signals": pf_result.get("general_signals", []),
            "features": features,
            **ext_results,
        }

        # Step 5: Store and report
        domain_id = db.insert_detection(detection)
        reporter.add_detection(detection)

        # Step 4: External verification — async, only for SUSPICIOUS / HIGHLY-SUSPICIOUS
        if risk_level in ("SUSPICIOUS", "HIGHLY-SUSPICIOUS"):
            try:
                if not pending_queue.full():
                    pending_queue.put_nowait(domain)
                    is_priority = (risk_level == "HIGHLY-SUSPICIOUS")
                    executor.submit(
                        _run_external_and_update, 
                        domain, 
                        detection, 
                        domain_id, 
                        priority=is_priority
                    )
                else:
                    logger.warning(
                        f"External check queue full, skipping async check for {domain}"
                    )
            except Exception as e:
                logger.debug(f"Failed to queue external check for {domain}: {e}")

    # Expose executor for clean shutdown
    pipeline.executor = executor
    pipeline.pending_queue = pending_queue
    return pipeline


def run_stream(duration=0):
    """Run the real-time CT log monitoring pipeline."""
    setup_logging()
    logger.info("=" * 60)
    logger.info("  PHISHING DOMAIN DETECTOR - Starting")
    logger.info("=" * 60)

    classifier = PhishingClassifier()
    db = Database()
    reporter = Reporter()

    stats = {"total_certs": 0, "total_domains": 0, "start_time": 0}
    pipeline = build_pipeline(classifier, db, reporter)
    listener = CertstreamListener(pipeline, stats)

    try:
        listener.start(duration=duration)
    except KeyboardInterrupt:
        logger.info("\n[*] Interrupted by user.")
    finally:
        # Gracefully shut down the external check thread pool
        if hasattr(pipeline, "executor"):
            logger.info("[*] Waiting for pending external checks to finish...")
            pipeline.executor.shutdown(wait=True, cancel_futures=False)
            logger.info("[*] External check pool shut down.")

        reporter.print_session_summary(stats)

        # Export reports
        if reporter.detections:
            reporter.export_json()
            reporter.export_csv()

        # DB stats
        db_stats = db.get_statistics()
        logger.info(f"Database total records: {db_stats['total_detections']}")
        db.close()
        logger.info("[*] Shutdown complete.")


def run_train():
    """Train the ML model."""
    setup_logging()
    from ml.train_model import train
    train()


def run_prepare():
    """Prepare the training dataset."""
    setup_logging()
    from ml.prepare_dataset import prepare_dataset
    prepare_dataset()


def run_report():
    """Generate a report from the database."""
    setup_logging()
    db = Database()
    stats = db.get_statistics()

    print("\n" + "=" * 60)
    print("  DATABASE REPORT")
    print("=" * 60)
    print(f"  Total detections:  {stats['total_detections']}")
    print(f"  Phishing domains:  {stats['phishing_count']}")
    if stats["by_risk_level"]:
        print("  By risk level:")
        for risk, count in stats["by_risk_level"].items():
            print(f"    {risk}: {count}")

    # Export latest data
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = os.path.join(config.REPORT_DIR, f"db_export_{ts}.csv")
    db.export_csv(csv_path)
    db.close()
    print("=" * 60)


def run_verify():
    """Cross-tabulate model flags vs external threat intelligence confirmation."""
    setup_logging()
    db = Database()
    s = db.get_confirmed_statistics()

    W = 60  # column width
    print("\n" + "=" * W)
    print("  VERIFICATION REPORT - Model vs. External Threat Intel")
    print("=" * W)
    print(f"  Total records in DB          : {s['total_in_db']}")
    print("")
    print("  -- Model (ML + heuristic) " + "-" * 34)
    print(f"  Flagged by model (SUSPICIOUS+): {s['model_flagged']}")
    print("")
    print("  -- External APIs " + "-" * 43)
    print(f"  Confirmed by any ext. API    : {s['externally_confirmed']}")
    print(f"    Google Safe Browsing        : {s['gsb_count']}")
    print(f"    VirusTotal                  : {s['vt_count']}")
    print(f"    URLhaus                     : {s['urlhaus_count']}")
    print("")
    print("  -- Cross-tabulation " + "-" * 40)
    print(f"  Model AND ext. API (true pos) : {s['confirmed_by_model']}")
    print(f"  Model ONLY   (unconfirmed)    : {s['model_only']}")
    print(f"  Ext. API ONLY (model missed)  : {s['external_only']}")

    if s['model_flagged'] > 0:
        precision = s['confirmed_by_model'] / s['model_flagged'] * 100
        print("")
        print("  -- Precision estimate " + "-" * 38)
        print(f"  confirmed / model_flagged    : "
              f"{s['confirmed_by_model']}/{s['model_flagged']} = {precision:.1f}%")
        print("  (lower bound - ext. APIs lag; use --mode recheck for full picture)")

    if s['confirmed_by_risk']:
        print("")
        print("  -- Externally confirmed by risk level " + "-" * 22)
        for risk, count in s['confirmed_by_risk'].items():
            print(f"    {risk:<20}: {count}")

    print("=" * W)
    db.close()


def run_charts():
    """Generate charts from the database."""
    setup_logging()
    from ml.generate_charts import generate_charts
    output_dir = generate_charts()
    print(f"\n[+] Charts saved to: {output_dir}")


def run_recheck(hours_from=1440, hours_to=2160):
    """Recheck historical domains against external APIs within a timeframe."""
    setup_logging()
    db = Database()
    
    print("\n" + "=" * 60)
    print(f"  AUTOMATED FEEDBACK LOOP - Rechecking domains between {hours_from}h and {hours_to}h old")
    print(f"  (approx. {hours_from // 24} to {hours_to // 24} days ago)")
    print("=" * 60)

    candidates = db.get_unflagged_historical_detections(hours_from=hours_from, hours_to=hours_to, limit=100)
    if not candidates:
        print(f"[*] No eligible unflagged domains in the {hours_from}h–{hours_to}h window found.")
        db.close()
        return

    print(f"[*] Found {len(candidates)} domains to recheck against GSB/VT/URLhaus...\n")
    
    validated_count = 0
    for idx, row in enumerate(candidates, 1):
        domain = row["domain"]
        domain_id = row["id"]
        detected_at = row["detected_at"]
        ml_prob = row.get("ml_probability", -1)
        
        print(f"[{idx}/{len(candidates)}] Checking {domain} (caught: {detected_at}, ML: {ml_prob:.4f})")
        ext_results = verify_external(domain)
        
        gsb = ext_results.get("gsb_flagged", False)
        vt = ext_results.get("vt_flagged", False)
        urlhaus = ext_results.get("urlhaus_flagged", False)
        
        # If any of them flagged it now, we have a validation!
        if gsb or vt or urlhaus:
            validated_count += 1
            print(f"   VALIDATION SUCCESS! ML detected this BEFORE Threat Intel!")
            
            gsb_str = "flagged" if gsb else "clean"
            vt_str = f"malicious ({ext_results.get('vt_malicious_count', 0)})" if vt else "clean"
            uh_str = "blacklisted" if urlhaus else "clean"
            print(f"  └── New Status: GSB: {gsb_str} | VT: {vt_str} | URLhaus: {uh_str}\n")
            
            db.update_external_flags(
                domain_id=domain_id,
                gsb_flagged=gsb,
                vt_flagged=vt,
                vt_malicious_count=ext_results.get('vt_malicious_count', 0),
                urlhaus_flagged=urlhaus
            )
        else:
            print(f"  └── Still clean/unseen by Threat Intel.\n")
            
    print("=" * 60)
    print(f"  RECHECK COMPLETE")
    print(f"  Validations found: {validated_count} / {len(candidates)}")
    print("=" * 60)
    db.close()


def main():
    parser = argparse.ArgumentParser(
        description="Phishing Domain Detector - CT Log Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                       Start real-time monitoring
  python main.py --mode stream -d 120  Monitor for 2 minutes
  python main.py --mode prepare        Download & prepare training data
  python main.py --mode train          Train the ML model
  python main.py --mode report         Export DB report
  python main.py --mode recheck --hours-from 1440 --hours-to 2160  Recheck 2-3 months old
  python main.py --mode verify         Model vs external API confirmation
  python main.py --mode charts         Generate PNG charts from database
        """,
    )
    parser.add_argument(
        "--mode",
        choices=["stream", "train", "prepare", "report", "recheck", "verify", "charts"],
        default="stream",
        help="Operating mode (default: stream)",
    )
    parser.add_argument(
        "-d", "--duration",
        type=int,
        default=0,
        help="Stream duration in seconds (0 = indefinite)",
    )
    parser.add_argument(
        "--hours-from", type=int, default=1440,
        help="Start of timeframe in hours old (default: 1440 = 60 days)"
    )
    parser.add_argument(
        "--hours-to", type=int, default=2160,
        help="End of timeframe in hours old (default: 2160 = 90 days)"
    )
    args = parser.parse_args()

    if args.mode == "stream":
        run_stream(duration=args.duration)
    elif args.mode == "train":
        run_train()
    elif args.mode == "prepare":
        run_prepare()
    elif args.mode == "report":
        run_report()
    elif args.mode == "recheck":
        run_recheck(hours_from=args.hours_from, hours_to=args.hours_to)
    elif args.mode == "verify":
        run_verify()
    elif args.mode == "charts":
        run_charts()


if __name__ == "__main__":
    main()
