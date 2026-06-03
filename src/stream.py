"""
Certstream Ingestion Module
Connects to the CT Log stream and forwards new domains to the pipeline.
"""

import certstream
import logging
import time

import os
from src import config

logger = logging.getLogger("phishing_detector.stream")


class CertstreamListener:
    """Listens to the Certificate Transparency log stream in real-time."""

    def __init__(self, pipeline_callback, stats=None):
        """
        Args:
            pipeline_callback: function(domain: str, cert_info: dict) called
                               for each domain observed in a new certificate.
            stats: optional dict to track statistics (mutable, shared).
        """
        self.pipeline_callback = pipeline_callback
        self.stats: dict = stats if stats is not None else {
            "total_certs": 0,
            "total_domains": 0,
            "start_time": 0,
        }

    def _on_message(self, message, context):
        """Callback invoked for every certstream event."""
        if message["message_type"] != "certificate_update":
            return

        self.stats["total_certs"] += 1

        try:
            leaf_cert = message["data"]["leaf_cert"]
            domains = leaf_cert.get("all_domains", [])
            issuer = leaf_cert.get("issuer", {})
            not_before = leaf_cert.get("not_before", None)
            not_after = leaf_cert.get("not_after", None)

            cert_info = {
                "issuer_cn": issuer.get("CN", ""),
                "issuer_o": issuer.get("O", ""),
                "not_before": not_before,
                "not_after": not_after,
            }

            for domain in domains:
                # Strip wildcard prefix (e.g. *.example.com -> example.com)
                domain = domain.lstrip("*.")
                if not domain or len(domain) < 4:
                    continue

                self.stats["total_domains"] += 1
                self.pipeline_callback(domain, cert_info)

        except (KeyError, TypeError) as e:
            logger.debug(f"Malformed certstream message: {e}")

    def start(self, duration=0):
        """
        Begin listening to certstream.
        Args:
            duration: seconds to listen (0 = indefinitely).
        """
        self.stats["start_time"] = time.time()
        logger.info(f"[*] Connecting to certstream at {config.CERTSTREAM_URL}")

        if duration > 0:
            logger.info(f"[*] Will run for {duration} seconds.")
            # For timed runs we use a thread-based approach
            import threading

            stop_event = threading.Event()

            def listen():
                try:
                    certstream.listen_for_events(
                        self._on_message,
                        url=config.CERTSTREAM_URL,
                    )
                except Exception as e:
                    logger.error(f"Certstream connection error: {e}")

            t = threading.Thread(target=listen, daemon=True)
            t.start()
            stop_event.wait(timeout=duration)
            logger.info("[*] Duration reached. Stopping stream.")
        else:
            # Run indefinitely
            certstream.listen_for_events(
                self._on_message,
                url=config.CERTSTREAM_URL,
            )
