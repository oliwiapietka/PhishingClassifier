import requests
import sys
import os

sys.path.append(os.getcwd())

from src import config
from src.external_check import check_urlhaus, check_virustotal, check_google_safe_browsing

def test():
    domains = ["google.com", "gbajhb.co.za.197-242-144-28.cpanel.site"]
    
    for domain in domains:
        print(f"\n[*] Checking {domain}...")
        
        # URLhaus
        flagged_uh, details_uh = check_urlhaus(domain)
        print(f"  [URLhaus] Flagged: {flagged_uh} | Status: {details_uh.get('status', 'not found')}")
        
        # VirusTotal
        flagged_vt, stats_vt = check_virustotal(domain)
        print(f"  [VirusTotal] Flagged: {flagged_vt} | Stats: {stats_vt}")
        
        # GSB
        flagged_gsb, details_gsb = check_google_safe_browsing(domain)
        print(f"  [GSB] Flagged: {flagged_gsb} | Details: {details_gsb}")

if __name__ == "__main__":
    test()
