import json
import re
from pathlib import Path
from typing import Dict, List, Optional

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
KEV_SNAPSHOT_PATH = Path("official_cisa.json")

_kev_index: Optional[Dict[str, dict]] = None

def _load_kev_index() -> Dict[str, dict]:
    global _kev_index
    if _kev_index is None:
        with KEV_SNAPSHOT_PATH.open(encoding="utf-8") as f:
            data = json.load(f)
        entries = data.get("vulnerabilities", [])
        _kev_index = {entry["cveID"].upper(): entry for entry in entries if "cveID" in entry}
    return _kev_index

def lookup_cve(cve_id: str) -> Optional[dict]:
    return _load_kev_index().get(cve_id.upper())

def extract_cves(text: str) -> List[str]:
    return list(dict.fromkeys(m.group(0).upper() for m in CVE_PATTERN.finditer(text)))

def enrich_message_with_kev(message: str) -> str:
    cves = extract_cves(message)
    if not cves:
        return message
    blocks = []
    for cve in cves:
        record = lookup_cve(cve)
        if record:
            blocks.append(
                f"KEV snapshot record for {cve}:\n"
                f"- Listed in KEV: yes\n"
                f"- Vendor/Product: {record.get('vendorProject', '')} / {record.get('product', '')}\n"
                f"- Vulnerability: {record.get('vulnerabilityName', '')}\n"
                f"- Date added: {record.get('dateAdded', 'unknown')}\n"
                f"- Known ransomware campaign use: {record.get('knownRansomwareCampaignUse', 'unknown')}\n"
                f"- Required action: {record.get('requiredAction', '')[:300]}\n"
                f"- Description: {record.get('shortDescription', '')[:500]}"
            )
        else:
            blocks.append(
                f"KEV snapshot record for {cve}: not found in the supplied KEV snapshot "
                f"(catalog version 2026.11.20). This does not mean the CVE was never exploited."
            )
    context = "\n\n".join(blocks)
    return f"{message}\n\n[KEV CONTEXT]\n{context}"
