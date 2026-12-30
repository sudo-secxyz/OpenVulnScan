"""Optional NVD lookup for services that Vulners returned nothing for, plus CISA KEV flags."""
import logging
import os
import re
import time
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def to_cpe23(cpe):
    """cpe:/a:vendor:product:version to CPE 2.3, keeping only the numeric version."""
    parts = cpe.split(":")
    if len(parts) < 5 or parts[1] != "/a":
        return None
    version = re.search(r"\d+(?:\.\d+)+|\d+", parts[4])
    if not version:
        return None
    return f"cpe:2.3:a:{parts[2]}:{parts[3]}:{version.group()}:*:*:*:*:*:*:*"


def parse_cve(cve):
    metrics = cve.get("metrics", {})
    severity = None
    for key, kind in (("cvssMetricV31", "CVSS_V3"), ("cvssMetricV30", "CVSS_V3"),
                      ("cvssMetricV40", "CVSS_V4"), ("cvssMetricV2", "CVSS_V2")):
        if metrics.get(key):
            severity = f"{kind}: {metrics[key][0]['cvssData']['vectorString']}"
            break
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    refs = cve.get("references", [])
    return {"id": cve["id"], "severity": severity,
            "title": f"[Potential: NVD version match, verify] {text}",
            "description": f"NVD version match: {cve['id']}",
            "remediation": refs[0]["url"] if refs else ""}


def search(cpe23, key):
    response = requests.get(f"{NVD_URL}?cpeName={quote(cpe23, safe=':*')}&isVulnerable",
                            headers={"apiKey": key}, timeout=30)
    response.raise_for_status()
    body = response.json()
    if body.get("totalResults", 0) > len(body.get("vulnerabilities", [])):
        logger.warning("NVD results truncated for %s", cpe23)
    return [parse_cve(item["cve"]) for item in body.get("vulnerabilities", [])]


def flag_known_exploited(findings):
    try:
        response = requests.get(KEV_URL, timeout=30)
        response.raise_for_status()
        known = {v["cveID"] for v in response.json()["vulnerabilities"]}
    except (requests.RequestException, ValueError, KeyError) as e:
        logger.warning("Could not load the CISA KEV list: %s", e)
        return
    for finding in findings:
        for vuln in finding.get("vulnerabilities", []):
            if vuln["id"] in known:
                title = vuln.get("title") or vuln.get("description", "")
                vuln["title"] = f"[CISA Known Exploited] {title}"


def augment(findings):
    key = os.getenv("NVD_API_KEY", "").strip()
    cache = {}
    for finding in findings:
        for service in finding.get("services", []) if key else []:
            if any((v.get("port"), v.get("protocol")) == (service["port"], service.get("protocol")) for v in finding["vulnerabilities"]):
                continue
            cpes = list(filter(None, map(to_cpe23, service.get("cpe", []))))
            if not cpes:
                continue
            found, failed = [], False
            for cpe in cpes:
                if cpe not in cache:
                    try:
                        time.sleep(0.7)  # stay under 50 requests per 30 seconds
                        cache[cpe] = search(cpe, key)
                    except (requests.RequestException, ValueError, KeyError) as e:
                        logger.warning("NVD lookup failed for %s: %s", cpe, e)
                        cache[cpe] = None
                if cache[cpe] is None:
                    failed = True
                else:
                    found += cache[cpe]
            finding["vulnerabilities"] += [{**v, "port": service["port"], "protocol": service.get("protocol")} for v in found]
            if found:
                service["assessment"] = "potential CVEs from NVD, verify"
            elif failed:
                service["assessment"] = "NVD lookup failed, verify manually"
            else:
                service["assessment"] = "no CVEs returned by Vulners or NVD, verify manually"
    if any(f.get("vulnerabilities") for f in findings):
        flag_known_exploited(findings)
    return findings
