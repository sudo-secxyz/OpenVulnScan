"""One findings model, shared by the scan page and the PDF."""
import json

from sqlalchemy.orm import object_session

from models.review import FindingReview
from utils.cvss_score import extract_cvss_score

ORDER = ["Critical", "High", "Medium", "Low", "Info", "Unrated"]


def rate(severity, score):
    if score is not None:
        for name, floor in (("Critical", 9), ("High", 7), ("Medium", 4), ("Low", 0.1)):
            if score >= floor:
                return name
        return "Info"
    word = str(severity or "").split(" ")[0].title()
    return {"Informational": "Info"}.get(word, word if word in ORDER else "Unrated")


def parse_targets(targets):
    if isinstance(targets, str):
        try:
            targets = json.loads(targets)
        except ValueError:
            return [targets]
    return [str(t) for t in (targets if isinstance(targets, list) else [targets]) if t]


def build_report(scan):
    hosts, issues = [], {}
    for finding in scan.findings:
        data = json.loads(finding.raw_data or "{}")
        host = finding.ip_address
        services = data.get("services", [])
        hosts.append({"host": host, "hostname": finding.hostname or "", "os": data.get("os") or "",
                      "services": services, "web": "services" not in data})
        ports = {v["id"]: v.get("port") for v in data.get("vulnerabilities", [])}
        for cve in finding.cves:
            score = extract_cvss_score(cve.severity)
            issue = issues.setdefault(cve.cve_id, {
                "id": cve.cve_id, "title": cve.summary or "No description retrieved",
                "score": score, "severity": rate(cve.severity, score),
                "remediation": cve.remediation or "", "affected": [], "evidence": []})
            port = ports.get(cve.cve_id)
            where = f"{host}:{port}" if port else host
            if where not in issue["affected"]:
                issue["affected"].append(where)
                match = next((x for x in services if x.get("port") == port), None)
                if match:
                    seen = " ".join(filter(None, [match.get("product"), match.get("version")])) or match.get("service", "")
                    issue["evidence"].append(f"{where} identified as {seen} (version match, not exploited)")
                else:
                    issue["evidence"].append(f"Reported by the scanner for {where}")
    reviews = {r.issue_id: r for r in object_session(scan).query(FindingReview).filter_by(scan_id=scan.id)}
    excluded = []
    for key, review in reviews.items():
        if key not in issues:
            continue
        issues[key]["note"] = review.note or ""
        issues[key]["remediation"] = review.remediation or issues[key]["remediation"]
        if review.false_positive:
            excluded.append(issues.pop(key))
    ranked = sorted(issues.values(), key=lambda i: (ORDER.index(i["severity"]), -(i["score"] or 0), i["id"]))
    counts = {name: sum(i["severity"] == name for i in ranked) for name in ORDER}
    return {"targets": parse_targets(scan.targets), "hosts": hosts, "issues": ranked, "counts": counts,
            "excluded": excluded,
            "unassessed": sum(x.get("assessment", "").startswith("not assessed")
                              for h in hosts for x in h["services"])}
