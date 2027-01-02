"""What the asset pages show."""
import ipaddress

from utils.findings import ORDER, build_report, parse_targets


def is_inventory_entry(address, finding_addresses):
    """Hide subnets, and typed names or URLs that never produced a result."""
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return address in finding_addresses


def scans_for(address, scans):
    """Exact matches only, including hosts found by a subnet scan."""
    return [s for s in scans if address in parse_targets(s.targets)
            or any(f.ip_address == address for f in s.findings)]


def vulnerabilities_for(address, scans):
    """Issues from all scans, newest first. The newest review of an issue wins."""
    latest = next((s for s in scans if any(f.ip_address == address for f in s.findings)), None)
    seen, result = set(), []
    for scan in scans:
        report = build_report(scan)
        for excluded, issues in ((True, report["excluded"]), (False, report["issues"])):
            for issue in issues:
                where = [a for a in issue["affected"] if a == address or a.startswith(address + ":")]
                if not where or issue["id"] in seen:
                    continue
                seen.add(issue["id"])
                if not excluded:
                    result.append({**issue, "where": where, "scan_id": scan.id,
                                   "reported": scan.completed_at, "in_latest": scan is latest})
    return sorted(result, key=lambda i: (not i["in_latest"], ORDER.index(i["severity"]), i["id"]))
