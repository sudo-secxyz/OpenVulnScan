from datetime import datetime

from database.db_manager import SessionLocal
from models.asset import Asset


def _tested(service, tested):
    """True if this scan explicitly covered the service's protocol and port."""
    ports = tested.get(service.get("protocol") or "tcp")
    if not ports:  # protocol not scanned, or "top ports" whose exact list is unknown
        return False
    for part in ports.split(","):
        low, _, high = part.partition("-")
        if int(low) <= int(service["port"]) <= int(high or low):
            return True
    return False


def merge_services(old, new, tested, now):
    """Replace what was retested, keep everything else, and track first and last seen."""
    known = {(s.get("protocol") or "tcp", int(s["port"])): s for s in old or []}
    merged = {key: s for key, s in known.items() if not _tested(s, tested)}
    for service in new:
        key = (service.get("protocol") or "tcp", int(service["port"]))
        first = known.get(key, {}).get("first_seen", now)
        merged[key] = {**service, "first_seen": first, "last_seen": now}
    return [merged[key] for key in sorted(merged)]


def update_asset(ip, os_name, services, web_tech=None, tested=None, hostname=""):
    db = SessionLocal()
    try:
        now = datetime.utcnow()
        asset = db.query(Asset).filter_by(ip_address=ip).first()
        if not asset:
            asset = Asset(ip_address=ip, hostname=hostname or "")
            db.add(asset)
        asset.os = os_name or asset.os
        asset.hostname = hostname or asset.hostname or ""
        asset.services = merge_services(asset.services, services, tested or {}, now.strftime("%Y-%m-%d %H:%M"))
        if web_tech:
            asset.webtech = web_tech
        asset.last_scanned = now
        db.commit()
    finally:
        db.close()
