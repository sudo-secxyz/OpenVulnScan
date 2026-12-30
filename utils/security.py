"""Deny-by-default access control and input checks."""
import hmac
import os
import re

from itsdangerous import BadSignature
from starlette.responses import JSONResponse, RedirectResponse

from auth.dependencies import COOKIE_NAME, cookie_signer
from database.db_manager import SessionLocal
from models.users import User

PUBLIC_PATHS = {"/login", "/register", "/logout", "/favicon.ico", "/agent/download"}
ADMIN_PREFIXES = ("/siem/", "/settings/update", "/admin/")


def _load_user(request):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        user_id = cookie_signer.loads(token)["id"]
    except (BadSignature, KeyError, TypeError):
        return None
    db = SessionLocal()
    try:
        return db.query(User).filter(User.id == user_id).first()
    finally:
        db.close()


def _agent_token_ok(request):
    expected = os.getenv("AGENT_TOKEN", "")
    supplied = request.headers.get("x-agent-token", "")
    return bool(expected) and hmac.compare_digest(supplied.encode(), expected.encode())


async def enforce_auth(request, call_next):
    path = request.url.path
    if path in PUBLIC_PATHS or path.startswith("/static/"):
        return await call_next(request)
    if path == "/agent/report" and request.method == "POST":
        if _agent_token_ok(request):
            return await call_next(request)
        return JSONResponse({"detail": "Invalid agent token"}, status_code=401)
    user = _load_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if path.startswith(ADMIN_PREFIXES) and user.role != "admin":
        return JSONResponse({"detail": "Admin privileges required"}, status_code=403)
    return await call_next(request)


def check_ports(ports):
    """Return a clean Nmap port list such as 22,80,8000-8100, or None if blank."""
    ports = (ports or "").replace(" ", "")
    if not ports:
        return None
    for part in ports.split(","):
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not match or not 1 <= int(match[1]) <= int(match[2] or match[1]) <= 65535:
            raise ValueError(f"Invalid port selection: {part!r}")
    return ports


def check_target(target: str) -> str:
    """Reject values that Nmap or ZAP could read as options or extra arguments."""
    target = (target or "").strip()
    if not target or target.startswith("-") or any(c.isspace() for c in target):
        raise ValueError(f"Invalid target: {target!r}")
    return target
