"""Optional company name and logo for reports, stored in the data folder."""
import io
import json
from pathlib import Path

from PIL import Image

from config import DATA_DIR

SETTINGS = Path(DATA_DIR) / "branding.json"
LOGO = Path(DATA_DIR) / "branding_logo.png"
MAX_BYTES = 2 * 1024 * 1024


def load():
    try:
        data = json.loads(SETTINGS.read_text())
    except (OSError, ValueError):
        data = {}
    return {"prepared_by": data.get("prepared_by", ""), "logo": LOGO if LOGO.exists() else None}


def save_name(name):
    SETTINGS.write_text(json.dumps({"prepared_by": name.strip()[:120]}))


def save_logo(content):
    """Accept PNG or JPEG and re-save it on white, which the PDF library can read."""
    if len(content) > MAX_BYTES:
        raise ValueError("Logo must be 2 MB or smaller")
    try:
        image = Image.open(io.BytesIO(content), formats=["PNG", "JPEG"]).convert("RGBA")
    except Exception:
        raise ValueError("Logo must be a PNG or JPEG image")
    image.thumbnail((1200, 1200))
    flat = Image.new("RGB", image.size, "white")
    flat.paste(image, mask=image.split()[3])
    flat.save(LOGO)
