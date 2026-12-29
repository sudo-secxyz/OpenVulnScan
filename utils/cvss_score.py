"""Turn a stored severity string (CVSS vector or number) into a base score."""
import re

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError


def extract_cvss_score(value):
    if not value:
        return None
    text = str(value).strip()
    try:
        match = re.search(r"CVSS:4\.0/\S+", text)
        if match:
            return float(CVSS4(match.group()).base_score)
        match = re.search(r"CVSS:3\.[01]/\S+", text)
        if match:
            return float(CVSS3(match.group()).base_score)
        match = re.search(r"AV:[LAN]/AC:[HML]/Au:\S+", text)
        if match:
            return float(CVSS2(match.group()).base_score)
        score = float(text)
        return score if 0 <= score <= 10 else None
    except (CVSSError, ValueError):
        return None
