import os

from fpdf import FPDF

from config import DATA_DIR
from utils.findings import build_report


def _clean(value):
    # The built-in PDF fonts only cover Latin-1.
    text = str(value)
    for old, new in (("\u2018", "'"), ("\u2019", "'"), ("\u201c", '"'), ("\u201d", '"'), ("\u2013", "-"), ("\u2014", "-")):
        text = text.replace(old, new)
    return text.encode("latin-1", "replace").decode("latin-1")


def generate_scan_report(scan):
    if not scan:
        return None
    report = build_report(scan)
    pdf = FPDF()
    pdf.set_auto_page_break(True, 15)
    pdf.add_page()

    def line(text, size=10, style=""):
        pdf.set_font("Arial", style, size)
        pdf.multi_cell(0, 6, _clean(text))

    def heading(text):
        pdf.ln(4)
        line(text, 13, "B")

    line("Scan Report: " + ", ".join(report["targets"]), 16, "B")
    line(f"Status: {scan.status}")
    for label, value in (("Started", scan.started_at), ("Completed", scan.completed_at)):
        line(f"{label}: {value.strftime('%Y-%m-%d %H:%M') if value else 'Not recorded'}")

    heading("Summary")
    line(", ".join(f"{k}: {v}" for k, v in report["counts"].items()))
    line("Results rely on version detection and automated checks. An empty list does not show that a host "
         "is free of vulnerabilities. UDP ports are not scanned.")

    heading("Findings")
    if not report["issues"]:
        line("No findings were returned. See the service list for what could not be assessed.")
    for issue in report["issues"]:
        score = f" (CVSS {issue['score']})" if issue["score"] is not None else ""
        line(f"{issue['severity']}{score}: {issue['id']}", 11, "B")
        line("Affected: " + ", ".join(issue["affected"]))
        line(issue["title"][:600])
        if issue["remediation"]:
            line("Reference / fix: " + issue["remediation"][:600])
        pdf.ln(2)

    heading("Hosts and services")
    for host in report["hosts"]:
        line(" ".join(filter(None, [host["host"], host["hostname"], host["os"]])), 11, "B")
        if host["web"]:
            line("Web application scan (ZAP)")
        elif not host["services"]:
            line("No open ports detected in the scanned range")
        for s in host["services"]:
            product = " ".join(filter(None, [s.get("product"), s.get("version")])) or "version not identified"
            line(f"{s['port']}/{s.get('protocol', 'tcp')} {s.get('service', '')} - {product} - {s.get('assessment', '')}")

    filename = os.path.join(DATA_DIR, f"scan_{scan.id}_report.pdf")
    pdf.output(filename)
    return filename
