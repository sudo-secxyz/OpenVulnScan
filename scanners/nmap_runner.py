# scanners/nmap_runner.py
import subprocess
import re
import ipaddress
import xml.etree.ElementTree as ET
from typing import List, Dict, Any, Union, Optional
from utils.webtech import whatweb_fingerprint
from services.update_asset import update_asset
import logging
import shutil

logger = logging.getLogger(__name__)



class NmapRunner:
    def __init__(self, targets: List[str], ports= None, protocol: str = "tcp"):
        """
        Initialize the NmapRunner with a list of target IPs or hostnames
        
        Args:
            targets: List of IP addresses, hostnames, or CIDR notations to scan
        """
        self.targets = targets
        self.ports = ports
        self.protocol = protocol
        
    def run(self) -> List[Dict[str, Any]]:
        """Run one Nmap pass per protocol and merge the results by host."""
        if not self.targets:
            raise ValueError("No targets specified")
        nmap_path = shutil.which("nmap")
        if nmap_path is None:
            raise RuntimeError("Nmap not found. Please ensure Nmap is installed and in your PATH.")

        hosts, scanned = {}, []
        for protocol in (["tcp", "udp"] if self.protocol == "both" else [self.protocol]):
            port_args = ["-p", self.ports] if self.ports else ["--top-ports", "1000"]
            if protocol == "tcp":
                options = ["-sV", "-O", "--script=vulners", "-T4", "-A", "-R"]
            else:
                # Lighter version probes: full UDP scans are otherwise impractically slow.
                options = ["-sU", "-sV", "--version-intensity", "0", "--defeat-icmp-ratelimit",
                           "--script=vulners", "-T4"]
            cmd = [nmap_path, "-oX", "-", *options, *port_args, *self.targets]
            logger.info("Starting %s pass: %s", protocol.upper(), " ".join(cmd))
            process = subprocess.run(cmd, capture_output=True, text=True)
            if process.returncode != 0:
                raise RuntimeError(f"Nmap {protocol.upper()} scan failed: {process.stderr}")
            scanned.append(f"{protocol.upper()} {self.ports or 'top 1000 ports'}")
            for result in self._parse_nmap_output(process.stdout):
                known = hosts.get(result["ip"])
                if known is None:
                    hosts[result["ip"]] = result
                    continue
                for key in ("open_ports", "services", "vulnerabilities"):
                    known[key] += result[key]
                known["os"] = known.get("os") or result.get("os")
        for result in hosts.values():
            result["scanned"] = ", ".join(scanned)
        return list(hosts.values())

    def _parse_nmap_output(self, output: str) -> List[Dict[str, Any]]:
        results = []

        try:
            root = ET.fromstring(output)
            if root.tag != 'nmaprun':
                return []

            for host in root.findall('./host'):
                status = host.find('./status')
                if status is None or status.get('state') != 'up':
                    continue

                addr = host.find('./address').get('addr', 'unknown')
                hostname_elem = host.find('./hostnames/hostname')
                hostname = hostname_elem.get('name') if hostname_elem is not None else ""

                open_ports = []
                for port in host.findall('./ports/port'):
                    if port.find('./state').get('state') == 'open':
                        open_ports.append({
                            "port": port.get("portid"),
                            "protocol": port.get("protocol"),
                            "service": port.find('./service').get('name', 'unknown')
                        })
                
                # OS detection
                os_elem = host.find('.//osmatch')
                os_name = os_elem.get('name') if os_elem is not None else None

                vulnerabilities = []
                services = []
                for port in host.findall("./ports/port"):
                    if port.find("state").get("state") != "open":
                        continue
                    service = port.find("service")
                    info = service.attrib if service is not None else {}
                    number = int(port.get("portid"))
                    found = {}
                    for script in port.findall("script"):
                        if script.get("id") == "vulners":
                            for cve, score in re.findall(r"(CVE-\d{4}-\d{4,7})(?:\s+(\d+(?:\.\d+)?))?", script.get("output", "")):
                                found[cve] = found.get(cve) or score
                    for cve, score in found.items():
                        vulnerabilities.append({"id": cve, "port": number, "protocol": port.get("protocol"), "severity": score or None,
                                                "description": f"Version match reported by vulners: {cve}"})
                    if found:
                        assessment = "possible CVEs listed, verify"
                    elif info.get("product") and info.get("version"):
                        assessment = "no CVEs returned, verify manually"
                    else:
                        assessment = "not assessed, verify manually"
                    services.append({"port": number, "protocol": port.get("protocol"),
                                     "service": info.get("name", ""), "product": info.get("product", ""),
                                     "version": info.get("version", ""), "assessment": assessment,
                                     "cpe": [c.text for c in service.findall("cpe") if c.text] if service is not None else []})
                web_tech = None
                for svc in services:
                    if svc["service"] in ("http", "https"):
                        web_tech = whatweb_fingerprint(f"http://{addr}")
                        break
                update_asset(addr, os_name, services, web_tech=web_tech)
                results.append({
                    "ip": addr,
                    "hostname": hostname,
                    "os": os_name,
                    "open_ports": open_ports,
                    "vulnerabilities": vulnerabilities,
                    "services": services,
                    "web_tech": web_tech
                })
            
            return results

        except ET.ParseError:
            return []
