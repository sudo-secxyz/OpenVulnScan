
# OpenVulnScan

A simple vulnerability scanning application built with FastAPI.

## Setup

1. Create your environment file:
   ```bash
   cp .env.example .env
   openssl rand -hex 32   # run once for SECRET_KEY, again for AGENT_TOKEN
   ```

   | Variable | Required | Purpose |
   |----------|----------|---------|
   | `SECRET_KEY` | Yes | Signs login cookies. At least 32 characters. |
   | `ADMIN_PASSWORD` | No | Password for the admin account when it is first created. If blank, a random one is printed once in the web log. |
   | `AGENT_TOKEN` | For agents | Shared token that agents must send. If blank, agent reports are rejected. |
   | `NVD_API_KEY` | No | Enables the second CVE lookup. |
   | `ALLOW_REGISTRATION` | No | Set to `true` to allow self-registration. Off by default. |

   ### Optional: NVD API key

   With a key set, services that have no Vulners match are also checked against the National Vulnerability Database. Use your own key. Do not share or commit it.

   1. Request a free key at <https://nvd.nist.gov/developers/request-an-api-key> and activate it from the email NIST sends.
   2. Add it to `.env` as `NVD_API_KEY=your-key`.
   3. Recreate the containers (`docker compose -f <your compose file> up -d --force-recreate`).

   Without a key the lookup is skipped. NVD hits are labeled "Potential" because they rely on version numbers, and vendors often patch without changing them. CVEs on CISA's Known Exploited list are labeled when that list can be downloaded.

   This product uses the NVD API but is not endorsed or certified by the NVD.

2. Start the stack with Docker.

   Windows or macOS:
   ```bash
   docker compose -f docker-compose.winmac.yml up --build
   ```

   Linux:
   ```bash
   docker compose -f docker-compose.linux.yml up --build
   ```

   To run without Docker you also need Nmap, Redis, ZAP and a Celery worker. Load `.env` into your shell first:
   ```bash
   pip install -r requirements.txt
   set -a; . ./.env; set +a
   uvicorn app:app
   ```

3. Open [http://localhost:8000](http://localhost:8000) and sign in as `admin@openvulnscan.local`.
   If you did not set `ADMIN_PASSWORD`, find the generated one with `docker logs openvulnscan-web`.
   ![alt text](image-4.png)
   ![alt text](image-1.png)
   ![alt text](image-2.png)
   ![alt text](image-6.png)
   ![alt text](image.png)
   ![alt text](image-5.png)
   
   
### API Docs
![alt text](image-3.png)
## Features

- Run vulnerability scans against specified targets
- View scan history and individual scan results
- Download PDF reports of scan findings
- User management
- Deployable agent to report installed packages to central OpenVulnScan server
- Dashboard searching(posibbly report creation)
- Scan Types
- syslog forwarding(alpha-testing)
- Detailed Asset listing

---
## Patch notes

### Security and scoring update

**Upgrading an existing install**
1. Create `.env` as described in Setup. The app will not start without `SECRET_KEY`.
2. Rebuild the containers so the new `cvss` dependency is installed.
3. Change the admin password under Settings if it is still the old default. Existing accounts are not modified.
4. Sign in again. Old sessions are no longer valid.
5. Set `AGENT_TOKEN` on the server, then download the agent again on each host.

**Breaking changes**
- Pages and API calls require a login, apart from login, logout, registration, static files and the agent download.
- Agent reports require the `X-Agent-Token` header.
- SIEM configuration, settings updates and user management require the admin role.
- Self-registration is off by default.
- Redis and ZAP ports are no longer published by the compose files.
- The Google login route is blocked. It did not create a session.

**Fixed**
- CVSS scores are calculated from the vector. Before, the CVSS version number (such as 3.1) could be shown as the score.
- Targets that start with `-` or contain spaces are rejected.
- Logout now clears the login cookie.
- Agent reports that include CVEs no longer fail.

### Findings and report update

- Full scans run Nmap once and honor the port selection.
- The scan page and PDF share one findings model, sorted by severity, and include web (ZAP) results.
- Each service lists its product, version and whether it could be assessed.
- Fixed the garbled PDF title and the crash on non-Latin-1 text (unsupported characters print as `?`).
- Scans saved before this update lack service details. Run them again.

### Client report

- Optional "Prepared by" name and logo, set by an admin at `/admin/branding`.
- New PDF layout with cover, executive summary, scope, findings with evidence and remediation.
- Findings can be marked as false positives, annotated and given your own remediation text on the scan page. Choices apply to that scan only.

### Scan modes

- **Full** now scans all 65,535 TCP and UDP ports. UDP can take many hours per host.
- **Custom** scans TCP, UDP or both, on the ports you enter (top 1,000 if blank).
- Scheduled and API scans still use TCP ports 1-1000.

### Asset inventory fixes

- Scans update only the ports they tested, and services record first and last seen. With top 1,000 port scans, older entries are kept.
- The asset page lists vulnerabilities, the tag filter works, and histories match addresses exactly.
- Subnets, and names or URLs without results, are hidden from the inventory.

**Known issues**
- Vulners returns nothing for some products, and this cannot be told apart from a failed lookup.
- The downloadable agent's own severity scoring is unreliable.

---

## Web Interface Links

| Feature | URL |
|--------|-----|
| 🏠 Dashboard | [http://localhost:8000](http://localhost:8000) |
| 📋 View Scan Results | `/scan/{scan_id}` |
| 🧾 Download PDF Report | `/scan/{scan_id}/pdf` |
| 📥 Download Agent Script | `/agent/download` |
| 🗂 Agent Reports View | [http://localhost:8000/agent/reports](http://localhost:8000/agent/reports) |
| Blog information | [https://sudo-sec.xyz/blog/tag/openvulnscan]|
| User Guide| [https://sudo-sec.xyz/blog/openvulnscan-user-guide] |
| Admin Guide | [https://sudo-sec.xyz/blog/openvulnscan-admin-guide] |
|KB for OpenVulnScan| [https://sudo-sec.xyz/blog/tag/openvulnscan] |
| Demo Video |[https://www.youtube.com/watch?v=bwozsZT3_Y0]|

---

## API Usage (with `curl`)

### 🧪 Start a Scan

Sign in first and reuse the cookie:

```bash
curl -c cookies.txt -X POST http://localhost:8000/login \
  --data-urlencode "email=admin@openvulnscan.local" \
  --data-urlencode "password=$ADMIN_PASSWORD"

curl -b cookies.txt -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"targets": ["127.0.0.1", "example.com"]}'
```

### 📥 Download and run the agent

Download from the address the agent should report to. That address is written into the script.

```bash
curl -o agent.py http://<server>:8000/agent/download
OPENVULNSCAN_AGENT_TOKEN=<your AGENT_TOKEN> python3 agent.py
```

The agent needs the `requests` and `distro` Python packages. Set the token in the cron entry too if you schedule it.

### 📤 Submit an agent report manually

```bash
curl -X POST http://localhost:8000/agent/report \
  -H "Content-Type: application/json" \
  -H "X-Agent-Token: $AGENT_TOKEN" \
  -d '{"hostname": "my-host", "os_info": "Ubuntu 22.04", "packages": [{"name": "openssl", "version": "1.1.1"}]}'
```

---

## Project Structure

- `app.py`: Main application entry point
- `config.py`: Configuration settings
- `database/`: Database operations
- `models/`: Pydantic models
- `scanners/`: Scanner implementations
- `services/`: Business logic services
- `utils/`: Utility functions
- `templates/`: HTML templates
- `static/`: Static files
- `data/`: Data storage

---

## License

MIT

