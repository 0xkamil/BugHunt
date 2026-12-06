# BugHunt

BugHunt is a local companion workbench for authorized web application security testing with Burp Suite. It collects proxied traffic and Burp Scanner issues, applies configured scope rules, organizes evidence and findings, and provides passive analysis and explicitly gated verification workflows.

BugHunt does not replace Burp Suite or make security decisions for you. Treat its output as review leads and verify findings manually.

## What it does

- Receives HTTP traffic and Scanner issue events from a Burp extension over a loopback HTTP bridge.
- Keeps program scope, exclusions, accounts, captured traffic and findings in a SQLite database.
- Redacts common secret values from captured content and fingerprints session identifiers for account correlation.
- Stores test-account passwords in Windows Credential Manager.
- Crawls configured sites with Playwright through Burp, and offers passive heuristics and cross-account review leads.
- Can optionally ask Burp Active Scanner to scan in-scope requests. `verify.py` is dry-run by default; its `--live` mode requires the program's automated active testing setting.
- Provides a local dashboard to manage programs and accounts, review findings, operate crawl/analysis controls, and generate a report.

These capabilities do not establish that a target is safe to test or that a finding is valid. Some automated behavior can submit forms or send active probes; use only with explicit authorization and appropriate test accounts.

## Screenshots

<img width="1917" height="970" alt="image" src="https://github.com/user-attachments/assets/c29a3e75-33cb-45df-8a90-25cca4e6bf62" />

<img width="1917" height="968" alt="image" src="https://github.com/user-attachments/assets/8797e09a-23ae-4b64-b45d-00457cafeec7" />

<img width="1917" height="967" alt="image" src="https://github.com/user-attachments/assets/027494d4-b5e6-4e33-a8e8-e3cbdccf43e0" />

## Architecture and workflow

The dashboard (`dashboard.py`) initializes the schema through `db.py`, serves the UI at `http://127.0.0.1:5000`, and exposes token-authenticated bridge endpoints. The Burp extension (`burp_logger.py`) runs inside Burp and forwards traffic and Scanner events to that local service. `crawler.py`, `analyze.py`, and `verify.py` use the shared SQLite database. Test-account passwords are handled separately through Windows Credential Manager by `credentials.py`.

1. Configure a program and its in-scope and out-of-scope rules in the dashboard.
2. Configure optional test accounts and selectors; credentials are saved through Windows Credential Manager.
3. Load the extension in Burp and browse an authorized target through Burp, or start a configured Playwright crawl from Controls.
4. Run passive analysis and review its leads. The `verify.py` command is a dry run unless invoked with `--live`; CLI live verification also requires the program's automated active testing setting. The dashboard's full automated pentest workflow calls verification in live mode when that setting is enabled, without a CLI `--live` flag.
5. Review, confirm or dismiss findings and generate a report.

## Technology

- Python 3 application using Flask, SQLite and Playwright.
- A Jython-compatible Burp Extender API extension (`burp_logger.py`).
- Optional external command-line tools `sqlmap` and `dalfox` for live verification paths. They are not installed by `requirements.txt`.

## Prerequisites and compatibility

- Windows: the application has fixed runtime paths under `C:\BugTool` and uses Windows Credential Manager.
- Python with `pip`, plus the packages in `requirements.txt` (Flask and Playwright).
- Playwright's Chromium browser, installed by `install_playwright.bat`.
- Burp Suite with its legacy Extender Python/Jython support configured and a compatible Jython standalone JAR. Burp/Jython compatibility depends on the Burp version and extension environment; this project does not bundle or verify a Jython runtime.
- Burp's proxy listener must be reachable at `127.0.0.1:8080` for the crawler. The dashboard uses `127.0.0.1:5000`.
- `sqlmap` and `dalfox` on `PATH` only if you intend to use their respective live verification checks.

## Install on Windows

Open PowerShell or Command Prompt in the cloned project directory. The following creates a virtual environment and installs the declared Python dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell prevents activation, use Command Prompt and run `.venv\Scripts\activate.bat`, or call `.venv\Scripts\python.exe` directly. Install Playwright's Chromium build:

```powershell
playwright install chromium
```

The supplied `install_playwright.bat` also installs Playwright and Chromium, but installs into whichever Python environment is active for `pip`.

## Launch

With the virtual environment active, run:

```powershell
python dashboard.py
```

Or activate the project virtual environment first, then run `run.bat` and choose **1**. The batch launcher uses the `python` and `pip` found on the active `PATH`; when launched outside the virtual environment, it may use a different Python installation. The launcher starts the dashboard and opens the browser. Visit `http://127.0.0.1:5000` if it does not open automatically. Keep the dashboard running while Burp or the other scripts use it.

The dashboard creates `C:\BugTool` and `bridge_token.txt` when it starts if they do not already exist. `workbench.db` is created when the application first accesses the database, and `fingerprint.key` is created when it first generates a fingerprint. All three paths are fixed in the current source and are not configurable from the UI. Keep this directory private; do not commit or share it. Back up the database separately if you need to retain local findings.

## Burp Suite integration

1. Start the dashboard before loading the extension. It creates the bridge token file at `C:\BugTool\bridge_token.txt`.
2. In Burp, configure a Jython standalone JAR under the Extender Python environment settings if required by your Burp version.
3. Add `burp_logger.py` as a Python extension through **Extender → Extensions**.
4. Check the extension Output tab for a successful bridge/token message.
5. Browse only authorized targets through Burp. The extension sends observed traffic and Scanner issue data to the dashboard; enabling automated active testing can also cause Burp's own Active Scanner to run, subject to its scope and method gates.

The bridge uses HTTP on loopback and a generated token. Do not expose the dashboard or bridge port to an untrusted network.

## Configure targets and scope

Create or select a program on the Program page. Add one or more in-scope rules and any out-of-scope exclusions. Rules support hostnames, a leading `*.subdomain` wildcard, or full HTTP/HTTPS URLs with optional path, scheme and port constraints. Out-of-scope rules take precedence; invalid or unmatched URLs fail closed. Review the implementation in `scope.py` if the exact matching behavior matters to your authorization.

Set the program's automated active testing option only when the rules of engagement permit it. Full-authorization mode unlocks additional behavior including form submissions and broader HTTP methods; enable it only when the target owner has expressly authorized that level of testing. Add a public/unauthenticated start URL when the scope rule is not sufficient for the crawler to infer one.

On the Accounts page, enter only dedicated test accounts. Configure login URL and selectors where needed. Passwords are handled by Windows Credential Manager, while account metadata and selectors are kept in the local database.

## Use

- Capture: start the dashboard, load the Burp extension, and browse through Burp; there is no separate import step.
- Crawl: use Controls to start a crawl for the selected program/account. The crawler routes through `http://127.0.0.1:8080`; make sure the Burp proxy is listening. Link navigation and interaction settings follow the current program controls.
- Analyze: run `analyze.py` from Controls for passive heuristics and cross-account review leads.
- Verify: first run the dry-run workflow from Controls or `python verify.py <program_id>`. Use `python verify.py <program_id> --live` only when authorized and after reviewing the proposed actions. Live mode still requires automated active testing to be enabled for the program. Optional `sqlmap` and `dalfox` checks are skipped if the tools are unavailable.
- Review: inspect findings and evidence in the dashboard, validate issues yourself, then use the Report page for a severity-grouped write-up.

## Security, privacy and limitations

- Use only systems you own or are explicitly authorized to assess. Scope controls are safeguards, not proof of permission.
- The project can make active requests. Full-authorization mode can submit forms with synthetic values; review target impact and test data before enabling it.
- Captured request/response content and findings are local but can still contain sensitive material. Redaction is heuristic and is not a guarantee that all secrets or personal data are removed.
- The SQLite database, bridge token and HMAC fingerprint key are written under the fixed `C:\BugTool` directory. The database may contain captured traffic and should be protected and excluded from backups or sharing unless intentionally secured.
- The dashboard is bound to loopback and has local CSRF/host checks, but this is not a hardened multi-user service. Do not bind or tunnel it publicly.
- Passive heuristics and cross-account comparisons produce leads, not confirmed vulnerabilities. Automated checks have limited coverage and can produce false positives or miss issues.
- No production-readiness, comprehensive coverage, independent security review or compatibility testing is claimed.

## Troubleshooting

- **Burp says the token is missing:** start `dashboard.py` first and check that `C:\BugTool\bridge_token.txt` exists and is readable.
- **Burp extension will not load:** verify the configured Jython standalone runtime and that your Burp version still supports this legacy Python extension interface.
- **Crawler cannot connect:** confirm Burp's proxy listener is running at `127.0.0.1:8080`, Chromium is installed, and the start URL is in scope.
- **Credential Manager errors:** run on Windows and check that Windows Credential Manager is available for the current user.
- **Live checks are skipped:** confirm the program allows automated active testing, you passed `--live`, the finding category/method is supported, and any optional executable (`sqlmap` or `dalfox`) is on `PATH`.
- **Port 5000 is unavailable:** stop the process using it before starting the dashboard; the current application uses a fixed port.

## Contributing

Bug reports, focused improvement proposals and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the submission process and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License and responsible use

BugHunt is distributed under the MIT License; see [LICENSE](LICENSE). It is intended for authorized security testing and education. You are responsible for obtaining permission, following applicable rules of engagement and complying with relevant laws.
