# Sentinel X progress
- Inventory — empty checkout and no remote heads. Created AGENTS.md and PROJECT_STATUS.md. All MVP modules pending. PR requires a base branch.
- Storage and detection — schema.sql, detection.py, requirements.txt and .gitignore added. Virtual environment installed. Integration tests pending.
- API — app.py and static/demo.json added for authenticated ingestion, dashboard, case management and sample data. Browser integration and checks pending.
- Dashboard — static/index.html, style.css and ui.js connect source filtering, metrics, alerts, notes and resolution. Validation pending.
- Validation — test_app.py added and detection.py simplified. All four unittest cases and pip check passed. Temporary Chromium smoke check against Gunicorn passed sign-in, demo ingestion, five alerts, assignment, resolution note, live isolation and sign-out. Disabled unused Gunicorn control socket because the home directory is read-only.
- Documentation — README.md and .env.example cover installation, roles, API, interview guide and deployment. MVP complete locally. Empty baseline established on main for review. Pending PR review and operator deployment with private tokens. No implementation blockers.

## PR #1 security review
- Confirmed an unauthenticated download of a synthetic SQLite database when SX_DB pointed inside static/. app.py now rejects that configuration before creating the file. The default path was private.
- Reviewed role checks, token handling, validation, bound SQL, detection windows and deployment instructions. No committed credentials identified. test_app.py adds database placement, request limits and distinct IP/port checks. All 7 tests and pip check passed.
- Verified license files for all 8 pinned packages. Blinker and Gunicorn use MIT, the other six use BSD-3-Clause. No dependencies vendored. If bundling dependencies, retain notices including Werkzeug's Silk icon attribution (Mark James, CC BY 2.5 or 3.0).
- Pending operator setup — private storage, role secrets and rate-limited HTTPS. No production deployment tested.

## PR #1 merge readiness
- GitHub reported CLEAN and MERGEABLE at aa7871a with no checks listed. No blocker or code change required. Only this status file changed, so tests were not rerun.
- Local instance/ mode is 0700. Startup requires three distinct environment tokens, unset here. HTTPS and rate limiting are documented proxy requirements. No GitHub deployment or proxy configuration was available to verify production settings.

## Cloud deployment preparation
- PR #1 merged. README.md now covers one DigitalOcean Ubuntu Droplet, private persistent SQLite, systemd role secrets, Gunicorn, Nginx rate limits, TLS renewal and verification.
- Seven local tests passed and deployment commands passed Bash syntax validation. No application or dependency changes. No production credentials created or services purchased. Deployment and live checks await approval.
