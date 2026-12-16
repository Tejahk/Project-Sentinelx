# Sentinel X progress
- Inventory — empty checkout and no remote heads. Created AGENTS.md and PROJECT_STATUS.md. All MVP modules pending. PR requires a base branch.
- Storage and detection — schema.sql, detection.py, requirements.txt and .gitignore added. Virtual environment installed. Integration tests pending.
- API — app.py and static/demo.json added for authenticated ingestion, dashboard, case management and sample data. Browser integration and checks pending.
- Dashboard — static/index.html, style.css and ui.js connect source filtering, metrics, alerts, notes and resolution. Validation pending.
- Validation — test_app.py added and detection.py simplified. All four unittest cases and pip check passed. Temporary Chromium smoke check against Gunicorn passed sign-in, demo ingestion, five alerts, assignment, resolution note, live isolation and sign-out. Disabled unused Gunicorn control socket because the home directory is read-only.
- Documentation — README.md and .env.example cover installation, roles, API, interview guide and deployment. MVP complete locally. Empty baseline established on main for review. Pending PR review and operator deployment with private tokens. No implementation blockers.
