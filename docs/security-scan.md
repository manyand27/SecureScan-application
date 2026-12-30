# SecureScan Security Scan Guide (Member 4)

## Prerequisites
- Windows with Docker Desktop running and repository checked out on `feature/owasp-zap`.

## Start App & Verify Health
Run `docker compose up -d --build`, then check `http://localhost:5000/health` with `Invoke-WebRequest -Uri http://localhost:5000/health -UseBasicParsing`.

## Run OWASP ZAP Baseline Scan
Create `reports\zap`, resolve `$reportDir = (Resolve-Path reports\zap).Path`, and run:
`docker run --rm -v "${reportDir}:/zap/wrk/:rw" zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:5000 -r zap-report.html -J zap-report.json`
- Target URL: `http://host.docker.internal:5000`
- Reports: `reports/zap/zap-report.html` and `reports/zap/zap-report.json`
- Latest gate summary: High: 0, Medium: 3, Low: 7, Informational: 4 (`GATE PASSED` at `--fail-on high`; ZAP CLI exit code 2 from warnings).

## Security Gate
Run `python scripts/security/check_zap_gate.py`. Default threshold is `high`; confirm with the team before using `--fail-on medium`.

## Limitations
- Baseline scan is passive; authenticated routes behind login were not fully covered.
- Review `reports/zap/zap-report.html` manually and do not publish secrets, cookies, or tokens.

## Postman Collection
- Path: `postman/SecureScan_API_Tests.postman_collection.json`
- Variable: `baseUrl` = `http://localhost:5000`
- Routes included: `/health`, `/health-page`, `/api/items`, `/register`, `/login`, `/new-scan`.

## Slack Notification
- Script: `scripts/notify/slack_notify.py` (includes ZAP summary counts, up to 3 notable findings, and build + report links when `reports/zap/zap-report.json` exists).
- Add a Jenkins **Secret text** credential with ID `slack-webhook-url` (or set `SLACK_WEBHOOK_URL` as a job environment variable).
- Preview locally with `python scripts/notify/slack_notify.py --status SUCCESS --dry-run`.
- Do not commit webhook URLs, tokens, or `.env` files.
- If the variable is empty, the script skips and the build stays green.
