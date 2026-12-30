"""Send a SecureScan pipeline result and ZAP summary to Slack.

The webhook URL is read from SLACK_WEBHOOK_URL. If it is missing (and
--dry-run is not used), this script exits successfully so Jenkins stays green
until the team configures the credential.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

RISK_NAMES = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
}


def load_zap_summary(report_path):
    """Return (counts, top_alerts) from a ZAP JSON report, or None if unavailable."""
    path = Path(report_path)
    if not path.is_file():
        return None

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None

    sites = data.get("site", [])
    if not isinstance(sites, list):
        return None

    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    alerts = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        site_alerts = site.get("alerts", [])
        if not isinstance(site_alerts, list):
            continue
        for alert in site_alerts:
            if not isinstance(alert, dict):
                continue
            code_str = str(alert.get("riskcode", "0"))
            severity = RISK_NAMES.get(code_str, "Informational")
            counts[severity] += 1
            try:
                risk_num = int(code_str)
            except ValueError:
                risk_num = 0
            alerts.append((risk_num, severity, alert.get("alert", "Unnamed alert")))

    alerts.sort(key=lambda item: (-item[0], item[2]))
    top_alerts = [
        f"{severity}: {name}"
        for risk_num, severity, name in alerts
        if risk_num >= 2
    ][:3]
    return counts, top_alerts


def build_message(status, job, number, build_url, report_path):
    icon = "PASS" if status.upper() == "SUCCESS" else "FAIL" if status.upper() == "FAILURE" else "INFO"
    header = f"[{icon}] SecureScan pipeline {status.upper()}: {job}"
    if number:
        header += f" #{number}"

    lines = [header]

    summary = load_zap_summary(report_path)
    if summary is not None:
        counts, top_alerts = summary
        lines.append(
            "ZAP summary: "
            f"High: {counts['High']} | "
            f"Medium: {counts['Medium']} | "
            f"Low: {counts['Low']} | "
            f"Info: {counts['Informational']}"
        )
        if top_alerts:
            lines.append("Notable findings:")
            for item in top_alerts:
                lines.append(f"  - {item}")

    if build_url:
        base_url = build_url.rstrip("/")
        lines.append(f"Build: {base_url}/")
        if summary is not None:
            lines.append(f"ZAP HTML report: {base_url}/artifact/reports/zap/zap-report.html")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Post a SecureScan pipeline result to Slack.")
    parser.add_argument("--status", default=os.environ.get("BUILD_STATUS", "UNKNOWN"))
    parser.add_argument(
        "--report",
        default=os.environ.get("ZAP_REPORT_PATH", "reports/zap/zap-report.json"),
        help="Path to the ZAP JSON report (optional)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the formatted Slack message instead of posting it",
    )
    args = parser.parse_args()

    job = os.environ.get("JOB_NAME", "SecureScan-Pipeline")
    number = os.environ.get("BUILD_NUMBER", "")
    build_url = os.environ.get("BUILD_URL", "")
    text = build_message(args.status, job, number, build_url, args.report)

    if args.dry_run:
        print(text)
        return 0

    webhook = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if not webhook:
        print("SLACK_WEBHOOK_URL is not set. Skipping Slack notification.")
        return 0

    payload = json.dumps({"text": text}).encode("utf-8")
    request = urllib.request.Request(
        webhook,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            print(f"Slack notification sent ({response.status}).")
    except urllib.error.URLError as exc:
        print(f"ERROR: Slack notification failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
