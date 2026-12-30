import argparse
import json
import sys
from pathlib import Path

RISK_NAMES = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
}

def main():
    parser = argparse.ArgumentParser(
        description="Fail the build when the ZAP JSON report meets the chosen risk threshold."
    )
    parser.add_argument("--report", default="reports/zap/zap-report.json", help="Path to the ZAP JSON report")
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default="high",
        help="Highest risk level that is allowed to fail the gate (default: high)",
    )
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.is_file():
        print(f"ERROR: ZAP report not found: {report_path}")
        return 2

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Could not read ZAP JSON report: {exc}")
        return 2

    sites = data.get("site", [])
    if not isinstance(sites, list):
        print("ERROR: Unexpected ZAP JSON format: 'site' is not a list.")
        return 2

    alerts = []
    for site in sites:
        if isinstance(site, dict):
            site_alerts = site.get("alerts", [])
            if isinstance(site_alerts, list):
                alerts.extend(a for a in site_alerts if isinstance(a, dict))

    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for alert in alerts:
        risk = str(alert.get("riskcode", "0"))
        name = RISK_NAMES.get(risk, "Informational")
        counts[name] += 1

    print("OWASP ZAP security-gate summary")
    for name, count in counts.items():
        print(f"{name}: {count}")

    threshold = {"high": 3, "medium": 2, "low": 1}[args.fail_on]
    blocking = []
    for alert in alerts:
        try:
            risk = int(alert.get("riskcode", "0"))
        except (TypeError, ValueError):
            continue
        if risk >= threshold:
            blocking.append(alert)

    if blocking:
        print(f"\nGATE FAILED: {len(blocking)} alert(s) at or above {args.fail_on.upper()} risk.")
        for alert in blocking:
            print(f" - {alert.get('riskdesc', 'Unknown risk')}: {alert.get('alert', 'Unnamed alert')}")
        return 1

    print(f"\nGATE PASSED: No alerts at or above {args.fail_on.upper()} risk.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
