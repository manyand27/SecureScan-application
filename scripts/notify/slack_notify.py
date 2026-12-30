"""Send a short pipeline result to Slack.

The webhook URL is read from SLACK_WEBHOOK_URL. If it is missing, this script
exits successfully so Jenkins can stay green until the team adds the secret.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description="Post a SecureScan pipeline result to Slack.")
    parser.add_argument("--status", default=os.environ.get("BUILD_STATUS", "UNKNOWN"))
    args = parser.parse_args()

    webhook = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if not webhook:
        print("SLACK_WEBHOOK_URL is not set. Skipping Slack notification.")
        return 0

    job = os.environ.get("JOB_NAME", "SecureScan-Pipeline")
    number = os.environ.get("BUILD_NUMBER", "")
    build_url = os.environ.get("BUILD_URL", "")
    text = f"SecureScan pipeline {args.status}: {job}"
    if number:
        text += f" #{number}"
    if build_url:
        text += f"\n{build_url}"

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
