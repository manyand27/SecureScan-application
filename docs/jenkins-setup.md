# SecureScan Jenkins setup

Jenkins job **SecureScan-Pipeline** checks out:

`https://github.com/manyand27/SecureScan-application.git`

Branch used by the last run: `feature/docker-kubernetes`.

Jenkins runs as `nt authority\system` on this PC, so the Jenkinsfile uses full paths instead of `python` or `docker` from PATH.

| Tool | Path |
|---|---|
| Python | `C:\Users\Admin\AppData\Local\Programs\Python\Python313\python.exe` |
| Docker | `C:\Program Files\Docker\Docker\resources\bin\docker.exe` |
| kubectl | `C:\Program Files\Docker\Docker\resources\bin\kubectl.exe` |
| Kubeconfig | `C:\Users\Admin\.kube\config` |

Docker Desktop must be running before a build. Kubernetes context is `docker-desktop`.

## Stages

1. Environment Check — Docker, kubectl, Python
2. Checkout
3. Install Dependencies — virtualenv in the job workspace
4. Run Tests — `pytest tests/app_tests.py`
5. Docker Build — image `securescan:latest`
6. Docker Smoke Test — container `securescan-ci` on port **5001**
7. OWASP ZAP Baseline Scan — target `http://host.docker.internal:5001`
8. OWASP ZAP Security Gate — `scripts/security/check_zap_gate.py --fail-on high`
9. Kubernetes Access Test
10. Kubernetes Deploy — `kubectl apply -f k8s/`

ZAP exit code **2** means warnings. The pipeline continues and the gate fails only when a **High** alert is present.

Reports are archived from `reports/**`. The test container is removed at the end of every build.

## Why a build failed on the security gate

The gate stage runs:

```text
.venv\Scripts\python.exe scripts\security\check_zap_gate.py --fail-on high
```

That file was on `main` but not on `feature/docker-kubernetes`, so Python reported "No such file or directory" and Kubernetes stages were skipped. ZAP itself had already finished (11 warnings, 0 failures).

## Slack

`scripts/notify/slack_notify.py` posts the build result, OWASP ZAP alert counts (High / Medium / Low / Informational), up to 3 notable findings, and the build + ZAP HTML report links when a webhook URL is configured.

In Jenkins, go to **Manage Jenkins → Credentials → System → Global credentials → Add Credentials**, choose **Secret text**, paste your Slack Incoming Webhook URL, and set the **ID** to `slack-webhook-url` (do not commit the webhook URL). The `Jenkinsfile` automatically loads `slack-webhook-url` via `withCredentials` (and falls back to checking a `SLACK_WEBHOOK_URL` job env var). If neither is set, the script prints a skip message and exits `0` so the build stays green.

## Rerun

Push the branch Jenkins is tracking, then open the job and click **Build Now**. The job must stay on `feature/docker-kubernetes` until that branch is merged, or switch the job branch to `main` after the merge.
