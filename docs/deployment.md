# SecureScan — Docker & Kubernetes (Member 2)

How to containerize SecureScan and run it on Docker Desktop or a local Kubernetes cluster (Minikube or Docker Desktop Kubernetes). Member 3 can reuse the same image name and tags in Jenkins.

## Image

| Item | Value |
|---|---|
| Image name | `securescan` |
| Default tag | `latest` |
| Example CI tag | `securescan:build-$BUILD_NUMBER` |
| Container port | `5000` |
| Host / NodePort | `5000` (Docker) / `30050` (Kubernetes) |

Build context is the `SecureScan-application` folder (the directory that contains `Dockerfile`, `app/`, and `requirements.txt`).

## Environment variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `SECRET_KEY` | Yes in Kubernetes | Flask fallback in app code | Signs login sessions |
| `DATABASE_PATH` | No | `/app/data/securescan.db` in the image | SQLite file location |
| `PORT` | No | `5000` | Documented listen port (app currently binds 5000) |

Do not commit real secrets. In Jenkins, store `SECRET_KEY` as a credential and inject it at deploy time.

## Docker — build and run locally

From `SecureScan-application`:

```powershell
docker build -t securescan:latest .
docker run --rm -p 5000:5000 -e SECRET_KEY=dev-secret-change-me securescan:latest
```

Open:

- App register: http://127.0.0.1:5000/register
- Health API: http://127.0.0.1:5000/health

### Docker Compose (preferred for local demo)

```powershell
docker compose up --build
```

SQLite data is stored in the named volume `securescan-data`. Stop with `Ctrl+C`, then:

```powershell
docker compose down
```

Keep the volume (user accounts / scans) unless you run `docker compose down -v`.

## Kubernetes — Minikube or Docker Desktop Kubernetes

1. Enable Kubernetes in Docker Desktop, **or** start Minikube:

```powershell
minikube start
```

2. Build the image so the cluster can see it.

**Docker Desktop Kubernetes** (same Docker engine):

```powershell
docker build -t securescan:latest .
```

**Minikube** (separate Docker daemon — point the shell at Minikube first):

```powershell
minikube docker-env | Invoke-Expression
docker build -t securescan:latest .
```

3. Apply manifests:

```powershell
kubectl apply -f k8s/secret.yaml
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
```

4. Check pods and service:

```powershell
kubectl get pods -l app=securescan
kubectl get svc securescan
```

The Service is `NodePort` on **30050**.

**Docker Desktop Kubernetes:** try http://127.0.0.1:30050/health

If that port is not reachable from Windows (common with Docker Desktop), use port-forward:

```powershell
kubectl port-forward svc/securescan 8080:80
```

Then open http://127.0.0.1:8080/health

**Minikube:**

```powershell
minikube service securescan --url
```

Or:

```powershell
minikube ip
# then http://<minikube-ip>:30050/health
```

5. Tear down:

```powershell
kubectl delete -f k8s/service.yaml -f k8s/deployment.yaml -f k8s/secret.yaml
```

`imagePullPolicy: IfNotPresent` is set so Kubernetes uses the local `securescan:latest` image and does not try to pull from Docker Hub.

## Notes for Member 3 (Jenkins)

- Jenkins should `docker build -t securescan:latest .` from this folder (or tag `securescan:build-$BUILD_NUMBER` and pass that tag into `kubectl set image`).
- After a successful test + ZAP gate, deploy with `kubectl apply -f k8s/`.
- If Jenkins runs outside Minikube, load the image with `minikube image load securescan:latest` (or push to a local registry).
- Keep `SECRET_KEY` in Jenkins credentials; do not bake production secrets into the image.

## Quick checks

| Check | Command / URL |
|---|---|
| Image exists | `docker images securescan` |
| Container health | `docker compose ps` or `curl http://127.0.0.1:5000/health` |
| Pods ready | `kubectl get pods -l app=securescan` |
| Service | `kubectl get svc securescan` |
