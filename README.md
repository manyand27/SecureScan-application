# SecureScan – Automated Vulnerability Detection & DevSecOps Pipeline

## 1. Project Overview

SecureScan is a web-based application developed to support automated vulnerability detection and secure software deployment through DevSecOps practices.

The application allows users to register, log in, submit website URLs for authorized security scanning, and view scan requests and results.

The project integrates tools such as GitHub, Jenkins, Docker, Kubernetes, and OWASP ZAP to automate application testing, security scanning, and deployment.

## 2. Objectives

- Develop a user-friendly web application for security scan management.
- Implement user registration and login functionality.
- Allow users to submit URLs for authorized security scanning.
- Display scan history and scan details.
- Automate application testing and deployment.
- Integrate vulnerability scanning using OWASP ZAP.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| HTML | Page structure |
| CSS | User interface styling |
| SQLite | Database |
| Pytest | Automated testing |
| Git & GitHub | Version control |
| Jenkins | CI/CD automation |
| Docker | Containerization |
| Kubernetes | Container orchestration |
| OWASP ZAP | Vulnerability scanning |

## 4. Project Structure

```text
SecureScan-application/
│
├── Dockerfile
├── docker-compose.yml
├── Jenkinsfile
├── k8s/
├── docs/
├── postman/
├── scripts/
│   ├── security/check_zap_gate.py
│   └── notify/slack_notify.py
├── app/
│   ├── app.py
│   ├── securescan.db
│   ├── templates/
│   │   ├── index.html
│   │   ├── login.html
│   │   ├── register.html
│   │   ├── profile.html
│   │   ├── new-scan.html
│   │   ├── scan-results.html
│   │   ├── scan-history.html
│   │   ├── scan-details.html
│   │   ├── health.html
│   │   └── items.html
│   │
│   └── static/
│       └── style.css
│
├── tests/
│   └── app_tests.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## 5. Application Features

### User Authentication
- User registration.
- Secure password hashing.
- User login and logout.
- Session-based authentication.
- Protected application pages.

### Dashboard
- Displays total scan requests.
- Displays pending scan requests.
- Shows recent scan activity.

### Scan Management
- Submit website URLs for authorized scanning.
- Validate submitted URLs.
- Store scan requests in the SQLite database.
- View scan history.
- View individual scan details.

### API Endpoints
- `/health` – Application health status.
- `/api/items` – Sample items API.

## 6. Installation and Execution

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### Step 2: Navigate to the Project

```bash
cd Devops
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Run the Application

```bash
python -m app.app
```

### Step 7: Open the Application

Open the following URL in your browser:

```text
http://127.0.0.1:5000/
```

## 6b. Run with Docker (Member 2)

From `SecureScan-application`:

```powershell
docker compose up --build
```

Then open http://127.0.0.1:5000/register  
Full Docker and Kubernetes steps: `docs/deployment.md`

## 7. Application URLs

| URL | Description |
|---|---|
| `/` | Main dashboard |
| `/register` | User registration |
| `/login` | User login |
| `/profile` | User profile |
| `/new-scan` | Submit a new scan request |
| `/scan-results` | Scan results page |
| `/scan-history` | Previous scan requests |
| `/health` | Application health API |
| `/health-page` | Health status page |
| `/items` | Items page |
| `/api/items` | Items API |

## 8. Automated Testing

The project uses Pytest to test application functionality.

Run the tests using:

```bash
python -m pytest tests/app_tests.py -v
```

### Test Results

The following seven automated tests have successfully passed:

1. User registration test.
2. User login test.
3. Dashboard login protection test.
4. Dashboard access after login test.
5. Health API test.
6. Items API test.
7. Scan submission test.

**Result: 7 tests passed.**

## 9. Security Considerations

- Passwords are stored using secure password hashing.
- Protected pages require user authentication.
- Scan requests are associated with individual user accounts.
- Users must confirm authorization before submitting a scan target.
- Actual vulnerability scanning should only be performed on systems owned by the project team or explicitly authorized for testing.

## 10. Pipeline

- Docker and Kubernetes: `docs/deployment.md`
- Jenkins stages, paths, and the security-gate failure: `docs/jenkins-setup.md`
- OWASP ZAP and the high-risk gate: `docs/security-scan.md`
- Postman checks: `postman/SecureScan_API_Tests.postman_collection.json`
- Scan Results reads `reports/zap/zap-report.json` when that file exists. Set `ZAP_REPORT_PATH` if the report lives somewhere else.
- Slack posts only when `SLACK_WEBHOOK_URL` is set on the Jenkins job. The URL is not stored in git.

## 11. Conclusion

SecureScan demonstrates the application of DevSecOps principles by combining web application development, automated testing, vulnerability scanning, and deployment automation.

The project aims to improve application security by integrating security checks into the software development and deployment lifecycle.
Webhook test - Jenkins automatic build verification.
