
pipeline {
    agent any

    stages {

        // 1. Check Jenkins environment
        stage('Environment Check') {
            steps {
                echo 'Checking Jenkins environment'

                bat '''
                    echo Checking Jenkins user
                    whoami

                    echo Checking Docker
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" version
                    if errorlevel 1 exit /b 1

                    echo Setting Kubernetes configuration
                    set KUBECONFIG=C:\\Users\\Admin\\.kube\\config

                    echo Checking Kubernetes context
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" config current-context
                    if errorlevel 1 exit /b 1

                    echo Checking Kubernetes cluster address
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" config view --minify -o jsonpath="{.clusters[0].cluster.server}"
                    if errorlevel 1 exit /b 1

                    echo.
                    echo Checking Kubernetes nodes
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get nodes
                    if errorlevel 1 exit /b 1

                    echo Checking Python
                    "C:\\Users\\Admin\\AppData\\Local\\Programs\\Python\\Python313\\python.exe" --version
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 2. Checkout source code
        stage('Checkout') {
            steps {
                echo 'Checking out SecureScan source code'
                checkout scm
            }
        }

        // 3. Install dependencies
        stage('Install Dependencies') {
            steps {
                echo 'Installing Python dependencies'

                bat '''
                    "C:\\Users\\Admin\\AppData\\Local\\Programs\\Python\\Python313\\python.exe" -m venv .venv
                    if errorlevel 1 exit /b 1

                    .venv\\Scripts\\python.exe -m pip install --upgrade pip
                    if errorlevel 1 exit /b 1

                    .venv\\Scripts\\python.exe -m pip install -r requirements.txt
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 4. Run application tests
        stage('Run Tests') {
            steps {
                echo 'Running SecureScan application tests'

                bat '''
                    if not exist reports mkdir reports

                    .venv\\Scripts\\python.exe -m pytest tests/app_tests.py -v --junitxml=reports/pytest-results.xml
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 5. Build Docker image
        stage('Docker Build') {
            steps {
                echo 'Building SecureScan Docker image'

                bat '''
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" build -t securescan:latest .
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 6. Run Docker smoke test
        stage('Docker Smoke Test') {
            steps {
                echo 'Starting SecureScan container'

                bat(
                    returnStatus: true,
                    script: '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" rm -f securescan-ci'
                )

                bat '''
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" run -d --name securescan-ci -p 5001:5000 securescan:latest
                    if errorlevel 1 exit /b 1
                '''

                echo 'Checking application health'

                bat '''
                    powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 15; $i++) { try { $r = Invoke-WebRequest -Uri 'http://localhost:5001/health' -UseBasicParsing -TimeoutSec 3; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch { Start-Sleep -Seconds 2 } }; if (-not $ok) { throw 'Health check failed' }"
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 7. OWASP ZAP baseline scan
        stage('OWASP ZAP Baseline Scan') {
            steps {
                script {
                    echo 'Creating ZAP report directory'

                    bat '''
                        if not exist reports\\zap mkdir reports\\zap
                    '''

                    echo 'Running OWASP ZAP baseline scan'

                    def zapExitCode = bat(
                        returnStatus: true,
                        script: '''
                            "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" pull zaproxy/zap-stable && "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" run --rm -v "%WORKSPACE%\\reports\\zap:/zap/wrk/:rw" zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:5001 -r zap-report.html -J zap-report.json
                        '''
                    )

                    if (zapExitCode == 0) {
                        echo 'ZAP scan completed without warnings or failures.'
                    } else if (zapExitCode == 2) {
                        echo 'ZAP scan completed with warnings. Reports will be reviewed.'
                    } else {
                        error("OWASP ZAP scan failed with exit code: ${zapExitCode}")
                    }
                }
            }
        }

        // 8. OWASP ZAP security gate
        stage('OWASP ZAP Security Gate') {
            steps {
                echo 'Checking ZAP findings against security policy'

                bat '''
                    .venv\\Scripts\\python.exe scripts\\security\\check_zap_gate.py --fail-on high
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 9. Kubernetes access test
        stage('Kubernetes Access Test') {
            steps {
                echo 'Checking Kubernetes connection from Jenkins'

                bat '''
                    set KUBECONFIG=C:\\Users\\Admin\\.kube\\config

                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" config current-context
                    if errorlevel 1 exit /b 1

                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get nodes
                    if errorlevel 1 exit /b 1
                '''
            }
        }

        // 10. Kubernetes deployment
        stage('Kubernetes Deploy') {
            steps {
                echo 'Applying SecureScan Kubernetes configurations'

                bat '''
                    set KUBECONFIG=C:\\Users\\Admin\\.kube\\config

                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\secret.yaml
                    if errorlevel 1 exit /b 1

                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\deployment.yaml
                    if errorlevel 1 exit /b 1

                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\service.yaml
                    if errorlevel 1 exit /b 1

                    echo Restarting SecureScan deployment
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" rollout restart deployment/securescan
                    if errorlevel 1 exit /b 1

                    echo Waiting for Kubernetes rollout
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" rollout status deployment/securescan --timeout=120s
                    if errorlevel 1 exit /b 1

                    echo Checking deployed pods
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get pods -l app=securescan
                    if errorlevel 1 exit /b 1
                '''
            }
        }
    }

    // Post-build actions
    post {
        always {
            echo 'Publishing test and security reports'

            junit allowEmptyResults: true,
                testResults: 'reports/*.xml'

            archiveArtifacts(
                artifacts: 'reports/**',
                allowEmptyArchive: true
            )

            echo 'Cleaning up SecureScan test container'

            bat(
                returnStatus: true,
                script: '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" rm -f securescan-ci'
            )
        }

        success {
            echo 'SecureScan CI/CD Pipeline completed successfully!'
            script {
                try {
                    withCredentials([string(credentialsId: 'slack-webhook-url', variable: 'SLACK_WEBHOOK_URL')]) {
                        bat(
                            returnStatus: true,
                            script: '''
                                if exist .venv\\Scripts\\python.exe (
                                    .venv\\Scripts\\python.exe scripts\\notify\\slack_notify.py --status SUCCESS
                                )
                            '''
                        )
                    }
                } catch (Exception e) {
                    echo "Slack credential 'slack-webhook-url' not found; falling back to env var check."
                    bat(
                        returnStatus: true,
                        script: '''
                            if exist .venv\\Scripts\\python.exe (
                                .venv\\Scripts\\python.exe scripts\\notify\\slack_notify.py --status SUCCESS
                            )
                        '''
                    )
                }
            }
        }

        failure {
            echo 'SecureScan CI/CD Pipeline failed. Check Console Output and archived reports.'
            script {
                try {
                    withCredentials([string(credentialsId: 'slack-webhook-url', variable: 'SLACK_WEBHOOK_URL')]) {
                        bat(
                            returnStatus: true,
                            script: '''
                                if exist .venv\\Scripts\\python.exe (
                                    .venv\\Scripts\\python.exe scripts\\notify\\slack_notify.py --status FAILURE
                                )
                            '''
                        )
                    }
                } catch (Exception e) {
                    echo "Slack credential 'slack-webhook-url' not found; falling back to env var check."
                    bat(
                        returnStatus: true,
                        script: '''
                            if exist .venv\\Scripts\\python.exe (
                                .venv\\Scripts\\python.exe scripts\\notify\\slack_notify.py --status FAILURE
                            )
                        '''
                    )
                }
            }
        }
    }
}
