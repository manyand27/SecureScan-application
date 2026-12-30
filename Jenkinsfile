
pipeline {
    agent any

    stages {

        // 1. Check Jenkins environment
        stage('Environment Check') {
            steps {
                echo 'Checking Jenkins environment'

                bat '''
                    whoami
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" version
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get nodes
                    "C:\\Users\\Admin\\AppData\\Local\\Programs\\Python\\Python313\\python.exe" --version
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
                    .venv\\Scripts\\python.exe -m pip install --upgrade pip
                    .venv\\Scripts\\python.exe -m pip install -r requirements.txt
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
                '''
            }
        }

        // 5. Build Docker image
        stage('Docker Build') {
            steps {
                echo 'Building SecureScan Docker image'

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" build -t securescan:latest .'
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

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" run -d --name securescan-ci -p 5001:5000 securescan:latest'

                echo 'Checking application health'

                bat '''
                    powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 15; $i++) { try { $r = Invoke-WebRequest -Uri 'http://localhost:5001/health' -UseBasicParsing -TimeoutSec 3; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch { Start-Sleep -Seconds 2 } }; if (-not $ok) { throw 'Health check failed' }"
                '''
            }
        }

        // 7. OWASP ZAP scan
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

        // 8. Security gate
        stage('OWASP ZAP Security Gate') {
            steps {
                echo 'Checking ZAP findings against security policy'

                bat '''
                    .venv\\Scripts\\python.exe scripts\\security\\check_zap_gate.py --fail-on high
                '''
            }
        }

        // 9. Kubernetes connection
        stage('Kubernetes Access Test') {
            steps {
                echo 'Checking Kubernetes connection from Jenkins'

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get nodes'
            }
        }

        // 10. Kubernetes deployment
        stage('Kubernetes Deploy') {
            steps {
                echo 'Applying SecureScan Kubernetes configurations'

                bat '''
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\secret.yaml
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\deployment.yaml
                    "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" apply -f k8s\\service.yaml
                '''

                echo 'Restarting SecureScan deployment'

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" rollout restart deployment/securescan'

                echo 'Waiting for Kubernetes rollout'

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" rollout status deployment/securescan --timeout=120s'

                echo 'Checking deployed pods'

                bat '"C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get pods -l app=securescan'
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
        }

        failure {
            echo 'SecureScan CI/CD Pipeline failed. Check Console Output and archived reports.'
        }
    }
}
