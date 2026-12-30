
pipeline {
    agent any

    stages {

        stage('Checkout') {
            steps {
                echo 'Checking out SecureScan source code'
                checkout scm
            }
        }

        stage('Install Dependencies') {
            steps {
                echo 'Installing Python dependencies'

                bat '''
                    "C:\\Users\\Pooja\\AppData\\Local\\Programs\\Python\\Python311\\python.exe" -m venv .venv
                    .venv\\Scripts\\python.exe -m pip install --upgrade pip
                    .venv\\Scripts\\python.exe -m pip install -r requirements.txt
                '''
            }
        }

        stage('Run Tests') {
            steps {
                echo 'Running SecureScan application tests'

                bat '''
                    if not exist reports mkdir reports
                    .venv\\Scripts\\python.exe -m pytest tests/app_tests.py -v --junitxml=reports/pytest-results.xml
                '''
            }
        }

        stage('Docker Build') {
            steps {
                echo 'Building SecureScan Docker image'

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" build -t securescan:latest .'
            }
        }

        stage('Docker Smoke Test') {
            steps {
                echo 'Starting SecureScan container'

                bat(
                    returnStatus: true,
                    script: '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" rm -f securescan-ci'
                )

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" run -d --name securescan-ci -p 5001:5000 securescan:latest'

                echo 'Checking application health'

                bat '''
                    powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 15; $i++) { try { $r = Invoke-WebRequest -Uri 'http://localhost:5001/health' -UseBasicParsing -TimeoutSec 3; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch { Start-Sleep -Seconds 2 } }; if (-not $ok) { throw 'Health check failed' }"
                '''
            }
        }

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
                            "C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" pull zaproxy/zap-stable && "C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" run --rm -v "%WORKSPACE%\\reports\\zap:/zap/wrk/:rw" zaproxy/zap-stable zap-baseline.py -t http://host.docker.internal:5001 -r zap-report.html -J zap-report.json
                        '''
                    )

                    if (zapExitCode == 0) {
                        echo 'ZAP scan completed without warnings or failures.'
                    } else if (zapExitCode == 2) {
                        echo 'ZAP scan completed with warnings. Reports will be reviewed by the security gate.'
                    } else {
                        error("OWASP ZAP scan failed with exit code: ${zapExitCode}")
                    }
                }
            }
        }

        stage('OWASP ZAP Security Gate') {
            steps {
                echo 'Checking ZAP findings against the security policy'

                bat '''
                    .venv\\Scripts\\python.exe scripts\\security\\check_zap_gate.py --fail-on high
                '''
            }
        }

        stage('Kubernetes Access Test') {
            steps {
                echo 'Checking Kubernetes connection from Jenkins'

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" get nodes'
            }
        }

        stage('Kubernetes Deploy') {
            steps {
                echo 'Applying SecureScan Kubernetes configurations'

                bat '''
                    "C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" apply -f k8s\\secret.yaml
                    "C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" apply -f k8s\\deployment.yaml
                    "C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" apply -f k8s\\service.yaml
                '''

                echo 'Restarting SecureScan deployment with the latest image'

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" rollout restart deployment/securescan'

                echo 'Waiting for Kubernetes rollout to complete'

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" rollout status deployment/securescan --timeout=120s'

                echo 'Checking deployed pods'

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\kubectl.exe" get pods -l app=securescan'
            }
        }
    }

    stage('Environment Check') {
    steps {
        bat '''
            whoami
            "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe" version
            "C:\\Program Files\\Docker\\Docker\\resources\\bin\\kubectl.exe" get nodes
            "C:\\Users\\Admin\\AppData\\Local\\Programs\\Python\\Python313\\python.exe" --version
        '''
    }
}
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
                script: '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" rm -f securescan-ci'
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
