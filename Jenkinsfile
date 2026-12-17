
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

                bat(returnStatus: true, script: '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" rm -f securescan-ci')

                bat '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" run -d --name securescan-ci -p 5001:5000 securescan:latest'

                echo 'Checking application health'

                bat '''
                    powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 15; $i++) { try { $r = Invoke-WebRequest -Uri 'http://localhost:5001/health' -UseBasicParsing -TimeoutSec 3; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch { Start-Sleep -Seconds 2 } }; if (-not $ok) { throw 'Health check failed' }"
                '''
            }
        }
    }

    post {
        always {
            echo 'Publishing test reports'

            junit allowEmptyResults: true, testResults: 'reports/*.xml'

            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true

            echo 'Cleaning up test container'

            bat(
                returnStatus: true,
                script: '"C:\\Users\\Pooja\\AppData\\Local\\Programs\\DockerDesktop\\resources\\bin\\docker.exe" rm -f securescan-ci'
            )
        }

        success {
            echo 'SecureScan CI Pipeline completed successfully!'
        }

        failure {
            echo 'SecureScan CI Pipeline failed. Check Console Output.'
        }
    }
}
