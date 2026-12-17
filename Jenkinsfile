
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

    }

    post {
        always {
            junit allowEmptyResults: true, testResults: 'reports/*.xml'
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
        }
    }
}
