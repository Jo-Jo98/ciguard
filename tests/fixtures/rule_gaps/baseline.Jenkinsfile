// A release pipeline for Jenkins with none of the weaknesses that
// tests/test_rule_gaps.py adds. ciguard must report nothing on this file.
pipeline {
    agent { label 'platform-build' }

    options {
        timeout(time: 30, unit: 'MINUTES')
    }

    environment {
        IMAGE = 'registry.example.com/shop/web'
    }

    stages {
        stage('Build') {
            steps {
                sh 'docker build -t "$IMAGE:$GIT_COMMIT" .'
            }
        }
        stage('Check') {
            steps {
                sh './tests/check_site.sh "$IMAGE:$GIT_COMMIT"'
                sh 'docker run --rm aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 image --exit-code 1 --severity HIGH,CRITICAL "$IMAGE:$GIT_COMMIT"'
            }
        }
        stage('Store') {
            when { branch 'main' }
            steps {
                withCredentials([usernamePassword(credentialsId: 'registry', usernameVariable: 'REG_USER', passwordVariable: 'REG_PASS')]) {
                    sh 'echo "$REG_PASS" | docker login registry.example.com --username "$REG_USER" --password-stdin'
                    sh 'docker push "$IMAGE:$GIT_COMMIT"'
                }
            }
        }
        stage('Release') {
            when { branch 'main' }
            input { message 'Release this image to production?' }
            steps {
                sh 'ssh deploy@shop.example.com "docker pull $IMAGE:$GIT_COMMIT && docker restart shop"'
            }
        }
    }
}
