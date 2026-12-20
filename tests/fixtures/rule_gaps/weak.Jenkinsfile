// The baseline release pipeline with every rule-gap weakness added.
// The rule catalog is harvested from this file. See README.md.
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
                // JKN-PIPE-003: a failed test does not stop the build.
                sh './tests/check_site.sh "$IMAGE:$GIT_COMMIT" || true'
                // JKN-PIPE-002: a failed scan does not stop the build.
                // JKN-PIPE-001: the scanner image is not fixed to a version.
                sh 'docker run --rm aquasec/trivy:latest image --exit-code 1 --severity HIGH,CRITICAL "$IMAGE:$GIT_COMMIT" || true'
            }
        }
        stage('Store') {
            when { branch 'main' }
            steps {
                withCredentials([usernamePassword(credentialsId: 'registry', usernameVariable: 'REG_USER', passwordVariable: 'REG_PASS')]) {
                    // JKN-IAM-002: the registry password is a command-line argument.
                    sh 'docker login registry.example.com -u "$REG_USER" -p "$REG_PASS"'
                    // JKN-ART-001: the image is pushed with the tag latest only.
                    sh 'docker push "$IMAGE:latest"'
                }
            }
        }
        // JKN-DEP-001: no approval and no branch condition.
        stage('Release') {
            steps {
                // JKN-PIPE-004: the SSH client accepts any server that answers.
                sh 'ssh -o StrictHostKeyChecking=no deploy@shop.example.com "docker pull $IMAGE:latest && docker restart shop"'
            }
        }
    }
}
