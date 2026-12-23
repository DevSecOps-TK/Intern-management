
pipeline {

    agent {
        label 'ubuntu-agent'
    }

    options {
        timestamps()
        skipDefaultCheckout(true)
        disableConcurrentBuilds()
    }

    environment {
        // GitHub repository details
        GITHUB_REPO = 'git@github.com:DevSecOps-TK/Intern-management.git'
        GITHUB_BRANCH = 'main'

        // Permanent report storage on Jenkins agent
        REPORT_ROOT = '/opt/devsecops/reports/App1'

        // Tool locations
        FORTIFY_HOME = '/opt/Fortify/bin'
        GITLEAKS = '/usr/local/bin/gitleaks'
        SNYK = '/usr/local/bin/snyk'
        SYFT = '/usr/local/bin/syft'
        LEGITIFY = '/usr/local/bin/legitify'
        TRIVY = '/usr/bin/trivy'
        DOCKER = '/usr/bin/docker'

        // Unique Fortify build identifier per Jenkins build
        FORTIFY_BUILD_ID = "App1-${BUILD_NUMBER}"
    }

    stages {

        stage('01 - Prepare Workspace and Reports') {
            steps {
                cleanWs()

                sh '''
                    set -eu

                    REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                    mkdir -p "${REPORT_DIR}"

                    echo "Report directory:"
                    echo "${REPORT_DIR}"

                    test -w "${REPORT_DIR}"

                    echo "Report directory is ready."
                '''
            }
        }

        stage('02 - GitHub Checkout') {
            steps {
                dir('App1') {
                    checkout([
                        $class: 'GitSCM',
                        branches: [
                            [name: "*/${GITHUB_BRANCH}"
                            ]
                        ],
                        userRemoteConfigs: [
                            [
                            url: GITHUB_REPO,
                            credentialsId: 'github-ssh',
                            refspec: '+refs/heads/*:refs/remotes/origin/* +refs/tags/*:refs/tags/*'
                        ]],
                        extensions: [
                            [
                                $class: 'CloneOption',
                                shallow: false,
                                noTags: false,
                                honorRefspec: true
                            ]
                        ]
                    ])
                }
            }
                            
        }
                            

        
          stage('03 - Legitify Repository Scan') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'legitify-token',
                        variable: 'SCM_TOKEN'
                    )
                ]) {
                    sh '''
                        set -eu

                        REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                        echo "Running Legitify repository scan..."

                        "${LEGITIFY}" analyze \
                            --repo "DevSecOps-TK/Intern-management" \
                            --namespace repository \
                            --output-format json \
                            --output-file "${REPORT_DIR}/legitify.json" \
                            --error-file "${REPORT_DIR}/legitify-error.log"

                        test -s "${REPORT_DIR}/legitify.json"

                        echo "Legitify scan completed."
                    '''
                }
            }
        }
        stage('04 - Gitleaks Secret Scan') {
            steps {
                sh '''
                    set -eu

                    APP_DIR="${WORKSPACE}/App1"
                    REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                    echo "=========================================="
                    echo "GITLEAKS COMPREHENSIVE SECRET SCAN"
                    echo "=========================================="

                    echo "Checking Gitleaks version..."
                    "${GITLEAKS}" version

                    if [ ! -d "${APP_DIR}/.git" ]; then
                        echo "ERROR: Git repository not found."
                        exit 1
                    fi

                    # ==========================================
                    # 1. GIT HISTORY SECRET SCAN
                    # ==========================================

                    echo ""
                    echo "Starting Git history scan..."

                    set +e

                    "${GITLEAKS}" git \
                        --log-opts="--all" \
                        --report-format json \
                        --report-path "${REPORT_DIR}/gitleaks-git-history.json" \
                        --redact \
                        --ignore-gitleaks-allow \
                        --max-decode-depth 5 \
                        --max-archive-depth 2 \
                        --exit-code 1 \
                        --no-banner \
                        "${APP_DIR}"

                    GIT_RC=$?

                    set -e

                    if [ "${GIT_RC}" -eq 0 ]; then
                        echo "Git history scan completed: No secrets detected."

                    elif [ "${GIT_RC}" -eq 1 ]; then
                        echo "WARNING: Secrets detected in Git history."

                    else
                        echo "ERROR: Git history scan failed. Exit code: ${GIT_RC}"
                        exit "${GIT_RC}"
                    fi

                    # ==========================================
                    # 2. CURRENT SOURCE CODE SECRET SCAN
                    # ==========================================

                    echo ""
                    echo "Starting source code directory scan..."

                    set +e

                    "${GITLEAKS}" dir \
                        --report-format json \
                        --report-path "${REPORT_DIR}/gitleaks-source-code.json" \
                        --redact \
                        --ignore-gitleaks-allow \
                        --max-decode-depth 5 \
                        --max-archive-depth 2 \
                        --exit-code 1 \
                        --no-banner \
                        "${APP_DIR}"

                    DIR_RC=$?

                    set -e

                    if [ "${DIR_RC}" -eq 0 ]; then
                        echo "Directory scan completed: No secrets detected."

                    elif [ "${DIR_RC}" -eq 1 ]; then
                        echo "WARNING: Secrets detected in source code."

                    else
                        echo "ERROR: Directory scan failed. Exit code: ${DIR_RC}"
                        exit "${DIR_RC}"
                    fi

                    # ==========================================
                    # 3. REPORT VERIFICATION
                    # ==========================================

                    echo ""
                    echo "Verifying Gitleaks reports..."

                    test -s "${REPORT_DIR}/gitleaks-git-history.json"
                    test -s "${REPORT_DIR}/gitleaks-source-code.json"

                    echo "Both Gitleaks reports generated successfully."

                    # ==========================================
                    # 4. FINAL SUMMARY
                    # ==========================================

                    echo ""
                    echo "=========================================="
                    echo "GITLEAKS SCAN SUMMARY"
                    echo "=========================================="

                    echo "Git history report:"
                    echo "${REPORT_DIR}/gitleaks-git-history.json"

                    echo ""
                    echo "Source code report:"
                    echo "${REPORT_DIR}/gitleaks-source-code.json"

                    if [ "${GIT_RC}" -eq 1 ] || [ "${DIR_RC}" -eq 1 ]; then
                        echo "WARNING: Secret findings detected."
                        echo "Please review the generated reports."
                    else
                        echo "No secrets detected in either scan."
                    fi

                    echo "=========================================="
                '''
            }
        }
        stage('Python Dependency Installation') {
            steps {
                sh '''
                    set -e

                    echo "======================================"
                    echo "PYTHON ENVIRONMENT CONFIGURATION"
                    echo "======================================"

                    cd App1/backend

                    UV=/home/devsecops-agent/.local/bin/uv

                    echo "Installing Python 3.12..."

                    $UV python install 3.12

                    echo "Creating Python virtual environment..."

                    rm -rf .venv

                    $UV venv --python 3.12 .venv

                    echo "Checking Python version..."

                    .venv/bin/python --version

                    echo "Installing Python dependencies..."

                    $UV pip install --python .venv/bin/python --upgrade pip

                    $UV pip install --python .venv/bin/python -r requirements.txt

                    echo "Verifying FastAPI..."

                    .venv/bin/python -c "import fastapi, pydantic, sqlalchemy; print('Python dependencies installed successfully')"

                    echo "Python environment setup completed."
                '''
            }
        }

        stage('05 - Snyk Dependency Scan') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'snyk-token',
                        variable: 'SNYK_TOKEN'
                    )
                ]) {
                    sh '''
                        set -eu

                        APP_DIR="${WORKSPACE}/App1"
                        BACKEND_DIR="${APP_DIR}/backend"
                        REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                        mkdir -p "${REPORT_DIR}"

                        echo "=========================================="
                        echo "SNYK DEPENDENCY SCAN"
                        echo "=========================================="

                        echo "Preparing Python environment..."

                        cd "${BACKEND_DIR}"

                        # Create Python virtual environment
                        python3 -m venv .venv

                        # Activate virtual environment
                        . .venv/bin/activate

                        # Upgrade pip
                        python -m pip install --upgrade pip

                        # Install backend dependencies
                        pip install -r requirements.txt

                        echo "Python dependencies installed successfully."

                        echo "Running Snyk dependency scan..."

                        cd "${APP_DIR}"

                        set +e

                        "${SNYK}" test \
                            --all-projects \
                            --fail-fast \
                            --detection-depth=5 \
                            --exclude=.git,node_modules,.next,.venv \
                            --command=python \
                            --json-file-output="${REPORT_DIR}/snyk.json"

                        RC=$?

                        set -e

                        if [ "${RC}" -eq 0 ]; then
                            echo "Snyk completed: no vulnerabilities found."

                        elif [ "${RC}" -eq 1 ]; then
                            echo "Snyk completed: vulnerabilities found. Check report."

                        else
                            echo "Snyk scan failed with exit code ${RC}."
                            exit "${RC}"
                        fi

                        test -s "${REPORT_DIR}/snyk.json"

                        echo "Snyk JSON report generated successfully."
                        echo "Report: ${REPORT_DIR}/snyk.json"
                    '''
                }
            }
        }

        
stage('06 - Fortify SAST') {
    steps {
        sh '''
            set -eu

            APP_DIR="${WORKSPACE}/App1"
            REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

            FORTIFY_SCRIPT="/opt/devsecops/fortify-scripts/FortifyApp1.sh"
            RUNTIME_SCRIPT="${REPORT_DIR}/fortify-scan-runtime.sh"
            FPR_FILE="${REPORT_DIR}/fortify.fpr"

            echo "=========================================="
            echo "FORTIFY SCANWIZARD SAST SCAN"
            echo "=========================================="

            # Validate required paths
            if [ ! -d "${APP_DIR}" ]; then
                echo "ERROR: Application source directory not found."
                exit 1
            fi

            if [ ! -f "${FORTIFY_SCRIPT}" ]; then
                echo "ERROR: Original ScanWizard script not found."
                exit 1
            fi

            if [ ! -x "${FORTIFY_HOME}/sourceanalyzer" ]; then
                echo "ERROR: Fortify SourceAnalyzer not found."
                exit 1
            fi

            mkdir -p "${REPORT_DIR}"

            # Create a temporary copy.
            # The original ScanWizard script remains unchanged.
            cp "${FORTIFY_SCRIPT}" "${RUNTIME_SCRIPT}"

            # Configure the temporary copy for Jenkins.
            sed -i \
                -e "s|^SOURCEANALYZER=.*|SOURCEANALYZER=\"${FORTIFY_HOME}/sourceanalyzer\"|" \
                -e "s|^FPR=.*|FPR=\"${FPR_FILE}\"|" \
                -e "s|^BUILDID=.*|BUILDID=\"${FORTIFY_BUILD_ID}\"|" \
                -e "s|^ARGFILE=.*|ARGFILE=\"${REPORT_DIR}/FortifyApp1.sh.args\"|" \
                -e "s|^BYTECODE_ARGFILE=.*|BYTECODE_ARGFILE=\"${REPORT_DIR}/FortifyApp1.sh.bytecode.args\"|" \
                -e "s|^OLDFILENUMBER=.*|OLDFILENUMBER=\"/opt/devsecops/fortify-scripts/FortifyApp1.sh.fileno\"|" \
                -e "s|^PROJECTROOT0=.*|PROJECTROOT0=\"${APP_DIR}\"|" \
                -e 's|^set SCANSWITCHES=.*|SCANSWITCHES="-Dcom.fortify.sca.Phase0HigherOrder.Languages=javascript,typescript ${SCANSWITCHES}"|' \
                -e 's/; exit;/; exit 1;/g' \
                -e 's/^[[:space:]]*exit[[:space:]]*$/    exit 1/' \
                "${RUNTIME_SCRIPT}"

                # Remove empty Java classpath argument from temporary script.
                sed -i '/^# ARGS "-cp"$/d' "${RUNTIME_SCRIPT}"

            chmod 700 "${RUNTIME_SCRIPT}"

            echo "Application source: ${APP_DIR}"
            echo "Runtime script: ${RUNTIME_SCRIPT}"
            echo "Fortify build ID: ${FORTIFY_BUILD_ID}"
            echo "FPR output: ${FPR_FILE}"

            # Execute the temporary ScanWizard script.
            sh "${RUNTIME_SCRIPT}"

            # Verify the generated report.
            if [ ! -s "${FPR_FILE}" ]; then
                echo "ERROR: Fortify FPR report was not generated."
                exit 1
            fi

            echo "=========================================="
            echo "FORTIFY SCAN COMPLETED"
            echo "=========================================="

            ls -lh "${FPR_FILE}"
        '''
    }
}

        stage('07 - Docker Image Build') {
            steps {
                sh '''
                    set -eu

                    APP_DIR="${WORKSPACE}/App1"

                    BACKEND_IMAGE="app1-backend:${BUILD_NUMBER}"
                    FRONTEND_IMAGE="app1-frontend:${BUILD_NUMBER}"

                    echo "Building backend Docker image..."

                    "${DOCKER}" build \
                        -t "${BACKEND_IMAGE}" \
                        "${APP_DIR}/backend"

                    echo "Building frontend Docker image..."

                    "${DOCKER}" build \
                        -t "${FRONTEND_IMAGE}" \
                        "${APP_DIR}/frontend"

                    echo "Docker images built successfully."

                    "${DOCKER}" images
                '''
            }
        }

        stage('08 - Trivy Image Scan') {
            steps {
                sh '''
                    set -eu

                    REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                    BACKEND_IMAGE="app1-backend:${BUILD_NUMBER}"
                    FRONTEND_IMAGE="app1-frontend:${BUILD_NUMBER}"

                    echo "Scanning backend image..."

                    "${TRIVY}" image \
                        --format json \
                        --output "${REPORT_DIR}/trivy-backend.json" \
                        --exit-code 0 \
                        "${BACKEND_IMAGE}"

                    echo "Scanning frontend image..."

                    "${TRIVY}" image \
                        --format json \
                        --output "${REPORT_DIR}/trivy-frontend.json" \
                        --exit-code 0 \
                        "${FRONTEND_IMAGE}"

                    test -s "${REPORT_DIR}/trivy-backend.json"
                    test -s "${REPORT_DIR}/trivy-frontend.json"

                    echo "Trivy scans completed."
                '''
            }
        }

        stage('09 - Syft SBOM Generation') {
            steps {
                sh '''
                    set -eu

                    REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                    BACKEND_IMAGE="app1-backend:${BUILD_NUMBER}"
                    FRONTEND_IMAGE="app1-frontend:${BUILD_NUMBER}"

                    echo "Generating backend SBOM..."

                    "${SYFT}" "${BACKEND_IMAGE}" \
                        -o "cyclonedx-json=${REPORT_DIR}/syft-backend-sbom.json"

                    echo "Generating frontend SBOM..."

                    "${SYFT}" "${FRONTEND_IMAGE}" \
                        -o "cyclonedx-json=${REPORT_DIR}/syft-frontend-sbom.json"

                    test -s "${REPORT_DIR}/syft-backend-sbom.json"
                    test -s "${REPORT_DIR}/syft-frontend-sbom.json"

                    echo "SBOM reports generated."
                '''
            }
        }

        

        stage('10 - Report Verification') {
            steps {
                sh '''
                    set -eu

                    REPORT_DIR="${REPORT_ROOT}/build-${BUILD_NUMBER}"

                    echo "======================================"
                    echo "REPORTS GENERATED FOR BUILD ${BUILD_NUMBER}"
                    echo "======================================"

                    ls -lh "${REPORT_DIR}"

                    echo ""
                    echo "Checking expected reports..."

                    for report in \
                        gitleaks.json \
                        snyk.json \
                        fortify.fpr \
                        trivy-backend.json \
                        trivy-frontend.json \
                        syft-backend-sbom.json \
                        syft-frontend-sbom.json \
                        legitify.json
                    do
                        if [ ! -s "${REPORT_DIR}/${report}" ]; then
                            echo "Missing or empty report: ${report}"
                            exit 1
                        fi

                        echo "OK: ${report}"
                    done

                    echo ""
                    echo "All expected reports are present."
                    echo "Location: ${REPORT_DIR}"
                '''
            }
        }
    }

    post {
        success {
            echo "DevSecOps CI pipeline completed successfully."
            echo "Reports are stored in the permanent agent report directory."
        }

        failure {
            echo "DevSecOps CI pipeline failed. Check the Jenkins console output."
            echo "Reports generated before the failure are retained."
        }

        always {
            echo "Build ${BUILD_NUMBER} finished."
        }
    }
}
