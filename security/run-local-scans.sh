#!/usr/bin/env bash
# Runs the local security checks for this sample: Checkov on the synthesized CloudFormation templates,
# Gitleaks on the repository files, npm audit, and Trivy on the built Lambda packages.
# Requires Node.js, Checkov 3.3.15 (pip install checkov==3.3.15), curl, and a built DAC Lambda
# (lambda/build/distributions/lambda.zip, see the Build section of README.md). Doesn't call AWS.
set -euo pipefail
repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repository_root}"
GITLEAKS_VERSION=8.30.1
TRIVY_VERSION=0.76.2
CHECKOV_VERSION=3.3.15
work_directory="$(mktemp -d)"
trap 'rm -rf "${work_directory}"' EXIT

case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) gitleaks_platform=darwin_arm64; trivy_platform=macOS-ARM64 ;;
    Darwin/x86_64) gitleaks_platform=darwin_x64; trivy_platform=macOS-64bit ;;
    Linux/aarch64|Linux/arm64) gitleaks_platform=linux_arm64; trivy_platform=Linux-ARM64 ;;
    Linux/x86_64) gitleaks_platform=linux_x64; trivy_platform=Linux-64bit ;;
    *) printf 'Unsupported platform: %s/%s\n' "$(uname -s)" "$(uname -m)" >&2; exit 1 ;;
esac
command -v checkov >/dev/null || { printf 'Install Checkov %s first: pip install checkov==%s\n' "${CHECKOV_VERSION}" "${CHECKOV_VERSION}" >&2; exit 1; }
[[ "$(checkov --version)" == "${CHECKOV_VERSION}" ]] || { printf 'Expected Checkov %s, found %s\n' "${CHECKOV_VERSION}" "$(checkov --version)" >&2; exit 1; }
[[ -f lambda/build/distributions/lambda.zip ]] || { printf 'Build the DAC Lambda first (see Build in README.md).\n' >&2; exit 1; }

# Downloads a release archive and verifies it against the project's published checksums.
fetch() {
    local base_url=$1 archive=$2 checksums=$3
    curl --fail --silent --show-error --location "${base_url}/${archive}" --output "${work_directory}/${archive}"
    curl --fail --silent --show-error --location "${base_url}/${checksums}" --output "${work_directory}/${checksums}"
    (cd "${work_directory}" && grep "  ${archive}\$" "${checksums}" | shasum -a 256 --check --status)
    tar -xzf "${work_directory}/${archive}" -C "${work_directory}"
}
fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}" \
    "gitleaks_${GITLEAKS_VERSION}_${gitleaks_platform}.tar.gz" "gitleaks_${GITLEAKS_VERSION}_checksums.txt"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}" \
    "trivy_${TRIVY_VERSION}_${trivy_platform}.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt"

printf '\n== Synthesizing the PAA, PAI and existing-PAA stacks ==\n'
npm run build >/dev/null
synth_directory="${work_directory}/templates"
mkdir -p "${synth_directory}"
for context in "generatePaa=1" "generatePaiCnt=2" ""; do
    name=${context%%=*}; name=${name:-existingPaa}
    CDK_DEFAULT_ACCOUNT=123456789012 CDK_DEFAULT_REGION=us-west-2 npx cdk synth --no-lookups --quiet \
        ${context:+--context "${context}"} --output "${work_directory}/cdk.out-${name}" >/dev/null
    for template in "${work_directory}/cdk.out-${name}"/*.template.json; do
        cp "${template}" "${synth_directory}/${name}-$(basename "${template}")"
    done
done

printf '\n== Checkov CloudFormation checks ==\n'
# Public access, encryption, key rotation, IAM write access and logging of the Matter PKI resources.
checkov --directory "${synth_directory}" --framework cloudformation --compact --quiet --skip-download \
    --check CKV_AWS_7,CKV_AWS_19,CKV_AWS_20,CKV_AWS_27,CKV_AWS_35,CKV_AWS_36,CKV_AWS_53,CKV_AWS_54,CKV_AWS_55,CKV_AWS_56,CKV_AWS_57,CKV_AWS_67,CKV_AWS_107,CKV_AWS_108,CKV_AWS_109,CKV_AWS_110,CKV_AWS_111,CKV_AWS_158

printf '\n== Gitleaks on repository files ==\n'
git ls-files --cached --others --exclude-standard -z | tar --null --files-from - --create --file - |
    (mkdir -p "${work_directory}/source" && tar --extract --file - --directory "${work_directory}/source")
"${work_directory}/gitleaks" detect --source "${work_directory}/source" --config .gitleaks.toml --no-git --redact --log-level warn

printf '\n== npm audit ==\n'
npm audit --omit=dev --audit-level=moderate
npm audit --audit-level=high

printf '\n== Trivy on the Lambda packages ==\n'
mkdir -p "${work_directory}/dac-lambda"
unzip -q lambda/build/distributions/lambda.zip -d "${work_directory}/dac-lambda"
"${work_directory}/trivy" rootfs --quiet --scanners vuln --severity HIGH,CRITICAL --exit-code 1 "${work_directory}/dac-lambda"
if [[ -d lambda-utils/build ]]; then
    "${work_directory}/trivy" rootfs --quiet --scanners vuln --severity HIGH,CRITICAL --exit-code 1 lambda-utils/build
fi

printf '\nAll local security checks passed.\n'
