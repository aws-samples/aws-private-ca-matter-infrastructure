#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repository_root}"

tool_directory="$(mktemp -d)"
asset_directory="$(mktemp -d)"
trap 'rm -rf "${tool_directory}" "${asset_directory}"' EXIT

require_version() {
    local tool="$1"
    local expected="$2"
    local actual
    actual="$(${tool} --version 2>&1)"
    if [[ "${actual}" != *"${expected}"* ]]; then
        printf 'Expected %s %s, got: %s\n' "${tool}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

download_archive() {
    local url="$1"
    local archive="$2"
    curl --fail --silent --show-error --location "${url}" --output "${archive}"
}

os="$(uname -s)"
architecture="$(uname -m)"
case "${os}/${architecture}" in
    Darwin/arm64)
        guard_archive="cfn-guard-v3-aarch64-macos-latest.tar.gz"
        guard_directory="cfn-guard-v3-aarch64-macos-latest"
        guard_sha256="4c1eb10c061731159eaaf0e7dbd465db9fa4b767b82186a4ab489671cc00b7d0"
        gitleaks_archive="gitleaks_8.30.1_darwin_arm64.tar.gz"
        trivy_archive="trivy_0.76.2_macOS-ARM64.tar.gz"
        ;;
    Darwin/x86_64)
        guard_archive="cfn-guard-v3-x86_64-macos-latest.tar.gz"
        guard_directory="cfn-guard-v3-x86_64-macos-latest"
        guard_sha256="5089dfaa05a766cf118a020518e62f77eddbd43acf3a0b69d36b23175c6c6fda"
        gitleaks_archive="gitleaks_8.30.1_darwin_x64.tar.gz"
        trivy_archive="trivy_0.76.2_macOS-64bit.tar.gz"
        ;;
    Linux/aarch64|Linux/arm64)
        guard_archive="cfn-guard-v3-aarch64-linux-latest.tar.gz"
        guard_directory="cfn-guard-v3-aarch64-linux-latest"
        guard_sha256="cd378026dad0f865926ab1d1c082e2faf825f7fd888a9fe6b5c142cdf175c129"
        gitleaks_archive="gitleaks_8.30.1_linux_arm64.tar.gz"
        trivy_archive="trivy_0.76.2_Linux-ARM64.tar.gz"
        ;;
    Linux/x86_64)
        guard_archive="cfn-guard-v3-x86_64-linux-latest.tar.gz"
        guard_directory="cfn-guard-v3-x86_64-linux-latest"
        guard_sha256="8c66efb19c63e6c2bf26b9a41bbcf2f85baa8a937b01d350940194faaf64cf1d"
        gitleaks_archive="gitleaks_8.30.1_linux_x64.tar.gz"
        trivy_archive="trivy_0.76.2_Linux-64bit.tar.gz"
        ;;
    *)
        printf 'Unsupported scanner host: %s/%s\n' "${os}" "${architecture}" >&2
        exit 1
        ;;
esac

if ! command -v checkov >/dev/null || ! command -v semgrep >/dev/null; then
    printf 'Install Checkov 3.3.15 and Semgrep 1.175.0 before running this script.\n' >&2
    exit 1
fi
require_version checkov 3.3.15
require_version semgrep 1.175.0

download_archive \
    "https://github.com/aws-cloudformation/cloudformation-guard/releases/download/3.2.1/${guard_archive}" \
    "${tool_directory}/${guard_archive}"
if [[ -z "${guard_sha256:-}" ]]; then
    printf 'No CloudFormation Guard checksum is pinned for %s/%s.\n' "${os}" "${architecture}" >&2
    exit 1
fi
printf '%s  %s\n' "${guard_sha256}" "${tool_directory}/${guard_archive}" | shasum -a 256 --check --status
tar -xzf "${tool_directory}/${guard_archive}" -C "${tool_directory}"
install -m 0755 "${tool_directory}/${guard_directory}/cfn-guard" "${tool_directory}/cfn-guard"

download_archive \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/${gitleaks_archive}" \
    "${tool_directory}/${gitleaks_archive}"
download_archive \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt" \
    "${tool_directory}/gitleaks-checksums.txt"
(
    cd "${tool_directory}"
    grep "  ${gitleaks_archive}$" gitleaks-checksums.txt | shasum -a 256 --check --status
    tar -xzf "${gitleaks_archive}"
)

download_archive \
    "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/${trivy_archive}" \
    "${tool_directory}/${trivy_archive}"
download_archive \
    "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt" \
    "${tool_directory}/trivy-checksums.txt"
(
    cd "${tool_directory}"
    grep "  ${trivy_archive}$" trivy-checksums.txt | shasum -a 256 --check --status
    tar -xzf "${trivy_archive}"
)

require_version "${tool_directory}/cfn-guard" 3.2.1
require_version "${tool_directory}/gitleaks" 8.30.1
require_version "${tool_directory}/trivy" 0.76.2

printf '\n== Checkov CloudFormation checks ==\n'
checkov \
    --file templates/PAAStack.yaml \
    --file templates/PAIStack.yaml \
    --framework cloudformation \
    --check CKV_AWS_18,CKV_AWS_21,CKV_AWS_53,CKV_AWS_54,CKV_AWS_55,CKV_AWS_56,CKV_AWS_111,CKV_AWS_166,CKV_AWS_363 \
    --compact \
    --quiet \
    --skip-download

printf '\n== CloudFormation Guard checks ==\n'
"${tool_directory}/cfn-guard" validate \
    --rules security/cfn-guard/security.guard \
    --data templates/PAAStack.yaml templates/PAIStack.yaml \
    --show-summary all

printf '\n== Semgrep first-party source checks ==\n'
# Generated templates, binary assets, build output, and dependency trees are not
# first-party source-pattern targets. ZIP contents are unpacked and dependency-
# scanned below; this avoids treating minified/vendor code as maintained source.
semgrep scan \
    --config p/security-audit \
    --error \
    --exclude node_modules \
    --exclude build \
    --exclude templates \
    --exclude gradle \
    .

printf '\n== Gitleaks working-tree check ==\n'
gitleaks_source="${asset_directory}/gitleaks-source"
mkdir -p "${gitleaks_source}"
git ls-files --cached --others --exclude-standard -z |
    tar --null --files-from - --create --file - |
    tar --extract --file - --directory "${gitleaks_source}"
"${tool_directory}/gitleaks" detect \
    --source "${gitleaks_source}" \
    --config .gitleaks.toml \
    --no-git \
    --redact \
    --exit-code 1 \
    --log-level warn

printf '\n== Dependency checks ==\n'
npm audit --omit=dev --audit-level=moderate
npm audit --audit-level=high
"${tool_directory}/trivy" filesystem \
    --scanners vuln \
    --severity MEDIUM,HIGH,CRITICAL \
    --exit-code 1 \
    --skip-dirs node_modules \
    --skip-dirs build \
    --skip-dirs .git \
    .

printf '\n== Generated ZIP inspection and dependency checks ==\n'
for archive in templates/assets/*.zip; do
    archive_name="$(basename "${archive}" .zip)"
    destination="${asset_directory}/${archive_name}"
    mkdir -p "${destination}"
    unzip -q "${archive}" -d "${destination}"
    unzip -tq "${archive}"
    "${tool_directory}/trivy" rootfs \
        --scanners vuln \
        --severity MEDIUM,HIGH,CRITICAL \
        --exit-code 1 \
        "${destination}"
done

if unzip -Z1 templates/assets/DACIssuingLambda.zip | grep -E 'previous-compilation-data|libcrypto\.so\.1\.1|libssl\.so\.1\.1' >/dev/null; then
    printf 'DACIssuingLambda.zip contains a prohibited stale build or OpenSSL 1.1 artifact.\n' >&2
    exit 1
fi
chip_cert_mode="$(zipinfo -l templates/assets/DACIssuingLambda.zip chip-cert | awk '$NF == "chip-cert" { print substr($1, 1, 10) }')"
if [[ "${chip_cert_mode}" != '-rwxr-xr-x' ]]; then
    printf 'Expected chip-cert ZIP mode 0755, got: %s\n' "${chip_cert_mode:-missing}" >&2
    exit 1
fi
unzip -Z1 templates/assets/DACIssuingLambda.zip | grep -Fx 'com/sample/Handler.class' >/dev/null
unzip -Z1 templates/assets/LambdaFunctionUtils.zip | grep -Fx '__entrypoint__.js' >/dev/null
unzip -Z1 templates/assets/PcaAwsCall.zip | grep -Fx 'index.js' >/dev/null

printf '\nAll pinned local security scans passed.\n'
