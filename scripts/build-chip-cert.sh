#!/usr/bin/env bash
# Rebuilds lambda/src/main/resources/chip-cert from the pinned connectedhomeip
# commit in lambda/native/Dockerfile (Amazon Linux 2023, linux/amd64).
set -euo pipefail
repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
resource_directory="${repository_root}/lambda/src/main/resources"
container_runtime="${CONTAINER_RUNTIME:-docker}"
build_output="$(mktemp -d)"
trap 'rm -rf "${build_output}"' EXIT
"${container_runtime}" build \
    --platform linux/amd64 \
    --output "type=local,dest=${build_output}" \
    "${repository_root}/lambda/native"
test -s "${build_output}/chip-cert"
install -m 0755 "${build_output}/chip-cert" "${resource_directory}/chip-cert"
printf 'Built connectedhomeip chip-cert at commit %s for linux/amd64 against the system OpenSSL 3.\n' \
    "$(sed -n 's/^ARG CONNECTEDHOMEIP_COMMIT=//p' "${repository_root}/lambda/native/Dockerfile")"
