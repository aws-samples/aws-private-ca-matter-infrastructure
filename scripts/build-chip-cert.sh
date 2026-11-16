#!/usr/bin/env bash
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

for artifact in chip-cert libcrypto.so.3 libssl.so.3; do
    test -s "${build_output}/${artifact}"
done

install -m 0755 "${build_output}/chip-cert" "${resource_directory}/chip-cert"
install -m 0644 "${build_output}/libcrypto.so.3" "${resource_directory}/libcrypto.so.3"
install -m 0644 "${build_output}/libssl.so.3" "${resource_directory}/libssl.so.3"

rm -f "${resource_directory}/libcrypto.so.1.1" "${resource_directory}/libssl.so.1.1"

printf 'Built connectedhomeip chip-cert at commit %s for linux/amd64 with OpenSSL 3.\n' \
    '3bcdd56ba54fb88b2afb4bfef575014671df7aa7'
