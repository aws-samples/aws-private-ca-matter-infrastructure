#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repository_root}"

npm run build

if [[ ! -s "${repository_root}/lambda/build/distributions/lambda.zip" ]]; then
    printf 'Build lambda/build/distributions/lambda.zip with the Gradle wrapper first.\n' >&2
    exit 1
fi

CDK_DEFAULT_ACCOUNT=123456789012 \
CDK_DEFAULT_REGION=us-west-2 \
    npx cdk synth --context generatePaa=1 --no-lookups >/dev/null

helper_asset_directory=''
for candidate in "${repository_root}/build/cdk.out"/asset.*; do
    if [[ -f "${candidate}/__entrypoint__.js" && -f "${candidate}/index.js" ]]; then
        helper_asset_directory="${candidate}"
        break
    fi
done

if [[ -z "${helper_asset_directory}" ]]; then
    printf 'Could not locate the staged LambdaFunctionUtils asset.\n' >&2
    exit 1
fi

staging_directory="$(mktemp -d)"
trap 'rm -rf "${staging_directory}"' EXIT
install -m 0644 "${helper_asset_directory}/__entrypoint__.js" "${staging_directory}/__entrypoint__.js"
install -m 0644 "${helper_asset_directory}/index.js" "${staging_directory}/index.js"
touch -t 198001010000 "${staging_directory}/__entrypoint__.js" "${staging_directory}/index.js"
rm -f "${repository_root}/templates/assets/LambdaFunctionUtils.zip"
(
    cd "${staging_directory}"
    zip -X -q "${repository_root}/templates/assets/LambdaFunctionUtils.zip" __entrypoint__.js index.js
)
install -m 0644 \
    "${repository_root}/lambda/build/distributions/lambda.zip" \
    "${repository_root}/templates/assets/DACIssuingLambda.zip"

printf 'Packaged deterministic LambdaFunctionUtils.zip and DACIssuingLambda.zip assets.\n'
