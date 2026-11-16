# Security scan remediation evidence

## FEAT-001: reproducible Lambda builds

### Tool versions

- Node.js 22.18.0
- npm 10.9.3
- Docker 29.2.0
- Gradle wrapper 9.9.1 on the `gradle:9.9.1-jdk21` image
- Semgrep 1.175.0
- Finch 1.10.1, used only to build the native Linux artifacts
- OpenSSL 3.5.8 from the pinned Amazon Linux 2023 image

### Build and test results

- `npm ci && npm run build && npm test`: passed. The three CDK template tests passed without AWS credentials or AWS calls.
- `docker run --rm -v "$PWD:/workspace" -w /workspace gradle:9.9.1-jdk21 ./gradlew clean test build`: passed. All Java tests passed and the deterministic Lambda ZIP was created.
- `semgrep scan --config r/java.lang.security.audit.command-injection-process-builder --error lambda/src/main/java/com/sample/Handler.java`: passed with zero findings.
- `npm audit --omit=dev --audit-level=moderate && npm audit --audit-level=high`: passed. The production dependency audit reported zero vulnerabilities.
- `npm run generateCfn` produced identical PAA and PAI template hashes on consecutive runs.
- The required exposure sweep found no listener, wildcard bind, disabled service authentication, or `0.0.0.0/0` ingress patterns.

### Artifact evidence

- `Handler.class` has Java class-file major version 65 (Java 21).
- `DACIssuingLambda.zip` contains the pinned AWS SDK 2.59.0, Lambda core 1.4.1, Lambda events 3.16.1, Guava 33.8.0-jre, Bouncy Castle 1.87, Log4j 2.26.1, `chip-cert`, `libcrypto.so.3`, and `libssl.so.3`.
- `DACIssuingLambda.zip` does not contain `previous-compilation-data.bin`, `libcrypto.so.1.1`, or `libssl.so.1.1`.
- `LambdaFunctionUtils.zip` contains only `__entrypoint__.js` and the bundled `index.js`. It contains no application stack source or dependency tree.
- The native Docker build checks `ldd`, x86-64 ELF metadata with `readelf`, and a PAA/PAI/DAC certificate-chain validation using connectedhomeip test certificates.

### Decisions and deviations

The CDK libraries and AWS Solutions Constructs are build-time tools, so they are dev dependencies and are excluded from the deployed helper bundle. The full development audit still reports five moderate findings in build-only CDK transitive dependencies: `deepmerge` under AWS Solutions Constructs and `minimatch` bundled by `aws-cdk-lib`. npm reports no available non-breaking fix for these upstream paths. The required high-severity threshold passes, and forcing incompatible dependency versions was avoided.

The native artifact build used Finch because Docker Desktop initially required organization sign-in. Finch executed the same pinned, unpublished `linux/amd64` Dockerfile with no published ports. The required Java verification command was subsequently run with Docker Desktop and passed. No AWS credentials, AWS APIs, deploys, or remote-resource changes were used.
