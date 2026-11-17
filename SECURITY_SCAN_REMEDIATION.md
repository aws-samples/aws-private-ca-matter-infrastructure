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

The CDK libraries are build-time tools, so they are dev dependencies and are excluded from the deployed helper bundle. After FEAT-002 replaced AWS Solutions Constructs with native CDK resources, the full development audit reports two moderate findings for `minimatch` bundled by `aws-cdk-lib`. npm reports an upstream update path, but the project already permits current CDK 2.x resolution and lockfile updates belong to the dependency-remediation feature. The required high-severity threshold passes.

The native artifact build used Finch because Docker Desktop initially required organization sign-in. Finch executed the same pinned, unpublished `linux/amd64` Dockerfile with no published ports. The required Java verification command was subsequently run with Docker Desktop and passed. No AWS credentials, AWS APIs, deploys, or remote-resource changes were used.

## FEAT-002: secure CDK infrastructure

### Build and scan results

- `npm run build && npm test`: passed. The PAA, one-PAI, and multiple-PAI tests cover private S3 controls, CloudFront OAC and TLS, CRL custom CNAMEs, KMS encryption, explicit role trusts, scoped IAM, deterministic custom resources, DAC concurrency, and SQS redrive.
- Offline PAA and two-PAI `cdk synth --no-lookups` commands passed with dummy account and Region values and made no AWS calls.
- Checkov 3.3.15 reported 76 passed checks, zero failed checks, and two documented `CKV_AWS_18` skips, one for each synthesized stack's dedicated access-log sink. Checkov could not retrieve optional online guideline mappings because local certificate validation failed; the requested local checks still completed successfully.
- `npm run generateCfn` regenerated `templates/PAAStack.yaml` and `templates/PAIStack.yaml`. The generator now strips framework metadata while preserving the narrow Checkov disposition, and a second generation produced identical SHA-1 hashes for both templates.
- The exposure sweep found no application listeners, wildcard binds, public S3 grants, account-level Block Public Access weakening instructions, or unrestricted `0.0.0.0/0` ingress.

### Architecture and IAM decisions

CRLs are written by AWS Private CA to versioned, encrypted, TLS-only S3 buckets with all four Block Public Access controls enabled. Anonymous retrieval occurs only through a CloudFront OAC distribution. The required `crlDomainName` and `crlCertificateArn` parameters configure a custom CloudFront alias backed by an ACM certificate in `us-east-1`, allowing CloudFront to enforce `TLSv1.2_2021`; Private CA publishes the same custom domain in its CRL configuration. The stack outputs both the public HTTPS CRL URL and the CloudFront DNS target for the deployer's DNS alias.

The PAA template now requires specific admin, auditor, and DAC-issuer IAM principal ARNs. Human operational roles trust only those principals. ACM PCA permissions use account- and Region-scoped certificate-authority ARNs. The remaining wildcard resources are limited to APIs that do not support resource-level authorization and include Region or request-tag conditions.

The DAC path now uses native CDK S3, SQS, and Lambda constructs. Its Lambda execution role can call only `GetCertificateAuthorityCertificate`, `IssueCertificate`, and `GetCertificate` on account/Region certificate authorities tagged `matterCAType=pai`; the broader revoke/list permissions remain only on the human DAC role.

### Narrow CFN Guard dispositions

- Lambda `DeadLetterConfig` is intentionally absent from the DAC function. SQS invokes the function through an event-source mapping, so failed records are handled by the source queue's redrive policy and dead-letter queue. Lambda asynchronous invocation destinations do not process this failure mode.
- Lambda `VpcConfig` is intentionally absent from the DAC and custom-resource functions. They call AWS APIs and do not access private VPC resources. Adding VPC placement would require NAT or service endpoints without creating an authorization boundary and could reduce availability.
- `CKV_AWS_18` is skipped only on the dedicated access-log sink because an S3 bucket cannot recursively deliver its own access logs. Its bucket policy permits only the S3 log-delivery service, with `SourceAccount` and S3 `SourceArn` conditions.

### Deviations and migration

The original requirement to use the default CloudFront distribution domain conflicts with TLS 1.2 enforcement because the default CloudFront certificate has a fixed legacy security policy. The parent workflow selected a custom-domain interface instead. Existing deployments must provision and validate a matching ACM certificate in `us-east-1`, supply the new CRL domain/certificate and trusted-principal parameters, and update DNS to the emitted distribution target after the stack update succeeds. No certificate, DNS, deployment, AWS credential, or other remote operation was performed locally.

Docker Desktop was unavailable during the local Java artifact build, so the same pinned Gradle 9.9.1/JDK 21 container command ran under Finch and passed all Java tasks. No ports were published.
