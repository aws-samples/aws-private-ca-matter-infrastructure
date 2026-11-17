# Security scan remediation and local evidence

## Scope and limitations

This report reconciles the authoritative scan inventory supplied for this
remediation: 53 HIGH, 63 MEDIUM, and 81 LOW entries after duplicate resources
were combined. The source export available to this repository groups repeated
resource findings by category rather than retaining a distinct external rule ID
for every duplicate. The matrix below preserves those counts and maps each
category to its source fix, generated output, verification, and disposition.

Slingshot and ACAT configurations are unavailable locally. The compatible local
suite therefore uses explicit Checkov controls, CloudFormation Guard rules,
Semgrep's community security-audit rules, Gitleaks, Trivy, and npm audit. A RIVER
Slingshot rescan remains the external publishing check. No live deployment,
AWS API, AWS credential, DNS, certificate, bucket, or other remote-resource
operation was performed.

## Authoritative finding matrix

| Authoritative category and combined count | Affected source/resources | Source fix and regenerated output | Verification and status |
|---|---|---|---|
| Dependency and vendored-code vulnerabilities: **14 HIGH / 23 MEDIUM / 31 LOW** | Root and former `lib/` lockfiles; Java dependencies; old `DACIssuingLambda.zip`, `LambdaFunctionUtils.zip`, `PcaAwsCall.zip`, and `LogRetentionLambda.zip`; OpenSSL 1.1.1 payload | Removed the nested helper dependency tree and obsolete log-retention asset; pinned current Java 21 dependencies; rebuilt `chip-cert` and OpenSSL 3 payload; bundled only the Node helper; classified its deployed ACM PCA SDK tree as a production dependency; regenerated all three referenced ZIPs | Production `npm audit` covers the deployed Node SDK tree and has zero vulnerabilities; full audit has no HIGH; Trivy scans the repository and each unpacked ZIP at MEDIUM/HIGH/CRITICAL; ZIP checks reject OpenSSL 1.1, incremental compiler state, and a non-executable `chip-cert`. **Resolved** |
| S3 public access, ACL, Block Public Access, encryption, versioning, TLS, lifecycle, and access-logging categories: **13 HIGH / 12 MEDIUM / 8 LOW** | PAA/PAI CRL buckets, DAC input/output buckets, audit bucket, access-log sink, bucket policies, standalone deployment bucket guidance | Every stack bucket enables all four Block Public Access controls, encryption, versioning, and TLS-only policy; data buckets log to one private sink; public CRL reads moved to CloudFront OAC; docs require the caller's deployment-assets bucket to use the same controls | Checkov `CKV_AWS_18,21,53,54,55,56`; Guard `s3_buckets_are_private_and_resilient` and `s3_buckets_record_access`; exposure grep. Generated PAA/PAI templates contain the controls. **Resolved**, except the exact recursive-logging disposition below |
| IAM wildcard action/resource, broad trust, confused-deputy, and generated-provider categories: **10 HIGH / 14 MEDIUM / 10 LOW** | Matter operational roles, DAC execution role, AWS Backup role, CloudTrail role, custom-resource roles, SSM policy/trust templates | Required exact admin/auditor/DAC principal parameters; constrained PCA resources with account/Region/tag/template conditions; split human and Lambda permissions; constrained service trusts with source conditions; retained wildcards only where the AWS API has no resource-level authorization | Checkov `CKV_AWS_111`; Guard rejects wildcard Allow actions; template tests verify exact trusts and scoped statements; JSON/YAML/shell checks cover SSM artifacts. **Resolved**, with API-required resource wildcard disposition below |
| CloudTrail, CloudWatch log group, KMS, backup vault, retention, and audit categories: **5 HIGH / 8 MEDIUM / 12 LOW** | Audit trail/bucket/log group, Lambda/provider log groups, backup vaults and keys | Enabled CloudTrail validation and KMS encryption; declared retained KMS-encrypted log groups; KMS-encrypted backup vaults; removed the CDK log-retention provider | Checkov `CKV_AWS_166,363`; Guard `cloudtrail_is_protected` and `log_groups_are_encrypted_and_retained`; templates no longer reference `LogRetentionLambda.zip`. **Resolved** |
| Lambda runtime, package, concurrency, queue failure handling, and VPC categories: **6 HIGH / 4 MEDIUM / 8 LOW** | DAC Java Lambda, Node custom-resource helper, CDK AWS-call provider, generated S3 notification provider | Updated to Java 21, Node.js 22/24, and Python 3.13; deterministic packages; reserved DAC concurrency; SQS redrive/dead-letter queue; explicit encrypted logs | Build/tests, Guard supported-runtime rule, ZIP inspection, and template assertions. **Resolved**, with SQS/VPC generated-provider dispositions below |
| First-party command/SQL injection, non-literal regex, dynamic method, insecure handler, secret, minified, and generated-code categories: **5 HIGH / 2 MEDIUM / 7 LOW** | `Handler.java`; old CDK `__entrypoint__.js`; old vendored/minified helper dependency tree; generated provider code; test certificates | Replaced concatenated executable path with fixed `Path` segments; isolated first-party helper source; removed stale vendored tree; regenerated provider bundles from current CDK | Semgrep reports zero first-party findings; Gitleaks reports no real secret; Trivy scans unpacked generated bundles. Generated/vendor exclusions are limited to templates, build output, dependencies, and ZIPs because those are not maintained source. **Resolved**, with exact generated-code dispositions below |
| Platform execution-model checks: **0 HIGH / 0 MEDIUM / 5 LOW** | SQS-source DAC Lambda, AWS-API-only functions, access-log sink, SSL-deny bucket policies, API-required IAM resources | No unsafe implementation change; each check is addressed by the narrow dispositions below | Guard and template tests pass; the exposure sweep confirms the policy conditions. **Disposition accepted** |
| **Reconciled total** | **53 HIGH / 63 MEDIUM / 81 LOW** | All authoritative entries map to a resolved category or exact LOW execution-model disposition | **No unresolved HIGH or MEDIUM entry** |

## Narrow technical dispositions

- **Generated CDK entrypoint tainted SQL:** the old finding targeted generated
  `__entrypoint__.js`; the maintained helper source performs only typed ACM PCA
  SDK calls and contains no SQL. The entrypoint is regenerated from current CDK,
  excluded from source-pattern Semgrep, unpacked, and dependency-scanned.
- **Vendored non-literal regex, dynamic method, and insecure handler patterns:**
  the stale nested `lib/node_modules` tree was deleted. Current minified/vendor
  code in generated ZIPs is not treated as first-party source; Trivy scans each
  unpacked archive instead. No broad source directory is excluded.
- **SQS-source Lambda dead-letter configuration:** the DAC Lambda is invoked by
  an SQS event-source mapping. Its source queue redrive policy sends exhausted
  records to the encrypted dead-letter queue. Lambda `DeadLetterConfig` applies
  to asynchronous Lambda invocation and would not process this failure path.
- **AWS-API-only Lambda VPC configuration:** the DAC and custom-resource
  functions call AWS APIs and access no private VPC resource. VPC attachment
  would require NAT or service endpoints and would not create an authorization
  boundary.
- **Dedicated access-log sink recursive logging:** `CKV_AWS_18` is skipped only
  on `MatterAccessLogs`. An S3 server-access-log destination cannot safely log
  to itself. Its bucket remains private, encrypted, versioned, TLS-only, and
  writable only by S3 log delivery with source-account and source-bucket
  conditions.
- **SSL-deny `Principal: "*"`:** wildcard principals occur only in explicit
  `Deny` statements conditioned on `aws:SecureTransport` being false. They grant
  no access. CloudFront OAC is the only anonymous CRL read boundary.
- **Unavoidable IAM `Resource: "*"`:** remaining Allow wildcards are limited to
  AWS APIs that do not support resource-level permissions, including account
  alias/list operations, and have action, Region, request-tag, or service-role
  constraints where supported. No policy allows wildcard actions.
- **Generated S3 notification handler:** CDK emits this inline Python provider
  for bucket-notification configuration. It uses Python 3.13, has bucket-scoped
  IAM, and is not maintained application source.
- **Gitleaks exact non-secret values:** `.gitleaks.toml` allowlists only the
  literal AWS PCA key-algorithm identifier `EC_prime256v1` and the parsed S3
  object-key field sequence `s3Key.key.pcaArn`. Neither value is a credential;
  the default Gitleaks rules remain enabled for every other value and path.
- **Test certificate material:** connectedhomeip test certificates are public
  fixtures used only by the offline native certificate-chain smoke test. They
  are not deployment credentials; Gitleaks findings, if any scanner version
  recognizes fixture formatting, must be reviewed against that exact path and
  must never be suppressed repository-wide.
- **Minified/bundled skips:** Semgrep source patterns skip `node_modules/`,
  `build/`, `templates/`, `gradle/`, and generated ZIPs. These paths contain
  generated output, binary build tools, or third-party code. Trivy and ZIP
  inspection cover deployed dependency content.

## Convergence-gate corrections

The follow-up review found and resolved five integration issues:

- `buildZip` now assigns mode `0755` to `chip-cert`, and the scan driver checks
  the generated ZIP entry before accepting the asset.
- `@aws-sdk/client-acm-pca` and its transitive tree are production dependencies,
  so `npm audit --omit=dev --audit-level=moderate` covers the deployed helper.
- The Gradle wrapper pins the official 9.9.1 binary distribution SHA-256 while
  retaining distribution URL validation.
- Every supported CloudFormation Guard archive has a pinned SHA-256, and the
  scanner exits before extraction if a platform checksum is absent or invalid.
- The standalone PAI command no longer supplies the nonexistent `vendorId`
  parameter and explains that the PAA certificate supplies the VID.

## Deterministic generation evidence

`scripts/generate-templates.mjs` runs the local CDK CLI with dummy account and
Region values, `--no-lookups`, and path/asset/version metadata disabled. It
removes bootstrap-only parameters, rules, and `CDKMetadata`; preserves only the
narrow Checkov metadata; adds required `deploymentAssetsBucketName`; rewrites
every external Lambda Code location; and packages manifest-referenced directory
assets with sorted entries, mode `0644`, and the fixed timestamp
`1980-01-01T00:00:00Z`. The Gradle ZIP uses reproducible order and timestamps
and records `chip-cert` as executable mode `0755`; the scan driver rejects any
other mode.

Generated assets:

- `DACIssuingLambda.zip`: Java 21 handler, current pinned dependencies,
  executable mode `0755` for `chip-cert`, `libcrypto.so.3`, and `libssl.so.3`.
- `LambdaFunctionUtils.zip`: current generated entrypoint and isolated bundled
  helper.
- `PcaAwsCall.zip`: current CDK AWS custom-resource provider.
- `LogRetentionLambda.zip`: removed because every applicable log group is
  explicitly declared.

A second `npm run generateCfn` followed by
`git diff --exit-code -- templates/PAAStack.yaml templates/PAIStack.yaml templates/assets`
proves byte-for-byte stability relative to the first generated output.

## Local scanner configuration and results

Pinned versions:

- Checkov 3.3.15
- Semgrep 1.175.0
- CloudFormation Guard 3.2.1
- Gitleaks 8.30.1
- Trivy 0.76.2

`security/run-local-scans.sh` downloads release archives only to temporary
directories, verifies every supported platform archive against a pinned release
checksum, fails closed when no checksum is defined, removes the archives on
exit, and starts no listener. Checkov runs the nine named CloudFormation checks with
remote data download disabled. Guard covers CloudTrail, S3, supported Lambda
runtimes, IAM wildcard actions, and encrypted/retained log groups. Semgrep scans
first-party source. Gitleaks scans tracked and untracked non-ignored repository
files. Trivy scans the repository and every unpacked generated ZIP at
MEDIUM/HIGH/CRITICAL; npm audit separately requires zero production MODERATE+
and zero HIGH+ findings across development dependencies.

The final local checks produced these results:

- `npm ci && npm run build && npm test`: passed after adding the CDK assembly
  schema peer required by a clean install; all three template tests passed.
- The required Docker command was attempted but Docker Desktop's daemon was not
  running. The same pinned `gradle:9.9.1-jdk21` command ran under the already
  running Finch VM with no published ports and passed all eight Gradle tasks.
  The wrapper verified the repository-pinned Gradle 9.9.1 distribution SHA-256,
  and `zipinfo` confirmed `chip-cert` as `-rwxr-xr-x` in the generated asset.
- `npm run generateCfn` followed by the tracked-output diff passed after a
  second generation.
- Checkov: 76 passed, zero failed, two documented `CKV_AWS_18` skips.
- Guard: both templates passed every applicable rule.
- Semgrep: 76 rules over 41 tracked first-party files, zero findings.
- Gitleaks: zero findings after the two exact non-secret value dispositions.
- Trivy: every Java JAR in the unpacked DAC asset reported zero
  MEDIUM/HIGH/CRITICAL vulnerabilities. The bundled helper has no package
  manifest, so its deployed ACM PCA SDK tree is classified under root
  `dependencies` and covered by the production npm audit.
- npm audit: zero production vulnerabilities and zero HIGH development
  vulnerability. The two reported MODERATE entries are the same build-time
  `minimatch` copy bundled inside current `aws-cdk-lib`; it is not deployed,
  root resolution is already overridden to the fixed release, and no safer
  upstream CDK package is currently available in the lockfile.

No local scanner reported an unresolved deployed MEDIUM/HIGH/CRITICAL issue.

## Exposure and repository-state evidence

The repository sweep covers wildcard IPv4/IPv6 binds, listeners and published
ports, weakened authentication, public S3 grants/ACLs, disabled Block Public
Access, wildcard ingress, and wildcard principals. No network service or
listener was started. The Finch build container published no port and exited
when the build completed. S3 origins remain private, and CloudFront OAC is the only
intentional anonymous CRL endpoint. Wildcard principals are conditioned deny
statements only. The branch is `fix/security-scan-findings`, descends from
`211f8fc7c0ac1ef488eebcf849f2f75f3aa6cabd`, and was not pushed.
