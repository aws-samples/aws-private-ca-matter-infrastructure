# Standalone CloudFormation templates

The templates and Lambda ZIPs in this directory are generated from the CDK and
Lambda sources. Do not edit them directly. From the repository root, build the
Java Lambda and run `npm run generateCfn`; the generator synthesizes offline
with dummy account and Region values and does not use AWS credentials.

## Private deployment-assets bucket

Choose a globally unique bucket name for each deployment environment. The
standalone templates have no default deployment bucket and require
`deploymentAssetsBucketName`.

Before uploading the ZIPs, configure the bucket with all four S3 Block Public
Access controls, default encryption, versioning, and a bucket policy that denies
requests without TLS. For example, after creating `<DEPLOYMENT_ASSETS_BUCKET>`
in the target Region:

```shell
aws s3api put-bucket-encryption \
  --bucket <DEPLOYMENT_ASSETS_BUCKET> \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-versioning \
  --bucket <DEPLOYMENT_ASSETS_BUCKET> \
  --versioning-configuration Status=Enabled
```

Add this TLS-only statement to the bucket policy alongside any existing
statements. It is a conditioned deny and does not grant anonymous access:

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:*",
  "Resource": [
    "arn:aws:s3:::<DEPLOYMENT_ASSETS_BUCKET>",
    "arn:aws:s3:::<DEPLOYMENT_ASSETS_BUCKET>/*"
  ],
  "Condition": {"Bool": {"aws:SecureTransport": "false"}}
}
```

Give the deployment identity only `s3:ListBucket` on the bucket and
`s3:GetObject`/`s3:PutObject` on `<DEPLOYMENT_ASSETS_BUCKET>/*`. Do not grant
public access or broad S3 administration. Upload the generated assets:

```shell
aws s3 cp assets/ s3://<DEPLOYMENT_ASSETS_BUCKET>/ --recursive
```

## Deploy the PAA template

The PAA stack requires a CRL DNS name, a matching ACM certificate in
`us-east-1`, and exact IAM principals for administration, auditing, and DAC
issuance. The optional `crlBucketName` defaults to empty, which lets
CloudFormation generate a unique private bucket name.

```shell
aws cloudformation deploy \
  --template-file PAAStack.yaml \
  --stack-name PAAStack \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    deploymentAssetsBucketName=<DEPLOYMENT_ASSETS_BUCKET> \
    crlDomainName=<CRL_DNS_NAME> \
    crlCertificateArn=<US_EAST_1_ACM_CERTIFICATE_ARN> \
    adminPrincipalArn=<ADMIN_IAM_ARN> \
    auditorPrincipalArn=<AUDITOR_IAM_ARN> \
    dacIssuerPrincipalArn=<DAC_ISSUER_IAM_ARN> \
    vendorId=<VENDOR_ID> \
    validityInDays=<PAA_VALIDITY> \
    paaCommonName=<PAA_COMMON_NAME> \
    paaOrganization=<PAA_ORGANIZATION>
```

Use `validityEndDate=YYYYMMDDHHMMSS` instead of `validityInDays` when a fixed
end date is required. `paaOU` and `crlBucketName` are optional.

## Deploy the PAI template

The generated PAI template creates two PAIs. Supply two comma-separated common
names and organizations. The PAA certificate referenced by `paaArn` supplies the
VID, so the PAI template has no separate `vendorId` parameter. `productIds` and
`paiOrganizationalUnits` may be empty.

```shell
aws cloudformation deploy \
  --template-file PAIStack.yaml \
  --stack-name PAIStack \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    deploymentAssetsBucketName=<DEPLOYMENT_ASSETS_BUCKET> \
    crlDomainName=<CRL_DNS_NAME> \
    crlCertificateArn=<US_EAST_1_ACM_CERTIFICATE_ARN> \
    paaArn=<PAA_ARN> \
    productIds=<PRODUCT_ID_1>,<PRODUCT_ID_2> \
    validityInDays=<PAI_VALIDITY> \
    paiCommonNames=<PAI_COMMON_NAME_1>,<PAI_COMMON_NAME_2> \
    paiOrganizations=<PAI_ORGANIZATION_1>,<PAI_ORGANIZATION_2> \
    dacValidityInDays=<DAYS>
```

After either stack deploys, point the public CRL DNS alias at the emitted
`CrlDistributionDomainName`. CloudFront is the only anonymous CRL endpoint;
the S3 CRL origin remains private behind origin access control.
