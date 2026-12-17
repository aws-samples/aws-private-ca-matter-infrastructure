# Multi-Party Authorization with Change Manager

This directory contains example SSM Automation runbooks for creating Product Attestation Authorities (PAAs) and Product Attestation Intermediates (PAIs) through SSM Change Manager with multi-party authorization.

## IAM roles

The setup uses automation roles for the PAA and PAI runbooks, request approver roles, and a template approver role. `createRoles.sh` renders the policy templates into a temporary directory, validates the rendered JSON, and deletes the temporary files when it exits.

The script requires these values:

- The 12-digit AWS account ID where the roles and CAs will exist.
- The exact PAA certificate-authority ARN that the PAI runbook may use.
- The exact SSM document ARN that the template approver may update.
- The exact IAM role or user ARN allowed to assume the approver roles. Account-root principals are not accepted.

Use `--render-only` to validate inputs and templates without finding or invoking AWS CLI:

```shell
./createRoles.sh \
  --account-id 123456789012 \
  --paa-arn arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/12345678-1234-1234-1234-123456789012 \
  --document-arn arn:aws:ssm:us-east-1:123456789012:document/CreateMatterPKI \
  --approver-principal-arn arn:aws:iam::123456789012:role/MatterPKIApprover \
  --number-of-request-approvers 2 \
  --render-only
```

After reviewing the checked-in templates and rendered inputs, remove `--render-only` to create the roles and policies. That mode requires configured AWS CLI credentials and `jq`.

### Automation role trust policy

[`policies/SSMTrustPolicy.json`](policies/SSMTrustPolicy.json) trusts only Systems Manager. The script replaces the account and partition placeholders. The source-account and automation-execution source-ARN conditions protect against confused-deputy access.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Service": "ssm.amazonaws.com"
            },
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {
                    "aws:SourceAccount": "<AccountID>"
                },
                "ArnLike": {
                    "aws:SourceArn": "arn:<Partition>:ssm:*:<AccountID>:automation-execution/*"
                }
            }
        }
    ]
}
```

### CreatePAA policy

[`policies/CreatePAAPolicy.json`](policies/CreatePAAPolicy.json) allows creation only when both Matter tags are supplied. `CreateCertificateAuthority` uses `Resource: "*"` because that API creates the resource and does not support resource-level authorization. All operations on an existing CA use an account-scoped certificate-authority ARN and require `matterCAType=paa`. Certificate issuance is limited to the root CA template used by `CreatePAA.yaml`.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateTaggedPAA",
            "Effect": "Allow",
            "Action": "acm-pca:CreateCertificateAuthority",
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    "aws:RequestTag/matterCAType": "paa",
                    "aws:RequestTag/matterPKITag": ""
                },
                "ForAllValues:StringEquals": {
                    "aws:TagKeys": [
                        "matterCAType",
                        "matterPKITag"
                    ]
                }
            }
        },
        {
            "Sid": "ManageTaggedPAA",
            "Effect": "Allow",
            "Action": [
                "acm-pca:ImportCertificateAuthorityCertificate",
                "acm-pca:GetCertificate",
                "acm-pca:GetCertificateAuthorityCsr",
                "acm-pca:DescribeCertificateAuthority"
            ],
            "Resource": "arn:<Partition>:acm-pca:*:<AccountID>:certificate-authority/*",
            "Condition": {
                "StringEquals": {
                    "aws:ResourceTag/matterCAType": "paa"
                }
            }
        },
        {
            "Sid": "IssueRootCertificateForTaggedPAA",
            "Effect": "Allow",
            "Action": "acm-pca:IssueCertificate",
            "Resource": "arn:<Partition>:acm-pca:*:<AccountID>:certificate-authority/*",
            "Condition": {
                "StringEquals": {
                    "aws:ResourceTag/matterCAType": "paa",
                    "acm-pca:TemplateArn": "arn:aws:acm-pca:::template/RootCACertificate_APIPassthrough/V1"
                }
            }
        }
    ]
}
```

### CreatePAI policy

[`policies/CreatePAIPolicy.json`](policies/CreatePAIPolicy.json) applies the same create-time restriction with `matterCAType=pai`. Operations on the new PAI require that resource tag. Operations on the issuer are restricted to the exact supplied PAA ARN and require `matterCAType=paa`. Issuance is limited to the subordinate CA template used by `CreatePAI.yaml`.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CreateTaggedPAI",
            "Effect": "Allow",
            "Action": "acm-pca:CreateCertificateAuthority",
            "Resource": "*",
            "Condition": {
                "StringEquals": {
                    "aws:RequestTag/matterCAType": "pai",
                    "aws:RequestTag/matterPKITag": ""
                },
                "ForAllValues:StringEquals": {
                    "aws:TagKeys": [
                        "matterCAType",
                        "matterPKITag"
                    ]
                }
            }
        },
        {
            "Sid": "ManageTaggedPAI",
            "Effect": "Allow",
            "Action": [
                "acm-pca:ImportCertificateAuthorityCertificate",
                "acm-pca:GetCertificateAuthorityCsr",
                "acm-pca:DescribeCertificateAuthority"
            ],
            "Resource": "arn:<Partition>:acm-pca:*:<AccountID>:certificate-authority/*",
            "Condition": {
                "StringEquals": {
                    "aws:ResourceTag/matterCAType": "pai"
                }
            }
        },
        {
            "Sid": "ReadFromPAA",
            "Effect": "Allow",
            "Action": [
                "acm-pca:GetCertificateAuthorityCertificate",
                "acm-pca:GetCertificate"
            ],
            "Resource": "<PAAArn>",
            "Condition": {
                "StringEquals": {
                    "aws:ResourceTag/matterCAType": "paa"
                }
            }
        },
        {
            "Sid": "IssuePAICertificateFromPAA",
            "Effect": "Allow",
            "Action": "acm-pca:IssueCertificate",
            "Resource": "<PAAArn>",
            "Condition": {
                "StringEquals": {
                    "aws:ResourceTag/matterCAType": "paa",
                    "acm-pca:TemplateArn": "arn:aws:acm-pca:::template/SubordinateCACertificate_PathLen0_APIPassthrough/V1"
                }
            }
        }
    ]
}
```

### Request approver role

The request and template approver roles use [`policies/AccountTrustPolicy.json`](policies/AccountTrustPolicy.json). The script replaces the placeholder with the exact supplied IAM principal ARN.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "AWS": "<ApproverPrincipalArn>"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
```

Request approver roles also receive these AWS managed policies:

1. [AmazonSSMAutomationApproverAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMAutomationApproverAccess.html)
2. [AmazonSSMReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMReadOnlyAccess.html)

### Template approver role

The template approver role receives `AmazonSSMReadOnlyAccess` and [`policies/TemplateApproverPolicy.json`](policies/TemplateApproverPolicy.json). `UpdateDocumentMetadata` is restricted to the exact supplied SSM document ARN.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ApproveChangeManagerTemplate",
            "Effect": "Allow",
            "Action": "ssm:UpdateDocumentMetadata",
            "Resource": "<DocumentArn>"
        }
    ]
}
```

### SSM service-linked role

If Change Manager reports that it cannot assume or create the SSM service-linked role, create it with:

```shell
aws iam create-service-linked-role --aws-service-name ssm.amazonaws.com
```

The non-render mode of `createRoles.sh` also attempts this operation.

## Creating a PAA or PAI with Change Manager

1. Create an SSM Automation document from `CreatePAA.yaml` or `CreatePAI.yaml`.
2. Create a Change Manager template that uses the Automation document.
3. Select the request approvers and register the template approver role under Change Manager settings.
4. Submit and approve the template with the template approver role.
5. Start a Change Manager request from the approved template.
6. Supply the runbook parameters. Vendor and product IDs must contain exactly four hexadecimal digits. PAA and automation role values must be complete ARNs accepted by the runbook patterns.
7. Select the corresponding CreatePAA or CreatePAI automation role.
8. Obtain every required request approval before execution.
