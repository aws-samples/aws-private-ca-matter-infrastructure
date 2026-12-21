# Multi-Party Authorization with Change Manager

This repository contains example SSM Automation Documents that can be used by SSM [Change Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/change-manager.html) feature to create PAAs and PAIs using multi-party authorization.

## IAM Roles
This process uses IAM roles to run the automation documents and to approve the Change Manager templates and requests. `./createRoles.sh` creates them. Set up your [AWS credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html) for the CLI and install `jq` before running it.

```bash
./createRoles.sh [NUMBER_OF_REQUEST_APPROVERS] [options]
```

`NUMBER_OF_REQUEST_APPROVERS` defaults to 2. Run `./createRoles.sh --help` for all options. The main ones:

| Option | Effect |
|---|---|
| `--request-approver-principal-arn ARN` | The IAM role or user that may assume a request approver role. Pass it once per approver role, in order. |
| `--template-approver-principal-arn ARN` | The IAM role or user that may assume the template approver role. |
| `--paa-arn ARN` | Lets `CreatePAIRole` issue PAIs only from this PAA. Use it for a PAA that isn't tagged `matterCAType=paa`. |
| `--template-arn ARN` | Lets the template approver approve only this Change Manager template. |
| `--name-prefix PREFIX` | Prefixes the role and policy names, for example to keep several setups apart. |
| `--render-only` | Prints the rendered policies without creating anything. Pass `--account-id` and `--partition` to run it without AWS credentials. |

The script renders the policy templates in [`policies/`](policies) for your account and partition, and doesn't change the files in this directory.

### CreatePAA and CreatePAI roles
The automation documents run as these roles. They trust only SSM Automation in your account ([`policies/SSMTrustPolicy.json`](policies/SSMTrustPolicy.json)).

- [`policies/CreatePAAPolicy.json`](policies/CreatePAAPolicy.json) lets `CreatePAARole` create a CA only with the tag `matterCAType=paa`, and then manage CAs with that tag and issue their root certificate with the `RootCACertificate_APIPassthrough/V1` template.
- [`policies/CreatePAIPolicy.json`](policies/CreatePAIPolicy.json) lets `CreatePAIRole` create a CA only with the tag `matterCAType=pai`, and then manage CAs with that tag. It can issue the PAI certificate only with the `SubordinateCACertificate_PathLen0_APIPassthrough/V1` template, from a CA tagged `matterCAType=paa` or from the PAA given with `--paa-arn`.

`CreateCertificateAuthority` doesn't support resource-level permissions, so it is allowed on `*` with a required request tag. Tagging at creation also needs `TagCertificateAuthority`, which is limited to the Matter tag keys. The `CreatePAA.yaml` and `CreatePAI.yaml` documents add these tags.

### Request approver roles
Each `ChangeManagerRequestApproverRole<N>` has the [AmazonSSMAutomationApproverAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMAutomationApproverAccess.html) and [AmazonSSMReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMReadOnlyAccess.html) managed policies.

### Template approver role
`ChangeManagerTemplateApproverRole` has the [AmazonSSMReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMReadOnlyAccess.html) managed policy and [`policies/TemplateApproverPolicy.json`](policies/TemplateApproverPolicy.json), which allows `ssm:UpdateDocumentMetadata` on the SSM documents in your account, or only on the template given with `--template-arn`.

### Who can assume the approver roles
The approver roles use [`policies/AccountTrustPolicy.json`](policies/AccountTrustPolicy.json). Multi-party authorization only holds if each approver role is used by a different person:

- If you pass `--request-approver-principal-arn` and `--template-approver-principal-arn`, each role trusts only its principal. The script refuses to give two approver roles the same principal.
- Otherwise the roles trust your account (`arn:<partition>:iam::<account>:root`), as before. Any IAM identity in the account that is allowed to call `sts:AssumeRole` on them can use them, so grant that permission for each role to a different person.

### SSM Service Linked Role
If you get the following error message while executing your Change Manager request

`Failed to schedule runbook after step approved. Invalid permissions: Couldn't assume/create SSM SLR, check permissions for the calling identity.`

Run the following command to create the missing SLR:

`aws iam create-service-linked-role --aws-service-name ssm.amazonaws.com`

## Creating a PAI/PAA with Change Manager
To create a PAA or PAI with multiple approvers follow these steps:
1. Go to the [Documents](https://console.aws.amazon.com/systems-manager/documents) section in AWS Systems Manager.
2. Begin creating a new Automation Document.
3. In the Editor tab paste the contents of the document exactly as it is in this repository.
4. Go to the [Change Manager](https://console.aws.amazon.com/systems-manager/change-manager) page of the Systems Manager console.
5. Begin creating a new Template.
6. For the Runbook option, choose the Automation Document you created.
7. Choose the desired approvers and fill in the rest of the fields.
8. Submit the Template for review. **Note:** Make sure that you have the [Template Approver Role](#template-approver-role) registered in the "Settings" tab of Change Manager under "Template Reviewer".
9. Approve the Template using the Template Approver Role.
10. Start creating a new Request in Change Manager.
11. Choose the Template you just created.
12. Fill in all of the necessary fields.
13. Provide the parameters with which the Automation Document will run while creating your PAA/PAI.
14. Select the [CreatePAA or CreatePAI role](#createpaa-and-createpai-roles) for the "Automation assume role" section.
15. Make sure all required approvers (with the permissions described in [Request Approver Role](#request-approver-roles)) approve the Request.
