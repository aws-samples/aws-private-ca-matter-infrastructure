#!/bin/bash

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: createRoles.sh --account-id ACCOUNT_ID --paa-arn PAA_ARN \
  --document-arn DOCUMENT_ARN --approver-principal-arn PRINCIPAL_ARN \
  [--number-of-request-approvers COUNT] [--render-only]

--render-only validates the inputs and rendered JSON without invoking AWS CLI.
All rendered policy files are written to a temporary directory and removed on exit.
EOF
}

ACCOUNT_ID=''
PAA_ARN=''
DOCUMENT_ARN=''
APPROVER_PRINCIPAL_ARN=''
NUMBER_OF_REQUEST_APPROVERS=2
RENDER_ONLY=false

while (($# > 0)); do
    case "$1" in
        --account-id)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            ACCOUNT_ID=$2
            shift 2
            ;;
        --paa-arn)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            PAA_ARN=$2
            shift 2
            ;;
        --document-arn)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            DOCUMENT_ARN=$2
            shift 2
            ;;
        --approver-principal-arn)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            APPROVER_PRINCIPAL_ARN=$2
            shift 2
            ;;
        --number-of-request-approvers)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            NUMBER_OF_REQUEST_APPROVERS=$2
            shift 2
            ;;
        --render-only)
            RENDER_ONLY=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ $ACCOUNT_ID =~ ^[0-9]{12}$ ]] || { printf 'Invalid --account-id. Expected 12 digits.\n' >&2; exit 2; }
[[ $NUMBER_OF_REQUEST_APPROVERS =~ ^[1-9][0-9]*$ ]] || { printf 'Invalid --number-of-request-approvers. Expected a positive integer.\n' >&2; exit 2; }

PAA_PATTERN='^arn:(aws|aws-us-gov|aws-cn):acm-pca:([a-z0-9-]+):([0-9]{12}):certificate-authority/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
[[ $PAA_ARN =~ $PAA_PATTERN ]] || { printf 'Invalid --paa-arn. Expected an ACM PCA certificate-authority ARN.\n' >&2; exit 2; }
PARTITION=${BASH_REMATCH[1]}
PAA_ACCOUNT_ID=${BASH_REMATCH[3]}
[[ $PAA_ACCOUNT_ID == "$ACCOUNT_ID" ]] || { printf 'The PAA ARN account must match --account-id.\n' >&2; exit 2; }

DOCUMENT_PATTERN='^arn:(aws|aws-us-gov|aws-cn):ssm:[a-z0-9-]+:([0-9]{12}):document/[A-Za-z0-9_.:/-]+$'
[[ $DOCUMENT_ARN =~ $DOCUMENT_PATTERN ]] || { printf 'Invalid --document-arn. Expected an SSM document ARN.\n' >&2; exit 2; }
[[ ${BASH_REMATCH[1]} == "$PARTITION" && ${BASH_REMATCH[2]} == "$ACCOUNT_ID" ]] || {
    printf 'The document ARN partition and account must match the PAA ARN and --account-id.\n' >&2
    exit 2
}

PRINCIPAL_PATTERN='^arn:(aws|aws-us-gov|aws-cn):iam::([0-9]{12}):(role|user)/[A-Za-z0-9+=,.@_/-]+$'
[[ $APPROVER_PRINCIPAL_ARN =~ $PRINCIPAL_PATTERN ]] || {
    printf 'Invalid --approver-principal-arn. Expected an exact IAM role or user ARN.\n' >&2
    exit 2
}
[[ ${BASH_REMATCH[1]} == "$PARTITION" && ${BASH_REMATCH[2]} == "$ACCOUNT_ID" ]] || {
    printf 'The approver principal ARN partition and account must match the PAA ARN and --account-id.\n' >&2
    exit 2
}

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
POLICY_DIR="$SCRIPT_DIR/policies"
RENDER_DIR=$(mktemp -d "${TMPDIR:-/tmp}/matter-role-policies.XXXXXX")
trap 'rm -rf -- "$RENDER_DIR"' EXIT

render_policy() {
    local source=$1
    local destination=$2
    local content

    content=$(<"$source")
    content=${content//<AccountID>/$ACCOUNT_ID}
    content=${content//<Partition>/$PARTITION}
    content=${content//<PAAArn>/$PAA_ARN}
    content=${content//<DocumentArn>/$DOCUMENT_ARN}
    content=${content//<ApproverPrincipalArn>/$APPROVER_PRINCIPAL_ARN}
    [[ $content != *'<'* ]] || { printf 'Unresolved placeholder in %s.\n' "$source" >&2; exit 1; }
    printf '%s\n' "$content" > "$destination"
    python3 -m json.tool "$destination" >/dev/null
}

render_policy "$POLICY_DIR/SSMTrustPolicy.json" "$RENDER_DIR/SSMTrustPolicy.json"
render_policy "$POLICY_DIR/AccountTrustPolicy.json" "$RENDER_DIR/AccountTrustPolicy.json"
render_policy "$POLICY_DIR/CreatePAAPolicy.json" "$RENDER_DIR/CreatePAAPolicy.json"
render_policy "$POLICY_DIR/CreatePAIPolicy.json" "$RENDER_DIR/CreatePAIPolicy.json"
render_policy "$POLICY_DIR/TemplateApproverPolicy.json" "$RENDER_DIR/TemplateApproverPolicy.json"

if [[ $RENDER_ONLY == true ]]; then
    printf 'Rendered and validated policy templates in temporary directory: %s\n' "$RENDER_DIR"
    exit 0
fi

command -v aws >/dev/null || { printf 'aws CLI is required.\n' >&2; exit 1; }
command -v jq >/dev/null || { printf 'jq is required.\n' >&2; exit 1; }

printf 'Creating CreatePAARole...\n'
aws iam create-role --role-name CreatePAARole --assume-role-policy-document "file://$RENDER_DIR/SSMTrustPolicy.json"
PAA_POLICY_ARN=$(aws iam create-policy --policy-name CreatePAAPolicy --policy-document "file://$RENDER_DIR/CreatePAAPolicy.json" | jq -er '.Policy.Arn')
aws iam attach-role-policy --role-name CreatePAARole --policy-arn "$PAA_POLICY_ARN"

printf 'Creating CreatePAIRole...\n'
aws iam create-role --role-name CreatePAIRole --assume-role-policy-document "file://$RENDER_DIR/SSMTrustPolicy.json"
PAI_POLICY_ARN=$(aws iam create-policy --policy-name CreatePAIPolicy --policy-document "file://$RENDER_DIR/CreatePAIPolicy.json" | jq -er '.Policy.Arn')
aws iam attach-role-policy --role-name CreatePAIRole --policy-arn "$PAI_POLICY_ARN"

for ((i = 1; i <= NUMBER_OF_REQUEST_APPROVERS; i++)); do
    REQUEST_APPROVER_ROLE_NAME="ChangeManagerRequestApproverRole$i"
    printf 'Creating %s...\n' "$REQUEST_APPROVER_ROLE_NAME"
    aws iam create-role --role-name "$REQUEST_APPROVER_ROLE_NAME" --assume-role-policy-document "file://$RENDER_DIR/AccountTrustPolicy.json"
    aws iam attach-role-policy --role-name "$REQUEST_APPROVER_ROLE_NAME" --policy-arn arn:aws:iam::aws:policy/AmazonSSMAutomationApproverAccess
    aws iam attach-role-policy --role-name "$REQUEST_APPROVER_ROLE_NAME" --policy-arn arn:aws:iam::aws:policy/AmazonSSMReadOnlyAccess
done

printf 'Creating ChangeManagerTemplateApproverRole...\n'
aws iam create-role --role-name ChangeManagerTemplateApproverRole --assume-role-policy-document "file://$RENDER_DIR/AccountTrustPolicy.json"
TEMPLATE_APPROVER_POLICY_ARN=$(aws iam create-policy --policy-name ChangeManagerTemplateApproverPolicy --policy-document "file://$RENDER_DIR/TemplateApproverPolicy.json" | jq -er '.Policy.Arn')
aws iam attach-role-policy --role-name ChangeManagerTemplateApproverRole --policy-arn "$TEMPLATE_APPROVER_POLICY_ARN"
aws iam attach-role-policy --role-name ChangeManagerTemplateApproverRole --policy-arn arn:aws:iam::aws:policy/AmazonSSMReadOnlyAccess

printf 'Creating SSM service-linked role...\n'
aws iam create-service-linked-role --aws-service-name ssm.amazonaws.com || printf 'SSM service-linked role may already exist.\n'
