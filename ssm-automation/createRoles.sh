#!/bin/bash
# Creates the IAM roles that the CreatePAA and CreatePAI runbooks and Change Manager use.
# See README.md in this directory.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: createRoles.sh [NUMBER_OF_REQUEST_APPROVERS] [options]

Options:
  --number-of-request-approvers N         Number of request approver roles to create (default 2).
  --request-approver-principal-arn ARN    IAM role or user that may assume a request approver role.
                                          Repeat once per approver role, in order. Each must be different.
  --template-approver-principal-arn ARN   IAM role or user that may assume the template approver role.
                                          Must differ from the request approvers.
  --paa-arn ARN                           Let CreatePAIRole issue PAIs only from this PAA. Without it,
                                          CreatePAIRole may use any CA in the account tagged matterCAType=paa.
  --template-arn ARN                      Let the template approver approve only this Change Manager template.
                                          Without it, any SSM document in the account.
  --name-prefix PREFIX                    Prefix for the role and policy names (default none).
  --account-id ID                         Account to render the policies for (default: the caller's account).
  --partition PARTITION                   Partition to render the policies for (default: the caller's partition).
  --render-only                           Print the rendered policies and exit without creating anything.
  -h, --help                              Show this help.

Approver roles trust the whole account unless you pass their principal ARNs. Then any IAM identity in the
account that is allowed to call sts:AssumeRole on them can approve, so map each role to a different person.
EOF
}

die() { printf '%s\n' "$1" >&2; exit 2; }

NUMBER_OF_REQUEST_APPROVERS=2
REQUEST_APPROVER_PRINCIPALS=()
TEMPLATE_APPROVER_PRINCIPAL=''
PAA_ARN=''
TEMPLATE_ARN=''
NAME_PREFIX=''
ACCOUNT_ID=''
PARTITION=''
RENDER_ONLY=false

if [[ $# -gt 0 && $1 =~ ^[0-9]+$ ]]; then
    NUMBER_OF_REQUEST_APPROVERS=$1
    shift
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        --number-of-request-approvers) [[ $# -ge 2 ]] || die "$1 needs a value"; NUMBER_OF_REQUEST_APPROVERS=$2; shift 2 ;;
        --request-approver-principal-arn) [[ $# -ge 2 ]] || die "$1 needs a value"; REQUEST_APPROVER_PRINCIPALS+=("$2"); shift 2 ;;
        --template-approver-principal-arn) [[ $# -ge 2 ]] || die "$1 needs a value"; TEMPLATE_APPROVER_PRINCIPAL=$2; shift 2 ;;
        --paa-arn) [[ $# -ge 2 ]] || die "$1 needs a value"; PAA_ARN=$2; shift 2 ;;
        --template-arn) [[ $# -ge 2 ]] || die "$1 needs a value"; TEMPLATE_ARN=$2; shift 2 ;;
        --name-prefix) [[ $# -ge 2 ]] || die "$1 needs a value"; NAME_PREFIX=$2; shift 2 ;;
        --account-id) [[ $# -ge 2 ]] || die "$1 needs a value"; ACCOUNT_ID=$2; shift 2 ;;
        --partition) [[ $# -ge 2 ]] || die "$1 needs a value"; PARTITION=$2; shift 2 ;;
        --render-only) RENDER_ONLY=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "Unknown argument: $1" ;;
    esac
done

command -v jq >/dev/null || die 'jq is required.'
if [[ -z $ACCOUNT_ID || -z $PARTITION ]]; then
    command -v aws >/dev/null || die 'The AWS CLI is required, or pass --account-id and --partition.'
    CALLER_ARN=$(aws sts get-caller-identity --query Arn --output text)
    [[ -n $ACCOUNT_ID ]] || ACCOUNT_ID=$(cut -d: -f5 <<<"$CALLER_ARN")
    [[ -n $PARTITION ]] || PARTITION=$(cut -d: -f2 <<<"$CALLER_ARN")
fi

[[ $ACCOUNT_ID =~ ^[0-9]{12}$ ]] || die "Invalid account ID: $ACCOUNT_ID"
[[ $PARTITION =~ ^aws(-[a-z]+)*$ ]] || die "Invalid partition: $PARTITION"
[[ $NUMBER_OF_REQUEST_APPROVERS =~ ^[1-9][0-9]*$ ]] || die 'The number of request approvers must be a positive integer.'
[[ $NAME_PREFIX =~ ^[A-Za-z0-9+=,.@_-]*$ ]] || die "Invalid name prefix: $NAME_PREFIX"

PRINCIPAL_PATTERN="^arn:${PARTITION}:iam::${ACCOUNT_ID}:(role|user)/[A-Za-z0-9+=,.@_/-]+$"
for principal in ${REQUEST_APPROVER_PRINCIPALS[@]+"${REQUEST_APPROVER_PRINCIPALS[@]}"} $TEMPLATE_APPROVER_PRINCIPAL; do
    [[ $principal =~ $PRINCIPAL_PATTERN ]] || die "Invalid principal ARN: $principal (expected an IAM role or user in account $ACCOUNT_ID)"
done
if [[ ${#REQUEST_APPROVER_PRINCIPALS[@]} -gt 0 && ${#REQUEST_APPROVER_PRINCIPALS[@]} -ne $NUMBER_OF_REQUEST_APPROVERS ]]; then
    die "Pass --request-approver-principal-arn once for each of the $NUMBER_OF_REQUEST_APPROVERS request approver roles."
fi
ALL_APPROVERS=(${REQUEST_APPROVER_PRINCIPALS[@]+"${REQUEST_APPROVER_PRINCIPALS[@]}"} $TEMPLATE_APPROVER_PRINCIPAL)
if [[ ${#ALL_APPROVERS[@]} -gt 0 ]]; then
    DUPLICATES=$(printf '%s\n' "${ALL_APPROVERS[@]}" | sort | uniq -d)
    [[ -z $DUPLICATES ]] || die "Each approver role must trust a different principal; repeated: $DUPLICATES"
fi
if [[ -n $PAA_ARN ]]; then
    [[ $PAA_ARN =~ ^arn:${PARTITION}:acm-pca:[a-z0-9-]+:${ACCOUNT_ID}:certificate-authority/[0-9a-f-]{36}$ ]] ||
        die "Invalid PAA ARN: $PAA_ARN"
fi
if [[ -n $TEMPLATE_ARN ]]; then
    [[ $TEMPLATE_ARN =~ ^arn:${PARTITION}:ssm:[a-z0-9-]+:${ACCOUNT_ID}:document/[A-Za-z0-9_.-]+$ ]] ||
        die "Invalid template ARN: $TEMPLATE_ARN"
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
POLICY_DIR="$SCRIPT_DIR/policies"
RENDER_DIR=$(mktemp -d "${TMPDIR:-/tmp}/matter-ssm-policies.XXXXXX")
trap 'rm -rf -- "$RENDER_DIR"' EXIT
ACCOUNT_ROOT="arn:${PARTITION}:iam::${ACCOUNT_ID}:root"

# render SOURCE DESTINATION [JQ_FILTER [JQ_ARGS...]]
render() {
    local source=$1 destination=$2 filter=${3:-.}
    shift 3 || shift $#
    sed -e "s/<AccountID>/${ACCOUNT_ID}/g" -e "s/<Partition>/${PARTITION}/g" "$POLICY_DIR/$source" |
        jq --arg root "$ACCOUNT_ROOT" "$@" "$filter" > "$RENDER_DIR/$destination"
    if grep -q '<[A-Za-z]*>' "$RENDER_DIR/$destination"; then die "Unresolved placeholder in $destination"; fi
}
trust_policy_for() {
    local name=$1 principal=${2:-$ACCOUNT_ROOT}
    render AccountTrustPolicy.json "$name.json" '.Statement[0].Principal.AWS = $principal' --arg principal "$principal"
}

render SSMTrustPolicy.json SSMTrustPolicy.json
render CreatePAAPolicy.json CreatePAAPolicy.json
if [[ -n $PAA_ARN ]]; then
    render CreatePAIPolicy.json CreatePAIPolicy.json '
        (.Statement[] | select(.Sid == "ReadFromPAA" or .Sid == "IssuePAICertificateFromPAA") | .Resource) = $paa
        | (.Statement[] | select(.Sid == "ReadFromPAA")) |= del(.Condition)
        | (.Statement[] | select(.Sid == "IssuePAICertificateFromPAA") | .Condition.StringEquals) |= del(.["aws:ResourceTag/matterCAType"])' \
        --arg paa "$PAA_ARN"
else
    render CreatePAIPolicy.json CreatePAIPolicy.json
fi
if [[ -n $TEMPLATE_ARN ]]; then
    render TemplateApproverPolicy.json TemplateApproverPolicy.json '.Statement[0].Resource = $template' --arg template "$TEMPLATE_ARN"
else
    render TemplateApproverPolicy.json TemplateApproverPolicy.json
fi
for ((i = 1; i <= NUMBER_OF_REQUEST_APPROVERS; i++)); do
    trust_policy_for "RequestApproverTrustPolicy$i" "${REQUEST_APPROVER_PRINCIPALS[$((i - 1))]:-}"
done
trust_policy_for TemplateApproverTrustPolicy "$TEMPLATE_APPROVER_PRINCIPAL"

if [[ ${#ALL_APPROVERS[@]} -eq 0 ]]; then
    printf 'Note: the approver roles trust the whole account (%s). Pass --request-approver-principal-arn and\n' "$ACCOUNT_ROOT" >&2
    printf '%s\n' '--template-approver-principal-arn to map each approver role to a different person.' >&2
fi

if [[ $RENDER_ONLY == true ]]; then
    for file in "$RENDER_DIR"/*.json; do
        printf '== %s\n' "$(basename "$file")"
        cat "$file"
    done
    exit 0
fi

command -v aws >/dev/null || die 'The AWS CLI is required.'
create_role() {
    local name=$1 trust=$2
    printf 'Creating %s...\n' "$name"
    aws iam create-role --role-name "$name" --assume-role-policy-document "file://$RENDER_DIR/$trust" --query Role.Arn --output text
}
create_policy() {
    aws iam create-policy --policy-name "$1" --policy-document "file://$RENDER_DIR/$2" --query Policy.Arn --output text
}

create_role "${NAME_PREFIX}CreatePAARole" SSMTrustPolicy.json
aws iam attach-role-policy --role-name "${NAME_PREFIX}CreatePAARole" --policy-arn "$(create_policy "${NAME_PREFIX}CreatePAAPolicy" CreatePAAPolicy.json)"
create_role "${NAME_PREFIX}CreatePAIRole" SSMTrustPolicy.json
aws iam attach-role-policy --role-name "${NAME_PREFIX}CreatePAIRole" --policy-arn "$(create_policy "${NAME_PREFIX}CreatePAIPolicy" CreatePAIPolicy.json)"
for ((i = 1; i <= NUMBER_OF_REQUEST_APPROVERS; i++)); do
    ROLE_NAME="${NAME_PREFIX}ChangeManagerRequestApproverRole$i"
    create_role "$ROLE_NAME" "RequestApproverTrustPolicy$i.json"
    aws iam attach-role-policy --role-name "$ROLE_NAME" --policy-arn "arn:${PARTITION}:iam::aws:policy/AmazonSSMAutomationApproverAccess"
    aws iam attach-role-policy --role-name "$ROLE_NAME" --policy-arn "arn:${PARTITION}:iam::aws:policy/AmazonSSMReadOnlyAccess"
done
create_role "${NAME_PREFIX}ChangeManagerTemplateApproverRole" TemplateApproverTrustPolicy.json
aws iam attach-role-policy --role-name "${NAME_PREFIX}ChangeManagerTemplateApproverRole" \
    --policy-arn "$(create_policy "${NAME_PREFIX}ChangeManagerTemplateApproverRole" TemplateApproverPolicy.json)"
aws iam attach-role-policy --role-name "${NAME_PREFIX}ChangeManagerTemplateApproverRole" \
    --policy-arn "arn:${PARTITION}:iam::aws:policy/AmazonSSMReadOnlyAccess"

printf 'Creating SSM Service Linked Role...\n'
aws iam create-service-linked-role --aws-service-name ssm.amazonaws.com >/dev/null 2>&1 ||
    printf 'The SSM service-linked role already exists.\n'
