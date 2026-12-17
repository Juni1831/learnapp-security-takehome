#!/usr/bin/env bash
# Image gate used by deploy.yml. Fails when an image reference under the given
# directory is not an ECR reference pinned by digest, or when its ECR scan
# reports a CRITICAL or HIGH finding.
#
# Needs: aws CLI, jq, ECR_REGISTRY, and ecr:DescribeImageScanFindings.
# Limit: reads "image:" lines of plain manifests and Kustomize output only.
# Helm values that split repository and tag (apps/payments) need their own rule.
set -euo pipefail

root="${1:-apps}"
registry="${ECR_REGISTRY:?ECR_REGISTRY is not set}"
failed=0

mapfile -t images < <(
  grep -rhE '^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*[^[:space:]#]+' \
    --include='*.yaml' --include='*.yml' "$root" |
    sed -E 's/^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*//; s/[[:space:]]*(#.*)?$//; s/^["'\'']//; s/["'\'']$//' |
    sort -u
)

if [ "${#images[@]}" -eq 0 ]; then
  echo "::error::no image references found under ${root}"
  exit 1
fi

for image in "${images[@]}"; do
  if [[ ! "$image" =~ ^${registry//./\\.}/([a-z0-9._/-]+)@(sha256:[0-9a-f]{64})$ ]]; then
    echo "::error::not an ECR reference pinned by digest: ${image}"
    failed=1
    continue
  fi
  repository="${BASH_REMATCH[1]}"
  digest="${BASH_REMATCH[2]}"

  if ! aws ecr wait image-scan-complete \
    --repository-name "$repository" --image-id "imageDigest=${digest}"; then
    echo "::error::no completed scan for ${image}"
    failed=1
    continue
  fi

  counts="$(aws ecr describe-image-scan-findings \
    --repository-name "$repository" --image-id "imageDigest=${digest}" \
    --query 'imageScanFindings.findingSeverityCounts' --output json)"
  critical="$(jq -r '.CRITICAL // 0' <<<"$counts")"
  high="$(jq -r '.HIGH // 0' <<<"$counts")"

  if [ "$critical" -gt 0 ] || [ "$high" -gt 0 ]; then
    echo "::error::${image}: ${critical} critical, ${high} high findings"
    failed=1
  else
    echo "ok: ${image}"
  fi
done

exit "$failed"
