#!/usr/bin/env bash
# Runs every check that CI runs. Usage: scripts/check.sh
# Needs: terraform (>= 1.5), gitleaks (>= 8.18), python3 with PyYAML or yq.
set -euo pipefail

cd "$(dirname "$0")/.."

fail=0
step() { printf '\n== %s\n' "$1"; }
need() {
  command -v "$1" >/dev/null 2>&1 || { echo "missing tool: $1"; exit 2; }
}

need terraform
need gitleaks
need git

step "terraform fmt"
terraform fmt -check -recursive -diff . || fail=1

# Every directory that holds Terraform is validated as its own root module.
step "terraform validate"
while IFS= read -r dir; do
  echo "-- $dir"
  (
    cd "$dir"
    terraform init -backend=false -input=false -no-color >/dev/null
    terraform validate -no-color
  ) || fail=1
done < <(git ls-files '*.tf' | xargs -n1 dirname | sort -u)

step "YAML is well formed (manifests and workflows)"
yaml_ok() {
  if python3 -c 'import yaml' >/dev/null 2>&1; then
    python3 -c 'import sys, yaml; list(yaml.safe_load_all(open(sys.argv[1])))' "$1"
  else
    need yq
    yq eval '.' "$1" >/dev/null
  fi
}
while IFS= read -r file; do
  if yaml_ok "$file"; then echo "ok   $file"; else echo "FAIL $file"; fail=1; fi
done < <(git ls-files '*.yml' '*.yaml')

step "Kubernetes and Argo CD manifests have apiVersion, kind and metadata.name"
if python3 -c 'import yaml' >/dev/null 2>&1; then
  while IFS= read -r file; do
    python3 - "$file" <<'PY' || fail=1
import sys
import yaml

path = sys.argv[1]
bad = False
for doc in yaml.safe_load_all(open(path)):
    if doc is None:
        continue
    missing = [k for k in ("apiVersion", "kind") if k not in doc]
    if "name" not in (doc.get("metadata") or {}):
        missing.append("metadata.name")
    if missing:
        print(f"FAIL {path}: missing {', '.join(missing)}")
        bad = True
if not bad:
    print(f"ok   {path}")
sys.exit(1 if bad else 0)
PY
  done < <(git ls-files 'part3-secrets/k8s/*.yaml' 'part3-secrets/k8s/*.yml' 'part3-secrets/argocd/*.yaml' 'part3-secrets/argocd/*.yml')
else
  echo "skipped: PyYAML not available"
fi

step "shell scripts parse"
while IFS= read -r file; do
  bash -n "$file" && echo "ok   $file" || fail=1
done < <(git ls-files '*.sh')

step "python scripts compile"
while IFS= read -r file; do
  python3 -m py_compile "$file" && echo "ok   $file" || fail=1
done < <(git ls-files '*.py')

step "secret scan, full git history"
gitleaks detect --source . --redact --no-banner -v || fail=1

if [ "$fail" -ne 0 ]; then
  printf '\nCHECKS FAILED\n'
  exit 1
fi
printf '\nALL CHECKS PASSED\n'
