# Part 3, task 3: secret storage, encryption, access and rotation for orders-api.
#
# Files:
#   kms.tf     customer managed key and its key policy
#   secret.tf  the secrets and the rotation schedule
#   irsa.tf    role used by External Secrets on behalf of the orders namespace
#   github.tf  GitHub OIDC provider and the two CI roles
#
# No secret value is set here, so no value ends up in the Terraform state.
# This root is written to be turned into a module: one instance per service
# and environment, with only the variables changing.

locals {
  secret_prefix = "${var.environment}/${var.service}"

  # All secrets of this service in this environment. Used in the key policy
  # instead of the exact ARN, because the secret itself references the key
  # and Terraform cannot resolve that cycle.
  secret_arn_pattern = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:${local.secret_prefix}/*"

  secretsmanager_endpoint = "secretsmanager.${var.region}.amazonaws.com"

  tags = {
    Service     = var.service
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}
