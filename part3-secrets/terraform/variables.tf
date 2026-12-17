variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

variable "rds_instance_identifier" {
  type    = string
  default = "orders-db"
}

# --- Added for the task 3 working example ------------------------------------

variable "environment" {
  description = "Environment segment of the secret path: <environment>/<service>/<name>"
  type        = string
  default     = "prod"
}

variable "service" {
  description = "Service that owns the secrets"
  type        = string
  default     = "orders-api"
}

variable "k8s_namespace" {
  description = "Namespace of the service in the cluster"
  type        = string
  default     = "orders"
}

variable "secrets_service_account" {
  description = "Service account referenced by the namespaced SecretStore. No pod runs as it."
  type        = string
  default     = "orders-api-secrets"
}

variable "extra_secret_names" {
  description = "Further secrets of this service (last path segment). Values are never set by Terraform."
  type        = set(string)
  default     = []
}

variable "key_admin_role_arns" {
  description = "Roles that administer the KMS key. Must include the role that runs terraform apply."
  type        = list(string)
  default     = ["arn:aws:iam::111122223333:role/platform-admin"]
}

variable "secret_writer_role_arns" {
  description = "Roles that may write secret values (PutSecretValue in IAM, no GetSecretValue)"
  type        = list(string)
  default     = ["arn:aws:iam::111122223333:role/orders-secrets-writer"]
}

variable "rotation_lambda_arn" {
  description = "ARN of the AWS-provided SecretsManagerRDSPostgreSQLRotationMultiUser function"
  type        = string
  default     = "arn:aws:lambda:eu-west-1:111122223333:function:orders-db-rotation"
}

variable "rotation_lambda_role_arn" {
  description = "Execution role of the rotation function"
  type        = string
  default     = "arn:aws:iam::111122223333:role/orders-db-rotation"
}

variable "enable_rotation" {
  description = "Turn on scheduled rotation. Secrets Manager rotates once immediately when this is applied."
  type        = bool
  default     = false
}

variable "rotation_days" {
  description = "Days between rotations"
  type        = number
  default     = 30
}

variable "github_environment" {
  description = "GitHub environment that the deploy job must run in"
  type        = string
  default     = "production"
}

variable "ecr_repository" {
  description = "ECR repository whose scan results CI reads"
  type        = string
  default     = "orders-api"
}
