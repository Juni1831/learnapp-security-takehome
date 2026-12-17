output "db_secret_name" {
  description = "Key to use in the ExternalSecret remoteRef"
  value       = aws_secretsmanager_secret.db.name
}

output "db_secret_arn" {
  value = aws_secretsmanager_secret.db.arn
}

output "kms_key_arn" {
  value = aws_kms_key.secrets.arn
}

output "secrets_reader_role_arn" {
  description = "Value of the eks.amazonaws.com/role-arn annotation on the SecretStore service account"
  value       = aws_iam_role.secrets_reader.arn
}

output "gha_deploy_role_arn" {
  description = "role-to-assume of the deploy job"
  value       = aws_iam_role.gha_deploy.arn
}

output "gha_pr_role_arn" {
  description = "role-to-assume of the pull request job"
  value       = aws_iam_role.gha_pr.arn
}
