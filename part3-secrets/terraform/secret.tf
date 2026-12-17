# Naming scheme: <environment>/<service>/<name>, for example prod/orders-api/db.
# IAM and KMS conditions are written against that path, so it must not change.

# Database credentials of orders-api. The value is JSON in the format of the
# AWS rotation functions: engine, host, port, dbname, username, password,
# masterarn. It is seeded once by hand (ROTATION.md, step M2) and afterwards
# written only by the rotation function.
resource "aws_secretsmanager_secret" "db" {
  name                    = "${local.secret_prefix}/db"
  description             = "Postgres login of ${var.service} on ${var.rds_instance_identifier}. Rotated by Lambda, alternating users."
  kms_key_id              = aws_kms_key.secrets.arn
  recovery_window_in_days = 30
  tags                    = local.tags
}

# Secrets with a value that a person supplies (third-party API keys and so on).
resource "aws_secretsmanager_secret" "extra" {
  for_each = var.extra_secret_names

  name                    = "${local.secret_prefix}/${each.value}"
  description             = "${each.value} of ${var.service}. Value set with the write-only role."
  kms_key_id              = aws_kms_key.secrets.arn
  recovery_window_in_days = 30
  tags                    = local.tags
}

# Rotation with the AWS-provided function SecretsManagerRDSPostgreSQLRotationMultiUser
# (alternating users), deployed from the AWS Serverless Application Repository
# into the database VPC. The function is referenced by ARN and not built here:
# its code is maintained by AWS and I do not reproduce it.
#
# Off by default on purpose. Secrets Manager starts a rotation as soon as this
# resource is created, so it is switched on only at step M5 of ROTATION.md,
# after the pods read the secret through External Secrets.
resource "aws_secretsmanager_secret_rotation" "db" {
  count = var.enable_rotation ? 1 : 0

  secret_id           = aws_secretsmanager_secret.db.id
  rotation_lambda_arn = var.rotation_lambda_arn

  rotation_rules {
    automatically_after_days = var.rotation_days
  }
}
