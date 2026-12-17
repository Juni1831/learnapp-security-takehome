# One key per service and environment. The key policy is the hard boundary:
# it does not delegate to IAM (there is no account root statement), so an IAM
# policy with kms:* or secretsmanager:* elsewhere in the account, such as the
# old gha-deploy user, cannot decrypt these secrets.
#
# Consequence: if every role in key_admin_role_arns is deleted, the key can
# only be recovered through AWS Support. That is accepted and documented.

data "aws_iam_policy_document" "secrets_key" {
  # Administration only. No Decrypt, Encrypt, GenerateDataKey or CreateGrant.
  # An administrator can still rewrite this policy (kms:PutKeyPolicy); that
  # cannot be prevented here, it is detected through CloudTrail.
  statement {
    sid    = "KeyAdministrationWithoutDataAccess"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = var.key_admin_role_arns
    }

    actions = [
      "kms:CancelKeyDeletion",
      "kms:CreateAlias",
      "kms:DeleteAlias",
      "kms:DescribeKey",
      "kms:DisableKey",
      "kms:EnableKey",
      "kms:EnableKeyRotation",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListResourceTags",
      "kms:PutKeyPolicy",
      "kms:ScheduleKeyDeletion",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:UpdateAlias",
      "kms:UpdateKeyDescription",
    ]

    resources = ["*"]
  }

  # The only principal that reads values at runtime: the role used by the
  # SecretStore in the service namespace. Only through Secrets Manager, and
  # only for secrets under <environment>/<service>/.
  statement {
    sid       = "ReaderDecryptsThroughSecretsManager"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.secrets_reader.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.secretsmanager_endpoint]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.secret_arn_pattern]
    }
  }

  # Principals that write values: the rotation function and the write-only
  # role. Secrets Manager needs GenerateDataKey and Decrypt on the key for a
  # write. A writer still cannot read a value: its IAM policy has
  # secretsmanager:PutSecretValue and no secretsmanager:GetSecretValue, and
  # kms:ViaService stops direct use of the key.
  statement {
    sid       = "WritersEncryptThroughSecretsManager"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = concat([var.rotation_lambda_role_arn], var.secret_writer_role_arns)
    }

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = [local.secretsmanager_endpoint]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:SecretARN"
      values   = [local.secret_arn_pattern]
    }
  }
}

resource "aws_kms_key" "secrets" {
  description             = "Secrets Manager secrets of ${var.service} in ${var.environment}"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.secrets_key.json
  tags                    = local.tags
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${var.environment}/${var.service}/secrets"
  target_key_id = aws_kms_key.secrets.key_id
}
