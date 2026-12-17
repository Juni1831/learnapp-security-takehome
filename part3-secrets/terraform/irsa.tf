# Role that reads the orders-api secrets from inside the cluster.
#
# Who assumes it: the service account orders/orders-api-secrets, which is
# referenced by the namespaced SecretStore in k8s/secrets.yaml. External
# Secrets requests a token for that service account and exchanges it here.
#
# Who does not: the External Secrets controller's own service account (it has
# no AWS role, so there is no cluster-wide role that reads every secret), and
# the orders-api pods (they run as a different service account without a role
# and receive the values as environment variables).

data "aws_iam_policy_document" "secrets_reader_trust" {
  statement {
    sid     = "OnlyTheSecretStoreServiceAccount"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }

    # Exact namespace and service account. StringEquals, no wildcard.
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:sub"
      values   = ["system:serviceaccount:${var.k8s_namespace}:${var.secrets_service_account}"]
    }

    # Tokens issued for the Kubernetes API or any other audience are rejected.
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "secrets_reader" {
  name               = "${var.environment}-${var.service}-secrets-reader"
  description        = "Read access to the ${local.secret_prefix} secrets for the SecretStore in namespace ${var.k8s_namespace}"
  assume_role_policy = data.aws_iam_policy_document.secrets_reader_trust.json
  tags               = local.tags
}

# Exact secret ARNs, no path wildcard. kms:Decrypt is not repeated here: the
# key policy names this role directly, which is sufficient in the same account.
data "aws_iam_policy_document" "secrets_reader" {
  statement {
    sid     = "ReadOwnSecretsOnly"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]

    resources = concat(
      [aws_secretsmanager_secret.db.arn],
      [for s in aws_secretsmanager_secret.extra : s.arn]
    )
  }
}

resource "aws_iam_role_policy" "secrets_reader" {
  name   = "read-own-secrets"
  role   = aws_iam_role.secrets_reader.id
  policy = data.aws_iam_policy_document.secrets_reader.json
}
