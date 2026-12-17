# GitHub Actions authenticates with OIDC. There is no IAM user and no access key.
#
# In the target design CI does not deploy to the cluster and does not touch
# secrets: Argo CD pulls from git. The only AWS call left in the pipeline is
# reading the ECR scan result of the image that a change refers to. Both roles
# below therefore carry one read-only action on one repository.
#
# Two roles, because the trust differs: a pull request runs code that nobody
# has reviewed yet, the deploy job runs only from main inside the protected
# GitHub environment. Anything granted to the deploy role later must never be
# reachable from a pull request.

# One provider per account and URL. If it already exists, import it instead.
# AWS no longer checks the thumbprint for GitHub (it trusts the root CA), but
# the argument is required by older 5.x provider releases.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]

  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
}

# --- Deploy role: job with "environment: production" only --------------------

data "aws_iam_policy_document" "gha_deploy_trust" {
  statement {
    sid     = "OnlyTheProductionEnvironmentOfOneRepository"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # StringEquals on the full subject. A job gets this subject only when it
    # declares the environment, and the environment is limited to the main
    # branch in the repository settings. Branches, tags and pull requests of
    # this repository, and every other repository, do not match.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "gha_deploy" {
  name                 = "gha-platform-gitops-deploy"
  description          = "GitHub Actions, ${var.github_repo}, environment ${var.github_environment}"
  assume_role_policy   = data.aws_iam_policy_document.gha_deploy_trust.json
  max_session_duration = 3600
}

# --- Pull request role: same-repository pull requests ------------------------

data "aws_iam_policy_document" "gha_pr_trust" {
  statement {
    sid     = "PullRequestsOfOneRepository"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Subject of the pull_request event. Workflows from forks cannot request
    # an OIDC token, so this is reachable only by people with write access.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:pull_request"]
    }
  }
}

resource "aws_iam_role" "gha_pr" {
  name                 = "gha-platform-gitops-pr"
  description          = "GitHub Actions, ${var.github_repo}, pull request checks"
  assume_role_policy   = data.aws_iam_policy_document.gha_pr_trust.json
  max_session_duration = 3600
}

# --- Permissions --------------------------------------------------------------

# No ecr:* and nothing on Secrets Manager, KMS or EKS.
data "aws_iam_policy_document" "gha_read_scan_result" {
  statement {
    sid       = "ReadImageScanResult"
    effect    = "Allow"
    actions   = ["ecr:DescribeImageScanFindings"]
    resources = ["arn:aws:ecr:${var.region}:${var.account_id}:repository/${var.ecr_repository}"]
  }
}

resource "aws_iam_role_policy" "gha_deploy" {
  name   = "read-image-scan-result"
  role   = aws_iam_role.gha_deploy.id
  policy = data.aws_iam_policy_document.gha_read_scan_result.json
}

resource "aws_iam_role_policy" "gha_pr" {
  name   = "read-image-scan-result"
  role   = aws_iam_role.gha_pr.id
  policy = data.aws_iam_policy_document.gha_read_scan_result.json
}
