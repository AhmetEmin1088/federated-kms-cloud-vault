# 1. Register GitHub Actions as a trusted OpenID Connect (OIDC) Identity Provider
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# 2. Strict Trust Policy: Who is allowed to assume this IAM Role?
data "aws_iam_policy_document" "github_oidc_trust" {
  statement {
    sid     = "AllowGitHubActionsMainBranchOnly"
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

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_org}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}:ref:refs/heads/${var.github_branch}"]
    }
  }
}

# 3. Create the IAM Role for credential-less CI/CD access
resource "aws_iam_role" "github_vault_role" {
  name                 = "${var.project_name}-github-oidc-role"
  description          = "Least-privilege OIDC role assumed by GitHub Actions (main branch only)"
  assume_role_policy   = data.aws_iam_policy_document.github_oidc_trust.json
  max_session_duration = 3600
}

# 4. Least-Privilege Permissions Policy: What can the temporary token do?
data "aws_iam_policy_document" "vault_permissions" {
  # Allow envelope encryption & decryption ONLY with our Vault KMS CMK
  statement {
    sid    = "AllowVaultKMSOperations"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
      "kms:DescribeKey"
    ]
    resources = [aws_kms_key.vault_key.arn]
  }

  # Allow reading/writing encrypted objects ONLY inside the vault/ prefix
  statement {
    sid    = "AllowVaultS3ObjectOperations"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject"
    ]
    resources = ["${aws_s3_bucket.vault.arn}/vault/*"]
  }

  # Allow listing ONLY objects under the vault/ prefix
  statement {
    sid       = "AllowVaultS3ListPrefix"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.vault.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["vault/*"]
    }
  }
}

resource "aws_iam_role_policy" "vault_least_privilege" {
  name   = "${var.project_name}-least-privilege"
  role   = aws_iam_role.github_vault_role.id
  policy = data.aws_iam_policy_document.vault_permissions.json
}
