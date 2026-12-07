data "aws_caller_identity" "current" {}

resource "aws_kms_key" "vault_key" {
  description             = "Customer Managed Key (CMK) for Federated Cloud Vault encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "vault_key_alias" {
  name          = "alias/${var.project_name}"
  target_key_id = aws_kms_key.vault_key.key_id
}

# Separation of Duties:
# - Key Admins can manage/rotate/delete the key, but CANNOT encrypt or decrypt data.
# - The GitHub OIDC Role can encrypt/decrypt data, but CANNOT manage or delete the key.
data "aws_iam_policy_document" "kms_separation_of_duties" {
  statement {
    sid    = "AllowKeyAdministrationOnly"
    effect = "Allow"

    principals {
      type = "AWS"
      identifiers = [
        data.aws_caller_identity.current.arn,
        "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
      ]
    }

    actions = [
      "kms:Create*",
      "kms:Describe*",
      "kms:Enable*",
      "kms:List*",
      "kms:Put*",
      "kms:Update*",
      "kms:Revoke*",
      "kms:Disable*",
      "kms:Get*",
      "kms:Delete*",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion"
    ]

    resources = ["*"]
  }

  statement {
    sid    = "AllowOIDCRoleCryptographicUseOnly"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.github_vault_role.arn]
    }

    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
      "kms:DescribeKey"
    ]

    resources = ["*"]
  }
}

resource "aws_kms_key_policy" "vault_key_policy" {
  key_id = aws_kms_key.vault_key.id
  policy = data.aws_iam_policy_document.kms_separation_of_duties.json
}
