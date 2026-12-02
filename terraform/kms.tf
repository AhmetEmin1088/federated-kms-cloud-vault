resource "aws_kms_key" "vault_key" {
  description             = "Customer Managed Key (CMK) for Federated Multi-Cloud Vault encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "vault_key_alias" {
  name          = "alias/${var.project_name}"
  target_key_id = aws_kms_key.vault_key.key_id
}
