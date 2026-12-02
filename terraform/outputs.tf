output "kms_key_id" {
  description = "ID of the KMS Customer Managed Key"
  value       = aws_kms_key.vault_key.key_id
}

output "kms_key_arn" {
  description = "ARN of the KMS Customer Managed Key"
  value       = aws_kms_key.vault_key.arn
}

output "kms_key_alias" {
  description = "Friendly alias of the KMS key"
  value       = aws_kms_alias.vault_key_alias.name
}

output "s3_bucket_name" {
  description = "Name of the hardened S3 vault bucket"
  value       = aws_s3_bucket.vault.id
}

output "s3_bucket_arn" {
  description = "ARN of the hardened S3 vault bucket"
  value       = aws_s3_bucket.vault.arn
}
