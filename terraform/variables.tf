variable "aws_region" {
  description = "AWS region where the vault and KMS key will be created"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Project prefix used for naming and resource tags"
  type        = string
  default     = "federated-cloud-vault"
}

variable "github_org" {
  description = "GitHub username or organization allowed to assume the OIDC role"
  type        = string
  default     = "AhmetEmin1088"
}

variable "github_repo" {
  description = "Exact GitHub repository name allowed to assume the OIDC role"
  type        = string
  default     = "federated-kms-cloud-vault"
}

variable "github_branch" {
  description = "Exact GitHub branch allowed to request temporary AWS credentials"
  type        = string
  default     = "main"
}

variable "github_owner_id" {
  description = "Immutable numeric GitHub owner ID (prevents account-rename hijacking)"
  type        = string
}

variable "github_repo_id" {
  description = "Immutable numeric GitHub repository ID (prevents repo-rename hijacking)"
  type        = string
}
