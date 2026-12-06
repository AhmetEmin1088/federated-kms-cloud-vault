# Federated Identity & KMS-Encrypted Multi-Cloud Vault

**Zero Static Keys. No Hardcoded Credentials. Double-Layer Encryption.**

## Project Overview
This project builds a Zero Trust, passwordless cloud vault connecting **GitHub Actions** to **AWS** using **OpenID Connect (OIDC)** federation, **AWS KMS**, **AWS S3**, **Terraform**, and **Python (Boto3)**.

Instead of storing long-lived AWS Access Keys and Secret Keys in GitHub Secrets, the CI/CD pipeline proves its identity with a short-lived cryptographic token (JWT), receives temporary 15-minute AWS STS credentials, encrypts sensitive data strictly in RAM using **Envelope Encryption (AWS KMS + AES-256-GCM)**, and writes it to a hardened S3 bucket that rejects unencrypted or non-HTTPS traffic.

---

## Why Federated Identity Matters (No Hardcoded Credentials)
Traditional cloud integrations rely on static IAM User keys (`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`) pasted into CI/CD secrets. In enterprise cloud transformations, static keys create major security risks:
* **Never expire by default:** Leaked keys stay valid until manually rotated or revoked.
* **High blast radius:** A compromised runner or accidental Git commit exposes permanent access.
* **Rotation overhead:** Teams must manually rotate keys across dozens of pipelines.

**Zero Trust OIDC Federation** removes static credentials completely:
* **0 stored AWS secrets** in GitHub Actions.
* **Short-lived tokens (15 minutes):** Credentials expire automatically right after the job ends.
* **Strict identity locking:** AWS verifies the exact repository, immutable GitHub owner/repo IDs (preventing repo-rename hijacking), and the exact `main` branch before issuing a token.

---

## System Architecture

```mermaid
flowchart LR
    A["GitHub Actions Runner<br/>(main branch only, 0 Secrets)"] -->|"1. Request Signed JWT<br/>(id-token: write)"| B["GitHub OIDC Provider<br/>(token.actions.githubusercontent.com)"]
    A -->|"2. AssumeRoleWithWebIdentity<br/>(JWT)"| C["AWS STS & IAM<br/>(Branch + Immutable ID Trust Policy)"]
    C -.->|"Verifies Signature"| B
    C -->|"3. Temporary Credentials<br/>(15-min Least-Privilege Role)"| A
    A -->|"4. GenerateDataKey<br/>(+ EncryptionContext)"| D["AWS KMS CMK<br/>(Auto-Rotation Enabled)"]
    D -->|"Plaintext DEK + Encrypted DEK"| A
    A -->|"5. Encrypt PII in RAM (AES-256-GCM)<br/>& Wipe Plaintext DEK"| E["Python Vault Engine<br/>(src/vault_engine.py)"]
    E -->|"6. PutObject (HTTPS + Mandatory SSE-KMS)"| F["Hardened AWS S3 Vault<br/>(Public Blocked, Versioned, Explicit Deny)"]
```

---

## OIDC Trust Policy (Strict Branch & Immutable ID Lock)
The AWS IAM Role uses `StringEquals` (no wildcards `*`) to block unauthorized repositories, pull requests, untrusted branches, and repo-jacking attacks:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowGitHubActionsMainBranchOnly",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<AWS_ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:AhmetEmin1088@<OWNER_ID>/federated-kms-cloud-vault@<REPO_ID>:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

---

## Security Controls & Verified Negative Tests
Every security layer was tested both for normal operation and against intentional policy violations:

| Security Layer | Enforcement Mechanism | Verified Negative Test Result |
| :--- | :--- | :--- |
| **Zero Trust Identity** | AWS IAM OIDC Trust Policy (`StringEquals` on `main` + immutable IDs) | Untrusted branch (`test-untrusted-branch`) rejected by AWS STS (`AccessDenied`) |
| **Least-Privilege Access** | Inline IAM Policy scoped strictly to 1 KMS CMK and `s3://<bucket>/vault/*` | Zero permissions outside the vault key and prefix |
| **Storage Boundary** | S3 Public Access Block + Explicit `Deny` Bucket Policy (`Null` + `StringNotEquals: aws:kms` + HTTPS-only) | Unencrypted and `AES256` uploads blocked even for Admin (`AccessDenied`) |
| **Cryptographic Context** | AWS KMS `EncryptionContext` bound as AES-GCM AAD | Altered context rejected by KMS (`InvalidCiphertextException`) |
| **Tamper Detection** | Client-side `AES-256-GCM` authenticated encryption in RAM | Flipping 1 bit in ciphertext caught immediately (`InvalidTag`) |

---

## Repository Structure
```text
federated-kms-cloud-vault/
├── .github/workflows/
│   └── vault-oidc-pipeline.yml   # Credential-less OIDC workflow (0 GitHub Secrets)
├── src/
│   ├── requirements.txt          # Minimal dependencies (boto3, cryptography)
│   └── vault_engine.py           # In-memory KMS + AES-256-GCM engine & negative tests
└── terraform/
    ├── providers.tf              # AWS & Random providers with default security tags
    ├── variables.tf              # Region, repo, branch, and immutable GitHub IDs
    ├── kms.tf                    # Customer Managed Key (CMK) with yearly auto-rotation
    ├── s3.tf                     # Hardened S3 Vault + 3-rule Explicit Deny Bucket Policy
    ├── oidc_iam.tf               # GitHub OIDC Provider + Least-Privilege IAM Role
    └── outputs.tf                # Exports Role ARN, Bucket Name, and KMS Key ARN
```

---

## How to Deploy & Clean Up

### 1. Deploy Infrastructure (Terraform)
Create a local `terraform/terraform.tfvars` file (gitignored) with your numeric GitHub owner and repository IDs:
```hcl
github_owner_id = "<OWNER_ID>"
github_repo_id  = "<REPO_ID>"
```

Then deploy the AWS resources:
```bash
cd terraform
terraform init
terraform apply
```

### 2. Configure GitHub Actions (0 Secrets)
Add the Terraform outputs under **Settings → Secrets and variables → Actions → Variables**:
* `AWS_ROLE_ARN`
* `VAULT_BUCKET_NAME`
* `VAULT_KMS_KEY_ID`

Push to `main` (or trigger manually via **Actions → Run workflow**) to run the credential-less encryption pipeline.

### 3. Tear Down Resources
```bash
cd terraform
terraform destroy
```
*(Schedules the KMS key for deletion in 7 days and immediately stops AWS KMS billing.)*

---

## Tech Stack
**Cloud & Security:** AWS IAM (OIDC), AWS STS, AWS KMS (CMK), AWS S3 (SSE-KMS & Bucket Policies)  
**Infrastructure & CI/CD:** Terraform, GitHub Actions  
**Application & Cryptography:** Python 3.12, Boto3, `cryptography` (AES-256-GCM Envelope Encryption)
