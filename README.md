# Federated Identity & KMS-Encrypted Cloud Vault

**Zero Static AWS Keys. Separation of Duties. Double-Layer Encryption. Supply-Chain Hardened CI/CD.**

## Project Overview
This project implements a Zero Trust, passwordless cloud vault connecting **GitHub Actions** to **AWS** using **OpenID Connect (OIDC)** federation, **AWS KMS**, **AWS S3**, **Terraform**, and **Python (Boto3)**.

Instead of storing long-lived AWS Access Keys in CI/CD, the pipeline authenticates with a short-lived cryptographic token (JWT), receives temporary 15-minute AWS STS credentials, encrypts sensitive data strictly in RAM using **Envelope Encryption (AWS KMS + AES-256-GCM)**, and writes it to a hardened S3 bucket pinned to a single Customer Managed Key (CMK).

---

## Why Federated Identity Matters (No Hardcoded Credentials)
Traditional CI/CD integrations rely on static IAM User keys (`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`). In enterprise cloud environments, static keys introduce severe risks:
* **Never expire automatically:** Leaked keys remain valid until manually rotated or revoked.
* **High blast radius:** A compromised runner or accidental Git commit exposes permanent access.
* **Operational friction:** Security teams must track and rotate credentials across many pipelines.

**Zero Trust OIDC Federation** removes static credentials completely:
* **0 static AWS keys** stored anywhere in GitHub. *(GitHub Secrets store only resource identifiers—`AWS_ROLE_ARN`, `VAULT_BUCKET_NAME`, and `VAULT_KMS_KEY_ID`—solely to mask account/bucket names as `***` in public logs.)*
* **Short-lived sessions (15 minutes):** Temporary STS tokens expire automatically when the job finishes.
* **Repo-jacking protection:** The IAM Trust Policy pins exact immutable GitHub Owner ID and Repository ID values alongside the `main` branch using `StringEquals` (no wildcards `*`).

---

## System Architecture

```mermaid
flowchart LR
    A["GitHub Actions: Job 1<br/>(SHA-Pinned, permissions: read)"] -->|"1. terraform fmt/validate<br/>& Trivy HIGH/CRITICAL Scan"| B{"IaC Security<br/>Gate Passes?"}
    B -->|"Yes"| C["GitHub Actions: Job 2<br/>(main branch only, 0 AWS Keys)"]
    C -->|"2. Request Signed JWT<br/>(id-token: write)"| D["GitHub OIDC Provider<br/>(token.actions.githubusercontent.com)"]
    C -->|"3. AssumeRoleWithWebIdentity"| E["AWS STS & IAM<br/>(Immutable ID + Branch Lock)"]
    E -.->|"Verifies Signature"| D
    E -->|"4. 15-Min Least-Privilege Token"| C
    C -->|"5. GenerateDataKey + Context<br/>(OIDC = Key User Only)"| F["AWS KMS CMK<br/>(Auto-Rotation + Separation of Duties)"]
    F -->|"Plaintext DEK + Encrypted DEK"| C
    C -->|"6. Encrypt PII Strictly in RAM<br/>(AES-256-GCM, Zero Disk Writes)"| G["Python Vault Engine<br/>(src/vault_engine.py)"]
    G -->|"7. PutObject (HTTPS + CMK-Pinned SSE-KMS)"| H["Hardened AWS S3 Vault<br/>(Public Blocked, Versioned, 5-Rule Deny)"]
```

---

## OIDC Trust Policy (Branch & Immutable ID Lock)
The AWS IAM Role rejects pull requests, untrusted branches, other repositories, and account/repository rename hijacking:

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

## Security Controls & 8 Live-Verified Negative Proofs
Every security boundary was actively attacked and verified to fail closed:

| Security Layer | Enforcement Mechanism | Live-Verified Negative Proof |
| :--- | :--- | :--- |
| **Zero Trust Identity (OIDC)** | `StringEquals` Trust Policy pinned to `main` + immutable GitHub Owner/Repo IDs | Untrusted branch (`test-untrusted-branch`) rejected by AWS STS (`Not authorized to perform sts:AssumeRoleWithWebIdentity`) |
| **KMS Separation of Duties (Admin)** | Explicit `aws_kms_key_policy` granting key management only (no crypto actions) to Admin/Root | `terraform-admin` blocked from calling `kms:GenerateDataKey` (`AccessDeniedException`) |
| **KMS Separation of Duties (App)** | Explicit `aws_kms_key_policy` granting crypto actions only (`GenerateDataKey`, `Decrypt`, `DescribeKey`) to OIDC Role | OIDC Role blocked from calling `kms:GetKeyPolicy` (`AccessDeniedException`) |
| **Least-Privilege S3 Prefix** | Inline IAM Policy scoped strictly to `s3://<bucket>/vault/*` | OIDC Role blocked from writing to `unauthorized/prefix-escape.json` (`AccessDenied`) |
| **S3 Mandatory Encryption** | 5-rule Explicit `Deny` Bucket Policy (`HTTPS-only`, `Null` + `StringNotEquals: aws:kms`) | Unencrypted `PutObject` blocked (`AccessDenied`) |
| **S3 Exact CMK Pinning** | Explicit `Deny` on `s3:x-amz-server-side-encryption-aws-kms-key-id` (`Null` + `StringNotEquals` CMK ARN) | Upload specifying an unauthorized KMS Key ARN blocked (`AccessDenied`) |
| **Cryptographic Context (AAD)** | AWS KMS `EncryptionContext` bound to DEK unwrap and AES-GCM AAD | Altered `EncryptionContext` rejected by KMS (`InvalidCiphertextException`) |
| **Ciphertext Integrity** | Client-side `AES-256-GCM` authenticated encryption in RAM | Flipping 1 bit in ciphertext caught immediately (`InvalidTag`) |

### CI/CD Supply Chain & IaC Hardening
* **Full Commit SHA Pinning:** Every GitHub Action in `.github/workflows/vault-oidc-pipeline.yml` is pinned to an immutable 40-character Git commit SHA instead of mutable version tags.
* **Minimal Job Tokens:** Workflow defaults to `permissions: {}`; Job 1 gets only `contents: read`, while Job 2 receives `id-token: write` only after Job 1 succeeds.
* **Automated IaC Security Gate:** Every push runs `terraform fmt -check`, `terraform validate`, and **Trivy** (`severity: HIGH,CRITICAL`, `exit-code: 1`) against `./terraform`.
* **Log Hygiene:** `src/vault_engine.py` masks 12-digit AWS account numbers (`************`) and GitHub masks configured resource secrets (`***`) in public runner output.

---

## Repository Structure
```text
federated-kms-cloud-vault/
├── .github/workflows/
│   └── vault-oidc-pipeline.yml   # SHA-pinned 2-job DevSecOps pipeline (Trivy + OIDC Vault)
├── src/
│   ├── requirements.txt          # Minimal Python dependencies (boto3, cryptography)
│   └── vault_engine.py           # In-memory KMS + AES-256-GCM engine & 6 automated proofs
└── terraform/
    ├── providers.tf              # AWS & Random providers with default security tags
    ├── variables.tf              # Region, repo, branch, and immutable GitHub IDs
    ├── kms.tf                    # CMK with yearly auto-rotation & Separation of Duties policy
    ├── s3.tf                     # Hardened S3 Vault + 5-rule CMK-pinned Explicit Deny policy
    ├── oidc_iam.tf               # GitHub OIDC Provider + Least-Privilege IAM Role
    └── outputs.tf                # Exports Role ARN, Bucket Name, and KMS Key ARN
```

---

## How to Deploy & Clean Up

### 1. Deploy Infrastructure (Terraform)
Create a local `terraform/terraform.tfvars` file (gitignored) with your immutable numeric GitHub owner and repository IDs:
```hcl
github_owner_id = "<OWNER_ID>"
github_repo_id  = "<REPO_ID>"
```

Deploy all 12 AWS resources:
```bash
cd terraform
terraform init
terraform apply
```

### 2. Configure GitHub Actions (0 Static AWS Keys)
Add the Terraform outputs under **Settings → Secrets and variables → Actions → Secrets** (for log masking):
* `AWS_ROLE_ARN`
* `VAULT_BUCKET_NAME`
* `VAULT_KMS_KEY_ID`

Push to `main` (or trigger via **Actions → Run workflow**) to run the IaC security gate and passwordless vault pipeline.

### 3. Tear Down Resources
```bash
cd terraform
terraform destroy
```
*(Schedules the KMS key for deletion in 7 days and immediately stops AWS KMS billing.)*

---

## Tech Stack
**Cloud & Security:** AWS IAM (OIDC), AWS STS, AWS KMS (CMK & Separation of Duties), AWS S3 (CMK-Pinned SSE-KMS & Bucket Policies)  
**Infrastructure & DevSecOps:** Terraform, GitHub Actions (SHA-Pinned), Trivy IaC Scanner  
**Application & Cryptography:** Python 3.12, Boto3, `cryptography` (AES-256-GCM Envelope Encryption)
