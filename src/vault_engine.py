"""
Federated KMS-Encrypted Cloud Vault Engine.

Demonstrates client-side Envelope Encryption (AWS KMS + AES-256-GCM) combined
with mandatory S3 Server-Side Encryption pinned to a single KMS CMK ARN,
KMS Separation of Duties, and six automated negative security proofs.
Plaintext PII stays strictly in RAM and is never written to disk.
"""

import base64
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def mask_account_id(text: str) -> str:
    """Mask 12-digit AWS account IDs in ARNs before printing to public CI logs."""
    return re.sub(r":\d{12}:", ":************:", text)


def canonical_aad(context: dict[str, str]) -> bytes:
    """Serialize EncryptionContext deterministically for AES-GCM AAD binding."""
    return json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_synthetic_pii() -> dict:
    """Create a realistic fake customer PII record strictly in RAM."""
    record_id = f"rec-{uuid.uuid4().hex[:12]}"
    return {
        "record_id": record_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "customer_name": "Jordan Vance",
        "email": f"jordan.vance.{record_id[-4:]}@example.test",
        "national_id": f"900-{uuid.uuid4().int % 90 + 10}-{uuid.uuid4().int % 9000 + 1000}",
        "account_tier": "enterprise-zero-trust",
        "classification": "CONFIDENTIAL-PII",
    }


def encrypt_in_memory(kms_client, kms_key_id: str, payload: dict, context: dict[str, str]) -> dict:
    """
    Perform Envelope Encryption strictly in RAM (zero disk writes):
    1. Request a unique 256-bit Data Encryption Key (DEK) from AWS KMS.
    2. Encrypt payload locally with AES-256-GCM + random 96-bit nonce + AAD.
    3. Clear the mutable key buffer (best-effort cleanup in Python runtime).
    """
    dk_response = kms_client.generate_data_key(
        KeyId=kms_key_id,
        KeySpec="AES_256",
        EncryptionContext=context,
    )

    plaintext_dek = bytearray(dk_response["Plaintext"])
    encrypted_dek = dk_response["CiphertextBlob"]

    try:
        nonce = os.urandom(12)  # 96-bit standard nonce for AES-GCM
        plaintext_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        aad = canonical_aad(context)

        aesgcm = AESGCM(bytes(plaintext_dek))
        ciphertext = aesgcm.encrypt(nonce, plaintext_bytes, aad)
    finally:
        for i in range(len(plaintext_dek)):
            plaintext_dek[i] = 0
        del plaintext_dek

    return {
        "schema_version": "1.0",
        "algorithm": "AES-256-GCM",
        "kms_key_id": mask_account_id(dk_response["KeyId"]),
        "encryption_context": context,
        "encrypted_dek_b64": base64.b64encode(encrypted_dek).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_in_memory(kms_client, envelope: dict, expected_context: dict[str, str]) -> dict:
    """Ask AWS KMS to unwrap the DEK (enforcing EncryptionContext), then decrypt with AES-GCM."""
    encrypted_dek = base64.b64decode(envelope["encrypted_dek_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])

    dec_response = kms_client.decrypt(
        CiphertextBlob=encrypted_dek,
        EncryptionContext=expected_context,
    )

    plaintext_dek = bytearray(dec_response["Plaintext"])
    try:
        aesgcm = AESGCM(bytes(plaintext_dek))
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, canonical_aad(expected_context))
    finally:
        for i in range(len(plaintext_dek)):
            plaintext_dek[i] = 0
        del plaintext_dek

    return json.loads(plaintext_bytes.decode("utf-8"))


def run_negative_security_tests(
    s3_client,
    kms_client,
    region: str,
    bucket: str,
    kms_key_id: str,
    envelope: dict,
    context: dict[str, str],
) -> None:
    """Actively prove all 6 Zero Trust controls reject policy violations or tampering."""
    print("\n--- Running 6 Automated Negative Security Proofs ---")

    # Test 1: S3 Bucket Policy must reject uploads missing encryption header
    try:
        s3_client.put_object(
            Bucket=bucket,
            Key="vault/should-fail-unencrypted.json",
            Body=b'{"test": "unencrypted"}',
        )
        raise RuntimeError("SECURITY FAILURE: Unencrypted S3 upload was unexpectedly allowed!")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "AccessDenied", f"Expected AccessDenied, got {code}"
        print(f"  [PASS] Proof 1: S3 rejected unencrypted PutObject ({code})")

    # Test 2: S3 Bucket Policy must reject aws:kms uploads using a different KMS Key ARN
    wrong_kms_arn = f"arn:aws:kms:{region}:111122223333:key/00000000-0000-0000-0000-000000000000"
    try:
        s3_client.put_object(
            Bucket=bucket,
            Key="vault/should-fail-wrong-kms-key.json",
            Body=b'{"test": "wrong-kms-key"}',
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=wrong_kms_arn,
        )
        raise RuntimeError("SECURITY FAILURE: S3 accepted an unauthorized KMS Key ARN!")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "AccessDenied", f"Expected AccessDenied, got {code}"
        print(f"  [PASS] Proof 2: S3 rejected unauthorized KMS Key ARN ({code})")

    # Test 3: Least-Privilege IAM Role must reject writes outside the vault/* prefix
    try:
        s3_client.put_object(
            Bucket=bucket,
            Key="unauthorized/prefix-escape.json",
            Body=b'{"test": "prefix-escape"}',
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=kms_key_id,
        )
        raise RuntimeError("SECURITY FAILURE: OIDC role wrote outside the allowed vault/* prefix!")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "AccessDenied", f"Expected AccessDenied, got {code}"
        print(f"  [PASS] Proof 3: IAM Least-Privilege rejected write outside vault/* prefix ({code})")

    # Test 4: KMS Separation of Duties must block OIDC role from administrative key actions
    try:
        kms_client.get_key_policy(KeyId=kms_key_id, PolicyName="default")
        raise RuntimeError("SECURITY FAILURE: OIDC role was allowed to read KMS admin policy!")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "AccessDeniedException", f"Expected AccessDeniedException, got {code}"
        print(f"  [PASS] Proof 4: KMS Separation of Duties blocked admin action by OIDC role ({code})")

    # Test 5: KMS must reject decryption if EncryptionContext is altered
    wrong_context = {**context, "classification": "PUBLIC"}
    try:
        decrypt_in_memory(kms_client, envelope, wrong_context)
        raise RuntimeError("SECURITY FAILURE: KMS decrypted DEK with wrong EncryptionContext!")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "InvalidCiphertextException", f"Expected InvalidCiphertextException, got {code}"
        print(f"  [PASS] Proof 5: KMS rejected tampered EncryptionContext ({code})")

    # Test 6: AES-256-GCM must reject ciphertext if even 1 bit is tampered with
    tampered_envelope = dict(envelope)
    raw_ct = bytearray(base64.b64decode(envelope["ciphertext_b64"]))
    raw_ct[0] ^= 0x01  # Flip a single bit
    tampered_envelope["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    try:
        decrypt_in_memory(kms_client, tampered_envelope, context)
        raise RuntimeError("SECURITY FAILURE: AES-GCM accepted tampered ciphertext!")
    except InvalidTag:
        print("  [PASS] Proof 6: AES-256-GCM rejected 1-bit tampered ciphertext (InvalidTag)")


def main() -> None:
    region = os.getenv("AWS_REGION", "us-east-1")
    bucket = os.getenv("VAULT_BUCKET_NAME")
    kms_key_id = os.getenv("VAULT_KMS_KEY_ID")

    if not bucket or not kms_key_id:
        print("[ERROR] VAULT_BUCKET_NAME and VAULT_KMS_KEY_ID environment variables are required.")
        sys.exit(1)

    sts = boto3.client("sts", region_name=region)
    kms = boto3.client("kms", region_name=region)
    s3 = boto3.client("s3", region_name=region)

    # 1. Verify active AWS identity (masked for safe public CI logs)
    identity = sts.get_caller_identity()
    arn = identity["Arn"]
    auth_mode = "OIDC Federated Role (Credential-less)" if ":assumed-role/" in arn else "Local CLI Identity"
    print("=== Federated KMS Cloud Vault Engine ===")
    print(f"[IDENTITY] Auth Mode : {auth_mode}")
    print(f"[IDENTITY] Caller ARN: {mask_account_id(arn)}")

    # 2. Generate synthetic PII strictly in RAM
    pii_record = generate_synthetic_pii()
    record_id = pii_record["record_id"]
    s3_key = f"vault/{record_id}.enc.json"
    context = {
        "project": "federated-cloud-vault",
        "classification": "PII",
        "record_id": record_id,
    }
    print(f"\n[MEMORY]   Generated synthetic PII record '{record_id}' in RAM (zero disk writes)")

    # 3. Client-Side Envelope Encryption (KMS DEK + AES-256-GCM)
    envelope = encrypt_in_memory(kms, kms_key_id, pii_record, context)
    print(f"[ENCRYPT]  Envelope encrypted in RAM (AES-256-GCM, ciphertext={len(envelope['ciphertext_b64'])} b64 chars)")
    print(f"[ENCRYPT]  Ciphertext preview: {envelope['ciphertext_b64'][:48]}...")

    # 4. Upload to Hardened S3 Vault with mandatory SSE-KMS pinned to our CMK ARN
    s3.put_object(
        Bucket=bucket,
        Key=s3_key,
        Body=json.dumps(envelope, indent=2).encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=kms_key_id,
    )
    print(f"[S3 PUT]   Uploaded double-encrypted object to s3://{bucket}/{s3_key} (CMK-pinned SSE-KMS)")

    # 5. Download back from S3 and verify round-trip decryption
    obj = s3.get_object(Bucket=bucket, Key=s3_key)
    stored_envelope = json.loads(obj["Body"].read().decode("utf-8"))
    sse_header = obj.get("ServerSideEncryption")
    recovered = decrypt_in_memory(kms, stored_envelope, context)

    assert recovered == pii_record, "Decrypted payload does not match original PII!"
    print(f"[S3 GET]   Verified S3 ServerSideEncryption={sse_header}")
    print(f"[DECRYPT]  Round-trip KMS + AES-256-GCM decryption verified (record_id={recovered['record_id']} matched 100%)")

    # 6. Run all 6 automated negative security proofs
    run_negative_security_tests(s3, kms, region, bucket, kms_key_id, stored_envelope, context)

    print("\n=== ALL 6 VAULT ENCRYPTION & ZERO TRUST PROOFS PASSED ===")


if __name__ == "__main__":
    main()
