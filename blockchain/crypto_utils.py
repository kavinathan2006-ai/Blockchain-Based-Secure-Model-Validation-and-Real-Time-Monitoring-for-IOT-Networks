import hashlib
import os
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_key_pair() -> Tuple[str, str]:
    """Generate an ECDSA P-256 private/public key pair in PEM format."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


def load_or_create_device_keys(device_id: str, keys_dir: str) -> Tuple[str, str]:
    """Load persisted ECDSA keys for a device, or create and save them."""
    os.makedirs(keys_dir, exist_ok=True)
    priv_path = os.path.join(keys_dir, f"{device_id}_private.pem")
    pub_path = os.path.join(keys_dir, f"{device_id}_public.pem")

    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(priv_path, "r", encoding="utf-8") as f:
            private_pem = f.read()
        with open(pub_path, "r", encoding="utf-8") as f:
            public_pem = f.read()
        return private_pem, public_pem

    private_pem, public_pem = generate_key_pair()
    with open(priv_path, "w", encoding="utf-8") as f:
        f.write(private_pem)
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(public_pem)
    return private_pem, public_pem


def compute_sha256_bytes(data: bytes) -> bytes:
    """Return raw 32-byte SHA-256 digest of data."""
    return hashlib.sha256(data).digest()


def compute_sha256_hex(data: bytes) -> str:
    """Return hex SHA-256 digest of data."""
    return hashlib.sha256(data).hexdigest()


def sign_hash(private_key_pem: str, sha256_digest: bytes) -> bytes:
    """Sign a 32-byte SHA-256 digest using the device's ECDSA private key."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"), password=None
    )
    return private_key.sign(sha256_digest, ec.ECDSA(hashes.SHA256()))


def verify_signature(public_key_pem: str, sha256_digest: bytes, signature: bytes) -> bool:
    """Verify an ECDSA signature against a SHA-256 digest and PEM public key."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        public_key.verify(signature, sha256_digest, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
