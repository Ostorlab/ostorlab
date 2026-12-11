"""Test-only sealing of secret argument envelopes, the Reporting Engine side of `ostorlab.scanner.secrets`."""

import base64
import os
from typing import Any

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers import aead


def encode(raw: bytes) -> str:
    """Unpadded base64url encoding of the envelope fields."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def seal(
    value: str,
    original_type: str,
    recipients: dict[str, x25519.X25519PublicKey],
    reference_scan_id: int,
    agent_key: str,
    arg_name: str,
) -> dict[str, Any]:
    """Seal an argument value for each recipient scanner in an envelope v1."""
    data_key = aead.AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = aead.AESGCM(data_key).encrypt(
        nonce, value.encode(), f"{reference_scan_id}/{agent_key}/{arg_name}".encode()
    )
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    return {
        "v": 1,
        "type": original_type,
        "nonce": encode(nonce),
        "ct": encode(ciphertext),
        "recipients": {
            scanner_id: encode(
                suite.encrypt(
                    data_key,
                    public_key,
                    info=f"ostorlab-secret-args/v1/{reference_scan_id}/{scanner_id}".encode(),
                )
            )
            for scanner_id, public_key in recipients.items()
        },
    }
