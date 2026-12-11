"""Unit tests for the decryption of the secret arguments."""

import base64
import json
import pathlib
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import x25519

from ostorlab.scanner import private_key
from ostorlab.scanner import secrets
from tests.scanner import secret_envelopes

SHARED_VECTOR_PATH = pathlib.Path(__file__).parent / "secrets_vector.json"
SCANNER_ID = "0b6f4c1e-2f5a-4d8e-9c3b-7a1d2e4f6a8b"
REFERENCE_SCAN_ID = 42
AGENT_KEY = "agent/ostorlab/nmap"
ARG_NAME = "api_key"


def _decode(encoded: str) -> bytes:
    return base64.urlsafe_b64decode(f"{encoded}{'=' * (-len(encoded) % 4)}")


@pytest.fixture(name="scanner_key")
def fixture_scanner_key() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


@pytest.fixture(name="envelope")
def fixture_envelope(scanner_key: x25519.X25519PrivateKey) -> dict[str, Any]:
    return secret_envelopes.seal(
        value="s3cr3t-ü",
        original_type="string",
        recipients={
            SCANNER_ID: scanner_key.public_key(),
            "other-scanner": x25519.X25519PrivateKey.generate().public_key(),
        },
        reference_scan_id=REFERENCE_SCAN_ID,
        agent_key=AGENT_KEY,
        arg_name=ARG_NAME,
    )


def testDecrypt_whenEnvelopeIsTheSharedVector_shouldReturnTheExpectedTypeAndValue() -> (
    None
):
    vector = json.loads(SHARED_VECTOR_PATH.read_text(encoding="utf-8"))

    decrypted = secrets.decrypt(
        envelope=vector["envelope"],
        scanner_id=vector["scanner_id"],
        private_key=private_key.load(vector["private_key"]),
        reference_scan_id=vector["reference_scan_id"],
        agent_key=vector["agent_key"],
        arg_name=vector["arg_name"],
    )

    assert decrypted == (vector["expected_type"], vector["expected_value"])


@pytest.mark.parametrize(
    "original_type, value",
    [
        ("string", "s3cr3t-ü"),
        ("number", "8080"),
        ("boolean", "true"),
        ("array", '["admin", "p@ss"]'),
        ("object", '{"user": "admin"}'),
    ],
)
def testDecrypt_whenSealedForTheScanner_shouldReturnTheOriginalTypeAndValue(
    scanner_key: x25519.X25519PrivateKey, original_type: str, value: str
) -> None:
    envelope = secret_envelopes.seal(
        value=value,
        original_type=original_type,
        recipients={SCANNER_ID: scanner_key.public_key()},
        reference_scan_id=REFERENCE_SCAN_ID,
        agent_key=AGENT_KEY,
        arg_name=ARG_NAME,
    )

    decrypted = secrets.decrypt(
        envelope=json.dumps(envelope),
        scanner_id=SCANNER_ID,
        private_key=scanner_key,
        reference_scan_id=REFERENCE_SCAN_ID,
        agent_key=AGENT_KEY,
        arg_name=ARG_NAME,
    )

    assert decrypted == (original_type, value)


def testDecrypt_whenScannerIsNotARecipient_shouldRaiseError(
    scanner_key: x25519.X25519PrivateKey, envelope: dict[str, Any]
) -> None:
    with pytest.raises(secrets.SecretDecryptionError) as error:
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id="unknown-scanner",
            private_key=scanner_key,
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )

    assert "not sealed for this scanner" in str(error.value)


def testDecrypt_whenPrivateKeyIsWrong_shouldRaiseError(
    envelope: dict[str, Any],
) -> None:
    with pytest.raises(secrets.SecretDecryptionError):
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id=SCANNER_ID,
            private_key=x25519.X25519PrivateKey.generate(),
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )


@pytest.mark.parametrize(
    "reference_scan_id, agent_key, arg_name",
    [
        (43, AGENT_KEY, ARG_NAME),
        (REFERENCE_SCAN_ID, "agent/ostorlab/zap", ARG_NAME),
        (REFERENCE_SCAN_ID, AGENT_KEY, "password"),
    ],
)
def testDecrypt_whenMovedToAnotherScanAgentOrArgument_shouldRaiseError(
    scanner_key: x25519.X25519PrivateKey,
    envelope: dict[str, Any],
    reference_scan_id: int,
    agent_key: str,
    arg_name: str,
) -> None:
    with pytest.raises(secrets.SecretDecryptionError):
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id=SCANNER_ID,
            private_key=scanner_key,
            reference_scan_id=reference_scan_id,
            agent_key=agent_key,
            arg_name=arg_name,
        )


def testDecrypt_whenSealedDataKeyIsMovedToAnotherScanner_shouldRaiseError(
    scanner_key: x25519.X25519PrivateKey,
) -> None:
    envelope = secret_envelopes.seal(
        value="s3cr3t",
        original_type="string",
        recipients={"other-scanner": scanner_key.public_key()},
        reference_scan_id=REFERENCE_SCAN_ID,
        agent_key=AGENT_KEY,
        arg_name=ARG_NAME,
    )
    envelope["recipients"][SCANNER_ID] = envelope["recipients"].pop("other-scanner")

    with pytest.raises(secrets.SecretDecryptionError):
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id=SCANNER_ID,
            private_key=scanner_key,
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )


@pytest.mark.parametrize("field", ["ct", "nonce"])
def testDecrypt_whenEnvelopeIsTampered_shouldRaiseError(
    scanner_key: x25519.X25519PrivateKey, envelope: dict[str, Any], field: str
) -> None:
    raw_field = bytearray(_decode(envelope[field]))
    raw_field[0] ^= 1
    envelope[field] = secret_envelopes.encode(bytes(raw_field))

    with pytest.raises(secrets.SecretDecryptionError):
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id=SCANNER_ID,
            private_key=scanner_key,
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"v": 2},
        {"v": True},
        {"v": None},
        {"type": "secret"},
        {"type": "binary"},
        {"recipients": None},
        {"nonce": "AAAA"},
        {"nonce": "not base64url!"},
        {"ct": "AAAA="},
        {"ct": None},
    ],
)
def testDecrypt_whenEnvelopeIsMalformed_shouldRaiseErrorWithoutTheEnvelope(
    scanner_key: x25519.X25519PrivateKey,
    envelope: dict[str, Any],
    changes: dict[str, Any],
) -> None:
    envelope.update(changes)

    with pytest.raises(secrets.SecretDecryptionError) as error:
        secrets.decrypt(
            envelope=json.dumps(envelope),
            scanner_id=SCANNER_ID,
            private_key=scanner_key,
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )

    assert envelope["recipients"] is None or all(
        sealed_data_key not in str(error.value)
        for sealed_data_key in envelope["recipients"].values()
    )


@pytest.mark.parametrize("envelope", ["", "s3cr3t", "[1, 2]"])
def testDecrypt_whenValueIsNotAJsonEnvelope_shouldRaiseErrorWithoutTheValue(
    scanner_key: x25519.X25519PrivateKey, envelope: str
) -> None:
    with pytest.raises(secrets.SecretDecryptionError) as error:
        secrets.decrypt(
            envelope=envelope,
            scanner_id=SCANNER_ID,
            private_key=scanner_key,
            reference_scan_id=REFERENCE_SCAN_ID,
            agent_key=AGENT_KEY,
            arg_name=ARG_NAME,
        )

    assert "s3cr3t" not in str(error.value)
