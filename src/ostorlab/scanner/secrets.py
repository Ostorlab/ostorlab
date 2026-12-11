"""Decryption of the `secret` arguments of a scan, sealed by the Reporting Engine for its scanners.

A `secret` argument value is a JSON envelope (version 1); binary fields are base64url without padding:

    {"v": 1, "type": "<original type>", "nonce": "<b64>", "ct": "<b64>", "recipients": {"<scanner_id>": "<b64>"}}

- `ct` is the AES-256-GCM ciphertext followed by its 16-byte tag, of the UTF-8 argument value as the
  Reporting Engine sends it in plaintext, encrypted under a 32-byte data key with the 12-byte `nonce` and
  the associated data `<reference_scan_id>/<agent_key>/<arg_name>`.
- `recipients[scanner_id]` is the data key sealed for the scanner with the single-shot HPKE (RFC 9180) base
  mode, suite DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM: the 32-byte encapsulated key followed
  by the AES-256-GCM ciphertext and tag of the data key, 80 bytes. The library API takes no HPKE
  associated data, so the scan and the scanner are bound through the HPKE info
  `ostorlab-secret-args/v1/<reference_scan_id>/<scanner_id>`.
"""

import base64
import binascii
import json
import re

from cryptography import exceptions as cryptography_exceptions
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers import aead

from ostorlab import exceptions

SECRET_ARG_TYPE = "secret"
ENVELOPE_VERSION = 1
HPKE_INFO_PREFIX = "ostorlab-secret-args/v1"
SUPPORTED_TYPES = ("string", "number", "boolean", "array", "object")
NONCE_LENGTH = 12
DATA_KEY_LENGTH = 32

_HPKE_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
_BASE64URL_PATTERN = re.compile(r"[A-Za-z0-9_-]*")


class Error(exceptions.OstorlabError):
    """Base error of the secret arguments."""


class SecretDecryptionError(Error):
    """The secret argument cannot be decrypted. The message never contains the envelope or the value."""


def _hpke_info(reference_scan_id: int, scanner_id: str) -> bytes:
    """HPKE info binding the sealed data key to its scan and its scanner."""
    return f"{HPKE_INFO_PREFIX}/{reference_scan_id}/{scanner_id}".encode()


def _value_associated_data(
    reference_scan_id: int, agent_key: str, arg_name: str
) -> bytes:
    """AES-256-GCM associated data binding the encrypted value to its scan, agent and argument."""
    return f"{reference_scan_id}/{agent_key}/{arg_name}".encode()


def decrypt(
    envelope: str,
    scanner_id: str,
    private_key: x25519.X25519PrivateKey,
    reference_scan_id: int,
    agent_key: str,
    arg_name: str,
) -> tuple[str, str]:
    """Decrypt a `secret` argument envelope with the scanner private key.

    Args:
        envelope: JSON envelope, the value of the `secret` argument.
        scanner_id: Id of the scanner, the key of its entry in `recipients`.
        private_key: Private key of the scanner.
        reference_scan_id: Reporting Engine id of the scan.
        agent_key: Key of the agent receiving the argument.
        arg_name: Name of the argument.

    Returns:
        The original type of the argument and its value, as the string sent for a plaintext argument.

    Raises:
        SecretDecryptionError: The envelope is malformed or of another version, it is not sealed for the
            scanner, or it does not decrypt with the private key and the scan, agent and argument.
    """
    try:
        envelope_data = json.loads(envelope)
    except ValueError:
        raise SecretDecryptionError(
            "The secret argument is not a JSON envelope."
        ) from None
    if not isinstance(envelope_data, dict):
        raise SecretDecryptionError("The secret argument is not a JSON envelope.")

    version = envelope_data.get("v")
    if (
        not isinstance(version, int)
        or isinstance(version, bool)
        or version != ENVELOPE_VERSION
    ):
        raise SecretDecryptionError(
            "The secret argument envelope version is not supported."
        )

    original_type = envelope_data.get("type")
    if not isinstance(original_type, str) or original_type not in SUPPORTED_TYPES:
        raise SecretDecryptionError(
            "The secret argument original type is not supported."
        )

    recipients = envelope_data.get("recipients")
    if not isinstance(recipients, dict):
        raise SecretDecryptionError("The secret argument envelope has no recipients.")
    sealed_data_key = recipients.get(scanner_id)
    if sealed_data_key is None:
        raise SecretDecryptionError(
            "The secret argument is not sealed for this scanner."
        )

    nonce = _decode_field(envelope_data.get("nonce"))
    if len(nonce) != NONCE_LENGTH:
        raise SecretDecryptionError("The secret argument nonce is malformed.")
    ciphertext = _decode_field(envelope_data.get("ct"))

    try:
        data_key = _HPKE_SUITE.decrypt(
            _decode_field(sealed_data_key),
            private_key,
            info=_hpke_info(reference_scan_id=reference_scan_id, scanner_id=scanner_id),
        )
    except (cryptography_exceptions.InvalidTag, ValueError):
        raise SecretDecryptionError(
            "The secret argument data key does not decrypt with the scanner private key."
        ) from None
    if len(data_key) != DATA_KEY_LENGTH:
        raise SecretDecryptionError("The secret argument data key is malformed.")

    try:
        plaintext = aead.AESGCM(data_key).decrypt(
            nonce,
            ciphertext,
            _value_associated_data(
                reference_scan_id=reference_scan_id,
                agent_key=agent_key,
                arg_name=arg_name,
            ),
        )
        return original_type, plaintext.decode("utf-8")
    except (cryptography_exceptions.InvalidTag, ValueError):
        raise SecretDecryptionError(
            "The secret argument value does not decrypt for this scan, agent and argument."
        ) from None


def _decode_field(encoded_field: object) -> bytes:
    if (
        not isinstance(encoded_field, str)
        or _BASE64URL_PATTERN.fullmatch(encoded_field) is None
    ):
        raise SecretDecryptionError(
            "The secret argument envelope field is not unpadded base64url."
        )
    try:
        return base64.urlsafe_b64decode(
            f"{encoded_field}{'=' * (-len(encoded_field) % 4)}"
        )
    except binascii.Error:
        raise SecretDecryptionError(
            "The secret argument envelope field is not unpadded base64url."
        ) from None
