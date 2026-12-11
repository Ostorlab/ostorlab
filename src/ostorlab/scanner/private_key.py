"""Scanner private key, used to decrypt the secret arguments of its scans."""

import base64
import re

from cryptography.hazmat.primitives.asymmetric import x25519

from ostorlab import exceptions

PRIVATE_KEY_PREFIX = "oxo-sk-"
_ENCODED_KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


class Error(exceptions.OstorlabError):
    """Base error of the scanner private key."""


class InvalidPrivateKeyError(Error):
    """The private key is not in the `oxo-sk-` format."""


def load(encoded_private_key: str) -> x25519.X25519PrivateKey:
    """Load an `oxo-sk-` private key: the prefix followed by the unpadded base64url of 32 raw bytes.

    Raises:
        InvalidPrivateKeyError: The key is malformed. The message never contains the key.
    """
    encoded_key = encoded_private_key.removeprefix(PRIVATE_KEY_PREFIX)
    invalid_key_error = InvalidPrivateKeyError(
        f"The private key must be `{PRIVATE_KEY_PREFIX}` followed by the unpadded base64url "
        "encoding of 32 bytes."
    )
    if (
        encoded_key == encoded_private_key
        or _ENCODED_KEY_PATTERN.fullmatch(encoded_key) is None
    ):
        raise invalid_key_error
    raw_key = base64.urlsafe_b64decode(f"{encoded_key}=")
    if base64.urlsafe_b64encode(raw_key).rstrip(b"=").decode() != encoded_key:
        raise invalid_key_error
    return x25519.X25519PrivateKey.from_private_bytes(raw_key)
