"""Unit tests for the scanner private key."""

import hashlib

import pytest

from ostorlab.scanner import private_key

RFC7748_PRIVATE_KEY = bytes.fromhex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
)
RFC7748_PUBLIC_KEY = bytes.fromhex(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
)
ENCODED_RFC7748_PRIVATE_KEY = "oxo-sk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"


def testLoad_whenKeyIsValid_shouldReturnTheEncodedX25519Key() -> None:
    key = private_key.load(ENCODED_RFC7748_PRIVATE_KEY)

    assert key.private_bytes_raw() == RFC7748_PRIVATE_KEY
    assert key.public_key().public_bytes_raw() == RFC7748_PUBLIC_KEY


def testPublicKeyFingerprint_whenKeyIsLoaded_shouldReturnTheSha256PrefixOfItsPublicKey() -> (
    None
):
    key = private_key.load(ENCODED_RFC7748_PRIVATE_KEY)

    fingerprint = private_key.public_key_fingerprint(key)

    assert fingerprint == hashlib.sha256(RFC7748_PUBLIC_KEY).hexdigest()[:16]


@pytest.mark.parametrize(
    "encoded_private_key",
    [
        "oxo-pk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo",
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo",
        "oxo-sk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=",
        "oxo-sk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LC",
        "oxo-sk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCoA",
        "oxo-sk-dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25L+o",
        "",
    ],
)
def testLoad_whenKeyIsMalformed_shouldRaiseErrorWithoutTheKey(
    encoded_private_key: str,
) -> None:
    with pytest.raises(private_key.InvalidPrivateKeyError) as error:
        private_key.load(encoded_private_key)

    assert "oxo-sk-" in str(error.value)
    assert "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25" not in str(error.value)
