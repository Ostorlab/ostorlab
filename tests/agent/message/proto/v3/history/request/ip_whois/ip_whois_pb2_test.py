"""Unit tests for the IP WHOIS history request protobuf message."""

import pytest

from ostorlab.agent.message import message as agent_message
from ostorlab.agent.message import serializer
from ostorlab.agent.message.proto.v3.history.request.ip_whois import ip_whois_pb2


def testMessageFromData_whenIpv4WithStart_shouldRoundTrip() -> None:
    data = {
        "ipv4": {"host": "185.15.59.224", "mask": "32", "version": 4},
        "start": "2026-10-30T00:00:00Z",
    }

    serialized = agent_message.Message.from_data("v3.history.request.ip_whois", data)
    deserialized = agent_message.Message.from_raw(
        "v3.history.request.ip_whois", serialized.raw
    )
    message = serializer.deserialize("v3.history.request.ip_whois", serialized.raw)

    assert deserialized.selector == "v3.history.request.ip_whois"
    assert deserialized.data == data
    assert isinstance(message, ip_whois_pb2.Message)
    assert message.WhichOneof("asset") == "ipv4"


def testMessageFromData_whenIpv4WithoutStart_shouldKeepStartUnset() -> None:
    serialized = agent_message.Message.from_data(
        "v3.history.request.ip_whois",
        {"ipv4": {"host": "185.15.59.224", "mask": "32", "version": 4}},
    )

    message = serializer.deserialize("v3.history.request.ip_whois", serialized.raw)

    assert isinstance(message, ip_whois_pb2.Message)
    assert message.WhichOneof("asset") == "ipv4"
    assert message.ipv4.host == "185.15.59.224"
    assert message.HasField("start") is False


def testMessageFromData_whenIpv6WithStart_shouldRoundTrip() -> None:
    data = {
        "ipv6": {"host": "2606:4700:4700::1111", "mask": "128", "version": 6},
        "start": "2026-10-30T00:00:00Z",
    }

    serialized = agent_message.Message.from_data("v3.history.request.ip_whois", data)
    deserialized = agent_message.Message.from_raw(
        "v3.history.request.ip_whois", serialized.raw
    )
    message = serializer.deserialize("v3.history.request.ip_whois", serialized.raw)

    assert deserialized.data == data
    assert isinstance(message, ip_whois_pb2.Message)
    assert message.WhichOneof("asset") == "ipv6"


def testMessageDescriptor_whenRead_shouldHaveOnlyIpAndStart() -> None:
    assert [field.name for field in ip_whois_pb2.Message.DESCRIPTOR.fields] == [
        "ipv4",
        "ipv6",
        "start",
    ]


def testMessageFromData_whenDomainName_shouldRaiseSerializationError() -> None:
    with pytest.raises(serializer.SerializationError):
        agent_message.Message.from_data(
            "v3.history.request.ip_whois", {"domain_name": {"name": "wikipedia.org"}}
        )
