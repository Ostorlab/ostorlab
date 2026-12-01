"""Unit tests for the IP WHOIS history fingerprint protobuf message."""

from ostorlab.agent.message import message as agent_message
from ostorlab.agent.message import serializer
from ostorlab.agent.message.proto.v3.fingerprint.ip.whois.history import history_pb2


def testMessageFromData_whenAllFieldsSet_shouldRoundTrip() -> None:
    data = {
        "host": "185.15.59.224",
        "version": 4,
        "records": [
            {
                "collected_at": "2013-04-26T00:00:00Z",
                "asn_number": 43821,
                "asn_description": "WIKIMEDIA-EU - Wikimedia Foundation Inc., US",
                "asn_registry": "ripencc",
                "asn_country_code": "NL",
                "asn_date": "2013-01-10",
                "asn_cidr": "185.15.56.0/22",
            },
            {
                "collected_at": "2021-09-30T00:00:00Z",
                "asn_number": 14907,
                "asn_description": "WIKIMEDIA - Wikimedia Foundation Inc., US",
                "asn_registry": "ripencc",
                "asn_country_code": "US",
                "asn_date": "2013-01-10",
                "asn_cidr": "185.15.59.0/24",
                "network": {
                    "cidr": "185.15.59.0/24",
                    "name": "Wikimedia-esams-infra",
                    "handle": "185.15.59.0 - 185.15.59.255",
                    "parent_handle": "185.15.56.0 - 185.15.59.255",
                },
            },
        ],
        "complete": True,
        "period_from": "2026-10-30T00:00:00Z",
        "period_to": "2026-12-01T08:12:03Z",
    }

    serialized = agent_message.Message.from_data(
        "v3.fingerprint.ip.whois.history", data
    )
    deserialized = agent_message.Message.from_raw(
        "v3.fingerprint.ip.whois.history", serialized.raw
    )
    message = serializer.deserialize("v3.fingerprint.ip.whois.history", serialized.raw)

    assert deserialized.selector == "v3.fingerprint.ip.whois.history"
    assert deserialized.data == data
    assert isinstance(message, history_pb2.Message)
    assert [record.collected_at for record in message.records] == [
        "2013-04-26T00:00:00Z",
        "2021-09-30T00:00:00Z",
    ]
    assert message.records[0].HasField("network") is False
    assert message.records[1].network.parent_handle == "185.15.56.0 - 185.15.59.255"


def testMessageFromData_whenAsnAboveInt32_shouldKeepIt() -> None:
    serialized = agent_message.Message.from_data(
        "v3.fingerprint.ip.whois.history",
        {
            "host": "2606:4700:4700::1111",
            "version": 6,
            "records": [
                {"collected_at": "2026-10-30T00:00:00Z", "asn_number": 4200000000}
            ],
        },
    )

    message = serializer.deserialize("v3.fingerprint.ip.whois.history", serialized.raw)

    assert isinstance(message, history_pb2.Message)
    assert message.records[0].asn_number == 4200000000


def testMessageFromData_whenNothingNewInThePeriod_shouldKeepOnlyHostAndPeriod() -> None:
    serialized = agent_message.Message.from_data(
        "v3.fingerprint.ip.whois.history",
        {
            "host": "185.15.59.224",
            "complete": True,
            "period_from": "2026-10-30T00:00:00Z",
            "period_to": "2026-12-01T08:12:03Z",
        },
    )

    message = serializer.deserialize("v3.fingerprint.ip.whois.history", serialized.raw)

    assert isinstance(message, history_pb2.Message)
    assert len(message.records) == 0
    assert message.period_from == "2026-10-30T00:00:00Z"
    assert message.period_to == "2026-12-01T08:12:03Z"


def testMessageFromData_whenWholeHistory_shouldKeepPeriodFromUnset() -> None:
    serialized = agent_message.Message.from_data(
        "v3.fingerprint.ip.whois.history",
        {
            "host": "185.15.59.224",
            "complete": True,
            "period_to": "2026-12-01T08:12:03Z",
        },
    )

    message = serializer.deserialize("v3.fingerprint.ip.whois.history", serialized.raw)

    assert isinstance(message, history_pb2.Message)
    assert message.HasField("period_from") is False
    assert message.period_to == "2026-12-01T08:12:03Z"


def testMessageFromData_whenIncomplete_shouldKeepPeriodUnset() -> None:
    serialized = agent_message.Message.from_data(
        "v3.fingerprint.ip.whois.history",
        {
            "host": "185.15.59.224",
            "records": [
                {"collected_at": "2026-10-30T00:00:00Z", "asn_registry": "ripencc"}
            ],
            "complete": False,
        },
    )

    message = serializer.deserialize("v3.fingerprint.ip.whois.history", serialized.raw)

    assert isinstance(message, history_pb2.Message)
    assert message.complete is False
    assert message.HasField("period_from") is False
    assert message.HasField("period_to") is False
    assert message.records[0].HasField("asn_number") is False
