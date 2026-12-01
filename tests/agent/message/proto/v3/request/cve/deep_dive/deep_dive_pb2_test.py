from __future__ import annotations

from ostorlab.agent.message import message as agent_message
from ostorlab.agent.message.proto.v3.request.cve.deep_dive import deep_dive_pb2


def testMessage_whenBothFieldsSet_shouldSerializeAndDeserializeCorrectly() -> None:
    msg = deep_dive_pb2.Message()
    msg.cve_id = "CVE-2021-44228"
    msg.language = "fr"

    deserialized_msg = deep_dive_pb2.Message()
    deserialized_msg.ParseFromString(msg.SerializeToString())

    assert deserialized_msg.cve_id == "CVE-2021-44228"
    assert deserialized_msg.language == "fr"


def testMessage_whenCreateEmpty_shouldHaveDefaultValues() -> None:
    msg = deep_dive_pb2.Message()

    assert msg.cve_id == ""
    assert msg.HasField("language") is False


def testMessage_whenLanguageUnset_shouldHaveNoLanguageAfterDeserialization() -> None:
    msg = deep_dive_pb2.Message()
    msg.cve_id = "CVE-2021-44228"

    deserialized_msg = deep_dive_pb2.Message()
    deserialized_msg.ParseFromString(msg.SerializeToString())

    assert deserialized_msg.cve_id == "CVE-2021-44228"
    assert deserialized_msg.HasField("language") is False
    assert deserialized_msg.language == ""


def testMessageFromData_whenBothFieldsSet_shouldKeepThemAfterSerialization() -> None:
    data = {
        "cve_id": "CVE-2021-44228",
        "language": "fr",
    }

    msg = agent_message.Message.from_data("v3.request.cve.deep_dive", data)
    received = agent_message.Message.from_raw("v3.request.cve.deep_dive", msg.raw)

    assert received.data == data


def testMessageFromData_whenLanguageUnset_shouldKeepOnlyTheCveId() -> None:
    msg = agent_message.Message.from_data(
        "v3.request.cve.deep_dive", {"cve_id": "CVE-2021-44228"}
    )
    received = agent_message.Message.from_raw("v3.request.cve.deep_dive", msg.raw)

    assert received.data == {"cve_id": "CVE-2021-44228"}
