from ostorlab.agent.message import message as agent_message
from ostorlab.agent.message.proto.v3.report.keyword import keyword_pb2


def testMessage_whenCreateWithValidData_shouldSerializeAndDeserializeCorrectly() -> (
    None
):
    msg = keyword_pb2.Message()
    msg.keyword = "test-keyword"

    serialized = msg.SerializeToString()
    deserialized_msg = keyword_pb2.Message()
    deserialized_msg.ParseFromString(serialized)

    assert deserialized_msg.keyword == "test-keyword"


def testMessage_whenCreateEmpty_shouldHaveDefaultValues() -> None:
    msg = keyword_pb2.Message()

    assert msg.keyword == ""
    assert msg.HasField("context") is False


def testMessage_whenContextIsSet_shouldSerializeAndDeserializeIt() -> None:
    msg = keyword_pb2.Message()
    msg.keyword = "example"
    msg.context = "example context"

    deserialized_msg = keyword_pb2.Message()
    deserialized_msg.ParseFromString(msg.SerializeToString())

    assert deserialized_msg.keyword == "example"
    assert deserialized_msg.context == "example context"


def testMessageFromData_whenKeywordHasContext_shouldKeepItAfterSerialization() -> None:
    data = {
        "keyword": "example",
        "context": "example context",
    }

    msg = agent_message.Message.from_data("v3.report.keyword", data)
    received = agent_message.Message.from_raw("v3.report.keyword", msg.raw)

    assert received.data == data


def testMessageFromData_whenKeywordHasNoContext_shouldKeepOnlyTheKeyword() -> None:
    msg = agent_message.Message.from_data("v3.report.keyword", {"keyword": "Example"})
    received = agent_message.Message.from_raw("v3.report.keyword", msg.raw)

    assert received.data == {"keyword": "Example"}
