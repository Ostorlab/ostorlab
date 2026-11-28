"""Unit tests for the request and response capture protobuf message."""

from ostorlab.agent.message import serializer
from ostorlab.agent.message.proto.v3.capture.request_response import (
    request_response_pb2,
)


def testSerialize_whenArchivedWithPeriod_shouldSerializeAndDeserializeCorrectly() -> (
    None
):
    raw = serializer.serialize(
        "v3.capture.request_response",
        {
            "request": {"method": "GET", "url": "https://proton.me/robots.txt"},
            "response": {
                "status": 200,
                "headers": [{"name": "content-type", "value": "text/plain"}],
                "body": b"User-agent: *\nAllow: /\n",
            },
            "captured_at": "2026-11-06T12:22:33Z",
            "period_from": "2026-10-18T05:34:47Z",
            "period_to": "2026-11-19T07:53:09Z",
        },
    ).SerializeToString()

    message = serializer.deserialize("v3.capture.request_response", raw)

    assert isinstance(message, request_response_pb2.Message)
    assert message.request.url == "https://proton.me/robots.txt"
    assert message.response.body == b"User-agent: *\nAllow: /\n"
    assert message.captured_at == "2026-11-06T12:22:33Z"
    assert message.period_from == "2026-10-18T05:34:47Z"
    assert message.period_to == "2026-11-19T07:53:09Z"


def testSerialize_whenReceivedDuringTheScan_shouldKeepArchiveFieldsUnset() -> None:
    raw = serializer.serialize(
        "v3.capture.request_response",
        {
            "request": {"method": "GET", "url": "https://proton.me/"},
            "response": {"status": 200},
        },
    ).SerializeToString()

    message = serializer.deserialize("v3.capture.request_response", raw)

    assert isinstance(message, request_response_pb2.Message)
    assert message.HasField("captured_at") is False
    assert message.HasField("period_from") is False
    assert message.HasField("period_to") is False
