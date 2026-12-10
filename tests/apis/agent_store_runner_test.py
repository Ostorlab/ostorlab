"""Tests for the agent store API runner."""

import json

import httpx
import pytest
import pytest_httpx

from ostorlab.apis import agent_details
from ostorlab.apis.runners import agent_store_runner
from ostorlab.apis.runners import runner as base_runner

AGENT_STORE_URL = "https://store.example.com/graphql"


def testAgentStoreRunnerExecute_whenCalled_postsJsonWithBearerToken(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    """The runner sends the request as JSON with the access token as a bearer token."""
    httpx_mock.add_response(
        method="POST",
        url=AGENT_STORE_URL,
        match_headers={
            "Authorization": "Bearer store-token",
            "Content-Type": "application/json",
        },
        json={"data": {"agent": {"key": "agent/ostorlab/nmap"}}},
    )
    request = agent_details.AgentDetailsAPIRequest("agent/ostorlab/nmap")
    api_runner = agent_store_runner.AgentStoreAPIRunner(
        access_token="store-token", endpoint=AGENT_STORE_URL
    )

    response = api_runner.execute(request)

    assert response == {"data": {"agent": {"key": "agent/ostorlab/nmap"}}}
    assert json.loads(httpx_mock.get_requests()[0].content) == request.data


def testAgentStoreRunnerExecute_whenTokenRejected_raisesUnauthorizedError(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    """A rejected access token raises an unauthorized error."""
    httpx_mock.add_response(
        method="POST",
        url=AGENT_STORE_URL,
        status_code=401,
        json={"errors": [{"message": "A valid access token is required."}]},
    )
    api_runner = agent_store_runner.AgentStoreAPIRunner(
        access_token="store-token", endpoint=AGENT_STORE_URL
    )

    with pytest.raises(base_runner.UnauthorizedError) as error:
        api_runner.execute(agent_details.AgentDetailsAPIRequest("agent/ostorlab/nmap"))

    assert error.value.status_code == 401


@pytest.mark.parametrize(
    "agent_store_response",
    [
        httpx.Response(503, text="Service Unavailable"),
        httpx.Response(200, text="<html>Not GraphQL</html>"),
        httpx.Response(200, json=["not", "a", "graphql", "response"]),
        httpx.Response(
            200,
            json={"data": {"agent": None}, "errors": [{"message": "Agent not found."}]},
        ),
    ],
    ids=["serverError", "notJson", "notGraphqlResponse", "graphqlError"],
)
def testAgentStoreRunnerExecute_whenResponseIsAnError_raisesResponseError(
    httpx_mock: pytest_httpx.HTTPXMock, agent_store_response: httpx.Response
) -> None:
    """An error response raises a response error."""
    httpx_mock.add_callback(
        lambda request: agent_store_response, method="POST", url=AGENT_STORE_URL
    )
    api_runner = agent_store_runner.AgentStoreAPIRunner(
        access_token="store-token", endpoint=AGENT_STORE_URL
    )

    with pytest.raises(base_runner.ResponseError):
        api_runner.execute(agent_details.AgentDetailsAPIRequest("agent/ostorlab/nmap"))


def testAgentStoreRunnerExecute_whenUnreachable_raisesResponseError(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    """A network failure raises a response error, like any other agent store failure."""
    httpx_mock.add_exception(
        httpx.ConnectError("Connection refused"), method="POST", url=AGENT_STORE_URL
    )
    api_runner = agent_store_runner.AgentStoreAPIRunner(
        access_token="store-token", endpoint=AGENT_STORE_URL
    )

    with pytest.raises(base_runner.ResponseError):
        api_runner.execute(agent_details.AgentDetailsAPIRequest("agent/ostorlab/nmap"))
