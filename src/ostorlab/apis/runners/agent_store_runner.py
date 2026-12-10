"""Handles the calls to an agent store service, authenticated with a bearer access token.

Typical usage example:

    agent_store_runner = AgentStoreAPIRunner(
        access_token="...", endpoint="https://store.example.com/graphql"
    )
    agent_store_runner.execute(request)
"""

import logging
from typing import Any
from typing import cast

import httpx

from ostorlab.apis import request as api_request
from ostorlab.apis.runners import runner

REQUEST_TIMEOUT = 15

logger = logging.getLogger(__name__)


class AgentStoreAPIRunner(runner.APIRunner):
    """Runner for the GraphQL API of an agent store service."""

    def __init__(
        self,
        access_token: str,
        endpoint: str,
        proxy: str | None = None,
        verify: bool = True,
    ) -> None:
        """Constructs all the necessary attributes for the object.

        Args:
            access_token: Access token sent as a bearer token.
            endpoint: The agent store GraphQL endpoint.
            proxy: The proxy through which a request is made. Defaults to None.
            verify: Whether to verify the TLS certificate. Defaults to True.
        """
        super().__init__(proxy, verify, endpoint)
        self._access_token = access_token

    @property
    def endpoint(self) -> str:
        """API endpoint."""
        return cast(str, self._endpoint)

    def execute(self, request: api_request.APIRequest) -> dict[str, Any]:
        """Executes a request using the agent store GraphQL API.

        Args:
            request: The request to be executed

        Raises:
            UnauthorizedError: When the agent store rejects the access token.
            ResponseError: When the agent store cannot be reached or returns an error.

        Returns:
            The API response
        """
        try:
            response = self._sent_request(
                request, headers={"Authorization": f"Bearer {self._access_token}"}
            )
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            raise runner.ResponseError(f"Agent store request failed: {e!r}") from e

        if response.status_code == httpx.codes.UNAUTHORIZED:
            raise runner.UnauthorizedError(
                f"Response status code is {response.status_code}: {response.content.decode(errors='ignore')}",
                status_code=response.status_code,
            )
        if response.status_code != 200:
            logger.debug(
                "Response status code is %s: %s",
                response.status_code,
                response.content,
            )
            raise runner.ResponseError(
                f"Response status code is {response.status_code}: {response.content.decode(errors='ignore')}",
                status_code=response.status_code,
            )
        try:
            data = response.json()
        except ValueError as e:
            raise runner.ResponseError(f"Response is not JSON: {e}") from e
        if not isinstance(data, dict):
            raise runner.ResponseError(f"Response is not a GraphQL response: {data!r}")
        errors = data.get("errors")
        if isinstance(errors, list) and len(errors) > 0:
            raise runner.ResponseError(f"Response errors: {errors}")
        return data

    def _sent_request(
        self, request: api_request.APIRequest, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        """Sends an API request as JSON."""
        with httpx.Client(proxy=self._proxy, verify=self._verify) as client:
            return client.post(
                self.endpoint,
                json=request.data,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )
