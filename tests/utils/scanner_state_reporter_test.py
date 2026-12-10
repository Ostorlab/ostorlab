"""Testing module for the scanner state reporter class."""

import json
from importlib import metadata
from urllib import parse

import httpx
import pytest
import pytest_httpx
import pytest_mock

from ostorlab.apis.runners import runner
from ostorlab.utils import scanner_state_reporter
from ostorlab.utils.definitions import ScannerState

GRAPHQL_ENDPOINT = "https://re.example.com/apis/graphql"
STATE_REPORTED_RESPONSE = {
    "data": {
        "addScannerState": {
            "scannerState": {"scanId": 1, "scanner": {"id": "1"}},
        }
    }
}
GRAPHQL_CORE_2_UNKNOWN_FIELD_ERROR = (
    'Variable "$scannerState" got invalid value {"oxoVersion": "1.0.0"}.\n'
    'In field "oxoVersion": Unknown field.\n'
    'In field "publicKeyFingerprint": Unknown field.'
)
GRAPHQL_CORE_3_UNKNOWN_FIELD_ERROR = (
    "Variable '$scannerState' got invalid value {'oxoVersion': '1.0.0'}; "
    "Field 'oxoVersion' is not defined by type 'ScannerStateInputType'."
)


class Memory:
    percent: float = 10
    total: int = 33454317568


class Disk:
    percent: float = 50.0
    total: int = 107374182400  # 100 GB in bytes


def testReportMethod_whenCalled_updateValuesCorrectly(
    mocker: pytest_mock.MockerFixture,
) -> None:
    """Test the report method to ensure that the values filled from the private capture_state method are correct."""
    runner_mock = mocker.patch(
        "ostorlab.apis.runners.authenticated_runner.AuthenticatedAPIRunner"
    )
    mocker.patch("psutil.cpu_percent", return_value=10)
    mocker.patch("psutil.cpu_count", return_value=10)
    mocker.patch("psutil.virtual_memory", return_value=Memory())
    mocker.patch("psutil.disk_usage", return_value=Disk())
    api_request_mock = mocker.patch(
        "ostorlab.apis.add_scanner_state.AddScannerStateAPIRequest"
    )
    state = ScannerState(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        scan_id=1,
        cpu_load=10,
        total_cpu=10,
        memory_load=10,
        total_memory=31,
        hostname="",
        ip="",
        disk_usage=50.0,
        total_disk=100,
        oxo_version=metadata.version("ostorlab"),
    )
    report = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="",
        ip="",
        reporting_engine_api_key="reporting-engine-api-key",
    )
    report.scan_id = 1

    report.report()

    runner_mock.assert_called_once_with(
        api_key="reporting-engine-api-key", endpoint=None
    )
    runner_mock.return_value.execute.assert_called_once()
    assert api_request_mock.call_args.kwargs["state"] == state


def testScannerIdProperty_whenAccessed_returnsConstructorValue() -> None:
    """The scanner_id property should expose the value passed at construction."""
    report = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD", hostname="", ip=""
    )

    assert report.scanner_id == "GGBD-DJJD-DKJK-DJDD"


def _reported_scanner_states(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> list[dict[str, object]]:
    return [
        json.loads(parse.parse_qs(request.content.decode())["variables"][0])[
            "scannerState"
        ]
        for request in httpx_mock.get_requests()
    ]


@pytest.fixture(name="psutil_state")
def fixture_psutil_state(mocker: pytest_mock.MockerFixture) -> None:
    mocker.patch("psutil.cpu_percent", return_value=10)
    mocker.patch("psutil.cpu_count", return_value=10)
    mocker.patch("psutil.virtual_memory", return_value=Memory())
    mocker.patch("psutil.disk_usage", return_value=Disk())


@pytest.mark.usefixtures("psutil_state")
def testReport_whenPublicKeyFingerprintIsSet_shouldSendOxoVersionAndFingerprint(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    httpx_mock.add_response(url=GRAPHQL_ENDPOINT, json=STATE_REPORTED_RESPONSE)
    reporter = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="scanner-host",
        ip="10.0.0.1",
        reporting_engine_api_key="reporting-engine-api-key",
        api_url=GRAPHQL_ENDPOINT,
        public_key_fingerprint="0123456789abcdef",
    )

    reporter.report()

    reported_states = _reported_scanner_states(httpx_mock)
    assert len(reported_states) == 1
    assert reported_states[0]["oxoVersion"] == metadata.version("ostorlab")
    assert reported_states[0]["publicKeyFingerprint"] == "0123456789abcdef"


@pytest.mark.usefixtures("psutil_state")
def testReport_whenNoPublicKeyFingerprint_shouldSendOxoVersionWithoutFingerprint(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    httpx_mock.add_response(url=GRAPHQL_ENDPOINT, json=STATE_REPORTED_RESPONSE)
    reporter = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="scanner-host",
        ip="10.0.0.1",
        reporting_engine_api_key="reporting-engine-api-key",
        api_url=GRAPHQL_ENDPOINT,
    )

    reporter.report()

    reported_states = _reported_scanner_states(httpx_mock)
    assert len(reported_states) == 1
    assert reported_states[0]["oxoVersion"] == metadata.version("ostorlab")
    assert "publicKeyFingerprint" not in reported_states[0]


@pytest.mark.usefixtures("psutil_state")
@pytest.mark.parametrize(
    "error_message",
    [GRAPHQL_CORE_2_UNKNOWN_FIELD_ERROR, GRAPHQL_CORE_3_UNKNOWN_FIELD_ERROR],
)
def testReport_whenReportingEngineRejectsCapabilityFields_shouldReportWithoutThemFromThenOn(
    httpx_mock: pytest_httpx.HTTPXMock, error_message: str
) -> None:
    httpx_mock.add_response(
        url=GRAPHQL_ENDPOINT,
        json={"errors": [{"message": error_message}]},
    )
    httpx_mock.add_response(url=GRAPHQL_ENDPOINT, json=STATE_REPORTED_RESPONSE)
    httpx_mock.add_response(url=GRAPHQL_ENDPOINT, json=STATE_REPORTED_RESPONSE)
    reporter = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="scanner-host",
        ip="10.0.0.1",
        reporting_engine_api_key="reporting-engine-api-key",
        api_url=GRAPHQL_ENDPOINT,
        public_key_fingerprint="0123456789abcdef",
    )

    reporter.report()
    reporter.report()

    reported_states = _reported_scanner_states(httpx_mock)
    assert len(reported_states) == 3
    assert reported_states[0]["publicKeyFingerprint"] == "0123456789abcdef"
    assert all(
        "oxoVersion" not in state and "publicKeyFingerprint" not in state
        for state in reported_states[1:]
    )
    assert all(state["hostname"] == "scanner-host" for state in reported_states)


@pytest.mark.usefixtures("psutil_state")
def testReport_whenReportingEngineRejectsStateForAnotherReason_shouldRaiseWithoutRetrying(
    httpx_mock: pytest_httpx.HTTPXMock,
) -> None:
    httpx_mock.add_response(
        url=GRAPHQL_ENDPOINT,
        status_code=httpx.codes.BAD_REQUEST,
        json={
            "errors": [
                {
                    "message": 'Variable "$scannerState" got invalid value '
                    '{"oxoVersion": "1.0.0"}.\nIn field "scannerUuid": Expected type "UUID".'
                }
            ]
        },
    )
    reporter = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="scanner-host",
        ip="10.0.0.1",
        reporting_engine_api_key="reporting-engine-api-key",
        api_url=GRAPHQL_ENDPOINT,
        public_key_fingerprint="0123456789abcdef",
    )

    with pytest.raises(runner.ResponseError):
        reporter.report()

    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.usefixtures("psutil_state")
def testReport_whenOxoVersionIsUnavailable_shouldReportStateWithoutOxoVersion(
    httpx_mock: pytest_httpx.HTTPXMock, mocker: pytest_mock.MockerFixture
) -> None:
    mocker.patch(
        "importlib.metadata.version", side_effect=metadata.PackageNotFoundError
    )
    httpx_mock.add_response(url=GRAPHQL_ENDPOINT, json=STATE_REPORTED_RESPONSE)
    reporter = scanner_state_reporter.ScannerStateReporter(
        scanner_id="GGBD-DJJD-DKJK-DJDD",
        hostname="scanner-host",
        ip="10.0.0.1",
        reporting_engine_api_key="reporting-engine-api-key",
        api_url=GRAPHQL_ENDPOINT,
        public_key_fingerprint="0123456789abcdef",
    )

    reporter.report()

    reported_states = _reported_scanner_states(httpx_mock)
    assert len(reported_states) == 1
    assert "oxoVersion" not in reported_states[0]
    assert reported_states[0]["publicKeyFingerprint"] == "0123456789abcdef"
