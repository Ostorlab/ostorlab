"""Reporter logic to read the scanner state periodically and send it to the backend."""

import dataclasses
from importlib import metadata
from typing import Optional

from ostorlab.apis import add_scanner_state
from ostorlab.apis.runners import authenticated_runner
from ostorlab.apis.runners import runner as api_runner
from ostorlab.utils import definitions


class ScannerStateReporter:
    """Reporter collects information about the current scanner."""

    def __init__(
        self,
        scanner_id: str,
        hostname: str,
        ip: Optional[str],
        reporting_engine_api_key: str | None = None,
        api_url: str | None = None,
        public_key_fingerprint: str | None = None,
    ) -> None:
        self._scanner_id = scanner_id
        self.scan_id: Optional[int] = None
        self._hostname = hostname
        self._ip = ip
        self._reporting_engine_api_key = reporting_engine_api_key
        self._api_url = api_url
        self._public_key_fingerprint = public_key_fingerprint
        self._reports_version = True
        try:
            self._oxo_version: str | None = metadata.version("ostorlab")
        except metadata.PackageNotFoundError:
            self._oxo_version = None

    @property
    def scanner_id(self) -> str:
        """The unique identifier of this scanner."""
        return self._scanner_id

    def _capture_state(self) -> definitions.ScannerState:
        """Capture current scanner state."""
        try:
            import psutil

            state = definitions.ScannerState(
                scanner_id=self._scanner_id,
                scan_id=self.scan_id,
                cpu_load=psutil.cpu_percent(interval=1, percpu=False),
                total_cpu=psutil.cpu_count(),
                memory_load=psutil.virtual_memory().percent,
                total_memory=psutil.virtual_memory().total >> 30,  # total memory in GB
                hostname=self._hostname,
                ip=self._ip,
                disk_usage=psutil.disk_usage("/").percent,
                total_disk=psutil.disk_usage("/").total >> 30,  # total disk in GB
            )
        except ImportError:
            state = definitions.ScannerState(
                scanner_id=self._scanner_id,
                scan_id=self.scan_id,
                cpu_load=0,
                total_cpu=0,
                memory_load=0,
                total_memory=0,  # total memory in GB
                hostname=self._hostname,
                ip=self._ip,
            )

        return state

    def _report_state(self, state: definitions.ScannerState) -> None:
        runner = authenticated_runner.AuthenticatedAPIRunner(
            api_key=self._reporting_engine_api_key,
            endpoint=self._api_url,
        )
        _ = runner.execute(add_scanner_state.AddScannerStateAPIRequest(state=state))

    def report(self) -> None:
        """Capture the current state of the scanner and persist it.

        Stops sending the oxo version and key fingerprint once the Reporting Engine rejects them as unknown fields.
        """
        state = self._capture_state()
        if self._reports_version is False:
            self._report_state(state)
            return
        try:
            self._report_state(
                dataclasses.replace(
                    state,
                    oxo_version=self._oxo_version,
                    public_key_fingerprint=self._public_key_fingerprint,
                )
            )
        except api_runner.ResponseError as e:
            if "Unknown field" not in str(e) and "is not defined by type" not in str(e):
                raise
            self._reports_version = False
            self._report_state(state)
