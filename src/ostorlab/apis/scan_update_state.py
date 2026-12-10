"""Update scan state request."""

import json
from typing import Any

from ostorlab.apis import request

AGENT_STORE_FIELDS = ("agentStoreToken", "agentStoreUrl")
AGENT_STORE_FIELDS_PLACEHOLDER = "{agent_store_fields}"
UNKNOWN_FIELD_ERROR = "Cannot query field"


def is_unknown_agent_store_field_error(error: Exception) -> bool:
    """Tells whether the scanner API refused a request because it does not know the agent store fields of a scan."""
    message = str(error)
    return UNKNOWN_FIELD_ERROR in message and any(
        field in message for field in AGENT_STORE_FIELDS
    )


class ScanUpdateStateAPIRequest(request.APIRequest):
    """State update mutation API request."""

    def __init__(
        self,
        scan_id: int,
        progress: str,
        full_details: bool = False,
        scanner_id: str | None = None,
        with_agent_store: bool = True,
    ) -> None:
        self._scan_id = scan_id
        self._progress = progress
        self._full_details = full_details
        self._scanner_id = scanner_id
        self._with_agent_store = with_agent_store

    @property
    def query(self) -> str:
        if self._full_details is True:
            query = """
            mutation UpdateScanState($scanId: Int!, $progress: String!, $scannerId: String) {
              updateScan(scanId: $scanId, progress: $progress, scannerId: $scannerId) {
                success
                message
                scan {
                  id
                  referenceScanId
                  progress
                  useExperimentalAgents
                  channel
                  {agent_store_fields}
                  asset {
                    __typename
                    ... on UrlAssetType { urls apiSchema apiSchemaUrl }
                    ... on Ipv4AssetType { host version mask }
                    ... on Ipv6AssetType { host version mask }
                    ... on IpAssetType { host version mask }
                    ... on AndroidApkAssetType { path contentUrl }
                    ... on DomainNameAssetType { name }
                    ... on AsnAssetType { asn }
                    ... on AndroidPackageNameAssetType { packageName }
                    ... on IosBundleIdAssetType { bundleId }
                    ... on IosTestflightAssetType { applicationUrl appName }
                    ... on AndroidAabAssetType { path contentUrl }
                    ... on IosIpaAssetType { path contentUrl }
                    ... on SourceCodeAssetType { path contentUrl language }
                    ... on FileAssetType { path contentUrl }
                    ... on TicketAssetType {
                      ticketId
                      ticketKey
                      title
                      description
                      ticketComments {
                        author
                        value
                      }
                    }
                    ... on HarmonyOsBundleNameAssetType { bundleName }
                    ... on HarmonyOsApkAssetType { path contentUrl }
                    ... on HarmonyOsAabAssetType { path contentUrl }
                    ... on HarmonyOsHapAssetType { path contentUrl }
                    ... on HarmonyOsAppAssetType { path contentUrl }
                    ... on HarmonyOsRpkAssetType { path contentUrl }
                    ... on NetworkAssetType { networks }
                    ... on AgentAssetType { key agentVersion: version gitLocation dockerLocation yamlFileLocation }
                    ... on RepositoryAssetType { provider repositoryUrl commitHash }
                    ... on RepositoryArchiveAssetType { path contentUrl }
                    ... on MultiAssetsAssetType {
                      files { __typename path contentUrl }
                      androidPackageName { __typename packageName }
                      iosBundleId { __typename bundleId }
                      androidApk { __typename path contentUrl }
                      androidAab { __typename path contentUrl }
                      iosIpa { __typename path contentUrl }
                      harmonyosBundleName { __typename bundleName }
                      harmonyosApk { __typename path contentUrl }
                      harmonyosAab { __typename path contentUrl }
                      harmonyosHap { __typename path contentUrl }
                      harmonyosApp { __typename path contentUrl }
                      harmonyosRpk { __typename path contentUrl }
                      repositories { __typename provider repositoryUrl commitHash }
                      repositoryArchives { __typename path contentUrl }
                      urlAssets: urls { __typename urls }
                      ips { __typename host version mask }
                      ipv4s { __typename host version mask }
                      ipv6s { __typename host version mask }
                      apiSchemas { endpointUrl contentUrl }
                    }
                    ... on RisksAssetType {
                      risks {
                        description
                        rating
                        target {
                          __typename
                          ... on UrlAssetType { urls apiSchema apiSchemaUrl }
                          ... on Ipv4AssetType { host version mask }
                          ... on Ipv6AssetType { host version mask }
                          ... on IpAssetType { host version mask }
                          ... on AndroidApkAssetType { path contentUrl }
                          ... on DomainNameAssetType { name }
                          ... on AndroidPackageNameAssetType { packageName }
                          ... on IosBundleIdAssetType { bundleId }
                          ... on IosTestflightAssetType { applicationUrl appName }
                          ... on AndroidAabAssetType { path contentUrl }
                          ... on IosIpaAssetType { path contentUrl }
                          ... on SourceCodeAssetType { path contentUrl language }
                          ... on FileAssetType { path contentUrl }
                          ... on HarmonyOsBundleNameAssetType { bundleName }
                          ... on HarmonyOsApkAssetType { path contentUrl }
                          ... on HarmonyOsAabAssetType { path contentUrl }
                          ... on HarmonyOsHapAssetType { path contentUrl }
                          ... on HarmonyOsAppAssetType { path contentUrl }
                          ... on HarmonyOsRpkAssetType { path contentUrl }
                          ... on NetworkAssetType { networks }
                          ... on AgentAssetType { key agentVersion: version gitLocation dockerLocation yamlFileLocation }
                          ... on RepositoryAssetType { provider repositoryUrl commitHash }
                          ... on RepositoryArchiveAssetType { path contentUrl }
                        }
                      }
                    }
                    ... on RiskAssetType { 
                      description 
                      rating 
                      target {
                        __typename
                        ... on UrlAssetType { urls apiSchema apiSchemaUrl }
                        ... on Ipv4AssetType { host version mask }
                        ... on Ipv6AssetType { host version mask }
                        ... on IpAssetType { host version mask }
                        ... on AndroidApkAssetType { path contentUrl }
                        ... on DomainNameAssetType { name }
                        ... on AndroidPackageNameAssetType { packageName }
                        ... on IosBundleIdAssetType { bundleId }
                        ... on IosTestflightAssetType { applicationUrl appName }
                        ... on AndroidAabAssetType { path contentUrl }
                        ... on IosIpaAssetType { path contentUrl }
                        ... on SourceCodeAssetType { path contentUrl language }
                        ... on FileAssetType { path contentUrl }
                        ... on HarmonyOsBundleNameAssetType { bundleName }
                        ... on HarmonyOsApkAssetType { path contentUrl }
                        ... on HarmonyOsAabAssetType { path contentUrl }
                        ... on HarmonyOsHapAssetType { path contentUrl }
                        ... on HarmonyOsAppAssetType { path contentUrl }
                        ... on HarmonyOsRpkAssetType { path contentUrl }
                        ... on NetworkAssetType { networks }
                        ... on AgentAssetType { key agentVersion: version gitLocation dockerLocation yamlFileLocation }
                        ... on RepositoryAssetType { provider repositoryUrl commitHash }
                        ... on RepositoryArchiveAssetType { path contentUrl }
                      }
                    }
                  }
                  agentGroup {
                    key
                    agents {
                      key
                      version
                      replicas
                      caps
                      cyclicProcessingLimit
                      depthProcessingLimit
                      inSelectors
                      serviceName
                      openPorts {
                        srcPort
                        destPort
                      }
                      args {
                        name
                        type
                        value
                      }
                    }
                  }
                }
              }
            }
            """
            agent_store_fields = (
                " ".join(AGENT_STORE_FIELDS) if self._with_agent_store is True else ""
            )
            return query.replace(AGENT_STORE_FIELDS_PLACEHOLDER, agent_store_fields)
        else:
            return """
            mutation UpdateScanState($scanId: Int!, $progress: String!, $scannerId: String) {
              updateScan(scanId: $scanId, progress: $progress, deviceId: null, scannerId: $scannerId) {
                success
                message
                scan {
                  id
                  progress
                }
              }
            }
            """

    @property
    def data(self) -> dict[str, Any] | None:
        return {
            "query": self.query,
            "variables": json.dumps(
                {
                    "scanId": self._scan_id,
                    "progress": self._progress,
                    "scannerId": self._scanner_id,
                }
            ),
        }
