"""Unittest for lite local runtime."""

import logging

import docker
import httpx
import pytest
import pytest_httpx
from docker.models import services as services_model
from pytest_mock import plugin

import ostorlab
from ostorlab.agent import definitions as agent_definitions
from ostorlab.assets import ipv4
from ostorlab.runtimes import definitions
from ostorlab.runtimes.lite_local import agent_runtime
from ostorlab.runtimes.lite_local import runtime as lite_local_runtime
from ostorlab.utils import definitions as utils_definitions


def container_name_mock(name: str) -> str:
    del name
    return "name"


@pytest.mark.docker
def testRuntimeScanStop_whenScanIdIsValid_RemovesScanService(
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the scan stop method when there are local scans available.
    Gets the docker services and checks for those with ostorlab.universe
    as one of the labels to find the service with the given scan id.
    Removes the scan service matching the provided id.
    """

    def docker_services() -> list[services_model.Service]:
        """Method for mocking the services list response."""

        services = [
            {
                "ID": "0099i5n1y3gycuekvksyqyxav",
                "CreatedAt": "2021-12-27T13:37:02.795789947Z",
                "Spec": {"Labels": {"ostorlab.universe": "1"}},
            },
            {
                "ID": "0099i5n1y3gycuekvksyqyxav",
                "CreatedAt": "2021-12-27T13:37:02.795789947Z",
                "Spec": {"Labels": {"ostorlab.universe": "9999"}},
            },
        ]

        return [services_model.Service(attrs=service) for service in services]

    mocker.patch(
        "docker.DockerClient.services", return_value=services_model.ServiceCollection()
    )

    mocker.patch("docker.DockerClient.services.list", side_effect=docker_services)
    mocker.patch("docker.models.networks.NetworkCollection.list", return_value=[])
    mocker.patch("docker.models.configs.ConfigCollection.list", return_value=[])

    docker_service_remove = mocker.patch(
        "docker.models.services.Service.remove", return_value=None
    )
    lite_local_runtime.LiteLocalRuntime(
        scan_id="1",
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="top",
        network="privnet",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    ).stop(scan_id="1")

    docker_service_remove.assert_called_once()


@pytest.mark.docker
def testRuntimeScanStop_whenScanIdIsInvalid_DoesNotRemoveAnyService(
    mocker: plugin.MockerFixture, db_engine_path: str
) -> None:
    """Unittest for the scan stop method when the scan id is invalid.
    Gets the docker services and checks for those with ostorlab.universe
    as one of the labels to find the service with the given scan id.
    Does not remove any service.
    """

    def docker_services() -> list[services_model.Service]:
        """Method for mocking the services list response."""

        services = [
            {
                "ID": "0099i5n1y3gycuekvksyqyxav",
                "CreatedAt": "2021-12-27T13:37:02.795789947Z",
                "Spec": {"Labels": {"ostorlab.universe": "1"}},
            },
            {
                "ID": "0099i5n1y3gycuekvksyqyxav",
                "CreatedAt": "2021-12-27T13:37:02.795789947Z",
                "Spec": {"Labels": {"ostorlab.universe": "2"}},
            },
        ]

        return [services_model.Service(attrs=service) for service in services]

    mocker.patch(
        "docker.DockerClient.services", return_value=services_model.ServiceCollection()
    )
    mocker.patch("docker.DockerClient.services.list", side_effect=docker_services)
    mocker.patch("docker.models.networks.NetworkCollection.list", return_value=[])
    mocker.patch("docker.models.configs.ConfigCollection.list", return_value=[])

    docker_service_remove = mocker.patch(
        "docker.models.services.Service.remove", return_value=None
    )

    lite_local_runtime.LiteLocalRuntime(
        scan_id="1",
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        network="privnet",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    ).stop(scan_id="9999")

    docker_service_remove.assert_not_called()


@pytest.mark.docker
def testRuntimeScanStop_whenMatchingVolumeExists_removesOnlyScanVolume(
    mocker: plugin.MockerFixture,
) -> None:
    """Stopping a scan should remove only volumes labeled for that scan."""
    matching_volume = mocker.MagicMock(
        name="matching_volume",
        attrs={"Labels": {"ostorlab.universe": "1"}},
    )
    other_volume = mocker.MagicMock(
        name="other_volume",
        attrs={"Labels": {"ostorlab.universe": "9999"}},
    )

    mocker.patch(
        "docker.DockerClient.services", return_value=services_model.ServiceCollection()
    )
    mocker.patch("docker.DockerClient.services.list", return_value=[])
    mocker.patch("docker.models.networks.NetworkCollection.list", return_value=[])
    mocker.patch("docker.models.configs.ConfigCollection.list", return_value=[])
    mocker.patch(
        "docker.models.volumes.VolumeCollection.list",
        return_value=[matching_volume, other_volume],
    )

    lite_local_runtime.LiteLocalRuntime(
        scan_id="1",
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        network="privnet",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    ).stop(scan_id="1")

    matching_volume.remove.assert_called_once_with(force=True)
    other_volume.remove.assert_not_called()


def testLiteLocalRuntimeList_whenStateIsProvided_acceptsStateParameter(
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure LiteLocalRuntime.list() accepts the state parameter without TypeError."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())
    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="1",
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        network="privnet",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    )
    with pytest.raises(NotImplementedError):
        runtime.list(state="done")


def testLiteLocalCreateAgentService_whenAgentDefAndAgentSettingsAreNotEmpty_serviceCreatedWithAgentSettings(
    mocker: plugin.MockerFixture,
) -> None:
    """Test creation of the agent service : Case where agent definitions & agent settings have different values for
    some attributes, the agent settings values should override.
    """
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        mounts=["def_mount1", "def_mount2"],
        mem_limit=420000,
        service_name="complex_long_name_special_duplicate_duplicate_name_agent_def",
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )

    docker_client = docker.from_env()

    agent_settings = definitions.AgentSettings(
        key="agent/org/name",
        mounts=["settings_mount1"],
        mem_limit=700000,
        restart_policy="on-failure",
        constraints=["constraint1"],
    )

    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )
    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    kwargs = create_service_mock.call_args.kwargs
    # assert arguments were overridden by the agent settings.
    assert kwargs["resources"]["Limits"]["MemoryBytes"] == 700000
    assert kwargs["mounts"] == ["settings_mount1"]
    assert kwargs["restart_policy"]["Condition"] == "on-failure"
    assert len(kwargs["name"]) < 63
    assert (
        kwargs["name"] == "complex_long_name_special_duplicate_duplicate_name_agent_def"
    )
    assert kwargs["container_labels"] == {"ostorlab.scan_id": "42"}


def testLiteLocalCreateAgentService_whenAgentHasOpenPort_serviceCreatedWithBothTcpAndUdp(
    mocker: plugin.MockerFixture,
) -> None:
    """Each declared open port must be published on both tcp and udp (e.g. so the
    proxy agent's WireGuard udp transport is reachable on the same port number as its
    tcp http proxy)."""
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        restart_policy="",
        open_ports=[utils_definitions.PortMapping(20000, 56813)],
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch(
        "ostorlab.runtimes.definitions.AgentSettings.container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )
    docker_client = docker.from_env()
    agent_settings = definitions.AgentSettings(key="agent/org/name")

    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )
    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    ports = create_service_mock.call_args.kwargs["endpoint_spec"]["Ports"]
    published_56813 = [port for port in ports if port["PublishedPort"] == 56813]
    assert {port["Protocol"] for port in published_56813} == {"tcp", "udp"}
    assert all(port["TargetPort"] == 20000 for port in published_56813)


def testLiteLocalCreateAgentService_whenAgentDefAndAgentSettingsCapsAreNotEmpty_serviceCreatedwithAgentSettings(
    mocker: plugin.MockerFixture,
) -> None:
    """Test creation of the agent service : Case where agent definitions & agent settings have different values for
    some attributes, the agent settings values should override.
    """
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        mounts=["def_mount1", "def_mount2"],
        mem_limit=420000,
        service_name="my_service",
        restart_policy="",
        caps=["NET_ADMIN"],
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )

    docker_client = docker.from_env()

    agent_settings = definitions.AgentSettings(
        key="agent/org/name",
        mounts=["settings_mount1"],
        mem_limit=700000,
        restart_policy="on-failure",
        constraints=["constraint1"],
    )

    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )
    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    kwargs = create_service_mock.call_args.kwargs
    # assert arguments were overridden by the agent settings.
    assert kwargs["resources"]["Limits"]["MemoryBytes"] == 700000
    assert kwargs["mounts"] == ["settings_mount1"]
    assert kwargs["restart_policy"]["Condition"] == "on-failure"
    assert "my_service" in kwargs["name"]
    assert kwargs["cap_add"] == ["NET_ADMIN"]


def testLiteLocalCreateAgentService_whenReplicasProvided_serviceCreatedWithReplicas(
    mocker: plugin.MockerFixture,
) -> None:
    """Test creation of the agent service : Case where agent definitions & agent settings have different values for
    some attributes, the agent settings values should override.
    """
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        mounts=["def_mount1", "def_mount2"],
        mem_limit=420000,
        service_name="complex_long_name_special_duplicate_duplicate_name_agent_def",
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )

    docker_client = docker.from_env()

    agent_settings = definitions.AgentSettings(
        key="agent/org/name",
        mounts=["settings_mount1"],
        mem_limit=700000,
        restart_policy="on-failure",
        constraints=["constraint1"],
    )

    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )
    runtime_agent.create_agent_service(
        network_name="test", extra_configs=[], replicas=3
    )

    kwargs = create_service_mock.call_args.kwargs
    assert kwargs["mode"] == {"replicated": {"Replicas": 3}}


def testLiteLocalCreateAgentService_whenServiceNameIsSet_serviceNameInjectedAsEnvVar(
    mocker: plugin.MockerFixture,
) -> None:
    """SERVICE_NAME env var must equal the docker service name so agents can label GCP logs."""
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        service_name="my_explicit_service",
        mounts=[],
        mem_limit=420000,
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    docker_client = mocker.MagicMock()
    agent_settings = definitions.AgentSettings(key="agent/org/name")
    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )
    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    kwargs = docker_client.services.create.call_args.kwargs
    service_name = kwargs["name"]
    assert f"SERVICE_NAME={service_name}" in kwargs["env"]


def testLiteLocalCreateAgentService_whenAgentServiceCreated_addsMachineNameAndUniverseToEnv(
    mocker: plugin.MockerFixture,
) -> None:
    """Test creation of the agent service includes HOST_HOSTNAME and UNIVERSE in env."""
    mock_host_hostname = "test-mocked-hostname"
    mocker.patch("docker.DockerClient.info", return_value={"Name": mock_host_hostname})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        mounts=["def_mount1"],
        mem_limit=420000,
        service_name="test",
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings"
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config"
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config"
    )
    mocker.patch(
        "ostorlab.runtimes.definitions.AgentSettings.container_image",
        new_callable=mocker.PropertyMock,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )
    mock_docker_client = docker.from_env()
    agent_settings = definitions.AgentSettings(key="agent/org/name")
    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        mock_docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    )

    runtime_agent.create_agent_service(
        network_name="test", extra_configs=[], replicas=3
    )

    create_service_mock.assert_called_once()
    kwargs = create_service_mock.call_args.kwargs
    env_vars = kwargs.get("env", [])
    assert kwargs.get("mode") == {"replicated": {"Replicas": 3}}
    assert any(env.startswith("UNIVERSE") for env in env_vars), (
        "UNIVERSE not found in env variables"
    )
    assert f"HOST_HOSTNAME={mock_host_hostname}" in env_vars


def testLiteLocalCreateAgentService_whenContainerLabelsProvided_mergesIntoContainerLabels(
    mocker: plugin.MockerFixture,
) -> None:
    """Container labels should be merged into the container_labels dict when provided."""
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        mounts=[],
        mem_limit=None,
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings"
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config"
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config"
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )

    docker_client = docker.from_env()
    agent_settings = definitions.AgentSettings(key="agent/org/name")
    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={"ostorlab.reference_scan_id": "ref-123"},
    )
    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    kwargs = create_service_mock.call_args.kwargs
    assert kwargs["container_labels"]["ostorlab.reference_scan_id"] == "ref-123"
    assert kwargs["container_labels"]["ostorlab.scan_id"] == "42"


def testCreateScanVolumeMounts_whenVolumeIsMissing_createsSharedScanVolumeMounts(
    mocker: plugin.MockerFixture,
) -> None:
    """Missing shared scan volumes should be created and mounted per scan."""
    mock_docker_client = mocker.MagicMock()
    mock_docker_client.info.return_value = {"Name": "host"}
    mock_docker_client.volumes.get.side_effect = [
        docker.errors.NotFound("missing"),
        mocker.MagicMock(),
    ]
    create_volume_mock = mock_docker_client.volumes.create
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mount_mock = mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.docker_types_services.Mount",
        side_effect=[
            mocker.Mock(spec=docker.types.Mount),
            mocker.Mock(spec=docker.types.Mount),
        ],
    )

    runtime_agent = agent_runtime.AgentRuntime(
        ostorlab.runtimes.definitions.AgentSettings(key="agent/org/name"),
        "scan-42",
        mock_docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )

    mounts = runtime_agent.create_scan_volume_mounts(
        [
            utils_definitions.Volume(
                name="repository_code", path="/code", read_only=False
            ),
            utils_definitions.Volume(name="shared_cache", path="/cache"),
        ]
    )

    assert len(mounts) == 2
    assert all(isinstance(mount, docker.types.Mount) for mount in mounts)
    mock_docker_client.volumes.get.assert_any_call("repository_code_scan-42")
    mock_docker_client.volumes.get.assert_any_call("shared_cache_scan-42")
    create_volume_mock.assert_called_once_with(
        name="repository_code_scan-42",
        labels={"ostorlab.universe": "scan-42"},
    )
    assert mount_mock.call_args_list[0].kwargs == {
        "target": "/code",
        "source": "repository_code_scan-42",
        "type": "volume",
        "read_only": False,
    }


def testLiteLocalRuntimeInit_always_setsMaxPoolSize(
    mocker: plugin.MockerFixture,
) -> None:
    """Test LiteLocalRuntime initializes docker client with increased pool size."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mock_from_env = mocker.patch("docker.from_env")

    lite_local_runtime.LiteLocalRuntime(
        scan_id="1",
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        network="privnet",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
    )
    mock_from_env.assert_called_once_with(max_pool_size=100)


def testLiteLocalRuntimeScan_whenAssetsProvidedAndAgentMissing_usesDefaultSettings(
    mocker: plugin.MockerFixture,
) -> None:
    """Test that scan calls _inject_assets with None when assets are provided but cloud_inject_asset is missing."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())

    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="test_scan",
        bus_url="amqp://guest:guest@localhost:5672/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="ostorlab_test",
        network="test_network",
        redis_url="redis://localhost:6379",
        tracing_collector_url="http://localhost:14268/api/traces",
    )

    agent_group = definitions.AgentGroupDefinition(agents=[])
    assets = [ipv4.IPv4(host="8.8.8.8", mask="32")]

    mocker.patch.object(runtime, "_start_agents")
    mocker.patch.object(runtime, "_check_agents_healthy", return_value=True)
    mock_inject = mocker.patch.object(runtime, "_inject_assets")

    runtime.scan(title="test", agent_group_definition=agent_group, assets=assets)

    mock_inject.assert_called_once()
    _, kwargs = mock_inject.call_args
    assert kwargs["agent_settings"] is None


def testLiteLocalRuntimeScan_whenAssetsProvidedAndAgentPresent_callsInjectAssets(
    mocker: plugin.MockerFixture,
) -> None:
    """Test that scan calls _inject_assets when assets and cloud_inject_asset are provided."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())

    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="test_scan",
        bus_url="amqp://guest:guest@localhost:5672/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="ostorlab_test",
        network="test_network",
        redis_url="redis://localhost:6379",
        tracing_collector_url="http://localhost:14268/api/traces",
    )

    agent_settings = definitions.AgentSettings(key="agent/ostorlab/cloud_inject_asset")
    agent_group = definitions.AgentGroupDefinition(agents=[agent_settings])
    assets = [ipv4.IPv4(host="8.8.8.8", mask="32")]

    mocker.patch.object(runtime, "_start_agents")
    mocker.patch.object(runtime, "_check_agents_healthy", return_value=True)
    mock_inject = mocker.patch.object(runtime, "_inject_assets")

    runtime.scan(title="test", agent_group_definition=agent_group, assets=assets)

    mock_inject.assert_called_once_with(assets=assets, agent_settings=agent_settings)


def testLiteLocalRuntimeInjectAssets_always_createsVolumeAndStartsAgent(
    mocker: plugin.MockerFixture,
) -> None:
    """Test that _inject_assets creates a volume and starts the agent."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())

    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="test_scan",
        bus_url="amqp://guest:guest@localhost:5672/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="ostorlab_test",
        network="test_network",
        redis_url="redis://localhost:6379",
        tracing_collector_url="http://localhost:14268/api/traces",
    )

    agent_settings = definitions.AgentSettings(key="agent/ostorlab/cloud_inject_asset")
    assets = [ipv4.IPv4(host="8.8.8.8", mask="32")]

    mock_create_volume = mocker.patch("ostorlab.utils.volumes.create_volume")
    mock_start_agent = mocker.patch.object(runtime, "_start_agent")

    runtime._inject_assets(assets=assets, agent_settings=agent_settings)

    mock_create_volume.assert_called_once()
    mock_start_agent.assert_called_once()
    _args, kwargs = mock_start_agent.call_args
    assert kwargs["agent"] == agent_settings
    assert any(m["Target"] == "/asset" for m in kwargs["extra_mounts"])


def testLiteLocalRuntimeInjectAssets_whenAgentSettingsNone_usesDefaultSettings(
    mocker: plugin.MockerFixture,
) -> None:
    """Test that _inject_assets uses default settings when agent_settings is None."""
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())

    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="test_scan",
        bus_url="amqp://guest:guest@localhost:5672/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="ostorlab_test",
        network="test_network",
        redis_url="redis://localhost:6379",
        tracing_collector_url="http://localhost:14268/api/traces",
    )

    assets = [ipv4.IPv4(host="8.8.8.8", mask="32")]

    mock_create_volume = mocker.patch("ostorlab.utils.volumes.create_volume")
    mock_start_agent = mocker.patch.object(runtime, "_start_agent")

    runtime._inject_assets(assets=assets, agent_settings=None)

    mock_create_volume.assert_called_once()
    mock_start_agent.assert_called_once()
    _args, kwargs = mock_start_agent.call_args
    assert kwargs["agent"].key == "agent/ostorlab/inject_asset"
    assert kwargs["agent"].restart_policy == "none"


def testLiteLocalCreateAgentService_always_healthcheckProbesEveryStartIntervalWhileStarting(
    mocker: plugin.MockerFixture,
) -> None:
    """The agent service healthcheck is probed every 2 seconds during a 60 seconds start
    period, then every 60 seconds once the container is healthy."""
    mocker.patch("docker.DockerClient.info", return_value={"Name": "test-host"})
    agent_def = agent_definitions.AgentDefinition(
        name="agent_name_from_def",
        restart_policy="",
        open_ports=[],
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch(
        "ostorlab.runtimes.definitions.AgentSettings.container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    create_service_mock = mocker.patch(
        "docker.models.services.ServiceCollection.create", return_value=None
    )
    docker_client = docker.from_env()
    agent_settings = definitions.AgentSettings(key="agent/org/name")
    runtime_agent = agent_runtime.AgentRuntime(
        agent_settings,
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )

    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    healthcheck = create_service_mock.call_args.kwargs["healthcheck"]
    assert healthcheck["StartPeriod"] == 60 * 1000000000
    assert healthcheck["StartInterval"] == 2 * 1000000000
    assert healthcheck["Interval"] == 60 * 1000000000


def testLiteLocalRuntimeCheckAgentsHealthy_whenAgentServiceRetriesExhausted_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    """Exhausted service retries fail the Lite Local agent health check."""
    for check in (
        "is_docker_installed",
        "is_sys_arch_supported",
        "is_user_permitted",
        "is_docker_working",
        "is_swarm_initialized",
    ):
        mocker.patch(
            f"ostorlab.cli.docker_requirements_checker.{check}", return_value=True
        )
    docker_client = mocker.MagicMock()
    mocker.patch("docker.from_env", return_value=docker_client)
    sleep = mocker.patch("time.sleep")
    runtime = lite_local_runtime.LiteLocalRuntime(
        scan_id="480851",
        bus_url="amqp://localhost/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="test",
        network="test_net",
        redis_url="redis://localhost/",
        tracing_collector_url="http://localhost:14268/api/traces",
    )
    unhealthy_service = mocker.MagicMock()
    unhealthy_service.name = "agent_ostorlab_test"
    unhealthy_service.attrs = {
        "Spec": {
            "TaskTemplate": {"RestartPolicy": {"Condition": "any"}},
            "Mode": {"Replicated": {"Replicas": 1}},
        }
    }
    unhealthy_service.tasks.return_value = [{"Status": {"State": "starting"}}]
    docker_client.services.list.return_value = [unhealthy_service]

    assert runtime._check_agents_healthy() is False
    assert unhealthy_service.tasks.call_count == 20
    assert sleep.call_count == 19


def _create_lite_local_runtime(
    mocker: plugin.MockerFixture,
) -> lite_local_runtime.LiteLocalRuntime:
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_installed",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_sys_arch_supported",
        return_value=True,
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_user_permitted", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_docker_working", return_value=True
    )
    mocker.patch(
        "ostorlab.cli.docker_requirements_checker.is_swarm_initialized",
        return_value=True,
    )
    mocker.patch("docker.from_env", return_value=mocker.Mock())
    return lite_local_runtime.LiteLocalRuntime(
        scan_id="test_scan",
        bus_url="amqp://guest:guest@localhost:5672/",
        bus_vhost="/",
        bus_management_url="http://localhost:15672/",
        bus_exchange_topic="ostorlab_test",
        network="test_network",
        redis_url="redis://localhost:6379",
        tracing_collector_url="http://localhost:14268/api/traces",
    )


def testLiteLocalRuntimeScan_whenGroupHasStreamedInjectAsset_startsItOnceTheAgentQueuesAreBound(
    mocker: plugin.MockerFixture,
) -> None:
    """The streamed asset injection starts after the agents are healthy and their queues are bound."""
    runtime = _create_lite_local_runtime(mocker)
    streamed_inject_asset_settings = definitions.AgentSettings(
        key="agent/ostorlab/streamed_inject_asset"
    )
    agent_group = definitions.AgentGroupDefinition(
        agents=[
            definitions.AgentSettings(key="agent/ostorlab/nmap"),
            streamed_inject_asset_settings,
        ]
    )
    calls = mocker.Mock()
    mocker.patch.object(runtime, "_start_agents")
    calls.attach_mock(
        mocker.patch.object(runtime, "_check_agents_healthy", return_value=True),
        "check_agents_healthy",
    )
    mocker.patch.object(
        runtime,
        "_list_agent_queue_keys",
        return_value={"nmap_queue": {"v3.asset.ip.#"}},
    )
    calls.attach_mock(
        mocker.patch.object(runtime, "_wait_for_agent_queues"), "wait_for_queues"
    )
    calls.attach_mock(mocker.patch.object(runtime, "_start_agent"), "start_agent")

    runtime.scan(title="test", agent_group_definition=agent_group, assets=None)

    assert calls.mock_calls == [
        mocker.call.check_agents_healthy(),
        mocker.call.wait_for_queues({"nmap_queue": {"v3.asset.ip.#"}}),
        mocker.call.start_agent(streamed_inject_asset_settings, extra_configs=[]),
        mocker.call.check_agents_healthy(),
    ]


def testLiteLocalRuntimeScan_whenStreamedInjectAssetIsNotHealthy_stopsTheScan(
    mocker: plugin.MockerFixture,
) -> None:
    """A streamed asset injection that does not start stops the scan like any other agent."""
    runtime = _create_lite_local_runtime(mocker)
    agent_group = definitions.AgentGroupDefinition(
        agents=[definitions.AgentSettings(key="agent/ostorlab/streamed_inject_asset")]
    )
    mocker.patch.object(runtime, "_start_agents")
    mocker.patch.object(runtime, "_check_agents_healthy", side_effect=[True, False])
    mocker.patch.object(runtime, "_list_agent_queue_keys", return_value={})
    mocker.patch.object(runtime, "_wait_for_agent_queues")
    mocker.patch.object(runtime, "_start_agent")
    handle_scan_error_mock = mocker.patch.object(runtime, "_handle_scan_error")

    runtime.scan(title="test", agent_group_definition=agent_group, assets=None)

    handle_scan_error_mock.assert_called_once()


def testLiteLocalRuntimeScan_whenGroupHasNoStreamedInjectAsset_doesNotWaitForTheAgentQueues(
    mocker: plugin.MockerFixture,
) -> None:
    """Groups without the streamed asset injection start as before."""
    runtime = _create_lite_local_runtime(mocker)
    agent_group = definitions.AgentGroupDefinition(
        agents=[definitions.AgentSettings(key="agent/ostorlab/nmap")]
    )
    mocker.patch.object(runtime, "_start_agents")
    mocker.patch.object(runtime, "_check_agents_healthy", return_value=True)
    wait_for_queues_mock = mocker.patch.object(runtime, "_wait_for_agent_queues")
    start_agent_mock = mocker.patch.object(runtime, "_start_agent")

    runtime.scan(title="test", agent_group_definition=agent_group, assets=None)

    wait_for_queues_mock.assert_not_called()
    start_agent_mock.assert_not_called()


def testLiteLocalRuntimeStartAgents_whenGroupHasStreamedInjectAsset_doesNotStartIt(
    mocker: plugin.MockerFixture,
) -> None:
    """The streamed asset injection is left out of the agents started first."""
    runtime = _create_lite_local_runtime(mocker)
    nmap_settings = definitions.AgentSettings(key="agent/ostorlab/nmap")
    agent_group = definitions.AgentGroupDefinition(
        agents=[
            nmap_settings,
            definitions.AgentSettings(key="agent/ostorlab/streamed_inject_asset"),
        ]
    )
    start_agent_mock = mocker.patch.object(runtime, "_start_agent")

    runtime._start_agents(agent_group)

    start_agent_mock.assert_called_once_with(nmap_settings, extra_configs=[])


def testLiteLocalCreateAgentService_always_labelsTheServiceWithItsQueueKeys(
    mocker: plugin.MockerFixture,
) -> None:
    """The queue keys label lists the in selectors of the group, or else of the definition, as routing keys."""
    agent_def = agent_definitions.AgentDefinition(
        name="nmap",
        in_selectors=["v3.asset.ip", "v3.asset.domain_name"],
        restart_policy="",
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_agent_definition_from_label",
        return_value=agent_def,
    )
    mocker.patch.object(
        ostorlab.runtimes.definitions.AgentSettings,
        "container_image",
        property(container_name_mock),
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.update_agent_settings",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_settings_config",
        return_value=None,
    )
    mocker.patch(
        "ostorlab.runtimes.lite_local.agent_runtime.AgentRuntime.create_definition_config",
        return_value=None,
    )
    docker_client = mocker.MagicMock()
    runtime_agent = agent_runtime.AgentRuntime(
        definitions.AgentSettings(key="agent/ostorlab/nmap"),
        "42",
        docker_client,
        bus_url="bus",
        bus_vhost="/",
        bus_management_url="mgmt",
        bus_exchange_topic="topic",
        redis_url="redis://redis",
        tracing_collector_url="jaeger://localhost/",
        labels={},
    )

    runtime_agent.create_agent_service(network_name="test", extra_configs=[])

    labels = docker_client.services.create.call_args.kwargs["labels"]
    assert labels["ostorlab.queue_name"] == "nmap"
    assert labels["ostorlab.queue_keys"] == "v3.asset.ip.#,v3.asset.domain_name.#"


def testLiteLocalRuntimeListAgentQueueKeys_always_returnsTheKeysFromTheServiceLabels(
    mocker: plugin.MockerFixture,
) -> None:
    """Every agent service of the universe with keys gives its queue `<ostorlab.queue_name label>_queue` and its keys,
    whatever its docker service name."""
    runtime = _create_lite_local_runtime(mocker)
    services_list_mock = mocker.patch.object(
        runtime._docker_client.services,
        "list",
        return_value=(
            [
                mocker.Mock(
                    attrs={
                        "Spec": {
                            "Labels": {
                                "ostorlab.queue_name": "nmap",
                                "ostorlab.queue_keys": "v3.asset.ip.#,v3.asset.domain_name.#",
                            }
                        }
                    }
                ),
                mocker.Mock(
                    attrs={
                        "Spec": {
                            "Labels": {
                                "ostorlab.queue_name": "tracker",
                                "ostorlab.queue_keys": "",
                            }
                        }
                    }
                ),
                mocker.Mock(attrs={"Spec": {"Labels": {}}}),
            ]
        ),
    )

    queue_keys = runtime._list_agent_queue_keys()

    assert queue_keys == {"nmap_queue": {"v3.asset.ip.#", "v3.asset.domain_name.#"}}
    services_list_mock.assert_called_once_with(
        filters={"label": ["ostorlab.universe=test_scan", "ostorlab.queue_name"]}
    )


def testLiteLocalRuntimeWaitForAgentQueues_whenKeysAreBoundLater_returnsOnceAllAreBound(
    mocker: plugin.MockerFixture, httpx_mock: pytest_httpx.HTTPXMock
) -> None:
    """A declared queue with only part of its keys bound is waited for."""
    runtime = _create_lite_local_runtime(mocker)
    sleep_mock = mocker.patch("time.sleep")
    first_binding = {
        "source": "ostorlab_test",
        "destination": "nmap_queue",
        "destination_type": "queue",
        "routing_key": "v3.asset.ip.#",
    }
    httpx_mock.add_response(
        url="http://localhost:15672/api/bindings/%2F",
        json=[
            {
                "source": "",
                "destination": "nmap_queue",
                "destination_type": "queue",
                "routing_key": "nmap_queue",
            },
            first_binding,
        ],
    )
    httpx_mock.add_response(
        url="http://localhost:15672/api/bindings/%2F",
        json=[
            first_binding,
            first_binding | {"routing_key": "v3.asset.domain_name.#"},
        ],
    )

    runtime._wait_for_agent_queues(
        {"nmap_queue": {"v3.asset.ip.#", "v3.asset.domain_name.#"}}
    )

    assert len(httpx_mock.get_requests()) == 2
    sleep_mock.assert_called_once_with(
        lite_local_runtime.AGENT_QUEUES_CHECK_INTERVAL_SECONDS
    )


def testLiteLocalRuntimeWaitForAgentQueues_whenAQueueIsNeverBound_stopsWaitingAfterTheTimeout(
    mocker: plugin.MockerFixture, caplog: pytest.LogCaptureFixture
) -> None:
    """The scan goes on after the timeout, the unbound queues are logged."""
    runtime = _create_lite_local_runtime(mocker)
    mocker.patch("time.sleep")
    mocker.patch(
        "time.monotonic",
        side_effect=[0, 0, lite_local_runtime.AGENT_QUEUES_TIMEOUT_SECONDS],
    )
    mocker.patch.object(
        runtime,
        "_list_bus_queue_bindings",
        return_value={"nmap_queue": {"v3.asset.ip.#"}},
    )

    with caplog.at_level(logging.WARNING):
        runtime._wait_for_agent_queues(
            {
                "nmap_queue": {"v3.asset.ip.#"},
                "tsunami_queue": {"v3.asset.ip.#"},
            }
        )

    assert "agent queues ['tsunami_queue'] not bound after 180 s" in caplog.text


def testLiteLocalRuntimeListBusQueueBindings_whenManagementApiFails_returnsNoBinding(
    mocker: plugin.MockerFixture, httpx_mock: pytest_httpx.HTTPXMock
) -> None:
    """A management API error counts as no binding yet."""
    runtime = _create_lite_local_runtime(mocker)
    httpx_mock.add_exception(httpx.ConnectError("connection refused"))

    queue_bindings = runtime._list_bus_queue_bindings()

    assert queue_bindings == {}


@pytest.mark.parametrize(
    "content",
    [
        b"<html>Bad gateway</html>",
        b'[{"destination": "nmap_queue"}]',
        b'{"error": "not found"}',
    ],
)
def testLiteLocalRuntimeListBusQueueBindings_whenManagementApiAnswerIsInvalid_returnsNoBinding(
    mocker: plugin.MockerFixture,
    httpx_mock: pytest_httpx.HTTPXMock,
    content: bytes,
) -> None:
    """A management API answer that is not a list of bindings counts as no binding yet."""
    runtime = _create_lite_local_runtime(mocker)
    httpx_mock.add_response(
        url="http://localhost:15672/api/bindings/%2F", content=content
    )

    queue_bindings = runtime._list_bus_queue_bindings()

    assert queue_bindings == {}


def testLiteLocalRuntimeListBusQueueBindings_whenManagementApiIsUnavailable_returnsNoBinding(
    mocker: plugin.MockerFixture, httpx_mock: pytest_httpx.HTTPXMock
) -> None:
    """A server error can pass, it counts as no binding yet."""
    runtime = _create_lite_local_runtime(mocker)
    httpx_mock.add_response(
        url="http://localhost:15672/api/bindings/%2F", status_code=503
    )

    queue_bindings = runtime._list_bus_queue_bindings()

    assert queue_bindings == {}
