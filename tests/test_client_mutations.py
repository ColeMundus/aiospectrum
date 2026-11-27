from __future__ import annotations

import base64
import json
import time

import aiohttp
import pytest
from aioresponses import aioresponses

from aiospectrum.auth import TokenSet
from aiospectrum.client import SpectrumClient
from aiospectrum.const import GRAPHQL_URL
from aiospectrum.exceptions import (
    ExternalPortImmutableError,
    ResolutionError,
    SpectrumValidationError,
)
from aiospectrum.models import SpeedTestResult


def _make_tokens() -> TokenSet:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode("ascii")
    body = (
        base64.urlsafe_b64encode(json.dumps({"exp": int(time.time()) + 3600}).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return TokenSet(access_token="acc", refresh_token="ref", id_token=f"{header}.{body}.sig")


async def test_equipment_and_network_mutations() -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(
            session,
            _make_tokens(),
            device_uuid="dev-uuid-1",
            sleep_fn=fake_sleep,
        )
        assert not hasattr(client, "async_factory_reset")
        assert not hasattr(client, "factory_reset")

        with aioresponses() as mocked:
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "rebootEquipment": {
                            "isPollingSupported": True,
                            "pollingGuidelines": {"intervalSeconds": 5, "durationSeconds": 60},
                        }
                    }
                },
            )
            reboot = await client.async_reboot_equipment("rtr-1", refresh_rate_limit_cache=True)
            assert reboot["equipment_id"] == "rtr-1"
            assert reboot["is_polling_supported"] is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "updateEquipmentNickname": {"equipmentId": "rtr-1", "nickname": "Core"}
                    }
                },
            )
            nick = await client.async_update_nickname("rtr-1", "Core")
            assert nick["nickname"] == "Core"

            mocked.post(GRAPHQL_URL, payload={"data": {"updatePodLed": {"mode": "LOCATE"}}})
            led = await client.async_update_pod_led("pod-1", "locate")
            assert led["mode"] == "LOCATE"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "initiateSpeedTest": {
                            "speedTestId": "st-1",
                            "status": "IN_PROGRESS",
                            "pollingGuidelines": {
                                "startDelaySeconds": 1,
                                "intervalSeconds": 2,
                                "durationSeconds": 6,
                            },
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "equipmentById": {
                                "speedTestDetail": {
                                    "speedTestId": "st-1",
                                    "operationResults": [
                                        {"operation": "ROUTER", "status": "IN_PROGRESS"}
                                    ],
                                }
                            }
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "equipmentById": {
                                "speedTestDetail": {
                                    "speedTestId": "st-1",
                                    "operationResults": [
                                        {
                                            "operation": "MODEM_DOWNLOAD",
                                            "status": "COMPLETED",
                                            "metrics": {"amount": 480, "units": "Mbps"},
                                        }
                                    ],
                                }
                            }
                        }
                    }
                },
            )
            seen_progress: list[int] = []

            async def on_progress(_result: SpeedTestResult, attempt: int, _total: int) -> None:
                seen_progress.append(attempt)

            result = await client.async_run_speed_test("rtr-1", on_progress=on_progress)
            assert result.download_mbps == 480.0
            assert seen_progress == [1, 2]
            assert slept == [1.0, 2.0]

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "updateRouterConfigurationDns": {
                            "customDnsEnabled": True,
                            "primaryDns": "192.0.2.1",
                            "secondaryDns": "192.0.2.2",
                        }
                    }
                },
            )
            dns = await client.async_set_dns(
                "rtr-1", custom_enabled=True, primary="192.0.2.1", secondary="192.0.2.2"
            )
            assert dns.is_custom is True and dns.primary == "192.0.2.1"

            mocked.post(
                GRAPHQL_URL, payload={"data": {"updateRouterConfigurationUpnp": {"enabled": True}}}
            )
            assert (await client.async_set_upnp("rtr-1", True)).enabled is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"updateNetworkSecurity": {"enabled": False, "listenOnly": False}}
                },
            )
            assert (await client.async_set_security_shield("net-1", False)).enabled is False

            mocked.post(GRAPHQL_URL, payload={"data": {"updateNetworkHotSpot": True}})
            assert (await client.async_set_hotspot("net-1", True))["enabled"] is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"equipmentMutations": {"enableThreadNetworkRadio": {"success": True}}}
                },
            )
            assert (await client.async_set_thread_radio("rtr-1", True))["success"] is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"equipmentMutations": {"disableThreadNetworkRadio": {"success": True}}}
                },
            )
            assert (await client.async_set_thread_radio("rtr-1", False))["enabled"] is False

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"connectedDevicesMutations": {"smartSteerAll": {"success": True}}}
                },
            )
            assert (await client.async_smart_steer("rtr-1"))["success"] is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "updateRouterAllAccessPoints": {
                            "accessPoints": [{"id": "ap-1", "ssid": "NewWifi", "password": "pw"}]
                        }
                    }
                },
            )
            wifi = await client.async_update_wifi("rtr-1", "NewWifi", "pw")
            assert wifi[0].name == "NewWifi"

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"updateRouterAccessPoints": {"equipmentId": "rtr-1"}}},
            )
            wifi_single = await client.async_update_wifi(
                "rtr-1", "BandWifi", "pw", access_point_id="ap-2"
            )
            assert wifi_single[0].access_point_id == "ap-2"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipmentMutations": {
                            "createAdditionalNetwork": {
                                "additionalNetwork": {
                                    "ssid": "Guest",
                                    "enabled": True,
                                    "broadcast": True,
                                }
                            }
                        }
                    }
                },
            )
            assert (
                await client.async_create_additional_network("rtr-1", "Guest", "pw")
            ).name == "Guest"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipmentMutations": {
                            "updateAdditionalNetwork": {
                                "additionalNetwork": {
                                    "ssid": "Guest2",
                                    "enabled": True,
                                    "broadcast": False,
                                }
                            }
                        }
                    }
                },
            )
            assert (
                await client.async_update_additional_network(
                    "rtr-1", "Guest2", "pw", broadcast=False
                )
            ).name == "Guest2"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"equipmentMutations": {"deleteAdditionalNetwork": {"success": True}}}
                },
            )
            assert (await client.async_delete_additional_network("rtr-1"))["success"] is True

        with pytest.raises(SpectrumValidationError):
            await client.async_update_pod_led("pod-1", "INVALID")
        with pytest.raises(SpectrumValidationError):
            await client.async_initiate_speed_test("rtr-1", operation="INVALID")
        with pytest.raises(SpectrumValidationError):
            await client.async_set_dns("rtr-1", custom_enabled=True, primary=None)
        with pytest.raises(SpectrumValidationError):
            await client.async_set_dns("rtr-1", custom_enabled=True, primary="not-an-ip")
        with pytest.raises(SpectrumValidationError):
            await client.async_update_wifi("rtr-1", "Net", "")


async def test_client_group_reservation_and_port_forward_mutations() -> None:
    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(session, _make_tokens(), device_uuid="dev-uuid-1")

        with aioresponses() as mocked:
            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"updateDevice": {"device": {"displayName": "NAS"}}}},
            )
            assert await client.async_rename_client("rtr-1", "cli-1", "NAS") == "NAS"

            mocked.post(GRAPHQL_URL, payload={"data": {"removeDevice": {"id": "cli-1"}}})
            assert (await client.async_remove_client("rtr-1", "cli-1"))["id"] == "cli-1"

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"setInternetAccessPolicyState": {"state": "PAUSED"}}},
            )
            assert (await client.async_set_client_pause("rtr-1", "cli-1", paused=True))[
                "state"
            ] == "PAUSED"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "setInternetAccessPolicySchedule": {
                            "name": "Sleep",
                            "enabled": True,
                            "startTime": "22:00",
                            "endTime": "06:30",
                            "daysOfWeek": ["MON", "TUE"],
                        }
                    }
                },
            )
            sched = await client.async_set_client_schedule(
                "rtr-1",
                "cli-1",
                name="Sleep",
                start_time="22:00",
                end_time="06:30",
                days_of_week=["Monday", "tue"],
                create=True,
            )
            assert sched.days == ["MON", "TUE"]

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "createDeviceGroup": {
                            "deviceGroup": {"id": "grp-1", "name": "Kids", "routerId": "rtr-1"}
                        }
                    }
                },
            )
            created_group = await client.async_create_client_group(
                "rtr-1", "Kids", ["cli-1", "cli-1"]
            )
            assert created_group.id == "grp-1"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "updateDeviceGroup": {
                            "deviceGroup": {"id": "grp-1", "name": "Kids2", "routerId": "rtr-1"}
                        }
                    }
                },
            )
            updated_group = await client.async_update_client_group(
                "rtr-1", "grp-1", "Kids2", ["cli-1"]
            )
            assert updated_group.name == "Kids2"

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"deleteDeviceGroup": {"id": "grp-1", "routerId": "rtr-1"}}},
            )
            assert (await client.async_delete_client_group("rtr-1", "grp-1"))["id"] == "grp-1"

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"setInternetAccessPolicyState": {"state": "UNPAUSED"}}},
            )
            assert (await client.async_set_group_pause("rtr-1", "grp-1", paused=False))[
                "state"
            ] == "UNPAUSED"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "setInternetAccessPolicySchedule": {
                            "name": "Homework",
                            "enabled": True,
                            "startTime": "16:00",
                            "endTime": "18:00",
                            "daysOfWeek": ["WED"],
                        }
                    }
                },
            )
            g_sched = await client.async_set_group_schedule(
                "rtr-1",
                "grp-1",
                name="Homework",
                start_time="16:00",
                end_time="18:00",
                days_of_week=["Wednesday"],
            )
            assert g_sched.name == "Homework"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "createOrUpdateDhcpReservation": {
                            "dhcpReservation": {
                                "deviceMacAddress": "00005e005310",
                                "dhcpAddressV4": "192.0.2.50",
                                "routerId": "rtr-1",
                            }
                        }
                    }
                },
            )
            res = await client.async_set_ip_reservation("rtr-1", "00:00:5E:00:53:10", "192.0.2.50")
            assert res.ip_address == "192.0.2.50"

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"deleteDhcpReservation": {"deviceMacAddress": "00005e005310"}}},
            )
            assert (await client.async_delete_ip_reservation("rtr-1", "00:00:5E:00:53:10"))[
                "mac_address"
            ] == "00005e005310"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "createOrUpdateDhcpReservation": {
                            "dhcpReservation": {
                                "deviceMacAddress": "00005e005310",
                                "dhcpAddressV4": "192.0.2.50",
                            }
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "createPortForward": {
                            "portForward": {
                                "name": "game",
                                "portExternal": 25565,
                                "portInternal": 25565,
                                "protocol": "TCP_AND_UDP",
                            }
                        }
                    }
                },
            )
            pf_res = await client.async_add_port_forward(
                "rtr-1",
                "00:00:5E:00:53:10",
                external_port=25565,
                protocol="both",
                name="game",
                ip_address="192.0.2.50",
                auto_reserve=True,
            )
            assert pf_res.auto_reserved is True
            assert pf_res.port_forward.protocol == "TCP_AND_UDP"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "portForwards": [
                            {
                                "name": "game",
                                "portExternal": 25565,
                                "portInternal": 25565,
                                "protocol": "TCP",
                            }
                        ]
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "updatePortForward": {
                            "portForward": {
                                "name": "game",
                                "portExternal": 25565,
                                "portInternal": 25566,
                                "protocol": "TCP",
                            }
                        }
                    }
                },
            )
            updated_pf = await client.async_update_port_forward(
                "rtr-1", "00:00:5E:00:53:10", 25565, internal_port=25566
            )
            assert updated_pf.internal_port == 25566

            with pytest.raises(ExternalPortImmutableError):
                await client.async_update_port_forward(
                    "rtr-1",
                    "00:00:5E:00:53:10",
                    25565,
                    internal_port=25566,
                    protocol="TCP",
                    name="game",
                    new_external_port=25567,
                    recreate=False,
                )

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "deletePortForward": {
                            "dhcpReservation": {
                                "deviceMacAddress": "00005e005310",
                                "dhcpAddressV4": "192.0.2.50",
                            }
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "createPortForward": {
                            "portForward": {
                                "name": "game",
                                "portExternal": 25567,
                                "portInternal": 25566,
                                "protocol": "TCP",
                            }
                        }
                    }
                },
            )
            recreated_pf = await client.async_update_port_forward(
                "rtr-1",
                "00:00:5E:00:53:10",
                25565,
                internal_port=25566,
                protocol="TCP",
                name="game",
                new_external_port=25567,
                recreate=True,
            )
            assert recreated_pf.external_port == 25567

            mocked.post(GRAPHQL_URL, payload={"data": {"portForwards": []}})
            with pytest.raises(ResolutionError):
                await client.async_update_port_forward("rtr-1", "00:00:5E:00:53:10", 9999)

            mocked.post(GRAPHQL_URL, payload={"data": {"deletePortForward": {}}})
            assert (
                await client.async_delete_port_forward("rtr-1", "00:00:5E:00:53:10", 25567) is None
            )

        with pytest.raises(SpectrumValidationError):
            await client.async_add_port_forward("rtr-1", "00:00:5E:00:53:10", external_port=70000)
        with pytest.raises(SpectrumValidationError):
            await client.async_add_port_forward(
                "rtr-1", "00:00:5E:00:53:10", external_port=80, protocol="ICMP"
            )
        with pytest.raises(SpectrumValidationError):
            await client.async_add_port_forward(
                "rtr-1", "00:00:5E:00:53:10", external_port=80, auto_reserve=True
            )
        with pytest.raises(SpectrumValidationError):
            await client.async_set_client_schedule(
                "rtr-1",
                "cli-1",
                name="BadTime",
                start_time="25:00",
                end_time="06:00",
                days_of_week=["MON"],
            )
        with pytest.raises(SpectrumValidationError):
            await client.async_set_client_schedule(
                "rtr-1",
                "cli-1",
                name="BadDay",
                start_time="22:00",
                end_time="06:00",
                days_of_week=["FUNDAY"],
            )
        with pytest.raises(SpectrumValidationError):
            await client.async_set_client_schedule(
                "rtr-1",
                "cli-1",
                name="NoDays",
                start_time="22:00",
                end_time="06:00",
                days_of_week=[],
            )
