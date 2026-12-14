from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time

import aiohttp
import pytest
from aioresponses import aioresponses

from aiospectrum.auth import TokenSet
from aiospectrum.client import SpectrumClient
from aiospectrum.const import API_BASE_URL, GRAPHQL_URL, LOGOUT_LOCAL_PATH, TOKEN_PATH
from aiospectrum.exceptions import (
    SpectrumAuthError,
    SpectrumConnectionError,
    SpectrumGraphQLError,
    SpectrumValidationError,
)


def _make_jwt(payload: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode("ascii")
    body = (
        base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{body}.sig"


def _valid_tokens() -> TokenSet:
    return TokenSet(
        access_token="access-valid",
        refresh_token="refresh-1",
        id_token=_make_jwt(
            {
                "exp": int(time.time()) + 3600,
                "division_id": "DIV.TEST",
                "acct_num": "8245100000000099",
            }
        ),
    )


async def test_concurrent_proactive_refresh_uses_lock_and_callback() -> None:
    expired_id = _make_jwt({"exp": int(time.time()) - 10})
    fresh_id = _make_jwt({"exp": int(time.time()) + 3600})
    tokens = TokenSet(
        access_token="access-old",
        refresh_token="refresh-old",
        id_token=expired_id,
        device_verifier="dv-1",
    )
    updates: list[TokenSet] = []

    async def on_update(new_tokens: TokenSet) -> None:
        updates.append(new_tokens)

    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(
            session,
            tokens,
            device_uuid="dev-uuid-1",
            on_token_update=on_update,
        )
        with aioresponses() as mocked:
            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                payload={
                    "access_token": "access-new",
                    "refresh_token": "refresh-new",
                    "id_token": fresh_id,
                },
            )
            mocked.post(GRAPHQL_URL, payload={"data": {"serviceProblems": []}}, repeat=True)

            res1, res2 = await asyncio.gather(
                client.async_get_outages(),
                client.async_get_outages(),
            )
            assert res1 == []
            assert res2 == []

    assert len(updates) == 1
    assert updates[0].access_token == "access-new"
    assert updates[0].refresh_token == "refresh-new"
    assert updates[0].device_verifier == "dv-1"
    assert client.tokens.access_token == "access-new"


async def test_reactive_401_refresh_single_retry_and_error_cases() -> None:
    fresh_id = _make_jwt({"exp": int(time.time()) + 3600})
    updates: list[TokenSet] = []

    async def on_update(new_tokens: TokenSet) -> None:
        updates.append(new_tokens)

    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(
            session,
            _valid_tokens(),
            device_uuid="dev-uuid-1",
            on_token_update=on_update,
        )
        with aioresponses() as mocked:
            mocked.post(GRAPHQL_URL, status=401, payload={"errors": [{"message": "Unauthorized"}]})
            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                payload={
                    "access_token": "access-rotated",
                    "refresh_token": "refresh-rotated",
                    "id_token": fresh_id,
                },
            )
            mocked.post(GRAPHQL_URL, payload={"data": {"serviceProblems": []}})
            assert await client.async_get_outages() == []
            assert len(updates) == 1

            mocked.post(GRAPHQL_URL, status=401, body="unauthorized")
            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                payload={
                    "access_token": "access-rotated-2",
                    "refresh_token": "refresh-rotated-2",
                    "id_token": fresh_id,
                },
            )
            mocked.post(GRAPHQL_URL, status=401, body="still unauthorized")
            with pytest.raises(SpectrumAuthError):
                await client.async_get_outages()

            mocked.post(GRAPHQL_URL, status=500, body="server failure")
            with pytest.raises(SpectrumGraphQLError) as err_500:
                await client.async_get_outages()
            assert err_500.value.status_code == 500

            mocked.post(GRAPHQL_URL, status=200, body="not-json")
            with pytest.raises(SpectrumGraphQLError):
                await client.async_get_outages()

            mocked.post(
                GRAPHQL_URL,
                status=200,
                payload={"errors": [{"message": "Boom", "extensions": {"code": "INTERNAL"}}]},
            )
            with pytest.raises(SpectrumGraphQLError) as gql_err:
                await client.async_get_outages()
            assert "[INTERNAL] Boom" in str(gql_err.value)

            mocked.post(
                GRAPHQL_URL,
                exception=aiohttp.ClientConnectionError("reset"),
            )
            with pytest.raises(SpectrumConnectionError):
                await client.async_get_outages()

        no_refresh_client = SpectrumClient(
            session,
            TokenSet(access_token="a", refresh_token="", id_token=_make_jwt({"exp": 1})),
            device_uuid="dev-uuid-1",
        )
        with pytest.raises(SpectrumAuthError):
            await no_refresh_client.async_get_outages()


async def test_get_equipment_state_and_modem_health() -> None:
    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(session, _valid_tokens(), device_uuid="dev-uuid-1")
        with aioresponses() as mocked:
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "id": "net-1",
                                "hotSpot": {"status": "OPTED_IN"},
                                "allEquipment": [
                                    {
                                        "id": "rtr-1",
                                        "nickname": "Home Router",
                                        "model": "SAX2V1S",
                                        "components": {
                                            "router": {"macAddress": "00:00:5E:00:53:01"}
                                        },
                                    },
                                    {
                                        "id": "pod-1",
                                        "model": "POD1",
                                        "components": {"pod": {"macAddress": "00:00:5E:00:53:02"}},
                                    },
                                ],
                            }
                        ],
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "mdm-1",
                                    "model": "EN2251",
                                    "components": {
                                        "modem": {
                                            "macAddress": "00:00:5E:00:53:03",
                                            "docsisCapability": "DOCSIS_3_1",
                                        }
                                    },
                                }
                            ]
                        },
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "pod-1",
                                    "components": {"pod": {"connectedDeviceCount": 4}},
                                },
                                {
                                    "id": "stb-1",
                                    "model": "STB-200",
                                    "components": {"setTopBox": {"isWorldbox": True}},
                                },
                            ]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "id": "net-1",
                                "allEquipment": [{"id": "rtr-1", "connectionState": "CONNECTED"}],
                            }
                        ],
                        "equipment": {
                            "allEquipment": [{"id": "mdm-1", "connectionState": "CONNECTED"}]
                        },
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [{"id": "stb-1", "connectionState": "DISCONNECTED"}]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "rtr-1",
                                    "featureSupport": {
                                        "speedTest": "SUPPORTED",
                                        "cellularNetworkBackup": "SUPPORTED",
                                    },
                                },
                                {
                                    "id": "mdm-1",
                                    "featureSupport": {"speedTest": "SUPPORTED"},
                                },
                            ]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "mdm-1",
                                    "components": {
                                        "modem": {"isT4TimeoutsThresholdReached": False}
                                    },
                                }
                            ]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "mdm-1",
                                    "components": {"modem": {"isEthernetPortSpeedHealthy": True}},
                                }
                            ]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "allEquipment": [
                                {
                                    "id": "mdm-1",
                                    "components": {"modem": {"isSpeedAchievable": "YES"}},
                                }
                            ]
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "allEquipment": [
                                    {
                                        "id": "mdm-1",
                                        "components": {
                                            "modem": {
                                                "hotListedStatus": "NOT_HOTLISTED",
                                                "quarantineStatus": "NONE",
                                            }
                                        },
                                    }
                                ]
                            }
                        ]
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "speedTestHistory": [
                                {
                                    "speedTestId": "st-1",
                                    "equipmentId": "rtr-1",
                                    "subscribedSpeed": {"downloadSpeed": 500, "uploadSpeed": 20},
                                }
                            ]
                        }
                    }
                },
            )

            state = await client.async_get_equipment_state(
                include_modem_health=True,
                include_speed_test_history=True,
            )

    assert len(state.routers) == 1
    assert state.routers[0].is_online is True
    assert state.routers[0].supports("SPEED_TEST") is True
    assert state.routers[0].supports("CELLULAR_NETWORK_BACKUP") is True
    assert len(state.modems) == 1
    assert state.modems[0].supports("SPEED_TEST") is True
    assert len(state.pods) == 1
    assert state.pods[0].connected_client_count == 4
    assert len(state.set_top_boxes) == 1
    assert state.set_top_boxes[0].is_online is False
    assert state.modem_health["mdm-1"].ethernet_port_speed_healthy is True
    assert state.modem_health["mdm-1"].speed_achievable is True
    assert state.modem_health["mdm-1"].quarantine_status == "NONE"
    assert len(state.speed_test_history) == 1


async def test_get_equipment_state_degrades_gracefully_on_speed_test_equipment_error() -> None:
    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(session, _valid_tokens(), device_uuid="dev-uuid-1")
        with aioresponses() as mocked:
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "id": "net-1",
                                "allEquipment": [
                                    {
                                        "id": "rtr-1",
                                        "model": "SAX2V1S",
                                        "components": {
                                            "router": {"macAddress": "00:00:5E:00:53:01"}
                                        },
                                    }
                                ],
                            }
                        ],
                        "equipment": {"allEquipment": []},
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                status=500,
                body="speed test unavailable",
            )

            state = await client.async_get_equipment_state(
                include_connection_state=False,
                include_set_top_boxes=False,
            )

    assert len(state.routers) == 1
    assert state.routers[0].supports("SPEED_TEST") is False


async def test_get_network_state_account_state_and_helpers() -> None:
    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(session, _valid_tokens(), device_uuid="dev-uuid-1")
        with aioresponses() as mocked:
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "id": "net-1",
                                "security": {
                                    "status": {"enabled": True, "listenOnly": False},
                                    "threats": [{"threatId": "t-1", "type": "MALWARE"}],
                                },
                                "wifiCoverage": {
                                    "currentWifiCoverage": {
                                        "deviceCount": 1,
                                        "devices": [
                                            {"id": "cli-1", "currentWifiCoverageScore": "STRONG"}
                                        ],
                                        "extenderCount": 0,
                                        "extenders": [],
                                    }
                                },
                                "devices": [
                                    {
                                        "id": "cli-1",
                                        "routerId": "rtr-1",
                                        "macAddress": "00:00:5E:00:53:10",
                                        "displayName": "Phone",
                                        "deviceState": "CONNECTED_UNPAUSED",
                                        "dhcpReservation": {
                                            "deviceMacAddress": "00005e005310",
                                            "dhcpAddressV4": "192.0.2.50",
                                            "portForwards": [
                                                {
                                                    "name": "ssh",
                                                    "portExternal": 2222,
                                                    "portInternal": 22,
                                                    "protocol": "TCP",
                                                }
                                            ],
                                        },
                                    }
                                ],
                            }
                        ]
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "id": "net-1",
                                "wifiCoverage": {
                                    "historicalWifiCoverage": {
                                        "overallHistoricalWifiCoverageScore": "GOOD",
                                        "devices": [
                                            {
                                                "id": "cli-1",
                                                "historicalWifiCoverageScore": "EXCELLENT",
                                            }
                                        ],
                                    }
                                },
                            }
                        ]
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "deviceGroups": [
                            {"id": "grp-1", "name": "Family", "routerId": "rtr-1", "deviceCount": 1}
                        ]
                    }
                },
            )

            net_state = await client.async_get_network_state()
            assert net_state.network_ids == ["net-1"]
            assert net_state.security_shields["net-1"].enabled is True
            assert len(net_state.threats) == 1
            assert net_state.clients[0].coverage_score == "STRONG"
            assert net_state.clients[0].historical_coverage_score == "EXCELLENT"
            assert len(net_state.ip_reservations) == 1
            assert len(net_state.port_forwards) == 1
            assert len(net_state.client_groups) == 1

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "viewer": {
                            "account": {
                                "id": "acct-1",
                                "currentBalance": 79.99,
                                "autoPay": True,
                                "accountMetadata": {
                                    "accountNumber": "8245100000000099",
                                    "divisionId": "DIV.TEST",
                                    "billingId": "B1",
                                },
                            }
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "services": {
                            "internet": {"isProvisioned": True},
                            "tv": {"isProvisioned": False},
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "viewer": {
                            "account": {
                                "buyflow": {
                                    "session": {"sessionInfo": {"existingServicesAndEquipment": []}}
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
                        "serviceAppointments": {
                            "alert": {"sroType": "PROACTIVE", "alertStatus": "OPEN"},
                            "appointments": [{"apptId": "ap-1", "status": "SCHEDULED"}],
                        }
                    }
                },
            )
            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "equipment": {
                            "speedTestHistory": [
                                {"subscribedSpeed": {"downloadSpeed": 500, "uploadSpeed": 20}}
                            ]
                        }
                    }
                },
            )

            acct_state = await client.async_get_account_state()
            expected_uid = hashlib.sha256(b"DIV.TEST:8245100000000099").hexdigest()
            assert acct_state.unique_id == expected_uid
            assert acct_state.billing_summary is not None
            assert acct_state.billing_summary.current_balance == 79.99
            assert acct_state.plan.subscribed_download_mbps == 500.0
            assert acct_state.plan.subscribed_upload_mbps == 20.0
            assert len(acct_state.appointments) == 1
            assert acct_state.appointment_alert is not None

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {"equipment": {"equipmentById": {"connectionState": "CONNECTED"}}}
                },
            )
            conn = await client.async_get_connection_state("rtr-1")
            assert conn.is_online is True

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "allCustomerPremisesNetworks": [
                            {
                                "allEquipment": [
                                    {
                                        "id": "rtr-1",
                                        "components": {
                                            "router": {
                                                "staticIp": {
                                                    "subnets": [{"baseAddress": "198.51.100.8"}]
                                                }
                                            }
                                        },
                                    }
                                ]
                            }
                        ]
                    }
                },
            )
            static = await client.async_get_static_ip("rtr-1")
            assert static.enabled is True
            assert static.ipv4_address == "198.51.100.8"

            mocked.post(
                GRAPHQL_URL,
                payload={
                    "data": {
                        "portForwards": [
                            {
                                "name": "https",
                                "portExternal": 443,
                                "portInternal": 443,
                                "protocol": "TCP",
                            }
                        ]
                    }
                },
            )
            pfs = await client.async_list_port_forwards("rtr-1", "00:00:5E:00:53:10")
            assert len(pfs) == 1 and pfs[0].external_port == 443

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"device": {"id": "cli-1", "deviceState": "CONNECTED_PAUSED"}}},
            )
            cli_status = await client.async_get_client_status("rtr-1", "00:00:5E:00:53:10")
            assert cli_status is not None and cli_status.paused is True

            mocked.post(
                GRAPHQL_URL,
                payload={"data": {"deviceGroups": [{"id": "g-1", "name": "Kids"}]}},
            )
            groups = await client.async_get_client_groups("rtr-1")
            assert len(groups) == 1

            mocked.post(f"{API_BASE_URL}{LOGOUT_LOCAL_PATH}", status=200)
            assert await client.async_logout_local() is True

        with pytest.raises(SpectrumValidationError):
            await client.async_get_speed_test_history(number_of_tests=0)


async def test_refresh_without_id_token_keeps_claims_without_refresh_loop() -> None:
    original_id = _make_jwt({"exp": 1, "division_id": "DIV.TEST"})
    tokens = TokenSet(access_token="old", refresh_token="refresh", id_token=original_id)
    updates: list[TokenSet] = []

    async def on_update(new_tokens: TokenSet) -> None:
        updates.append(new_tokens)

    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(session, tokens, device_uuid="test", on_token_update=on_update)
        with aioresponses() as mocked:
            url = f"{API_BASE_URL}{TOKEN_PATH}"
            mocked.post(url, payload={"access_token": "first"})
            for _ in range(3):
                mocked.post(GRAPHQL_URL, payload={"data": {"serviceProblems": []}})
            await asyncio.gather(client.async_get_outages(), client.async_get_outages())
            await client.async_get_outages()
            assert [update.access_token for update in updates] == ["first"]
            assert client.tokens.id_token == original_id

            # A rejected access token must still trigger one reactive rotation.
            mocked.post(GRAPHQL_URL, status=401, body="unauthorized")
            mocked.post(url, payload={"access_token": "second"})
            mocked.post(GRAPHQL_URL, payload={"data": {"serviceProblems": []}}, repeat=True)
            assert await client.async_get_outages() == []
            assert await client.async_get_outages() == []
            assert [update.access_token for update in updates] == ["first", "second"]
            assert client.tokens.id_token == original_id
