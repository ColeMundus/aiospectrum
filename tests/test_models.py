from __future__ import annotations

import hashlib

from aiospectrum.models import (
    AccessSchedule,
    AccountPlan,
    AdditionalNetwork,
    BillingSummary,
    CellularBackup,
    Client,
    ClientGroup,
    DnsConfig,
    EquipmentConnectionState,
    IpReservation,
    Modem,
    Pod,
    PortForward,
    Router,
    SecurityShield,
    SecurityThreat,
    ServiceAppointment,
    ServiceAppointmentAlert,
    ServiceProblem,
    SetTopBox,
    SpeedTestPollingGuidelines,
    SpeedTestResult,
    StaticIpInfo,
    ThreadNetworkConfig,
    UpnpConfig,
    WifiCoverage,
    WifiNetwork,
    parse_equipment_list,
)
from aiospectrum.operations import FETCH_ACCOUNT_BILLING, OPERATIONS


def test_no_factory_reset_and_no_billing_pii_in_operations() -> None:
    for op_name, spec in OPERATIONS.items():
        assert "factoryreset" not in op_name.lower()
        assert "factoryreset" not in spec.query.lower()

    for forbidden_field in (
        "serviceAddress",
        "billToAddress",
        "customerName",
        "billToName",
        "phone",
        "email",
    ):
        assert forbidden_field not in FETCH_ACCOUNT_BILLING.query


def test_dns_upnp_shield_static_ip_wifi_models() -> None:
    dns = DnsConfig.from_api(
        {"customDnsEnabled": True, "primaryDns": "192.0.2.1", "secondaryDns": "192.0.2.2"}
    )
    assert dns.is_custom is True
    assert dns.mode == "CUSTOM"
    assert dns.servers == ["192.0.2.1", "192.0.2.2"]
    assert dns.to_dict()["primary"] == "192.0.2.1"

    dns_from_servers = DnsConfig.from_api({"mode": "MANUAL", "servers": ["192.0.2.5", "192.0.2.6"]})
    assert dns_from_servers.is_custom is True
    assert dns_from_servers.primary == "192.0.2.5"
    assert dns_from_servers.secondary == "192.0.2.6"

    assert UpnpConfig.from_api(True).enabled is True
    assert UpnpConfig.from_api({"enabled": False}).enabled is False

    shield_bool = SecurityShield.from_api(True, network_id="net-1")
    assert shield_bool.enabled is True
    assert shield_bool.status == "ENABLED"

    shield = SecurityShield.from_api(
        {
            "status": {"enabled": True, "listenOnly": False},
            "threats": [
                {
                    "threatId": "t-1",
                    "action": "BLOCKED",
                    "description": "Malicious host",
                    "deviceId": "client-1",
                    "deviceMacAddress": "00005e005301",
                    "remotePort": 443,
                    "remoteIp": "198.51.100.10",
                }
            ],
        },
        network_id="net-1",
    )
    assert shield.enabled is True
    assert shield.listen_only is False
    assert len(shield.threats) == 1
    assert isinstance(shield.threats[0], SecurityThreat)
    assert shield.threats[0].remote_port == 443

    assert StaticIpInfo.from_api(None).enabled is False
    static = StaticIpInfo.from_api(
        {
            "configuration": {"customerPrefConfigType": "RIP"},
            "subnets": [
                {
                    "baseAddress": "198.51.100.0",
                    "gatewayIpAddr": "198.51.100.1",
                    "length": 29,
                    "netmask": "255.255.255.248",
                    "useableIpAddr": ["198.51.100.2", "198.51.100.3"],
                }
            ],
            "primaryDns": "192.0.2.1",
        }
    )
    assert static.enabled is True
    assert static.usable_ips == ["198.51.100.2", "198.51.100.3"]
    assert static.dns_servers == ["192.0.2.1"]

    wifi = WifiNetwork.from_api(
        {
            "id": "ap-1",
            "ssid": "HomeNet",
            "password": "secret",
            "broadcast": False,
            "radios": [{"frequencyBand": "2.4GHz"}, {"frequencyBand": "5GHz"}],
        }
    )
    assert wifi.band == "2.4GHz, 5GHz"
    assert wifi.broadcast_hidden is True

    add_net = AdditionalNetwork.from_api(
        {"ssid": "IoT", "password": "pass", "enabled": True, "broadcast": True}
    )
    assert add_net.name == "IoT"
    assert add_net.enabled is True


def test_client_group_reservation_port_forward_and_schedule() -> None:
    sched = AccessSchedule.from_api(
        {
            "name": "Night",
            "enabled": True,
            "daysOfWeek": ["MON", "TUE"],
            "startTime": "22:00",
            "endTime": "07:00",
            "timezone": "America/Chicago",
        }
    )
    assert sched.is_configured is True
    assert AccessSchedule().is_configured is False

    client = Client.from_api(
        {
            "id": "cli-1",
            "macAddress": "00:00:5E:00:53:01",
            "routerId": "rtr-1",
            "displayName": "Workstation",
            "hostName": "workstation",
            "deviceState": "CONNECTED_PAUSED",
            "dhcpAddressV4": ["192.0.2.20"],
            "dhcpReservation": {
                "deviceMacAddress": "00005e005301",
                "dhcpAddressV4": "192.0.2.21",
                "portForwards": [
                    {
                        "name": "web",
                        "portExternal": 8443,
                        "portInternal": 443,
                        "protocol": "TCP",
                    }
                ],
            },
            "connectionHealth": {"status": "GOOD", "score": 85},
            "schedule": {
                "name": "Night",
                "enabled": True,
                "daysOfWeek": ["MON"],
                "startTime": "22:00",
                "endTime": "06:00",
            },
            "groups": [{"id": "grp-1", "name": "Kids"}],
        },
        network_id="net-1",
    )
    assert client.connected is True
    assert client.paused is True
    assert client.primary_ipv4 == "192.0.2.21"
    assert client.all_ipv4_addresses == ["192.0.2.20", "192.0.2.21"]
    assert client.label == "Workstation"
    assert client.group_id == "grp-1"
    assert client.ip_reservation is not None
    assert len(client.ip_reservation.port_forwards) == 1
    assert client.ip_reservation.port_forwards[0].external_port == 8443

    string_res_client = Client.from_api(
        {
            "id": "cli-2",
            "macAddress": "00:00:5E:00:53:02",
            "dhcpReservation": "192.0.2.22",
            "deviceState": "DISCONNECTED_UNPAUSED",
        }
    )
    assert string_res_client.connected is False
    assert string_res_client.paused is False
    assert string_res_client.ip_reservation is not None
    assert string_res_client.ip_reservation.ip_address == "192.0.2.22"

    group = ClientGroup.from_api(
        {
            "id": "grp-1",
            "name": "Kids",
            "routerId": "rtr-1",
            "deviceCount": 1,
            "devices": [{"id": "cli-1", "macAddress": "00:00:5E:00:53:01"}],
            "internetAccessPolicy": {
                "state": "PAUSED",
                "reason": "MANUAL",
                "schedule": {"name": "School", "enabled": True, "daysOfWeek": ["MON"]},
            },
        }
    )
    assert group.paused is True
    assert group.client_ids == ["cli-1"]
    assert len(group.access_schedules) == 1

    pf = PortForward.from_api({"port": 80, "protocol": "udp"})
    assert pf.external_port == 80
    assert pf.internal_port == 80
    assert pf.protocol == "UDP"
    res = IpReservation.from_api({"ipAddress": "192.0.2.30", "mac": "00005e005309"})
    assert res.ip_address == "192.0.2.30"


def test_equipment_parsing_combo_pod_stb_and_feature_support() -> None:
    raw_items = [
        {
            "id": "combo-1",
            "nickname": "Living Room",
            "model": "SAX2V1S",
            "equipmentType": "ROUTER_MODEM",
            "supportedFeatures": ["REBOOT", "UPDATE_DNS"],
            "featureSupport": {"threadNetwork": "SUPPORTED", "updateUpnpConfiguration": True},
            "components": {
                "router": {
                    "macAddress": "00:00:5E:00:53:10",
                    "wanIpV4Address": "198.51.100.5",
                    "dns": {"customDnsEnabled": False},
                    "upnp": {"enabled": True},
                    "accessPoints": [{"id": "ap-1", "ssid": "Home"}],
                    "additionalNetwork": {"ssid": "Guest", "enabled": True, "broadcast": True},
                    "threadNetwork": {
                        "radioState": "ENABLED",
                        "configuration": {"channel": 15, "networkName": "ThreadNet"},
                    },
                    "backupUnit": {
                        "powerSource": {"powerSourceInUse": "AC"},
                        "cellularConnection": {
                            "activationStatus": "ACTIVE",
                            "isReady": True,
                            "isInUse": False,
                            "signalStrength": -85,
                            "dataUsage": {"currentPeriodUsage": 1.2, "limit": 10.0, "unit": "GB"},
                        },
                    },
                },
                "modem": {
                    "macAddress": "00:00:5E:00:53:11",
                    "docsisCapability": "DOCSIS_3_1",
                },
            },
            "failover": {"status": "STANDBY", "lastFailoverStartDateTime": "2026-01-01T00:00:00Z"},
        },
        {
            "id": "pod-1",
            "model": "POD-X",
            "equipmentType": "POD",
            "components": {
                "pod": {
                    "macAddress": "00:00:5E:00:53:12",
                    "lanIpV4Address": "192.0.2.50",
                    "connectedDeviceCount": 3,
                    "backhaul": {"connectionType": "WIFI", "connectedFrequency": "5GHz"},
                }
            },
        },
        {
            "id": "stb-1",
            "model": "STB-100",
            "equipmentType": "SET_TOP_BOX",
            "connectionState": "CONNECTED",
            "components": {
                "setTopBox": {
                    "macAddress": "00:00:5E:00:53:13",
                    "lanIpV4Address": "192.0.2.60",
                    "isWorldbox": True,
                }
            },
        },
    ]

    routers, modems, pods, stbs = parse_equipment_list(
        raw_items, network_id="net-1", hotspot_status="OPTED_IN"
    )
    assert len(routers) == 1
    assert len(modems) == 1
    assert len(pods) == 1
    assert len(stbs) == 1

    router = routers[0]
    assert isinstance(router, Router)
    assert router.is_combo is True
    assert router.display_name == "Living Room"
    assert router.hotspot_enabled is True
    assert router.thread_enabled is True
    assert router.thread_network is not None
    assert router.thread_network.channel == 15
    assert router.cellular_backup is not None
    assert router.cellular_backup.is_ready is True
    assert router.cellular_backup.failover_status == "STANDBY"
    assert router.supports("REBOOT") is True
    assert router.supports("THREAD_NETWORK") is True
    assert router.supports("UPDATE_UPNP") is True
    assert router.supports("FACTORY_RESET") is False
    assert router.supports("STATIC_IP") is False

    modem = modems[0]
    assert isinstance(modem, Modem)
    assert modem.is_combo is True
    assert modem.docsis_capability == "DOCSIS_3_1"
    assert modem.supports("REBOOT") is True

    pod = pods[0]
    assert isinstance(pod, Pod)
    assert pod.connected_client_count == 3
    assert pod.backhaul_frequency == "5GHz"

    stb = stbs[0]
    assert isinstance(stb, SetTopBox)
    assert stb.is_worldbox is True
    assert stb.is_online is True

    assert CellularBackup.from_api({}, failover={}) is None
    assert ThreadNetworkConfig.from_api({}) is None


def test_account_outage_coverage_and_speed_test_models() -> None:
    cov = WifiCoverage.from_current_api(
        {
            "currentWifiCoverage": {
                "deviceCount": 2,
                "devices": [{"id": "c-1", "currentWifiCoverageScore": "STRONG"}],
                "extenderCount": 1,
                "extenders": [{"id": "p-1", "currentWifiCoverageScore": "GOOD"}],
            }
        },
        network_id="net-1",
    )
    cov.merge_historical_api(
        {
            "historicalWifiCoverage": {
                "overallHistoricalWifiCoverageScore": "EXCELLENT",
                "devices": [{"id": "c-1", "historicalWifiCoverageScore": "EXCELLENT"}],
                "extenders": [{"id": "p-1", "historicalWifiCoverageScore": "GOOD"}],
                "lastCheckedTimestamp": "2026-01-01T12:00:00Z",
                "recommendation": "NO_ACTION",
            }
        }
    )
    assert cov.client_scores == {"c-1": "STRONG"}
    assert cov.historical_client_scores == {"c-1": "EXCELLENT"}
    assert cov.overall_historical_score == "EXCELLENT"

    active_outage = ServiceProblem.from_api(
        {
            "evtId": "evt-1",
            "status": "ACTIVE",
            "servicesAffected": ["INTERNET"],
            "etrModified": True,
        }
    )
    resolved_outage = ServiceProblem.from_api({"evtId": "evt-2", "status": "RESOLVED"})
    assert active_outage.is_active is True
    assert resolved_outage.is_active is False

    alert = ServiceAppointmentAlert.from_api({"sroType": "NONE", "alertStatus": "ACTIVE"})
    assert alert is not None and alert.has_active_alert is True
    assert ServiceAppointmentAlert.from_api({}) is None

    appt = ServiceAppointment.from_api(
        {
            "apptId": "appt-1",
            "status": "SCHEDULED",
            "reasonCodes": ["INSTALL"],
            "schedule": {"startTime": "09:00", "endTime": "11:00", "timezone": "UTC"},
        }
    )
    assert appt.appointment_id == "appt-1"
    assert appt.start_time == "09:00"

    billing = BillingSummary.from_api(
        {
            "id": "acct-id-1",
            "currentBalance": 89.99,
            "totalAmountDue": 89.99,
            "autoPay": True,
            "accountMetadata": {
                "accountNumber": "8245100000000001",
                "divisionId": "DIV.TEST",
                "billingId": "BILL-1",
            },
        }
    )
    assert billing.current_balance == 89.99
    assert billing.autopay_enabled is True
    assert billing.account_number_hash == hashlib.sha256(b"DIV.TEST:8245100000000001").hexdigest()
    assert "8245100000000001" not in str(billing.to_dict())

    plan = AccountPlan.from_api(
        {"internet": {"isProvisioned": True}, "tv": {"isProvisioned": False}},
        [
            {
                "__typename": "BuyflowCustomerInternetProduct",
                "lineOfBusiness": "INTERNET",
                "internetDownloadSpeed": "1 Gbps",
                "internetUploadSpeed": "500 Mbps",
                "cmsEnrichment": {"generalDetails": {"name": "Spectrum Internet Gig"}},
            }
        ],
    )
    assert plan.internet_provisioned is True
    assert plan.tv_provisioned is False
    assert plan.internet_plan_name == "Spectrum Internet Gig"
    assert plan.subscribed_download_mbps == 1000.0
    assert plan.subscribed_upload_mbps == 500.0

    guidelines = SpeedTestPollingGuidelines.from_api(
        {"intervalMs": 2000, "timeoutMs": 10000, "initialDelayMs": 1000}
    )
    assert guidelines.interval_seconds == 2.0
    assert guidelines.max_attempts == 5
    assert guidelines.initial_delay_seconds == 1.0

    speed = SpeedTestResult.from_api(
        {
            "speedTestId": "st-1",
            "operationResults": [
                {
                    "operation": "MODEM_DOWNLOAD",
                    "status": "COMPLETED",
                    "testTimestamp": "2026-01-01T00:00:00Z",
                    "metrics": {"amount": 1.1, "units": "Gbps"},
                },
                {
                    "operation": "MODEM_UPLOAD",
                    "status": "COMPLETED",
                    "metrics": {"amount": 25000, "units": "Kbps"},
                },
            ],
            "subscribedSpeed": {"downloadSpeed": 1000, "uploadSpeed": 35, "speedUnit": "Mbps"},
        }
    )
    assert speed.is_terminal is True
    assert speed.download_mbps == 1100.0
    assert speed.upload_mbps == 25.0
    assert speed.status == "COMPLETED"

    conn = EquipmentConnectionState.from_api(
        {"id": "rtr-1", "connectionState": "DISCONNECTED"}, equipment_id="rtr-1"
    )
    assert conn.is_online is False


def test_null_thread_network_and_unknown_sentinel_normalization() -> None:
    assert ThreadNetworkConfig.from_api({"radioState": None, "configuration": None}) is None
    assert (
        ThreadNetworkConfig.from_api(
            {"radioState": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED", "configuration": None}
        )
        is None
    )
    assert (
        CellularBackup.from_api({}, failover={"status": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED"}) is None
    )

    router = Router.from_api(
        {
            "id": "rtr-sentinel",
            "connectionState": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED",
            "featureSupport": {"threadNetwork": "NOT_SUPPORTED"},
            "failover": {"status": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED"},
            "components": {
                "router": {
                    "threadNetwork": {"radioState": None, "configuration": None},
                    "backupUnit": {
                        "cellularConnection": {"activationStatus": "ACTIVE"},
                    },
                }
            },
        },
        hotspot_status="UNKNOWN_BECAUSE_NOT_IMPLEMENTED",
    )
    assert router.connection_state is None
    assert router.is_online is None
    assert router.thread_network is None
    assert router.thread_radio_state is None
    assert router.thread_enabled is None
    assert router.hotspot_status is None
    assert router.hotspot_enabled is None
    assert router.cellular_backup is not None
    assert router.cellular_backup.failover_status is None
    assert router.cellular_backup.activation_status == "ACTIVE"

    stb = SetTopBox.from_api(
        {
            "id": "stb-xumo",
            "equipmentType": "IP_STB",
            "connectionState": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED",
            "components": {"setTopBox": {"isWorldbox": False}},
        }
    )
    assert stb.connection_state is None
    assert stb.is_online is None

    conn = EquipmentConnectionState.from_api(
        {"id": "stb-xumo", "connectionState": "UNKNOWN_BECAUSE_NOT_IMPLEMENTED"},
        equipment_id="stb-xumo",
    )
    assert conn.status is None
    assert conn.is_online is None
