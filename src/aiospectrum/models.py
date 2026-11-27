from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, cast

_FEATURE_ALIASES: dict[str, tuple[str, ...]] = {
    "CONNECTION_STATE": ("CONNECTION_STATE", "connectionState"),
    "NICKNAME": ("NICKNAME", "nickname"),
    "REBOOT": ("REBOOT", "reboot"),
    "GET_ACCESS_POINTS": ("GET_ACCESS_POINTS", "getAccessPoints"),
    "UPDATE_ACCESS_POINTS": ("UPDATE_ACCESS_POINTS", "updateAccessPoints"),
    "GET_DNS": ("GET_DNS", "updateDnsConfiguration"),
    "UPDATE_DNS": ("UPDATE_DNS", "updateDnsConfiguration"),
    "UPDATE_DNS_CONFIGURATION": ("UPDATE_DNS", "updateDnsConfiguration"),
    "GET_UPNP": ("GET_UPNP", "updateUpnpConfiguration"),
    "UPDATE_UPNP": ("UPDATE_UPNP", "updateUpnpConfiguration"),
    "UPDATE_UPNP_CONFIGURATION": ("UPDATE_UPNP", "updateUpnpConfiguration"),
    "STATIC_IP": ("STATIC_IP", "staticIp"),
    "ADDITIONAL_NETWORK": ("ADDITIONAL_NETWORK", "additionalNetwork"),
    "SMART_STEERING": ("SMART_STEERING", "smartSteering"),
    "THREAD_NETWORK": ("THREAD_NETWORK", "threadNetwork"),
    "WIFI_COVERAGE": ("WIFI_COVERAGE", "wifiCoverage"),
    "CELLULAR_NETWORK_BACKUP": ("CELLULAR_NETWORK_BACKUP", "cellularNetworkBackup"),
    "SPEED_TEST": ("SPEED_TEST", "speedTest"),
}

_NUMBER_RE = re.compile(r"(\d+(?:\.\d+)?)")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _clean_status_str(value: Any) -> str | None:
    text = _as_str(value)
    if text is None or text.upper().startswith("UNKNOWN_BECAUSE_"):
        return None
    return text


def _as_str_list(value: Any) -> list[str]:
    result: list[str] = []
    for item in _as_list(value):
        text = _as_str(item)
        if text is not None:
            result.append(text)
    return result


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lower = value.strip().lower()
        if lower in {
            "true",
            "yes",
            "1",
            "enabled",
            "on",
            "online",
            "connected",
            "active",
            "supported",
            "opted_in",
            "achievable",
            "healthy",
        }:
            return True
        if lower in {
            "false",
            "no",
            "0",
            "disabled",
            "off",
            "offline",
            "disconnected",
            "inactive",
            "not_supported",
            "opted_out",
            "not_achievable",
            "unhealthy",
        }:
            return False
    return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_speed_mbps(value: Any, units: str | None = None) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    amount = _as_float(value)
    unit_text = (units or "").lower()
    if amount is None and isinstance(value, str):
        match = _NUMBER_RE.search(value)
        if not match:
            return None
        amount = float(match.group(1))
        unit_text = f"{unit_text} {value.lower()}"
    if amount is None:
        return None
    if "gbps" in unit_text or "gig" in unit_text:
        return amount * 1000.0
    if "kbps" in unit_text:
        return amount / 1000.0
    return amount


def _first_present(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return None


def _parse_feature_support(raw: Any) -> dict[str, str]:
    data = _as_dict(raw)
    result: dict[str, str] = {}
    for key, val in data.items():
        if val is None:
            continue
        if isinstance(val, bool):
            result[str(key)] = "SUPPORTED" if val else "NOT_SUPPORTED"
        else:
            result[str(key)] = str(val)
    return result


def _check_feature_support(
    feature: str,
    supported_features: list[str],
    feature_support: dict[str, str],
) -> bool:
    norm = feature.strip()
    upper = norm.upper()
    aliases = _FEATURE_ALIASES.get(upper, (upper, norm))
    alias_uppers = {a.upper() for a in aliases}

    for feat in supported_features:
        if feat.strip().upper() in alias_uppers:
            return True

    for key, val in feature_support.items():
        if key == norm or key.upper() in alias_uppers:
            if val.strip().upper() in {"SUPPORTED", "TRUE", "ENABLED"}:
                return True

    return False


def _parse_connection_online(value: Any) -> bool | None:
    direct = _as_bool(value)
    if direct is not None:
        return direct
    text = _as_str(value)
    if not text:
        return None
    upper = text.upper()
    if "DISCONNECTED" in upper or "NOT_CONNECTED" in upper or "OFFLINE" in upper:
        return False
    if "CONNECTED" in upper or "ONLINE" in upper or "HEALTHY" in upper:
        return True
    return None


class _ModelMixin:
    def to_dict(self) -> dict[str, Any]:
        return asdict(cast(Any, self))


@dataclass
class DnsConfig(_ModelMixin):
    mode: str | None = None
    primary: str | None = None
    secondary: str | None = None
    servers: list[str] = field(default_factory=list)
    is_custom: bool = False

    @classmethod
    def from_api(cls, raw: Any) -> DnsConfig:
        data = _as_dict(raw)
        primary = _as_str(_first_present(data, "primaryDns", "primary", "primaryIp", "dns1"))
        secondary = _as_str(
            _first_present(data, "secondaryDns", "secondary", "secondaryIp", "dns2")
        )
        servers = _as_str_list(
            _first_present(data, "servers", "dnsServers", "ipAddresses", "addresses")
        )
        if not servers:
            servers = [addr for addr in (primary, secondary) if addr]
        if primary is None and len(servers) >= 1:
            primary = servers[0]
        if secondary is None and len(servers) >= 2:
            secondary = servers[1]

        is_custom_val = _as_bool(_first_present(data, "customDnsEnabled", "isCustom", "custom"))
        mode = _as_str(_first_present(data, "mode", "dnsType", "type", "configurationType"))
        if is_custom_val is None:
            is_custom_val = bool(mode and mode.upper() in {"CUSTOM", "MANUAL", "STATIC"})
        if mode is None:
            mode = "CUSTOM" if is_custom_val else "DEFAULT"

        return cls(
            mode=mode,
            primary=primary,
            secondary=secondary,
            servers=servers,
            is_custom=bool(is_custom_val),
        )


@dataclass
class UpnpConfig(_ModelMixin):
    enabled: bool | None = None

    @classmethod
    def from_api(cls, raw: Any) -> UpnpConfig:
        if isinstance(raw, bool):
            return cls(enabled=raw)
        data = _as_dict(raw)
        enabled = _as_bool(
            _first_present(data, "enabled", "isEnabled", "upnpEnabled", "state", "status")
        )
        return cls(enabled=enabled)


@dataclass
class SecurityThreat(_ModelMixin):
    threat_id: str | None = None
    action: str | None = None
    customer_action: str | None = None
    description: str | None = None
    client_id: str | None = None
    client_mac: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    level: str | None = None
    threat_type: str | None = None
    severity: str | None = None
    threat_url: str | None = None
    remote_port: int | None = None
    remote_ip: str | None = None

    @classmethod
    def from_api(cls, raw: Any) -> SecurityThreat:
        data = _as_dict(raw)
        return cls(
            threat_id=_as_str(_first_present(data, "threatId", "id")),
            action=_as_str(data.get("action")),
            customer_action=_as_str(data.get("customerAction")),
            description=_as_str(data.get("description")),
            client_id=_as_str(_first_present(data, "deviceId", "clientId")),
            client_mac=_as_str(_first_present(data, "deviceMacAddress", "clientMac")),
            started_at=_as_str(data.get("startedAt")),
            ended_at=_as_str(data.get("endedAt")),
            level=_as_str(data.get("level")),
            threat_type=_as_str(data.get("type")),
            severity=_as_str(data.get("severity")),
            threat_url=_as_str(data.get("threatUrl")),
            remote_port=_as_int(data.get("remotePort")),
            remote_ip=_as_str(data.get("remoteIp")),
        )


@dataclass
class SecurityShield(_ModelMixin):
    enabled: bool | None = None
    listen_only: bool | None = None
    status: str | None = None
    network_id: str | None = None
    threats: list[SecurityThreat] = field(default_factory=list)

    @classmethod
    def from_api(cls, raw: Any, *, network_id: str | None = None) -> SecurityShield:
        if isinstance(raw, bool):
            return cls(
                enabled=raw,
                status="ENABLED" if raw else "DISABLED",
                network_id=network_id,
            )
        data = _as_dict(raw)
        nested_status = _as_dict(data.get("status"))
        source = nested_status if nested_status else data

        enabled = _as_bool(
            _first_present(
                source,
                "enabled",
                "isEnabled",
                "securityShieldEnabled",
                "isSecurityShieldEnabled",
                "securityEnabled",
            )
        )
        listen_only = _as_bool(_first_present(source, "listenOnly", "isListenOnly"))
        status = _as_str(data.get("status")) if not nested_status else None
        if status is None:
            status = _as_str(_first_present(source, "state", "securityShieldStatus"))
        if enabled is None and status is not None:
            enabled = _as_bool(status)
        if status is None and enabled is not None:
            status = "ENABLED" if enabled else "DISABLED"

        threats = [
            SecurityThreat.from_api(item)
            for item in _as_list(data.get("threats"))
            if isinstance(item, dict)
        ]

        return cls(
            enabled=enabled,
            listen_only=listen_only,
            status=status,
            network_id=network_id or _as_str(_first_present(data, "networkId", "id")),
            threats=threats,
        )


@dataclass
class StaticIpInfo(_ModelMixin):
    enabled: bool | None = None
    configuration_type: str | None = None
    ipv4_address: str | None = None
    subnet_mask: str | None = None
    gateway: str | None = None
    length: int | None = None
    dns_servers: list[str] = field(default_factory=list)
    ipv6_prefix: str | None = None
    usable_ips: list[str] = field(default_factory=list)
    subnets: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_api(cls, raw: Any) -> StaticIpInfo:
        if not raw or not isinstance(raw, dict):
            return cls(enabled=False)

        data = raw
        config = _as_dict(data.get("configuration"))
        config_type = _as_str(
            _first_present(config, "customerPrefConfigType", "type")
            or _first_present(data, "customerPrefConfigType", "configurationType")
        )

        raw_subnets = [s for s in _as_list(data.get("subnets")) if isinstance(s, dict)]
        first_subnet = raw_subnets[0] if raw_subnets else {}

        ipv4 = _as_str(
            _first_present(first_subnet, "baseAddress", "ipV4Address", "ipv4Address")
            or _first_present(
                data,
                "baseAddress",
                "ipV4Address",
                "ipv4Address",
                "ipAddress",
                "staticIp",
                "wanIpV4Address",
                "networkIp",
            )
        )
        subnet_mask = _as_str(
            _first_present(first_subnet, "netmask", "subnetMask")
            or _first_present(data, "netmask", "subnetMask", "subnet")
        )
        gateway = _as_str(
            _first_present(first_subnet, "gatewayIpAddr", "gateway")
            or _first_present(data, "gatewayIpAddr", "gateway", "gatewayIp", "defaultGateway")
        )
        length = _as_int(_first_present(first_subnet, "length") or data.get("length"))

        usable: list[str] = []
        for subnet in raw_subnets:
            usable.extend(
                _as_str_list(_first_present(subnet, "useableIpAddr", "usableIpAddr", "usableIps"))
            )
        if not usable:
            usable = _as_str_list(
                _first_present(
                    data, "useableIpAddr", "usableIps", "usableIpAddresses", "ipAddresses"
                )
            )

        dns_servers = _as_str_list(_first_present(data, "dnsServers", "dns", "nameServers"))
        primary_dns = _as_str(_first_present(data, "primaryDns", "dnsPrimary"))
        secondary_dns = _as_str(_first_present(data, "secondaryDns", "dnsSecondary"))
        if not dns_servers:
            dns_servers = [d for d in (primary_dns, secondary_dns) if d]

        enabled = _as_bool(_first_present(data, "enabled", "isStaticIpEnabled", "hasStaticIp"))
        if enabled is None:
            enabled = bool(ipv4 or usable or raw_subnets)

        return cls(
            enabled=enabled,
            configuration_type=config_type,
            ipv4_address=ipv4,
            subnet_mask=subnet_mask,
            gateway=gateway,
            length=length,
            dns_servers=dns_servers,
            ipv6_prefix=_as_str(_first_present(data, "ipV6Prefix", "ipv6Prefix", "ipv6Address")),
            usable_ips=usable,
            subnets=raw_subnets,
        )


@dataclass
class WifiNetwork(_ModelMixin):
    id: str | None = None
    name: str | None = None
    password: str | None = None
    band: str | None = None
    bands: list[str] = field(default_factory=list)
    security_mode: str | None = None
    enabled: bool | None = None
    broadcast_hidden: bool | None = None
    is_primary: bool = True
    access_point_id: str | None = None

    @classmethod
    def from_api(cls, raw: Any, *, is_primary: bool = True) -> WifiNetwork:
        data = _as_dict(raw)
        radios = [r for r in _as_list(data.get("radios")) if isinstance(r, dict)]
        bands: list[str] = []
        for radio in radios:
            fb = _as_str(_first_present(radio, "frequencyBand", "band"))
            if fb and fb not in bands:
                bands.append(fb)

        band = _as_str(_first_present(data, "band", "frequencyBand", "radioBand", "frequency"))
        if band is None and bands:
            band = ", ".join(bands)
        elif band and not bands:
            bands = [band]

        broadcast_enabled = _as_bool(
            _first_present(data, "broadcast", "broadcastEnabled", "broadcastSsid")
        )
        hidden = _as_bool(_first_present(data, "hidden", "isHidden", "hideSsid"))
        if hidden is None and broadcast_enabled is not None:
            hidden = not broadcast_enabled

        ap_id = _as_str(_first_present(data, "id", "accessPointId", "networkId"))
        return cls(
            id=ap_id,
            name=_as_str(_first_present(data, "ssid", "name", "networkName", "wifiName")),
            password=_as_str(_first_present(data, "password", "passphrase", "preSharedKey", "key")),
            band=band,
            bands=bands,
            security_mode=_as_str(_first_present(data, "securityMode", "securityType", "security")),
            enabled=_as_bool(_first_present(data, "enabled", "isEnabled", "active", "status")),
            broadcast_hidden=hidden,
            is_primary=is_primary,
            access_point_id=ap_id,
        )


@dataclass
class AdditionalNetwork(_ModelMixin):
    id: str = ""
    name: str | None = None
    password: str | None = None
    band: str | None = None
    security_mode: str | None = None
    enabled: bool | None = None
    broadcast: bool | None = None
    isolated: bool | None = None
    expires_at: str | None = None

    @classmethod
    def from_api(cls, raw: Any) -> AdditionalNetwork:
        data = _as_dict(raw)
        return cls(
            id=_as_str(_first_present(data, "id", "networkId", "additionalNetworkId")) or "",
            name=_as_str(_first_present(data, "ssid", "name", "networkName")),
            password=_as_str(_first_present(data, "password", "passphrase", "preSharedKey", "key")),
            band=_as_str(_first_present(data, "band", "frequencyBand", "radioBand")),
            security_mode=_as_str(_first_present(data, "securityMode", "securityType", "security")),
            enabled=_as_bool(_first_present(data, "enabled", "isEnabled", "active", "status")),
            broadcast=_as_bool(_first_present(data, "broadcast", "broadcastEnabled")),
            isolated=_as_bool(_first_present(data, "isolated", "isIsolated", "clientIsolation")),
            expires_at=_as_str(_first_present(data, "expiresAt", "expiration", "endTime")),
        )


@dataclass
class AccessSchedule(_ModelMixin):
    id: str | None = None
    name: str | None = None
    enabled: bool | None = None
    days: list[str] = field(default_factory=list)
    start_time: str | None = None
    end_time: str | None = None
    timezone: str | None = None
    action: str | None = None

    @property
    def is_configured(self) -> bool:
        return bool(self.enabled or self.name or self.start_time or self.end_time or self.days)

    @classmethod
    def from_api(cls, raw: Any) -> AccessSchedule:
        data = _as_dict(raw)
        days = _as_str_list(_first_present(data, "daysOfWeek", "days", "weekdays"))
        return cls(
            id=_as_str(_first_present(data, "id", "scheduleId")),
            name=_as_str(_first_present(data, "name", "label", "title")),
            enabled=_as_bool(_first_present(data, "enabled", "isEnabled", "active")),
            days=days,
            start_time=_as_str(_first_present(data, "startTime", "start", "fromTime")),
            end_time=_as_str(_first_present(data, "endTime", "end", "toTime")),
            timezone=_as_str(_first_present(data, "timezone", "timeZone")),
            action=_as_str(_first_present(data, "action", "state", "policyState")),
        )


@dataclass
class PortForward(_ModelMixin):
    id: str | None = None
    name: str | None = None
    protocol: str = "TCP"
    external_port: int = 0
    internal_port: int = 0
    ip_address: str | None = None
    mac_address: str | None = None
    reservation_id: str | None = None
    client_id: str | None = None
    client_name: str | None = None
    enabled: bool = True

    @classmethod
    def from_api(
        cls,
        raw: Any,
        *,
        ip_address: str | None = None,
        mac_address: str | None = None,
        reservation_id: str | None = None,
        client_id: str | None = None,
        client_name: str | None = None,
    ) -> PortForward:
        data = _as_dict(raw)
        protocol = (
            _as_str(_first_present(data, "protocol", "portProtocol", "ipProtocol")) or "TCP"
        ).upper()
        ext_port = _as_int(_first_present(data, "portExternal", "externalPort", "port")) or 0
        int_port = _as_int(_first_present(data, "portInternal", "internalPort", "port")) or ext_port
        enabled = _as_bool(_first_present(data, "enabled", "isEnabled", "active"))
        return cls(
            id=_as_str(_first_present(data, "id", "portForwardId", "assignmentId")),
            name=_as_str(_first_present(data, "name", "description", "serviceName")),
            protocol=protocol,
            external_port=ext_port,
            internal_port=int_port,
            ip_address=ip_address
            or _as_str(
                _first_present(data, "ipAddress", "dhcpAddressV4", "ipv4Address", "internalIp")
            ),
            mac_address=mac_address
            or _as_str(_first_present(data, "deviceMacAddress", "macAddress", "mac")),
            reservation_id=reservation_id
            or _as_str(_first_present(data, "reservationId", "dhcpReservationId")),
            client_id=client_id or _as_str(_first_present(data, "deviceId", "clientId")),
            client_name=client_name or _as_str(_first_present(data, "deviceName", "clientName")),
            enabled=True if enabled is None else enabled,
        )


@dataclass
class IpReservation(_ModelMixin):
    id: str | None = None
    mac_address: str = ""
    ip_address: str = ""
    router_id: str | None = None
    client_id: str | None = None
    client_name: str | None = None
    port_forwards: list[PortForward] = field(default_factory=list)

    @classmethod
    def from_api(
        cls,
        raw: Any,
        *,
        mac_address: str | None = None,
        router_id: str | None = None,
        client_id: str | None = None,
        client_name: str | None = None,
    ) -> IpReservation:
        data = _as_dict(raw)
        res_id = _as_str(_first_present(data, "id", "reservationId", "dhcpReservationId"))
        res_ip = (
            _as_str(
                _first_present(data, "dhcpAddressV4", "ipAddress", "ip", "ipv4Address", "address")
            )
            or ""
        )
        res_mac = (
            mac_address
            or _as_str(_first_present(data, "deviceMacAddress", "macAddress", "mac", "clientMac"))
            or ""
        )
        res_router_id = router_id or _as_str(_first_present(data, "routerId"))
        res_client_id = client_id or _as_str(_first_present(data, "deviceId", "clientId"))
        res_client_name = client_name or _as_str(
            _first_present(data, "deviceName", "clientName", "name")
        )

        raw_pfs = _first_present(
            data, "portForwards", "portAssignments", "portForwardingRules", "ports"
        )
        port_forwards = [
            PortForward.from_api(
                item,
                ip_address=res_ip or None,
                mac_address=res_mac or None,
                reservation_id=res_id,
                client_id=res_client_id,
                client_name=res_client_name,
            )
            for item in _as_list(raw_pfs)
            if isinstance(item, dict)
        ]

        return cls(
            id=res_id,
            mac_address=res_mac,
            ip_address=res_ip,
            router_id=res_router_id,
            client_id=res_client_id,
            client_name=res_client_name,
            port_forwards=port_forwards,
        )


def _parse_client_state(client_state: str | None) -> tuple[bool | None, bool | None]:
    if not client_state:
        return None, None
    upper = client_state.strip().upper()
    connected: bool | None = None
    paused: bool | None = None

    if "DISCONNECTED" in upper or "NOT_CONNECTED" in upper or "OFFLINE" in upper:
        connected = False
    elif "CONNECTED" in upper or "ONLINE" in upper:
        connected = True

    if "UNPAUSED" in upper or "ALLOWED" in upper:
        paused = False
    elif "PAUSED" in upper or "BLOCKED" in upper:
        paused = True

    return connected, paused


@dataclass
class Client(_ModelMixin):
    id: str | None = None
    mac_address: str = ""
    router_id: str | None = None
    network_id: str | None = None
    display_name: str | None = None
    host_name: str | None = None
    nickname: str | None = None
    client_type: str | None = None
    icon_reference: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    client_state: str | None = None
    connected: bool | None = None
    connection_type: str | None = None
    connection_health_status: str | None = None
    ssid: str | None = None
    wifi_radio_frequency: str | None = None
    signal_strength: int | None = None
    coverage_score: str | None = None
    historical_coverage_score: str | None = None
    ipv4_addresses: list[str] = field(default_factory=list)
    ipv6_addresses: list[str] = field(default_factory=list)
    ip_reservation: IpReservation | None = None
    paused: bool | None = None
    pause_until: str | None = None
    pause_start_timestamp: str | None = None
    access_schedules: list[AccessSchedule] = field(default_factory=list)
    threats: list[SecurityThreat] = field(default_factory=list)
    group_id: str | None = None
    group_name: str | None = None
    group_ids: list[str] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    @property
    def primary_ipv4(self) -> str | None:
        if self.ip_reservation and self.ip_reservation.ip_address:
            return self.ip_reservation.ip_address
        return self.ipv4_addresses[0] if self.ipv4_addresses else None

    @property
    def all_ipv4_addresses(self) -> list[str]:
        seen: list[str] = []
        for ip in self.ipv4_addresses:
            if ip and ip not in seen:
                seen.append(ip)
        if self.ip_reservation and self.ip_reservation.ip_address:
            if self.ip_reservation.ip_address not in seen:
                seen.append(self.ip_reservation.ip_address)
        return seen

    @property
    def label(self) -> str:
        return (
            self.display_name
            or self.nickname
            or self.host_name
            or self.mac_address
            or self.id
            or ""
        )

    @classmethod
    def from_api(cls, raw: Any, *, network_id: str | None = None) -> Client:
        data = _as_dict(raw)
        client_id = _as_str(_first_present(data, "id", "deviceId", "clientId"))
        mac = _as_str(_first_present(data, "macAddress", "mac", "clientMac")) or ""
        router_id = _as_str(_first_present(data, "routerId"))
        display_name = _as_str(_first_present(data, "displayName", "name", "nickname"))
        host_name = _as_str(_first_present(data, "hostName", "hostname"))
        nickname = _as_str(_first_present(data, "nickname", "customName"))

        ipv4_addresses = _as_str_list(
            _first_present(data, "dhcpAddressV4", "ipV4Addresses", "ipv4Addresses", "ipAddress")
        )
        ipv6_addresses = _as_str_list(
            _first_present(data, "dhcpAddressV6", "ipV6Addresses", "ipv6Addresses")
        )

        res_raw = _first_present(data, "dhcpReservation", "ipReservation", "reservation")
        ip_reservation: IpReservation | None = None
        if isinstance(res_raw, dict) and any(res_raw.values()):
            ip_reservation = IpReservation.from_api(
                res_raw,
                mac_address=mac or None,
                router_id=router_id,
                client_id=client_id,
                client_name=display_name or host_name,
            )
        elif isinstance(res_raw, str) and res_raw.strip():
            ip_reservation = IpReservation(
                mac_address=mac,
                ip_address=res_raw.strip(),
                router_id=router_id,
                client_id=client_id,
                client_name=display_name or host_name,
            )

        client_state = _as_str(_first_present(data, "deviceState", "connectionState"))
        state_connected, state_paused = _parse_client_state(client_state)

        policy = _as_dict(_first_present(data, "internetAccessPolicy", "accessPolicy", "policy"))
        policy_state = _as_str(_first_present(policy, "state", "status", "policyState"))
        paused = _as_bool(_first_present(data, "paused", "isPaused", "isBlocked"))
        if paused is None:
            paused = state_paused
        if paused is None and policy_state:
            _, paused = _parse_client_state(policy_state)

        pause_start = _as_str(_first_present(data, "pauseStartTimestamp"))
        if paused is None and pause_start:
            paused = True

        pause_until = _as_str(
            _first_present(data, "pauseUntil", "pausedUntil")
            or _first_present(policy, "endTime", "expiresAt", "pauseUntil")
        )

        raw_schedules = _first_present(
            policy, "schedules", "schedule", "accessSchedules"
        ) or _first_present(data, "schedule", "accessSchedules", "schedules")
        schedules: list[AccessSchedule] = []
        for item in _as_list(raw_schedules):
            if isinstance(item, dict):
                sched = AccessSchedule.from_api(item)
                if sched.is_configured:
                    schedules.append(sched)

        threats = [
            SecurityThreat.from_api(item)
            for item in _as_list(data.get("threats"))
            if isinstance(item, dict)
        ]

        conn = _as_dict(_first_present(data, "connection", "connectionInfo", "connectionHealth"))
        connected = _as_bool(
            _first_present(data, "connected", "isConnected", "online", "isOnline")
            or _first_present(conn, "connected", "isConnected", "online")
        )
        if connected is None:
            connected = state_connected
        conn_type = _as_str(
            _first_present(data, "connectionType", "interfaceType")
            or _first_present(conn, "type", "connectionType", "interfaceType")
        )
        conn_health_status = _as_str(conn.get("status"))
        signal = _as_int(
            _first_present(data, "signalStrength", "rssi")
            or _first_present(conn, "signalStrength", "rssi", "score")
        )

        raw_groups = [g for g in _as_list(data.get("groups")) if isinstance(g, dict)]
        group_ids = [gid for g in raw_groups if (gid := _as_str(g.get("id")))]
        single_group = _as_dict(_first_present(data, "deviceGroup", "group"))
        group_id = _as_str(
            _first_present(data, "deviceGroupId", "groupId") or single_group.get("id")
        )
        group_name = _as_str(
            _first_present(data, "deviceGroupName", "groupName") or single_group.get("name")
        )
        if group_id is None and raw_groups:
            group_id = _as_str(raw_groups[0].get("id"))
            group_name = _as_str(raw_groups[0].get("name"))
        if group_id and group_id not in group_ids:
            group_ids.insert(0, group_id)

        advanced_id = _as_dict(data.get("advancedId"))

        return cls(
            id=client_id,
            mac_address=mac,
            router_id=router_id,
            network_id=network_id or _as_str(data.get("networkId")),
            display_name=display_name,
            host_name=host_name,
            nickname=nickname,
            client_type=_as_str(
                _first_present(data, "deviceType", "type", "category", "networkType")
            ),
            icon_reference=_as_str(_first_present(data, "iconReference")),
            manufacturer=_as_str(_first_present(data, "manufacturer", "vendor", "make")),
            model=_as_str(_first_present(data, "model", "deviceModel") or advanced_id.get("model")),
            client_state=client_state,
            connected=connected,
            connection_type=conn_type,
            connection_health_status=conn_health_status,
            ssid=_as_str(_first_present(data, "ssid")),
            wifi_radio_frequency=_as_str(_first_present(data, "wifiRadioFrequency")),
            signal_strength=signal,
            ipv4_addresses=ipv4_addresses,
            ipv6_addresses=ipv6_addresses,
            ip_reservation=ip_reservation,
            paused=paused,
            pause_until=pause_until,
            pause_start_timestamp=pause_start,
            access_schedules=schedules,
            threats=threats,
            group_id=group_id,
            group_name=group_name,
            group_ids=group_ids,
            first_seen=_as_str(_first_present(data, "firstSeenTimestamp", "firstSeen")),
            last_seen=_as_str(
                _first_present(data, "lastSeenTimestamp", "lastSeen", "lastConnected")
            ),
        )


@dataclass
class ClientGroup(_ModelMixin):
    id: str = ""
    name: str = ""
    router_id: str | None = None
    client_count: int = 0
    client_ids: list[str] = field(default_factory=list)
    client_macs: list[str] = field(default_factory=list)
    clients: list[Client] = field(default_factory=list)
    paused: bool | None = None
    pause_reason: str | None = None
    pause_until: str | None = None
    access_schedules: list[AccessSchedule] = field(default_factory=list)

    @classmethod
    def from_api(cls, raw: Any) -> ClientGroup:
        data = _as_dict(raw)
        group_id = _as_str(_first_present(data, "id", "groupId", "deviceGroupId")) or ""
        name = _as_str(_first_present(data, "name", "displayName", "groupName")) or ""
        router_id = _as_str(_first_present(data, "routerId"))

        raw_clients = _first_present(data, "devices", "networkDevices", "members", "clients")
        clients: list[Client] = []
        client_ids = _as_str_list(_first_present(data, "deviceIds", "clientIds"))
        client_macs = _as_str_list(_first_present(data, "deviceMacs", "macAddresses", "clientMacs"))
        for item in _as_list(raw_clients):
            if isinstance(item, dict):
                client = Client.from_api(item)
                clients.append(client)
                if client.id and client.id not in client_ids:
                    client_ids.append(client.id)
                if client.mac_address and client.mac_address not in client_macs:
                    client_macs.append(client.mac_address)

        client_count = _as_int(data.get("deviceCount"))
        if client_count is None:
            client_count = len(client_ids)

        policy = _as_dict(_first_present(data, "internetAccessPolicy", "accessPolicy", "policy"))
        policy_state = _as_str(_first_present(policy, "state", "status", "policyState"))
        pause_reason = _as_str(_first_present(policy, "reason"))
        paused = _as_bool(_first_present(data, "paused", "isPaused"))
        if paused is None and policy_state:
            _, paused = _parse_client_state(policy_state)
        pause_until = _as_str(
            _first_present(data, "pauseUntil", "pausedUntil")
            or _first_present(policy, "endTime", "expiresAt", "pauseUntil")
        )

        raw_schedules = _first_present(
            policy, "schedule", "schedules", "accessSchedules"
        ) or _first_present(data, "schedule", "accessSchedules", "schedules")
        schedules: list[AccessSchedule] = []
        for item in _as_list(raw_schedules):
            if isinstance(item, dict):
                sched = AccessSchedule.from_api(item)
                if sched.is_configured:
                    schedules.append(sched)

        return cls(
            id=group_id,
            name=name,
            router_id=router_id,
            client_count=client_count,
            client_ids=client_ids,
            client_macs=client_macs,
            clients=clients,
            paused=paused,
            pause_reason=pause_reason,
            pause_until=pause_until,
            access_schedules=schedules,
        )


@dataclass
class CellularBackup(_ModelMixin):
    activation_status: str | None = None
    first_associated_timestamp: str | None = None
    power_source_in_use: str | None = None
    is_ready: bool | None = None
    is_in_use: bool | None = None
    signal_strength: int | None = None
    data_usage_current: float | None = None
    data_usage_limit: float | None = None
    data_usage_unit: str | None = None
    failover_status: str | None = None
    last_failover_start: str | None = None

    @classmethod
    def from_api(
        cls,
        backup_unit: Any,
        *,
        failover: Any = None,
    ) -> CellularBackup | None:
        bu = _as_dict(backup_unit)
        fo = _as_dict(failover)
        if not bu and not fo:
            return None
        cell = _as_dict(bu.get("cellularConnection"))
        power = _as_dict(bu.get("powerSource"))
        usage = _as_dict(cell.get("dataUsage"))

        result = cls(
            activation_status=_clean_status_str(cell.get("activationStatus")),
            first_associated_timestamp=_as_str(cell.get("firstAssociatedWithAccountTimestamp")),
            power_source_in_use=_as_str(power.get("powerSourceInUse")),
            is_ready=_as_bool(cell.get("isReady")),
            is_in_use=_as_bool(cell.get("isInUse")),
            signal_strength=_as_int(cell.get("signalStrength")),
            data_usage_current=_as_float(usage.get("currentPeriodUsage")),
            data_usage_limit=_as_float(usage.get("limit")),
            data_usage_unit=_as_str(usage.get("unit")),
            failover_status=_clean_status_str(fo.get("status")),
            last_failover_start=_as_str(fo.get("lastFailoverStartDateTime")),
        )
        if not any(
            v is not None
            for v in (
                result.activation_status,
                result.first_associated_timestamp,
                result.power_source_in_use,
                result.is_ready,
                result.is_in_use,
                result.signal_strength,
                result.data_usage_current,
                result.data_usage_limit,
                result.failover_status,
                result.last_failover_start,
            )
        ):
            return None
        return result


@dataclass
class ThreadNetworkConfig(_ModelMixin):
    radio_state: str | None = None
    enabled: bool | None = None
    source: str | None = None
    channel: int | None = None
    extended_pan_id: str | None = None
    network_key: str | None = None
    network_name: str | None = None
    pan_id: str | None = None
    is_default_config: bool | None = None

    @classmethod
    def from_api(cls, raw: Any) -> ThreadNetworkConfig | None:
        data = _as_dict(raw)
        if not data:
            return None
        config = _as_dict(data.get("configuration"))
        radio_state = _clean_status_str(_first_present(data, "radioState", "state"))
        result = cls(
            radio_state=radio_state,
            enabled=_as_bool(radio_state),
            source=_as_str(config.get("source")),
            channel=_as_int(config.get("channel")),
            extended_pan_id=_as_str(config.get("extendedPanId")),
            network_key=_as_str(config.get("networkKey")),
            network_name=_as_str(config.get("networkName")),
            pan_id=_as_str(config.get("panId")),
            is_default_config=_as_bool(config.get("isDefaultConfig")),
        )
        if not any(
            v is not None
            for v in (
                result.radio_state,
                result.enabled,
                result.source,
                result.channel,
                result.extended_pan_id,
                result.network_key,
                result.network_name,
                result.pan_id,
                result.is_default_config,
            )
        ):
            return None
        return result


@dataclass
class Router(_ModelMixin):
    id: str = ""
    nickname: str | None = None
    model: str | None = None
    equipment_type: str | None = None
    manufacturer: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    wan_ipv4: str | None = None
    wan_ipv6: str | None = None
    lan_ipv4: str | None = None
    source_acs: str | None = None
    management_status: str | None = None
    connection_state: str | None = None
    is_online: bool | None = None
    supported_features: list[str] = field(default_factory=list)
    feature_support: dict[str, str] = field(default_factory=dict)
    network_id: str | None = None
    is_combo: bool = False
    dns: DnsConfig | None = None
    upnp: UpnpConfig | None = None
    security_shield: SecurityShield | None = None
    wifi_networks: list[WifiNetwork] = field(default_factory=list)
    additional_networks: list[AdditionalNetwork] = field(default_factory=list)
    hotspot_status: str | None = None
    hotspot_enabled: bool | None = None
    thread_radio_state: str | None = None
    thread_enabled: bool | None = None
    thread_network: ThreadNetworkConfig | None = None
    cellular_backup: CellularBackup | None = None
    led_mode: str | None = None

    @property
    def display_name(self) -> str:
        return self.nickname or self.model or self.id

    def supports(self, feature: str) -> bool:
        return _check_feature_support(feature, self.supported_features, self.feature_support)

    @classmethod
    def from_api(
        cls,
        raw: Any,
        *,
        network_id: str | None = None,
        hotspot_status: str | None = None,
    ) -> Router:
        data = _as_dict(raw)
        components = _as_dict(data.get("components"))
        router_comp = _as_dict(components.get("router"))
        modem_comp = _as_dict(components.get("modem"))
        network_data = _as_dict(
            _first_present(router_comp, "network") or _first_present(data, "network")
        )

        resolved_network_id = network_id or _as_str(
            _first_present(data, "networkId")
            or _first_present(network_data, "id", "networkId")
            or _first_present(router_comp, "networkId")
        )

        conn_state = _clean_status_str(
            _first_present(data, "connectionState", "status")
            or _first_present(router_comp, "connectionState", "status")
        )
        is_online = _parse_connection_online(
            _first_present(data, "isOnline", "online", "connected")
            or _first_present(router_comp, "isOnline", "online", "connected")
            or conn_state
        )

        config = _as_dict(
            _first_present(router_comp, "configuration", "settings")
            or _first_present(data, "configuration")
        )
        dns_raw = _first_present(router_comp, "dns", "dnsConfiguration") or _first_present(
            config, "dns", "dnsConfiguration"
        )
        dns = DnsConfig.from_api(dns_raw) if isinstance(dns_raw, dict) and dns_raw else None

        upnp_raw = _first_present(router_comp, "upnp", "upnpEnabled", "isUpnpEnabled")
        if upnp_raw is None:
            upnp_raw = _first_present(config, "upnp", "upnpEnabled", "isUpnpEnabled")
        upnp = UpnpConfig.from_api(upnp_raw) if upnp_raw is not None else None

        shield_raw = _first_present(network_data, "security", "securityShield", "networkSecurity")
        if shield_raw is None:
            shield_raw = _first_present(router_comp, "securityShield", "networkSecurity")
        security_shield = (
            SecurityShield.from_api(shield_raw, network_id=resolved_network_id)
            if shield_raw is not None
            else None
        )

        aps_raw = _first_present(router_comp, "accessPoints", "wifiNetworks", "primaryAccessPoints")
        wifi_networks = [
            WifiNetwork.from_api(ap, is_primary=True)
            for ap in _as_list(aps_raw)
            if isinstance(ap, dict)
        ]

        additional_networks: list[AdditionalNetwork] = []
        add_single = _first_present(router_comp, "additionalNetwork")
        if isinstance(add_single, dict):
            parsed_add = AdditionalNetwork.from_api(add_single)
            if parsed_add.name or parsed_add.enabled:
                additional_networks.append(parsed_add)
        add_multi = _first_present(
            router_comp, "additionalNetworks", "guestNetworks"
        ) or _first_present(network_data, "additionalNetworks")
        for net in _as_list(add_multi):
            if isinstance(net, dict):
                additional_networks.append(AdditionalNetwork.from_api(net))

        thread_network = ThreadNetworkConfig.from_api(router_comp.get("threadNetwork"))
        thread_state = (
            thread_network.radio_state
            if thread_network and thread_network.radio_state
            else _clean_status_str(_first_present(router_comp, "threadRadioState"))
        )
        thread_enabled = _as_bool(
            _first_present(router_comp, "threadRadioEnabled", "threadEnabled")
            or _first_present(network_data, "threadRadioEnabled", "threadEnabled")
            or thread_state
        )

        resolved_hotspot_status = _clean_status_str(hotspot_status) or _clean_status_str(
            _as_dict(network_data.get("hotSpot")).get("status")
            or _first_present(network_data, "hotSpotStatus", "hotspotStatus")
        )
        hotspot_enabled = _as_bool(
            _first_present(network_data, "hotSpotEnabled", "hotspotEnabled", "smnbEnabled")
            or _first_present(router_comp, "hotSpotEnabled", "hotspotEnabled")
            or resolved_hotspot_status
        )

        cellular_backup = CellularBackup.from_api(
            router_comp.get("backupUnit"),
            failover=data.get("failover"),
        )

        return cls(
            id=_as_str(_first_present(data, "id", "equipmentId", "routerId")) or "",
            nickname=_as_str(data.get("nickname")),
            model=_as_str(data.get("model")),
            equipment_type=_as_str(data.get("equipmentType")),
            manufacturer=_as_str(data.get("manufacturer")),
            firmware_version=_as_str(data.get("firmwareVersion")),
            serial_number=_as_str(data.get("serialNumber")),
            mac_address=_as_str(
                _first_present(router_comp, "macAddress", "mac")
                or _first_present(data, "macAddress", "mac")
            ),
            wan_ipv4=_as_str(
                _first_present(router_comp, "wanIpV4Address", "wanIpv4Address")
                or data.get("wanIpV4Address")
            ),
            wan_ipv6=_as_str(
                _first_present(router_comp, "wanIpV6Address", "wanIpv6Address")
                or data.get("wanIpV6Address")
            ),
            lan_ipv4=_as_str(
                _first_present(router_comp, "lanIpV4Address", "lanIpv4Address")
                or data.get("lanIpV4Address")
            ),
            source_acs=_as_str(_first_present(router_comp, "sourceAcs") or data.get("sourceAcs")),
            management_status=_as_str(_first_present(router_comp, "managementStatus")),
            connection_state=conn_state,
            is_online=is_online,
            supported_features=_as_str_list(data.get("supportedFeatures")),
            feature_support=_parse_feature_support(data.get("featureSupport")),
            network_id=resolved_network_id,
            is_combo=bool(modem_comp),
            dns=dns,
            upnp=upnp,
            security_shield=security_shield,
            wifi_networks=wifi_networks,
            additional_networks=additional_networks,
            hotspot_status=resolved_hotspot_status,
            hotspot_enabled=hotspot_enabled,
            thread_radio_state=thread_state,
            thread_enabled=thread_enabled,
            thread_network=thread_network,
            cellular_backup=cellular_backup,
            led_mode=_as_str(
                _first_present(router_comp, "ledMode", "podLedMode") or data.get("ledMode")
            ),
        )


@dataclass
class Modem(_ModelMixin):
    id: str = ""
    nickname: str | None = None
    model: str | None = None
    equipment_type: str | None = None
    manufacturer: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    wan_ipv4: str | None = None
    wan_ipv6: str | None = None
    lan_ipv4: str | None = None
    docsis_capability: str | None = None
    connection_state: str | None = None
    is_online: bool | None = None
    supported_features: list[str] = field(default_factory=list)
    feature_support: dict[str, str] = field(default_factory=dict)
    network_id: str | None = None
    is_combo: bool = False

    @property
    def display_name(self) -> str:
        return self.nickname or self.model or self.id

    def supports(self, feature: str) -> bool:
        return _check_feature_support(feature, self.supported_features, self.feature_support)

    @classmethod
    def from_api(cls, raw: Any, *, network_id: str | None = None) -> Modem:
        data = _as_dict(raw)
        components = _as_dict(data.get("components"))
        modem_comp = _as_dict(components.get("modem"))
        router_comp = _as_dict(components.get("router"))

        conn_state = _clean_status_str(
            _first_present(data, "connectionState", "status")
            or _first_present(modem_comp, "connectionState", "status")
        )
        is_online = _parse_connection_online(
            _first_present(data, "isOnline", "online", "connected")
            or _first_present(modem_comp, "isOnline", "online", "connected")
            or conn_state
        )

        return cls(
            id=_as_str(_first_present(data, "id", "equipmentId", "modemId")) or "",
            nickname=_as_str(data.get("nickname")),
            model=_as_str(data.get("model")),
            equipment_type=_as_str(data.get("equipmentType")),
            manufacturer=_as_str(data.get("manufacturer")),
            firmware_version=_as_str(data.get("firmwareVersion")),
            serial_number=_as_str(data.get("serialNumber")),
            mac_address=_as_str(
                _first_present(modem_comp, "macAddress", "mac")
                or _first_present(data, "macAddress", "mac")
            ),
            wan_ipv4=_as_str(
                _first_present(modem_comp, "wanIpV4Address", "wanIpv4Address")
                or data.get("wanIpV4Address")
            ),
            wan_ipv6=_as_str(
                _first_present(modem_comp, "wanIpV6Address", "wanIpv6Address")
                or data.get("wanIpV6Address")
            ),
            lan_ipv4=_as_str(
                _first_present(modem_comp, "lanIpV4Address", "lanIpv4Address")
                or data.get("lanIpV4Address")
            ),
            docsis_capability=_as_str(
                _first_present(modem_comp, "docsisCapability") or data.get("docsisCapability")
            ),
            connection_state=conn_state,
            is_online=is_online,
            supported_features=_as_str_list(data.get("supportedFeatures")),
            feature_support=_parse_feature_support(data.get("featureSupport")),
            network_id=network_id or _as_str(data.get("networkId")),
            is_combo=bool(router_comp),
        )


@dataclass
class Pod(_ModelMixin):
    id: str = ""
    nickname: str | None = None
    model: str | None = None
    equipment_type: str | None = None
    manufacturer: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    lan_ipv4: str | None = None
    ipv6_address: str | None = None
    connected_client_count: int | None = None
    backhaul_connection_type: str | None = None
    backhaul_frequency: str | None = None
    connection_state: str | None = None
    is_online: bool | None = None
    coverage_score: str | None = None
    historical_coverage_score: str | None = None
    supported_features: list[str] = field(default_factory=list)
    feature_support: dict[str, str] = field(default_factory=dict)
    network_id: str | None = None

    @property
    def display_name(self) -> str:
        return self.nickname or self.model or self.id

    def supports(self, feature: str) -> bool:
        return _check_feature_support(feature, self.supported_features, self.feature_support)

    @classmethod
    def from_api(cls, raw: Any, *, network_id: str | None = None) -> Pod:
        data = _as_dict(raw)
        components = _as_dict(data.get("components"))
        pod_comp = _as_dict(components.get("pod"))
        backhaul = _as_dict(pod_comp.get("backhaul"))

        conn_state = _clean_status_str(
            _first_present(data, "connectionState", "status")
            or _first_present(pod_comp, "connectionState", "status")
        )
        is_online = _parse_connection_online(
            _first_present(data, "isOnline", "online", "connected") or conn_state
        )

        return cls(
            id=_as_str(_first_present(data, "id", "equipmentId", "podId")) or "",
            nickname=_as_str(data.get("nickname")),
            model=_as_str(data.get("model")),
            equipment_type=_as_str(data.get("equipmentType")),
            manufacturer=_as_str(data.get("manufacturer")),
            firmware_version=_as_str(data.get("firmwareVersion")),
            serial_number=_as_str(data.get("serialNumber")),
            mac_address=_as_str(
                _first_present(pod_comp, "macAddress", "mac")
                or _first_present(data, "macAddress", "mac")
            ),
            lan_ipv4=_as_str(_first_present(pod_comp, "lanIpV4Address", "lanIpv4Address")),
            ipv6_address=_as_str(_first_present(pod_comp, "ipV6Address", "ipv6Address")),
            connected_client_count=_as_int(pod_comp.get("connectedDeviceCount")),
            backhaul_connection_type=_as_str(backhaul.get("connectionType")),
            backhaul_frequency=_as_str(backhaul.get("connectedFrequency")),
            connection_state=conn_state,
            is_online=is_online,
            supported_features=_as_str_list(data.get("supportedFeatures")),
            feature_support=_parse_feature_support(data.get("featureSupport")),
            network_id=network_id or _as_str(data.get("networkId")),
        )


@dataclass
class SetTopBox(_ModelMixin):
    id: str = ""
    nickname: str | None = None
    model: str | None = None
    equipment_type: str | None = None
    manufacturer: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    lan_ipv4: str | None = None
    is_worldbox: bool | None = None
    connection_state: str | None = None
    is_online: bool | None = None
    supported_features: list[str] = field(default_factory=list)
    feature_support: dict[str, str] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        return self.nickname or self.model or self.id

    def supports(self, feature: str) -> bool:
        return _check_feature_support(feature, self.supported_features, self.feature_support)

    @classmethod
    def from_api(cls, raw: Any) -> SetTopBox:
        data = _as_dict(raw)
        components = _as_dict(data.get("components"))
        stb_comp = _as_dict(components.get("setTopBox"))
        conn_state = _clean_status_str(_first_present(data, "connectionState", "status"))
        is_online = _parse_connection_online(
            _first_present(data, "isOnline", "online", "connected") or conn_state
        )

        return cls(
            id=_as_str(_first_present(data, "id", "equipmentId")) or "",
            nickname=_as_str(data.get("nickname")),
            model=_as_str(data.get("model")),
            equipment_type=_as_str(data.get("equipmentType")),
            manufacturer=_as_str(data.get("manufacturer")),
            firmware_version=_as_str(data.get("firmwareVersion")),
            serial_number=_as_str(data.get("serialNumber")),
            mac_address=_as_str(
                _first_present(stb_comp, "macAddress", "mac")
                or _first_present(data, "macAddress", "mac")
            ),
            lan_ipv4=_as_str(_first_present(stb_comp, "lanIpV4Address", "lanIpv4Address")),
            is_worldbox=_as_bool(stb_comp.get("isWorldbox")),
            connection_state=conn_state,
            is_online=is_online,
            supported_features=_as_str_list(data.get("supportedFeatures")),
            feature_support=_parse_feature_support(data.get("featureSupport")),
        )


@dataclass
class ModemHealth(_ModelMixin):
    equipment_id: str = ""
    t4_timeouts_threshold_reached: bool | None = None
    ethernet_port_speed_healthy: bool | None = None
    speed_achievable: bool | None = None
    speed_achievable_status: str | None = None
    hot_listed_status: str | None = None
    quarantine_status: str | None = None


@dataclass
class WifiCoverage(_ModelMixin):
    network_id: str = ""
    client_count: int | None = None
    pod_count: int | None = None
    client_scores: dict[str, str] = field(default_factory=dict)
    pod_scores: dict[str, str] = field(default_factory=dict)
    overall_historical_score: str | None = None
    historical_client_scores: dict[str, str] = field(default_factory=dict)
    historical_pod_scores: dict[str, str] = field(default_factory=dict)
    last_checked_timestamp: str | None = None
    recommendation: str | None = None

    @classmethod
    def from_current_api(cls, raw: Any, *, network_id: str = "") -> WifiCoverage:
        data = _as_dict(raw)
        current = _as_dict(data.get("currentWifiCoverage")) or data
        client_scores: dict[str, str] = {}
        for item in _as_list(current.get("devices")):
            if isinstance(item, dict):
                cid = _as_str(item.get("id"))
                score = _as_str(item.get("currentWifiCoverageScore"))
                if cid and score is not None:
                    client_scores[cid] = score
        pod_scores: dict[str, str] = {}
        for item in _as_list(current.get("extenders")):
            if isinstance(item, dict):
                pid = _as_str(item.get("id"))
                score = _as_str(item.get("currentWifiCoverageScore"))
                if pid and score is not None:
                    pod_scores[pid] = score
        return cls(
            network_id=network_id,
            client_count=_as_int(current.get("deviceCount")),
            pod_count=_as_int(current.get("extenderCount")),
            client_scores=client_scores,
            pod_scores=pod_scores,
        )

    def merge_historical_api(self, raw: Any) -> None:
        data = _as_dict(raw)
        hist = _as_dict(data.get("historicalWifiCoverage")) or data
        if not hist:
            return
        if self.client_count is None:
            self.client_count = _as_int(hist.get("deviceCount"))
        if self.pod_count is None:
            self.pod_count = _as_int(hist.get("extenderCount"))
        for item in _as_list(hist.get("devices")):
            if isinstance(item, dict):
                cid = _as_str(item.get("id"))
                score = _as_str(item.get("historicalWifiCoverageScore"))
                if cid and score is not None:
                    self.historical_client_scores[cid] = score
        for item in _as_list(hist.get("extenders")):
            if isinstance(item, dict):
                pid = _as_str(item.get("id"))
                score = _as_str(item.get("historicalWifiCoverageScore"))
                if pid and score is not None:
                    self.historical_pod_scores[pid] = score
        self.overall_historical_score = _as_str(hist.get("overallHistoricalWifiCoverageScore"))
        self.last_checked_timestamp = _as_str(hist.get("lastCheckedTimestamp"))
        self.recommendation = _as_str(hist.get("recommendation"))


@dataclass
class ServiceProblem(_ModelMixin):
    evt_id: str | None = None
    pid: str | None = None
    originating_system: str | None = None
    problem_type: str | None = None
    services_affected: list[str] = field(default_factory=list)
    time_raised: str | None = None
    estimated_resolution: str | None = None
    etr_modified: bool | None = None
    message: str | None = None
    short_message: str | None = None
    status: str | None = None
    is_callback_eligible: bool | None = None
    outage_credit_eligibility: str | None = None
    is_outage_credit_enrolled: bool | None = None
    is_outage_callback_enrolled: bool | None = None
    outage_cause_type: str | None = None
    outage_detail: str | None = None

    @property
    def is_active(self) -> bool:
        if not self.status:
            return True
        return self.status.strip().upper() not in {"RESOLVED", "CLOSED", "CLEARED", "INACTIVE"}

    @classmethod
    def from_api(cls, raw: Any) -> ServiceProblem:
        data = _as_dict(raw)
        return cls(
            evt_id=_as_str(data.get("evtId")),
            pid=_as_str(data.get("pid")),
            originating_system=_as_str(data.get("originatingSystem")),
            problem_type=_as_str(data.get("problemType")),
            services_affected=_as_str_list(data.get("servicesAffected")),
            time_raised=_as_str(data.get("timeRaised")),
            estimated_resolution=_as_str(data.get("estimatedResolution")),
            etr_modified=_as_bool(data.get("etrModified")),
            message=_as_str(data.get("message")),
            short_message=_as_str(data.get("shortMessage")),
            status=_as_str(data.get("status")),
            is_callback_eligible=_as_bool(data.get("isCallbackEligible")),
            outage_credit_eligibility=_as_str(data.get("outageCreditEligibility")),
            is_outage_credit_enrolled=_as_bool(data.get("isOutageCreditEnrolled")),
            is_outage_callback_enrolled=_as_bool(data.get("isOutageCallbackEnrolled")),
            outage_cause_type=_as_str(data.get("outageCauseType")),
            outage_detail=_as_str(data.get("outageDetail")),
        )


@dataclass
class ServiceAppointmentAlert(_ModelMixin):
    sro_type: str | None = None
    alert_status: str | None = None
    appointment_status: str | None = None
    appointment_id: str | None = None
    timezone: str | None = None
    program_type: str | None = None

    @property
    def has_active_alert(self) -> bool:
        return bool(self.alert_status or self.appointment_id or self.appointment_status)

    @classmethod
    def from_api(cls, raw: Any) -> ServiceAppointmentAlert | None:
        data = _as_dict(raw)
        if not data:
            return None
        alert = cls(
            sro_type=_as_str(data.get("sroType")),
            alert_status=_as_str(data.get("alertStatus")),
            appointment_status=_as_str(data.get("appointmentStatus")),
            appointment_id=_as_str(data.get("appointmentId")),
            timezone=_as_str(data.get("serviceAddressTimeZone")),
            program_type=_as_str(data.get("programType")),
        )
        if not any(
            v is not None
            for v in (
                alert.sro_type,
                alert.alert_status,
                alert.appointment_status,
                alert.appointment_id,
                alert.timezone,
                alert.program_type,
            )
        ):
            return None
        return alert


@dataclass
class ServiceAppointment(_ModelMixin):
    appointment_id: str = ""
    status: str | None = None
    work_order_type: str | None = None
    order_class: str | None = None
    reason_codes: list[str] = field(default_factory=list)
    start_time: str | None = None
    end_time: str | None = None
    timezone: str | None = None
    held: bool | None = None
    past_end_time: bool | None = None
    creation_date_time: str | None = None

    @classmethod
    def from_api(cls, raw: Any) -> ServiceAppointment:
        data = _as_dict(raw)
        schedule = _as_dict(data.get("schedule"))
        return cls(
            appointment_id=_as_str(_first_present(data, "apptId", "appointmentId", "id")) or "",
            status=_as_str(data.get("status")),
            work_order_type=_as_str(data.get("workOrderType")),
            order_class=_as_str(data.get("orderClass")),
            reason_codes=_as_str_list(data.get("reasonCodes")),
            start_time=_as_str(schedule.get("startTime")),
            end_time=_as_str(schedule.get("endTime")),
            timezone=_as_str(schedule.get("timezone")),
            held=_as_bool(data.get("held")),
            past_end_time=_as_bool(data.get("pastEndTime")),
            creation_date_time=_as_str(data.get("creationDateTime")),
        )


@dataclass
class BillingSummary(_ModelMixin):
    account_id: str | None = None
    fq_account_id: str | None = None
    account_status: str | None = None
    account_type: str | None = None
    biller_account_status: str | None = None
    is_seasonal_suspend: bool | None = None
    current_balance: float | None = None
    current_balance_minus_pending: float | None = None
    total_amount_due: float | None = None
    past_due_amount: float | None = None
    msa_past_due_amount: float | None = None
    pending_payment_amount: float | None = None
    due_date: str | None = None
    monetary_status: str | None = None
    is_delinquent: bool | None = None
    delinquency_status: str | None = None
    autopay_enabled: bool | None = None
    autopay_locked: bool | None = None
    autopay_suspended: bool | None = None
    first_autopay_date: str | None = None
    payment_date_for_autopay: str | None = None
    upcoming_autopay_charge_amount: float | None = None
    debit_date: str | None = None
    last_payment_amount: float | None = None
    last_future_payment_date: str | None = None
    cycle_day: str | None = None
    next_cycle_date: str | None = None
    division_id: str | None = None
    billing_id: str | None = None
    account_number_hash: str | None = None

    @classmethod
    def from_api(cls, raw: Any) -> BillingSummary:
        data = _as_dict(raw)
        metadata = _as_dict(data.get("accountMetadata"))
        division_id = _as_str(metadata.get("divisionId"))
        raw_acct_num = _as_str(metadata.get("accountNumber"))
        acct_hash = (
            hashlib.sha256(f"{division_id or ''}:{raw_acct_num}".encode()).hexdigest()
            if raw_acct_num
            else None
        )
        return cls(
            account_id=_as_str(data.get("id")),
            fq_account_id=_as_str(data.get("fqAccountId")),
            account_status=_as_str(data.get("accountStatus")),
            account_type=_as_str(data.get("accountType")),
            biller_account_status=_as_str(data.get("billerAccountStatus")),
            is_seasonal_suspend=_as_bool(data.get("isSeasonalSuspend")),
            current_balance=_as_float(data.get("currentBalance")),
            current_balance_minus_pending=_as_float(data.get("currentBalanceMinusPendingPayments")),
            total_amount_due=_as_float(data.get("totalAmountDue")),
            past_due_amount=_as_float(data.get("pastDueAmount")),
            msa_past_due_amount=_as_float(data.get("msaPastDueAmount")),
            pending_payment_amount=_as_float(data.get("pendingPaymentAmount")),
            due_date=_as_str(data.get("dueDate")),
            monetary_status=_as_str(data.get("monetaryStatus")),
            is_delinquent=_as_bool(data.get("isDelinquent")),
            delinquency_status=_as_str(data.get("delinquencyStatus")),
            autopay_enabled=_as_bool(data.get("autoPay")),
            autopay_locked=_as_bool(data.get("autoPayLocked")),
            autopay_suspended=_as_bool(data.get("autoPaySuspended")),
            first_autopay_date=_as_str(data.get("firstAutopayDate")),
            payment_date_for_autopay=_as_str(data.get("paymentDateForAutopay")),
            upcoming_autopay_charge_amount=_as_float(data.get("upcomingAutopayChargeAmount")),
            debit_date=_as_str(data.get("debitDate")),
            last_payment_amount=_as_float(data.get("lastPaymentAmount")),
            last_future_payment_date=_as_str(data.get("lastFuturePaymentDate")),
            cycle_day=_as_str(data.get("cycleDay")),
            next_cycle_date=_as_str(data.get("nextCycleDate")),
            division_id=division_id,
            billing_id=_as_str(metadata.get("billingId")),
            account_number_hash=acct_hash,
        )


@dataclass
class AccountPlan(_ModelMixin):
    tv_provisioned: bool | None = None
    internet_provisioned: bool | None = None
    voice_provisioned: bool | None = None
    wifi_provisioned: bool | None = None
    secure_connect_provisioned: bool | None = None
    mobile_provisioned: bool | None = None
    internet_plan_name: str | None = None
    subscribed_download_mbps: float | None = None
    subscribed_upload_mbps: float | None = None

    @classmethod
    def from_api(
        cls,
        services_raw: Any = None,
        package_items_raw: Any = None,
        *,
        fallback_download_mbps: float | None = None,
        fallback_upload_mbps: float | None = None,
    ) -> AccountPlan:
        services = _as_dict(services_raw)
        plan_name: str | None = None
        download_mbps: float | None = None
        upload_mbps: float | None = None

        for item in _as_list(package_items_raw):
            if not isinstance(item, dict):
                continue
            lob = (_as_str(item.get("lineOfBusiness")) or "").upper()
            typename = (_as_str(item.get("__typename")) or "").lower()
            is_internet = lob == "INTERNET" or "internet" in typename
            if not is_internet:
                continue
            cms = _as_dict(item.get("cmsEnrichment"))
            general = _as_dict(cms.get("generalDetails"))
            if plan_name is None:
                plan_name = _as_str(general.get("name")) or _as_str(item.get("name"))
            if download_mbps is None:
                download_mbps = _parse_speed_mbps(item.get("internetDownloadSpeed"))
            if upload_mbps is None:
                upload_mbps = _parse_speed_mbps(item.get("internetUploadSpeed"))

        if download_mbps is None:
            download_mbps = fallback_download_mbps
        if upload_mbps is None:
            upload_mbps = fallback_upload_mbps

        return cls(
            tv_provisioned=_as_bool(_as_dict(services.get("tv")).get("isProvisioned")),
            internet_provisioned=_as_bool(_as_dict(services.get("internet")).get("isProvisioned")),
            voice_provisioned=_as_bool(_as_dict(services.get("voice")).get("isProvisioned")),
            wifi_provisioned=_as_bool(_as_dict(services.get("wifi")).get("isProvisioned")),
            secure_connect_provisioned=_as_bool(
                _as_dict(services.get("secureConnect")).get("isProvisioned")
            ),
            mobile_provisioned=_as_bool(_as_dict(services.get("mobile")).get("isProvisioned")),
            internet_plan_name=plan_name,
            subscribed_download_mbps=download_mbps,
            subscribed_upload_mbps=upload_mbps,
        )


@dataclass
class SpeedTestPollingGuidelines(_ModelMixin):
    interval_seconds: float = 5.0
    max_attempts: int = 24
    initial_delay_seconds: float = 0.0
    timeout_seconds: float | None = None
    feature_to_use_for_polling: str | None = None

    @classmethod
    def from_api(cls, raw: Any) -> SpeedTestPollingGuidelines:
        data = _as_dict(raw)
        interval_sec = _as_float(
            _first_present(data, "intervalSeconds", "pollingIntervalSeconds", "interval")
        )
        if interval_sec is None:
            interval_ms = _as_float(
                _first_present(data, "intervalMs", "pollingIntervalMs", "pollingInterval")
            )
            if interval_ms is not None:
                interval_sec = interval_ms / 1000.0 if interval_ms > 120 else interval_ms
        if interval_sec is None or interval_sec <= 0:
            interval_sec = 5.0

        timeout_sec = _as_float(
            _first_present(data, "durationSeconds", "timeoutSeconds", "maxDurationSeconds")
        )
        if timeout_sec is None:
            timeout_ms = _as_float(_first_present(data, "timeoutMs", "maxDurationMs"))
            if timeout_ms is not None:
                timeout_sec = timeout_ms / 1000.0 if timeout_ms > 1000 else timeout_ms

        max_attempts = _as_int(
            _first_present(data, "maxAttempts", "maxPolls", "maxRetries", "attempts")
        )
        if max_attempts is None or max_attempts <= 0:
            if timeout_sec and interval_sec > 0:
                max_attempts = max(1, int(timeout_sec / interval_sec))
            else:
                max_attempts = 24

        initial_delay = _as_float(
            _first_present(
                data, "startDelaySeconds", "initialDelaySeconds", "initialDelay", "delaySeconds"
            )
        )
        if initial_delay is None:
            initial_ms = _as_float(_first_present(data, "initialDelayMs"))
            if initial_ms is not None:
                initial_delay = initial_ms / 1000.0 if initial_ms > 120 else initial_ms
        if initial_delay is None or initial_delay < 0:
            initial_delay = 0.0

        return cls(
            interval_seconds=interval_sec,
            max_attempts=max_attempts,
            initial_delay_seconds=initial_delay,
            timeout_seconds=timeout_sec,
            feature_to_use_for_polling=_as_str(data.get("featureToUseForPolling")),
        )


_TERMINAL_SPEED_STATUSES = {
    "COMPLETE",
    "COMPLETED",
    "SUCCESS",
    "SUCCEEDED",
    "FAILED",
    "FAILURE",
    "ERROR",
    "CANCELLED",
    "TIMED_OUT",
    "TIMEOUT",
}


@dataclass
class SpeedTestResult(_ModelMixin):
    id: str | None = None
    status: str | None = None
    download_mbps: float | None = None
    upload_mbps: float | None = None
    latency_ms: float | None = None
    jitter_ms: float | None = None
    packet_loss_pct: float | None = None
    timestamp: str | None = None
    server_location: str | None = None
    equipment_id: str | None = None
    error: str | None = None
    subscribed_download_mbps: float | None = None
    subscribed_upload_mbps: float | None = None
    operation_results: list[dict[str, Any]] = field(default_factory=list)
    polling_guidelines: SpeedTestPollingGuidelines | None = None

    @property
    def is_terminal(self) -> bool:
        if self.error:
            return True
        if self.status:
            return self.status.strip().upper() in _TERMINAL_SPEED_STATUSES
        if self.operation_results:
            statuses = [
                str(r.get("status") or "").strip().upper()
                for r in self.operation_results
                if isinstance(r, dict)
            ]
            if statuses and all(s in _TERMINAL_SPEED_STATUSES for s in statuses):
                return True
        return self.download_mbps is not None or self.upload_mbps is not None

    @classmethod
    def from_api(cls, raw: Any, *, equipment_id: str | None = None) -> SpeedTestResult:
        data = _as_dict(raw)
        guidelines_raw = _first_present(data, "pollingGuidelines", "polling")
        guidelines = (
            SpeedTestPollingGuidelines.from_api(guidelines_raw)
            if isinstance(guidelines_raw, dict) and guidelines_raw
            else None
        )
        result_block = _as_dict(_first_present(data, "result", "results", "speedTestResult"))
        merged = {**data, **result_block}

        op_results = [r for r in _as_list(merged.get("operationResults")) if isinstance(r, dict)]
        download_mbps = _as_float(
            _first_present(merged, "downloadSpeedMbps", "downloadMbps", "downloadSpeed", "download")
        )
        upload_mbps = _as_float(
            _first_present(merged, "uploadSpeedMbps", "uploadMbps", "uploadSpeed", "upload")
        )
        timestamp = _as_str(
            _first_present(merged, "timestamp", "completedAt", "createdAt", "date", "testDate")
        )
        status = _as_str(_first_present(merged, "status", "state", "testStatus"))

        op_statuses: list[str] = []
        for op in op_results:
            op_name = str(op.get("operation") or "").upper()
            op_status = _as_str(op.get("status"))
            if op_status:
                op_statuses.append(op_status.upper())
            if timestamp is None:
                timestamp = _as_str(op.get("testTimestamp"))
            metrics = _as_dict(op.get("metrics"))
            amount = _parse_speed_mbps(metrics.get("amount"), _as_str(metrics.get("units")))
            if amount is not None:
                if "DOWNLOAD" in op_name and download_mbps is None:
                    download_mbps = amount
                elif "UPLOAD" in op_name and upload_mbps is None:
                    upload_mbps = amount
                elif download_mbps is None and "ROUTER" in op_name:
                    download_mbps = amount

        if status is None and op_statuses:
            if any(s in {"FAILED", "FAILURE", "ERROR"} for s in op_statuses):
                status = "FAILED"
            elif all(s in _TERMINAL_SPEED_STATUSES for s in op_statuses):
                status = "COMPLETED"
            else:
                status = "IN_PROGRESS"

        subscribed = _as_dict(merged.get("subscribedSpeed"))
        sub_unit = _as_str(subscribed.get("speedUnit"))

        return cls(
            id=_as_str(_first_present(merged, "speedTestId", "id", "testId")),
            status=status,
            download_mbps=download_mbps,
            upload_mbps=upload_mbps,
            latency_ms=_as_float(_first_present(merged, "latencyMs", "latency", "pingMs", "ping")),
            jitter_ms=_as_float(_first_present(merged, "jitterMs", "jitter")),
            packet_loss_pct=_as_float(_first_present(merged, "packetLoss", "packetLossPct")),
            timestamp=timestamp,
            server_location=_as_str(_first_present(merged, "serverLocation", "server", "location")),
            equipment_id=equipment_id or _as_str(_first_present(merged, "equipmentId")),
            error=_as_str(merged.get("error")),
            subscribed_download_mbps=_parse_speed_mbps(subscribed.get("downloadSpeed"), sub_unit),
            subscribed_upload_mbps=_parse_speed_mbps(subscribed.get("uploadSpeed"), sub_unit),
            operation_results=op_results,
            polling_guidelines=guidelines,
        )


@dataclass
class EquipmentConnectionState(_ModelMixin):
    equipment_id: str = ""
    status: str | None = None
    is_online: bool | None = None
    connection_type: str | None = None
    uptime_seconds: int | None = None
    last_updated: str | None = None

    @classmethod
    def from_api(cls, raw: Any, *, equipment_id: str = "") -> EquipmentConnectionState:
        data = _as_dict(raw)
        status = _clean_status_str(
            _first_present(data, "connectionState", "state", "status", "connectivityState")
        )
        is_online = _parse_connection_online(
            _first_present(data, "isOnline", "online", "connected") or status
        )
        return cls(
            equipment_id=equipment_id or _as_str(_first_present(data, "id", "equipmentId")) or "",
            status=status,
            is_online=is_online,
            connection_type=_as_str(_first_present(data, "connectionType", "type")),
            uptime_seconds=_as_int(_first_present(data, "uptimeSeconds", "uptime")),
            last_updated=_as_str(_first_present(data, "lastUpdated", "updatedAt", "timestamp")),
        )


@dataclass
class PortForwardCreateResult(_ModelMixin):
    port_forward: PortForward
    ip_reservation: IpReservation | None = None
    auto_reserved: bool = False


@dataclass
class EquipmentState(_ModelMixin):
    routers: list[Router] = field(default_factory=list)
    modems: list[Modem] = field(default_factory=list)
    pods: list[Pod] = field(default_factory=list)
    set_top_boxes: list[SetTopBox] = field(default_factory=list)
    connection_states: dict[str, EquipmentConnectionState] = field(default_factory=dict)
    modem_health: dict[str, ModemHealth] = field(default_factory=dict)
    speed_test_history: list[SpeedTestResult] = field(default_factory=list)


@dataclass
class NetworkState(_ModelMixin):
    network_ids: list[str] = field(default_factory=list)
    security_shields: dict[str, SecurityShield] = field(default_factory=dict)
    threats: list[SecurityThreat] = field(default_factory=list)
    clients: list[Client] = field(default_factory=list)
    client_groups: list[ClientGroup] = field(default_factory=list)
    ip_reservations: list[IpReservation] = field(default_factory=list)
    port_forwards: list[PortForward] = field(default_factory=list)
    wifi_coverage: dict[str, WifiCoverage] = field(default_factory=dict)


@dataclass
class AccountState(_ModelMixin):
    unique_id: str | None = None
    billing_summary: BillingSummary | None = None
    plan: AccountPlan = field(default_factory=AccountPlan)
    appointments: list[ServiceAppointment] = field(default_factory=list)
    appointment_alert: ServiceAppointmentAlert | None = None


def parse_equipment_list(
    raw_items: Sequence[Any],
    *,
    network_id: str | None = None,
    hotspot_status: str | None = None,
) -> tuple[list[Router], list[Modem], list[Pod], list[SetTopBox]]:
    routers: list[Router] = []
    modems: list[Modem] = []
    pods: list[Pod] = []
    set_top_boxes: list[SetTopBox] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        components = _as_dict(item.get("components"))
        eq_type = (_as_str(item.get("equipmentType")) or "").upper()
        has_router = bool(components.get("router")) or (not components and "ROUTER" in eq_type)
        has_modem = bool(components.get("modem")) or (not components and "MODEM" in eq_type)
        has_pod = bool(components.get("pod")) or (not components and "POD" in eq_type)
        has_stb = bool(components.get("setTopBox")) or (
            not components and ("STB" in eq_type or "SET_TOP" in eq_type or "RECEIVER" in eq_type)
        )
        if has_router:
            routers.append(
                Router.from_api(item, network_id=network_id, hotspot_status=hotspot_status)
            )
        if has_modem:
            modems.append(Modem.from_api(item, network_id=network_id))
        if has_pod:
            pods.append(Pod.from_api(item, network_id=network_id))
        if has_stb:
            set_top_boxes.append(SetTopBox.from_api(item))
    return routers, modems, pods, set_top_boxes
