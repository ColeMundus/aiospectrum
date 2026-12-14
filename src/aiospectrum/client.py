from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

import aiohttp

from aiospectrum import operations as ops
from aiospectrum.auth import (
    SpectrumAuthClient,
    TokenSet,
    derive_account_unique_id,
    is_token_expired,
)
from aiospectrum.const import (
    API_BASE_URL,
    DAYS_OF_WEEK,
    DEFAULT_CLIENT_ID,
    DEFAULT_NETWORK_DEVICES_VARIABLES,
    DEFAULT_NETWORK_EQUIPMENT_VARIABLES,
    DEFAULT_TIMEOUT_SECONDS,
    GRAPHQL_PATH,
    IDM_BASE_URL,
    INTERNET_EQUIPMENT_FILTER,
    LED_MODES,
    PROTOCOLS,
    SPEED_TEST_OPERATIONS,
    UNASSOCIATED_NETWORK_FILTER,
    default_app_headers,
)
from aiospectrum.exceptions import (
    ExternalPortImmutableError,
    ResolutionError,
    SpectrumAuthError,
    SpectrumConnectionError,
    SpectrumError,
    SpectrumGraphQLError,
    SpectrumValidationError,
)
from aiospectrum.models import (
    AccessSchedule,
    AccountPlan,
    AccountState,
    AdditionalNetwork,
    BillingSummary,
    Client,
    ClientGroup,
    DnsConfig,
    EquipmentConnectionState,
    EquipmentState,
    IpReservation,
    Modem,
    ModemHealth,
    NetworkState,
    Pod,
    PortForward,
    PortForwardCreateResult,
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
    UpnpConfig,
    WifiCoverage,
    WifiNetwork,
    _as_bool,
    _as_dict,
    _as_str,
    _parse_feature_support,
    parse_equipment_list,
)
from aiospectrum.resolvers import normalize_mac

_AUTH_ERROR_MARKERS = (
    "unauthenticated",
    "unauthorized",
    "invalid_token",
    "invalid token",
    "token_expired",
    "token expired",
    "expired token",
    "jwt expired",
    "access token",
    "invalid_grant",
    "authentication required",
    "auth failed",
)

_TIME_HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")

_PROTOCOL_ALIASES: dict[str, str] = {
    "TCP": "TCP",
    "UDP": "UDP",
    "TCP_AND_UDP": "TCP_AND_UDP",
    "BOTH": "TCP_AND_UDP",
    "TCP+UDP": "TCP_AND_UDP",
    "TCP/UDP": "TCP_AND_UDP",
    "TCPUDP": "TCP_AND_UDP",
}

_DAY_ALIASES: dict[str, str] = {
    "SUN": "SUN",
    "SUNDAY": "SUN",
    "MON": "MON",
    "MONDAY": "MON",
    "TUE": "TUE",
    "TUES": "TUE",
    "TUESDAY": "TUE",
    "WED": "WED",
    "WEDNESDAY": "WED",
    "THU": "THU",
    "THUR": "THU",
    "THURS": "THU",
    "THURSDAY": "THU",
    "FRI": "FRI",
    "FRIDAY": "FRI",
    "SAT": "SAT",
    "SATURDAY": "SAT",
}


def _is_auth_related_error(
    status_code: int,
    payload: dict[str, Any] | None,
    body_text: str,
) -> bool:
    if status_code == 401:
        return True

    if status_code == 400:
        combined = body_text.lower()
        if any(marker in combined for marker in _AUTH_ERROR_MARKERS):
            return True

    if payload and isinstance(payload.get("errors"), list):
        for err in payload["errors"]:
            if not isinstance(err, dict):
                continue
            ext = err.get("extensions")
            if isinstance(ext, dict):
                code = str(ext.get("code") or ext.get("httpStatus") or "").lower()
                if code in {"401", "unauthenticated", "unauthorized", "token_expired"}:
                    return True
                http_ext = ext.get("http")
                if isinstance(http_ext, dict) and http_ext.get("status") == 401:
                    return True
            msg = str(err.get("message") or "").lower()
            if any(marker in msg for marker in _AUTH_ERROR_MARKERS):
                return True

    return False


def _format_graphql_errors(errors: Sequence[Any]) -> str:
    parts: list[str] = []
    for err in errors:
        if not isinstance(err, dict):
            parts.append(str(err))
            continue
        msg = str(err.get("message") or "Unknown GraphQL error")
        ext = err.get("extensions")
        code = ext.get("code") if isinstance(ext, dict) else None
        parts.append(f"[{code}] {msg}" if code else msg)
    return "; ".join(parts)


def _validate_port(port: int, label: str = "port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise SpectrumValidationError(
            f"Invalid {label} {port!r}: must be an integer between 1 and 65535."
        )
    return port


def _validate_ipv4(value: str, label: str = "IPv4 address") -> str:
    cleaned = value.strip()
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ipaddress.AddressValueError as exc:
        raise SpectrumValidationError(f"Invalid {label}: {value!r}") from exc


def _normalize_protocol(protocol: str) -> str:
    cleaned = protocol.strip().upper().replace(" ", "_")
    normalized = _PROTOCOL_ALIASES.get(cleaned)
    if normalized not in PROTOCOLS:
        allowed = ", ".join(PROTOCOLS)
        raise SpectrumValidationError(f"Invalid protocol {protocol!r}. Expected one of: {allowed}.")
    return normalized


def _normalize_days(days: Sequence[str]) -> list[str]:
    result: list[str] = []
    for raw_day in days:
        key = raw_day.strip().upper()
        mapped = _DAY_ALIASES.get(key)
        if not mapped or mapped not in DAYS_OF_WEEK:
            allowed = ", ".join(DAYS_OF_WEEK)
            raise SpectrumValidationError(
                f"Invalid day of week {raw_day!r}. Expected one of: {allowed}."
            )
        if mapped not in result:
            result.append(mapped)
    if not result:
        raise SpectrumValidationError(
            "At least one day of week is required for an Access Schedule."
        )
    return result


def _validate_hhmm(value: str, label: str) -> str:
    cleaned = value.strip()
    if not _TIME_HHMM_RE.match(cleaned):
        raise SpectrumValidationError(
            f"Invalid {label} {value!r}: expected 24-hour HH:MM format (e.g. 22:00)."
        )
    return cleaned


def _require_non_empty(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise SpectrumValidationError(f"{label} cannot be empty.")
    return cleaned


class SpectrumClient:
    def __init__(
        self,
        session: aiohttp.ClientSession,
        tokens: TokenSet,
        *,
        device_uuid: str,
        client_id: str = DEFAULT_CLIENT_ID,
        on_token_update: Callable[[TokenSet], Awaitable[None]] | None = None,
        api_base_url: str = API_BASE_URL,
        idm_base_url: str = IDM_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._session = session
        self._tokens = tokens
        self._expiry_token = tokens.id_token or tokens.access_token
        self.device_uuid = device_uuid
        self.client_id = client_id
        self._on_token_update = on_token_update
        self.api_base_url = api_base_url.rstrip("/")
        self.endpoint = f"{self.api_base_url}{GRAPHQL_PATH}"
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._sleep = sleep_fn
        self._refresh_lock = asyncio.Lock()
        self.auth = SpectrumAuthClient(
            session,
            api_base_url=self.api_base_url,
            idm_base_url=idm_base_url,
            timeout=timeout,
        )

    @property
    def tokens(self) -> TokenSet:
        return self._tokens

    def _build_headers(self, access_token: str, operation_name: str) -> dict[str, str]:
        headers = default_app_headers(self.device_uuid)
        headers["Authorization"] = f"Bearer {access_token}"
        headers["Content-Type"] = "application/json"
        headers["X-Apollo-Operation-Name"] = operation_name
        return headers

    async def _ensure_fresh_tokens(self) -> TokenSet:
        current = self._tokens
        if not is_token_expired(self._expiry_token, skew_seconds=120):
            return current
        async with self._refresh_lock:
            if not is_token_expired(self._expiry_token, skew_seconds=120):
                return self._tokens
            return await self._rotate_tokens_locked()

    async def _refresh_after_auth_error(self, failed_access_token: str) -> TokenSet:
        async with self._refresh_lock:
            if self._tokens.access_token != failed_access_token:
                return self._tokens
            return await self._rotate_tokens_locked()

    async def _rotate_tokens_locked(self) -> TokenSet:
        if not self._tokens.refresh_token:
            raise SpectrumAuthError("Spectrum session expired and no refresh token is available.")
        refreshed = await self.auth.refresh_tokens(
            self._tokens.refresh_token,
            client_id=self.client_id,
            device_uuid=self.device_uuid,
        )
        merged = TokenSet(
            access_token=refreshed.access_token,
            refresh_token=refreshed.refresh_token or self._tokens.refresh_token,
            id_token=refreshed.id_token or self._tokens.id_token,
            device_verifier=(
                refreshed.device_verifier
                if refreshed.device_verifier is not None
                else self._tokens.device_verifier
            ),
            result_code=refreshed.result_code,
            selected_acct=refreshed.selected_acct or self._tokens.selected_acct,
        )
        # Retain identity claims, but only schedule refresh from this exchange.
        # Opaque access tokens have no expiry hint and rely on the 401 retry.
        self._expiry_token = refreshed.id_token or refreshed.access_token
        self._tokens = merged
        if self._on_token_update is not None:
            await self._on_token_update(merged)
        return merged

    async def execute(
        self,
        operation_name: str,
        query: str,
        variables: dict[str, Any] | None = None,
        *,
        allow_partial: bool = False,
    ) -> dict[str, Any]:
        active_tokens = await self._ensure_fresh_tokens()
        body: dict[str, Any] = {
            "operationName": operation_name,
            "variables": variables or {},
            "query": query,
        }

        retried = False
        while True:
            headers = self._build_headers(active_tokens.access_token, operation_name)
            try:
                async with self._session.post(
                    self.endpoint,
                    headers=headers,
                    json=body,
                    timeout=self._timeout,
                    allow_redirects=False,
                ) as resp:
                    status = resp.status
                    text = await resp.text()
            except (aiohttp.ClientError, TimeoutError) as exc:
                raise SpectrumConnectionError(
                    f"GraphQL transport error during {operation_name}: {exc}"
                ) from exc

            payload = _parse_json_dict(text)

            if not retried and _is_auth_related_error(status, payload, text):
                active_tokens = await self._refresh_after_auth_error(active_tokens.access_token)
                retried = True
                continue

            if status == 401 or (retried and _is_auth_related_error(status, payload, text)):
                raise SpectrumAuthError(
                    f"Authentication failed during {operation_name} (HTTP {status}).",
                    status_code=status,
                    body=text[:500],
                )

            if status >= 400:
                errors = (
                    payload.get("errors")
                    if isinstance(payload, dict) and isinstance(payload.get("errors"), list)
                    else []
                )
                detail = _format_graphql_errors(errors) if errors else text[:300].strip()
                raise SpectrumGraphQLError(
                    f"GraphQL {operation_name} failed (HTTP {status})"
                    f"{f': {detail}' if detail else ''}",
                    operation_name=operation_name,
                    status_code=status,
                    errors=errors,
                    data=payload.get("data") if isinstance(payload, dict) else None,
                    body=text[:1000],
                )

            if payload is None:
                raise SpectrumGraphQLError(
                    f"GraphQL {operation_name} returned non-JSON response (HTTP {status}).",
                    operation_name=operation_name,
                    status_code=status,
                    body=text[:1000],
                )

            errors = payload.get("errors") if isinstance(payload.get("errors"), list) else []
            data = payload.get("data") if isinstance(payload.get("data"), dict) else None

            if errors and not (allow_partial and data):
                detail = _format_graphql_errors(errors)
                raise SpectrumGraphQLError(
                    f"GraphQL {operation_name} returned errors: {detail}",
                    operation_name=operation_name,
                    status_code=status,
                    errors=errors,
                    data=data,
                    body=text[:1000],
                )

            return data if data is not None else {}

    async def execute_operation(
        self,
        operation: ops.OperationSpec,
        variables: dict[str, Any] | None = None,
        *,
        allow_partial: bool = False,
    ) -> dict[str, Any]:
        return await self.execute(
            operation.name,
            operation.query,
            variables,
            allow_partial=allow_partial,
        )

    async def _execute_optional(
        self,
        operation: ops.OperationSpec,
        variables: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            return await self.execute_operation(operation, variables, allow_partial=True)
        except SpectrumGraphQLError:
            return {}

    async def async_logout_local(self) -> bool:
        return await self.auth.logout_local(
            self._tokens.access_token,
            device_uuid=self.device_uuid,
        )

    async def async_get_connection_state(self, equipment_id: str) -> EquipmentConnectionState:
        cleaned_id = _require_non_empty(equipment_id, "Equipment ID")
        data = await self.execute_operation(
            ops.FETCH_EQUIPMENT_CONNECTION_STATE,
            {"equipmentId": cleaned_id},
        )
        eq_data = _as_dict(_as_dict(data.get("equipment")).get("equipmentById"))
        return EquipmentConnectionState.from_api(eq_data, equipment_id=cleaned_id)

    async def async_get_equipment_state(
        self,
        *,
        include_connection_state: bool = True,
        include_set_top_boxes: bool = True,
        include_modem_health: bool = False,
        include_speed_test_history: bool = False,
    ) -> EquipmentState:
        net_data = await self.execute_operation(
            ops.FETCH_ALL_NETWORK_EQUIPMENT,
            dict(DEFAULT_NETWORK_EQUIPMENT_VARIABLES),
        )

        routers: list[Router] = []
        modems: list[Modem] = []
        pods: list[Pod] = []
        set_top_boxes: list[SetTopBox] = []
        seen_routers: set[str] = set()
        seen_modems: set[str] = set()
        seen_pods: set[str] = set()
        seen_stbs: set[str] = set()

        def _append_parsed(
            r_list: list[Router],
            m_list: list[Modem],
            p_list: list[Pod],
            s_list: list[SetTopBox],
        ) -> None:
            for router in r_list:
                if router.id and router.id not in seen_routers:
                    seen_routers.add(router.id)
                    routers.append(router)
            for modem in m_list:
                if modem.id and modem.id not in seen_modems:
                    seen_modems.add(modem.id)
                    modems.append(modem)
            for pod in p_list:
                if pod.id and pod.id not in seen_pods:
                    seen_pods.add(pod.id)
                    pods.append(pod)
            for stb in s_list:
                if stb.id and stb.id not in seen_stbs:
                    seen_stbs.add(stb.id)
                    set_top_boxes.append(stb)

        for cpn in net_data.get("allCustomerPremisesNetworks") or []:
            if not isinstance(cpn, dict):
                continue
            cpn_id = _as_str(cpn.get("id"))
            hotspot_status = _as_str(_as_dict(cpn.get("hotSpot")).get("status"))
            raw_eq = [e for e in (cpn.get("allEquipment") or []) if isinstance(e, dict)]
            _append_parsed(
                *parse_equipment_list(
                    raw_eq,
                    network_id=cpn_id,
                    hotspot_status=hotspot_status,
                )
            )

        unassociated = [
            e
            for e in (_as_dict(net_data.get("equipment")).get("allEquipment") or [])
            if isinstance(e, dict)
        ]
        _append_parsed(*parse_equipment_list(unassociated))

        if include_set_top_boxes:
            all_eq_data = await self._execute_optional(ops.FETCH_ALL_EQUIPMENT, {})
            all_raw = [
                e
                for e in (_as_dict(all_eq_data.get("equipment")).get("allEquipment") or [])
                if isinstance(e, dict)
            ]
            _, _, all_pods, all_stbs = parse_equipment_list(all_raw)
            pod_counts = {
                p.id: p.connected_client_count
                for p in all_pods
                if p.id and p.connected_client_count is not None
            }
            for pod in pods:
                if pod.connected_client_count is None and pod.id in pod_counts:
                    pod.connected_client_count = pod_counts[pod.id]
            _append_parsed([], [], all_pods, all_stbs)

        connection_states: dict[str, EquipmentConnectionState] = {}
        if include_connection_state:
            conn_data = await self._execute_optional(
                ops.FETCH_ALL_NETWORK_EQUIPMENT_CONNECTION_STATE,
                {"filter": UNASSOCIATED_NETWORK_FILTER},
            )
            for cpn in conn_data.get("allCustomerPremisesNetworks") or []:
                if not isinstance(cpn, dict):
                    continue
                for item in cpn.get("allEquipment") or []:
                    if isinstance(item, dict) and (eid := _as_str(item.get("id"))):
                        connection_states[eid] = EquipmentConnectionState.from_api(
                            item, equipment_id=eid
                        )
            for item in _as_dict(conn_data.get("equipment")).get("allEquipment") or []:
                if isinstance(item, dict) and (eid := _as_str(item.get("id"))):
                    connection_states[eid] = EquipmentConnectionState.from_api(
                        item, equipment_id=eid
                    )
            if set_top_boxes:
                all_conn = await self._execute_optional(
                    ops.FETCH_ALL_EQUIPMENT_CONNECTION_STATE,
                    {},
                )
                for item in _as_dict(all_conn.get("equipment")).get("allEquipment") or []:
                    if isinstance(item, dict) and (eid := _as_str(item.get("id"))):
                        connection_states.setdefault(
                            eid, EquipmentConnectionState.from_api(item, equipment_id=eid)
                        )

            all_eq_items: tuple[Router | Modem | Pod | SetTopBox, ...] = (
                *routers,
                *modems,
                *pods,
                *set_top_boxes,
            )
            for eq_item in all_eq_items:
                if state := connection_states.get(eq_item.id):
                    eq_item.connection_state = state.status
                    eq_item.is_online = state.is_online

        try:
            speed_eq_data = await self.execute_operation(
                ops.FETCH_SPEED_TEST_EQUIPMENT,
                {
                    "filter": INTERNET_EQUIPMENT_FILTER,
                    "wifiCompleteBatteryBackupEnabled": True,
                },
                allow_partial=True,
            )
        except SpectrumError:
            speed_eq_data = {}

        speed_features_by_id: dict[str, dict[str, str]] = {}
        for item in _as_dict(speed_eq_data.get("equipment")).get("allEquipment") or []:
            if not isinstance(item, dict):
                continue
            eid = _as_str(item.get("id"))
            if not eid:
                continue
            parsed_features = _parse_feature_support(item.get("featureSupport"))
            if parsed_features:
                speed_features_by_id[eid] = parsed_features

        speed_targets: tuple[Router | Modem, ...] = (*routers, *modems)
        for eq_target in speed_targets:
            if extra := speed_features_by_id.get(eq_target.id):
                if "speedTest" in extra:
                    eq_target.feature_support["speedTest"] = extra["speedTest"]
                if (
                    "cellularNetworkBackup" in extra
                    and "cellularNetworkBackup" not in eq_target.feature_support
                ):
                    eq_target.feature_support["cellularNetworkBackup"] = extra[
                        "cellularNetworkBackup"
                    ]

        modem_health: dict[str, ModemHealth] = {}
        if include_modem_health:
            modem_health = await self.async_get_modem_health()

        speed_history: list[SpeedTestResult] = []
        if include_speed_test_history:
            try:
                speed_history = await self.async_get_speed_test_history()
            except SpectrumGraphQLError:
                speed_history = []

        return EquipmentState(
            routers=routers,
            modems=modems,
            pods=pods,
            set_top_boxes=set_top_boxes,
            connection_states=connection_states,
            modem_health=modem_health,
            speed_test_history=speed_history,
        )

    async def async_get_modem_health(self) -> dict[str, ModemHealth]:
        variables = {"filter": INTERNET_EQUIPMENT_FILTER}
        t4_data, eth_data, speed_data, quarantine_data = await asyncio.gather(
            self._execute_optional(ops.FETCH_T4_TIMEOUT_THRESHOLD_STATUS, variables),
            self._execute_optional(ops.FETCH_ETHERNET_SPEED_CAPABILITY, variables),
            self._execute_optional(ops.FETCH_MODEM_SPEED_ACHIEVABLE, variables),
            self._execute_optional(ops.FETCH_POST_OUTAGE_HOTLISTED_QUARANTINE_STATUS, variables),
        )

        health_by_id: dict[str, ModemHealth] = {}

        def _entry(eq_id: str) -> ModemHealth:
            if eq_id not in health_by_id:
                health_by_id[eq_id] = ModemHealth(equipment_id=eq_id)
            return health_by_id[eq_id]

        for item in _as_dict(t4_data.get("equipment")).get("allEquipment") or []:
            if not isinstance(item, dict):
                continue
            eid = _as_str(item.get("id"))
            modem = _as_dict(_as_dict(item.get("components")).get("modem"))
            if eid and modem:
                _entry(eid).t4_timeouts_threshold_reached = _as_bool(
                    modem.get("isT4TimeoutsThresholdReached")
                )

        for item in _as_dict(eth_data.get("equipment")).get("allEquipment") or []:
            if not isinstance(item, dict):
                continue
            eid = _as_str(item.get("id"))
            modem = _as_dict(_as_dict(item.get("components")).get("modem"))
            if eid and modem:
                _entry(eid).ethernet_port_speed_healthy = _as_bool(
                    modem.get("isEthernetPortSpeedHealthy")
                )

        for item in _as_dict(speed_data.get("equipment")).get("allEquipment") or []:
            if not isinstance(item, dict):
                continue
            eid = _as_str(item.get("id"))
            modem = _as_dict(_as_dict(item.get("components")).get("modem"))
            if eid and modem:
                raw_achievable = modem.get("isSpeedAchievable")
                entry = _entry(eid)
                entry.speed_achievable = _as_bool(raw_achievable)
                entry.speed_achievable_status = _as_str(raw_achievable)

        for cpn in quarantine_data.get("allCustomerPremisesNetworks") or []:
            if not isinstance(cpn, dict):
                continue
            for item in cpn.get("allEquipment") or []:
                if not isinstance(item, dict):
                    continue
                eid = _as_str(item.get("id"))
                modem = _as_dict(_as_dict(item.get("components")).get("modem"))
                if eid and modem:
                    entry = _entry(eid)
                    entry.hot_listed_status = _as_str(modem.get("hotListedStatus"))
                    entry.quarantine_status = _as_str(modem.get("quarantineStatus"))

        return health_by_id

    async def async_get_network_state(
        self,
        *,
        include_wifi_coverage: bool = True,
        include_historical_coverage: bool = True,
        include_client_groups: bool = True,
        router_ids: Sequence[str] | None = None,
    ) -> NetworkState:
        variables = dict(DEFAULT_NETWORK_DEVICES_VARIABLES)
        variables["includeWifiCoverage"] = include_wifi_coverage
        variables["includeExtenderCoverage"] = include_wifi_coverage
        data = await self.execute_operation(ops.FETCH_ALL_NETWORK_DEVICES, variables)

        network_ids: list[str] = []
        security_shields: dict[str, SecurityShield] = {}
        threats: list[SecurityThreat] = []
        clients: list[Client] = []
        ip_reservations: list[IpReservation] = []
        port_forwards: list[PortForward] = []
        wifi_coverage: dict[str, WifiCoverage] = {}
        discovered_router_ids: list[str] = []

        for cpn in data.get("allCustomerPremisesNetworks") or []:
            if not isinstance(cpn, dict):
                continue
            net_id = _as_str(cpn.get("id")) or ""
            if net_id and net_id not in network_ids:
                network_ids.append(net_id)

            if cpn.get("security") is not None:
                shield = SecurityShield.from_api(cpn.get("security"), network_id=net_id or None)
                if net_id:
                    security_shields[net_id] = shield
                threats.extend(shield.threats)

            if include_wifi_coverage and isinstance(cpn.get("wifiCoverage"), dict):
                cov = WifiCoverage.from_current_api(cpn.get("wifiCoverage"), network_id=net_id)
                if net_id:
                    wifi_coverage[net_id] = cov

            for raw_client in cpn.get("devices") or []:
                if not isinstance(raw_client, dict):
                    continue
                client = Client.from_api(raw_client, network_id=net_id or None)
                if net_id and net_id in wifi_coverage and client.id:
                    client.coverage_score = wifi_coverage[net_id].client_scores.get(client.id)
                clients.append(client)
                if client.router_id and client.router_id not in discovered_router_ids:
                    discovered_router_ids.append(client.router_id)
                if client.ip_reservation is not None:
                    ip_reservations.append(client.ip_reservation)
                    port_forwards.extend(client.ip_reservation.port_forwards)

        if include_historical_coverage:
            hist_data = await self._execute_optional(ops.FETCH_HISTORICAL_WIFI_COVERAGE, {})
            for cpn in hist_data.get("allCustomerPremisesNetworks") or []:
                if not isinstance(cpn, dict):
                    continue
                net_id = _as_str(cpn.get("id")) or ""
                if not net_id or not isinstance(cpn.get("wifiCoverage"), dict):
                    continue
                cov = wifi_coverage.setdefault(net_id, WifiCoverage(network_id=net_id))
                cov.merge_historical_api(cpn.get("wifiCoverage"))
            for client in clients:
                if client.network_id and client.id and client.network_id in wifi_coverage:
                    client.historical_coverage_score = wifi_coverage[
                        client.network_id
                    ].historical_client_scores.get(client.id)

        client_groups: list[ClientGroup] = []
        if include_client_groups:
            target_routers = list(router_ids) if router_ids is not None else discovered_router_ids
            seen_group_ids: set[str] = set()
            for rid in target_routers:
                try:
                    groups = await self.async_get_device_groups(router_id=rid)
                except SpectrumGraphQLError:
                    continue
                for group in groups:
                    if group.id and group.id not in seen_group_ids:
                        seen_group_ids.add(group.id)
                        client_groups.append(group)

        return NetworkState(
            network_ids=network_ids,
            security_shields=security_shields,
            threats=threats,
            clients=clients,
            client_groups=client_groups,
            ip_reservations=ip_reservations,
            port_forwards=port_forwards,
            wifi_coverage=wifi_coverage,
        )

    async def async_get_outages(self) -> list[ServiceProblem]:
        data = await self.execute_operation(ops.SERVICE_PROBLEMS, {})
        items = data.get("serviceProblems") or []
        return [ServiceProblem.from_api(item) for item in items if isinstance(item, dict)]

    async def async_get_account_state(self, *, force_cache_skip: bool = False) -> AccountState:
        billing_data, global_data, package_data, appt_data = await asyncio.gather(
            self._execute_optional(
                ops.FETCH_ACCOUNT_BILLING,
                {"forceCacheSkip": force_cache_skip},
            ),
            self._execute_optional(ops.FETCH_ACCOUNT_GLOBAL, {}),
            self._execute_optional(ops.FETCH_SPEED_TEST_PACKAGE_DETAILS, {}),
            self._execute_optional(ops.FETCH_AUTH_APPOINTMENTS, {}),
        )

        account_raw = _as_dict(_as_dict(billing_data.get("viewer")).get("account"))
        billing_summary = BillingSummary.from_api(account_raw) if account_raw else None

        metadata = _as_dict(account_raw.get("accountMetadata"))
        fallback_acct_num = _as_str(metadata.get("accountNumber"))
        fallback_div_id = _as_str(metadata.get("divisionId"))
        fallback_id = _as_str(account_raw.get("fqAccountId")) or _as_str(account_raw.get("id"))

        if not fallback_acct_num and not fallback_id:
            status_data = await self._execute_optional(ops.FETCH_ACCOUNT_STATUS, {})
            status_acct = _as_dict(_as_dict(status_data.get("viewer")).get("account"))
            status_meta = _as_dict(status_acct.get("accountMetadata"))
            fallback_acct_num = _as_str(status_meta.get("accountNumber"))
            fallback_div_id = _as_str(status_meta.get("divisionId"))

        unique_id: str | None = None
        try:
            unique_id = derive_account_unique_id(
                self._tokens.id_token,
                fallback_account_number=fallback_acct_num,
                fallback_division_id=fallback_div_id,
                fallback_id=fallback_id,
            )
        except SpectrumValidationError:
            unique_id = None

        pkg_items = (
            _as_dict(
                _as_dict(
                    _as_dict(
                        _as_dict(_as_dict(package_data.get("viewer")).get("account")).get("buyflow")
                    ).get("session")
                ).get("sessionInfo")
            ).get("existingServicesAndEquipment")
            or []
        )

        plan = AccountPlan.from_api(global_data.get("services"), pkg_items)
        if plan.subscribed_download_mbps is None or plan.subscribed_upload_mbps is None:
            try:
                history = await self.async_get_speed_test_history(number_of_tests=1)
            except SpectrumGraphQLError:
                history = []
            if history:
                latest = history[0]
                if plan.subscribed_download_mbps is None:
                    plan.subscribed_download_mbps = latest.subscribed_download_mbps
                if plan.subscribed_upload_mbps is None:
                    plan.subscribed_upload_mbps = latest.subscribed_upload_mbps

        sa_block = _as_dict(appt_data.get("serviceAppointments"))
        appointment_alert = ServiceAppointmentAlert.from_api(sa_block.get("alert"))
        appointments = [
            ServiceAppointment.from_api(item)
            for item in (sa_block.get("appointments") or [])
            if isinstance(item, dict)
        ]

        return AccountState(
            unique_id=unique_id,
            billing_summary=billing_summary,
            plan=plan,
            appointments=appointments,
            appointment_alert=appointment_alert,
        )

    async def async_get_speed_test_history(
        self,
        *,
        number_of_tests: int = 5,
    ) -> list[SpeedTestResult]:
        if number_of_tests <= 0:
            raise SpectrumValidationError("number_of_tests must be a positive integer.")
        data = await self.execute_operation(
            ops.FETCH_SPEED_TEST_HISTORY,
            {"numberOfTests": number_of_tests},
        )
        items = _as_dict(data.get("equipment")).get("speedTestHistory") or []
        return [SpeedTestResult.from_api(item) for item in items if isinstance(item, dict)]

    async def async_get_static_ip(self, router_id: str | None = None) -> StaticIpInfo:
        data = await self.execute_operation(ops.FETCH_ROUTER_STATIC_IP, {})
        for cpn in data.get("allCustomerPremisesNetworks") or []:
            if not isinstance(cpn, dict):
                continue
            for eq in cpn.get("allEquipment") or []:
                if not isinstance(eq, dict):
                    continue
                if router_id is not None and eq.get("id") != router_id:
                    continue
                router_comp = _as_dict(_as_dict(eq.get("components")).get("router"))
                if router_comp.get("staticIp") is not None or router_id is not None:
                    return StaticIpInfo.from_api(router_comp.get("staticIp"))
        return StaticIpInfo(enabled=False)

    async def async_list_port_forwards(
        self,
        router_id: str,
        client_mac: str,
    ) -> list[PortForward]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        data = await self.execute_operation(
            ops.GET_PORT_FORWARD,
            {"deviceMacAddress": mac, "routerId": cleaned_router},
        )
        raw_pfs = data.get("portForwards") or []
        return [
            PortForward.from_api(item, mac_address=mac)
            for item in raw_pfs
            if isinstance(item, dict)
        ]

    async def async_get_device_groups(self, router_id: str | None = None) -> list[ClientGroup]:
        variables: dict[str, Any] = {"isScheduleEnabled": True}
        if router_id is not None:
            variables["routerId"] = router_id
        data = await self.execute_operation(ops.FETCH_ALL_DEVICE_GROUPS, variables)
        groups = data.get("deviceGroups") or []
        return [ClientGroup.from_api(g) for g in groups if isinstance(g, dict)]

    async def async_get_client_groups(self, router_id: str | None = None) -> list[ClientGroup]:
        return await self.async_get_device_groups(router_id=router_id)

    async def async_get_client_status(
        self,
        router_id: str,
        client_mac: str,
    ) -> Client | None:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        data = await self.execute_operation(
            ops.FETCH_DEVICE_STATUS_DETAILS,
            {"deviceMacAddress": mac, "routerId": cleaned_router},
        )
        detail = data.get("device")
        return Client.from_api(detail) if isinstance(detail, dict) else None

    async def async_reboot_equipment(
        self,
        equipment_id: str,
        *,
        refresh_rate_limit_cache: bool = False,
    ) -> dict[str, Any]:
        cleaned_id = _require_non_empty(equipment_id, "Equipment ID")
        variables: dict[str, Any] = {"equipmentId": cleaned_id}
        if refresh_rate_limit_cache:
            variables["rebootEquipmentRequest"] = {"refreshRateLimitCache": True}
        data = await self.execute_operation(ops.REBOOT_EQUIPMENT, variables)
        payload = _as_dict(data.get("rebootEquipment"))
        guidelines_raw = payload.get("pollingGuidelines")
        guidelines = (
            SpeedTestPollingGuidelines.from_api(guidelines_raw).to_dict()
            if isinstance(guidelines_raw, dict) and guidelines_raw
            else None
        )
        return {
            "equipment_id": cleaned_id,
            "is_polling_supported": payload.get("isPollingSupported"),
            "polling_guidelines": guidelines,
        }

    async def async_update_nickname(
        self,
        equipment_id: str,
        nickname: str,
    ) -> dict[str, Any]:
        cleaned_id = _require_non_empty(equipment_id, "Equipment ID")
        cleaned_nick = _require_non_empty(nickname, "Nickname")
        data = await self.execute_operation(
            ops.UPDATE_EQUIPMENT_NICKNAME,
            {"input": {"equipmentId": cleaned_id, "nickname": cleaned_nick}},
        )
        payload = _as_dict(data.get("updateEquipmentNickname"))
        return {
            "equipment_id": payload.get("equipmentId") or cleaned_id,
            "nickname": payload.get("nickname") or cleaned_nick,
        }

    async def async_update_pod_led(self, equipment_id: str, mode: str) -> dict[str, Any]:
        cleaned_id = _require_non_empty(equipment_id, "Equipment ID")
        norm_mode = mode.strip().upper()
        if norm_mode not in LED_MODES:
            allowed = ", ".join(LED_MODES)
            raise SpectrumValidationError(f"Invalid LED mode {mode!r}. Expected one of: {allowed}.")
        data = await self.execute_operation(
            ops.UPDATE_POD_LED,
            {"input": {"equipmentId": cleaned_id, "mode": norm_mode}},
        )
        payload = _as_dict(data.get("updatePodLed"))
        return {
            "equipment_id": cleaned_id,
            "mode": payload.get("mode") or norm_mode,
        }

    async def async_initiate_speed_test(
        self,
        equipment_id: str,
        *,
        operation: str = "ROUTER",
    ) -> SpeedTestResult:
        cleaned_id = _require_non_empty(equipment_id, "Equipment ID")
        norm_op = operation.strip().upper()
        if norm_op not in SPEED_TEST_OPERATIONS:
            allowed = ", ".join(SPEED_TEST_OPERATIONS)
            raise SpectrumValidationError(
                f"Invalid speed test operation {operation!r}. Expected one of: {allowed}."
            )
        data = await self.execute_operation(
            ops.INITIATE_SPEED_TEST,
            {"input": {"equipmentId": cleaned_id, "operation": norm_op}},
        )
        return SpeedTestResult.from_api(data.get("initiateSpeedTest"), equipment_id=cleaned_id)

    async def async_run_speed_test(
        self,
        equipment_id: str,
        *,
        operation: str = "ROUTER",
        wait: bool = True,
        on_progress: Callable[[SpeedTestResult, int, int], Awaitable[None] | None] | None = None,
        max_attempts_override: int | None = None,
    ) -> SpeedTestResult:
        initial = await self.async_initiate_speed_test(equipment_id, operation=operation)
        if not wait or not initial.id or initial.is_terminal:
            return initial

        guidelines = initial.polling_guidelines or SpeedTestPollingGuidelines()
        if guidelines.initial_delay_seconds > 0:
            await self._sleep(guidelines.initial_delay_seconds)

        max_attempts = max(1, max_attempts_override or guidelines.max_attempts)
        current = initial
        for attempt in range(1, max_attempts + 1):
            status_data = await self.execute_operation(
                ops.FETCH_SPEED_TEST_STATUS,
                {"equipmentByIdId": equipment_id.strip(), "speedTestId": initial.id},
            )
            detail = _as_dict(_as_dict(status_data.get("equipment")).get("equipmentById")).get(
                "speedTestDetail"
            )
            if isinstance(detail, dict):
                current = SpeedTestResult.from_api(detail, equipment_id=equipment_id.strip())
                current.polling_guidelines = guidelines
            if on_progress is not None:
                maybe_awaitable = on_progress(current, attempt, max_attempts)
                if inspect.isawaitable(maybe_awaitable):
                    await maybe_awaitable
            if current.is_terminal:
                return current
            if attempt < max_attempts:
                await self._sleep(guidelines.interval_seconds)

        return current

    async def async_set_dns(
        self,
        router_id: str,
        *,
        custom_enabled: bool,
        primary: str | None = None,
        secondary: str | None = None,
    ) -> DnsConfig:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        validated_primary: str | None = None
        validated_secondary: str | None = None
        if custom_enabled:
            if not primary or not primary.strip():
                raise SpectrumValidationError(
                    "Primary DNS IPv4 address is required when enabling custom DNS."
                )
            validated_primary = _validate_ipv4(primary, label="primary DNS")
            if secondary and secondary.strip():
                validated_secondary = _validate_ipv4(secondary, label="secondary DNS")

        data = await self.execute_operation(
            ops.UPDATE_ROUTER_CONFIGURATION_DNS,
            {
                "input": {
                    "equipmentId": cleaned_router,
                    "customDnsEnabled": custom_enabled,
                    "primaryDns": validated_primary,
                    "secondaryDns": validated_secondary,
                }
            },
        )
        return DnsConfig.from_api(data.get("updateRouterConfigurationDns"))

    async def async_set_upnp(self, router_id: str, enabled: bool) -> UpnpConfig:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        data = await self.execute_operation(
            ops.UPDATE_ROUTER_CONFIGURATION_UPNP,
            {"input": {"equipmentId": cleaned_router, "enabled": enabled}},
        )
        return UpnpConfig.from_api(data.get("updateRouterConfigurationUpnp"))

    async def async_set_security_shield(
        self,
        network_id: str,
        enabled: bool,
    ) -> SecurityShield:
        cleaned_net = _require_non_empty(network_id, "Network ID")
        data = await self.execute_operation(
            ops.UPDATE_NETWORK_SECURITY,
            {"networkSecurityToggleInput": {"networkId": cleaned_net, "enabled": enabled}},
        )
        return SecurityShield.from_api(
            data.get("updateNetworkSecurity"),
            network_id=cleaned_net,
        )

    async def async_set_hotspot(self, network_id: str, enabled: bool) -> dict[str, Any]:
        cleaned_net = _require_non_empty(network_id, "Network ID")
        data = await self.execute_operation(
            ops.UPDATE_NETWORK_HOTSPOT,
            {"networkHotSpotToggleInput": {"networkId": cleaned_net, "enabled": enabled}},
        )
        return {
            "network_id": cleaned_net,
            "enabled": enabled,
            "result": data.get("updateNetworkHotSpot"),
        }

    async def async_set_thread_radio(self, router_id: str, enabled: bool) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        op = ops.ENABLE_THREAD_NETWORK_RADIO if enabled else ops.DISABLE_THREAD_NETWORK_RADIO
        data = await self.execute_operation(op, {"input": {"equipmentId": cleaned_router}})
        eq_mut = _as_dict(data.get("equipmentMutations"))
        field_name = "enableThreadNetworkRadio" if enabled else "disableThreadNetworkRadio"
        payload = _as_dict(eq_mut.get(field_name))
        return {
            "equipment_id": cleaned_router,
            "enabled": enabled,
            "success": bool(payload.get("success", True)),
        }

    async def async_smart_steer(self, router_id: str) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        data = await self.execute_operation(
            ops.SMART_STEER_ALL,
            {"input": {"routerId": cleaned_router}},
        )
        payload = _as_dict(_as_dict(data.get("connectedDevicesMutations")).get("smartSteerAll"))
        return {
            "router_id": cleaned_router,
            "success": bool(payload.get("success", True)),
        }

    async def async_update_wifi(
        self,
        router_id: str,
        ssid: str,
        password: str,
        *,
        access_point_id: str | None = None,
    ) -> list[WifiNetwork]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        _require_non_empty(ssid, "Wi-Fi Network name")
        if not password:
            raise SpectrumValidationError("Wi-Fi Network password cannot be empty.")

        if access_point_id:
            await self.execute_operation(
                ops.UPDATE_ROUTER_ACCESS_POINTS,
                {
                    "updateRouterAccessPointsInput": {
                        "equipmentId": cleaned_router,
                        "accessPoints": [
                            {"id": access_point_id, "ssid": ssid, "password": password}
                        ],
                    }
                },
            )
            return [
                WifiNetwork(
                    id=access_point_id,
                    access_point_id=access_point_id,
                    name=ssid,
                    password=password,
                    is_primary=True,
                )
            ]

        data = await self.execute_operation(
            ops.UPDATE_ROUTER_ALL_ACCESS_POINTS,
            {"input": {"equipmentId": cleaned_router, "ssid": ssid, "password": password}},
        )
        aps = _as_dict(data.get("updateRouterAllAccessPoints")).get("accessPoints") or []
        return [WifiNetwork.from_api(ap, is_primary=True) for ap in aps if isinstance(ap, dict)]

    async def async_create_additional_network(
        self,
        router_id: str,
        ssid: str,
        password: str,
        *,
        broadcast: bool = True,
    ) -> AdditionalNetwork:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        _require_non_empty(ssid, "Additional Network name")
        if not password:
            raise SpectrumValidationError("Additional Network password cannot be empty.")
        data = await self.execute_operation(
            ops.CREATE_ADDITIONAL_NETWORK,
            {
                "input": {
                    "equipmentId": cleaned_router,
                    "ssid": ssid,
                    "password": password,
                    "broadcast": broadcast,
                }
            },
        )
        net = _as_dict(_as_dict(data.get("equipmentMutations")).get("createAdditionalNetwork")).get(
            "additionalNetwork"
        )
        return AdditionalNetwork.from_api(net)

    async def async_update_additional_network(
        self,
        router_id: str,
        ssid: str,
        password: str,
        *,
        broadcast: bool = True,
    ) -> AdditionalNetwork:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        _require_non_empty(ssid, "Additional Network name")
        if not password:
            raise SpectrumValidationError("Additional Network password cannot be empty.")
        data = await self.execute_operation(
            ops.UPDATE_ADDITIONAL_NETWORK,
            {
                "input": {
                    "equipmentId": cleaned_router,
                    "ssid": ssid,
                    "password": password,
                    "broadcast": broadcast,
                }
            },
        )
        net = _as_dict(_as_dict(data.get("equipmentMutations")).get("updateAdditionalNetwork")).get(
            "additionalNetwork"
        )
        return AdditionalNetwork.from_api(net)

    async def async_delete_additional_network(self, router_id: str) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        data = await self.execute_operation(
            ops.DELETE_ADDITIONAL_NETWORK,
            {"input": {"equipmentId": cleaned_router}},
        )
        payload = _as_dict(_as_dict(data.get("equipmentMutations")).get("deleteAdditionalNetwork"))
        return {
            "equipment_id": cleaned_router,
            "success": bool(payload.get("success", True)),
        }

    async def async_rename_client(
        self,
        router_id: str,
        client_id: str,
        new_name: str,
        *,
        icon_reference: str = "DEFAULT",
    ) -> str:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_client = _require_non_empty(client_id, "Client ID")
        cleaned_name = _require_non_empty(new_name, "Client name")
        data = await self.execute_operation(
            ops.UPDATE_DEVICE,
            {
                "input": {
                    "id": cleaned_client,
                    "routerId": cleaned_router,
                    "name": cleaned_name,
                    "iconReference": icon_reference,
                }
            },
        )
        updated = _as_dict(_as_dict(data.get("updateDevice")).get("device"))
        return _as_str(updated.get("displayName")) or cleaned_name

    async def async_remove_client(
        self,
        router_id: str,
        client_id: str,
    ) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_client = _require_non_empty(client_id, "Client ID")
        data = await self.execute_operation(
            ops.REMOVE_DEVICE,
            {"input": {"id": cleaned_client, "routerId": cleaned_router}},
        )
        removed = _as_dict(data.get("removeDevice"))
        return {
            "id": removed.get("id") or cleaned_client,
            "router_id": cleaned_router,
        }

    async def async_set_client_pause(
        self,
        router_id: str,
        client_id: str,
        *,
        paused: bool,
    ) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_client = _require_non_empty(client_id, "Client ID")
        state = "PAUSED" if paused else "UNPAUSED"
        data = await self.execute_operation(
            ops.SET_INTERNET_ACCESS_POLICY_STATE,
            {
                "input": {
                    "routerId": cleaned_router,
                    "state": state,
                    "target": {"id": cleaned_client, "targetType": "DEVICE"},
                }
            },
        )
        payload = _as_dict(data.get("setInternetAccessPolicyState"))
        return {
            "client_id": cleaned_client,
            "state": payload.get("state") or state,
        }

    async def async_set_client_schedule(
        self,
        router_id: str,
        client_id: str,
        *,
        name: str,
        start_time: str,
        end_time: str,
        days_of_week: Sequence[str],
        enabled: bool = True,
        create: bool = False,
    ) -> AccessSchedule:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_client = _require_non_empty(client_id, "Client ID")
        cleaned_name = _require_non_empty(name, "Access Schedule name")
        valid_start = _validate_hhmm(start_time, "start_time")
        valid_end = _validate_hhmm(end_time, "end_time")
        norm_days = _normalize_days(days_of_week)
        op = ops.CREATE_DEVICE_SCHEDULE if create else ops.SET_INTERNET_ACCESS_POLICY_SCHEDULE
        data = await self.execute_operation(
            op,
            {
                "input": {
                    "routerId": cleaned_router,
                    "enabled": enabled,
                    "name": cleaned_name,
                    "startTime": valid_start,
                    "endTime": valid_end,
                    "daysOfWeek": norm_days,
                    "target": {"id": cleaned_client, "targetType": "DEVICE"},
                }
            },
        )
        return AccessSchedule.from_api(data.get("setInternetAccessPolicySchedule"))

    async def async_create_client_group(
        self,
        router_id: str,
        name: str,
        client_ids: Sequence[str] = (),
    ) -> ClientGroup:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_name = _require_non_empty(name, "Client Group name")
        unique_ids = list(dict.fromkeys(cid.strip() for cid in client_ids if cid.strip()))
        data = await self.execute_operation(
            ops.CREATE_DEVICE_GROUP,
            {"input": {"routerId": cleaned_router, "name": cleaned_name, "deviceIds": unique_ids}},
        )
        created = _as_dict(data.get("createDeviceGroup")).get("deviceGroup")
        return ClientGroup.from_api(created)

    async def async_update_client_group(
        self,
        router_id: str,
        group_id: str,
        name: str,
        client_ids: Sequence[str],
    ) -> ClientGroup:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_group = _require_non_empty(group_id, "Client Group ID")
        cleaned_name = _require_non_empty(name, "Client Group name")
        unique_ids = list(dict.fromkeys(cid.strip() for cid in client_ids if cid.strip()))
        data = await self.execute_operation(
            ops.UPDATE_DEVICE_GROUP,
            {
                "input": {
                    "id": cleaned_group,
                    "routerId": cleaned_router,
                    "name": cleaned_name,
                    "deviceIds": unique_ids,
                }
            },
        )
        updated = _as_dict(data.get("updateDeviceGroup")).get("deviceGroup")
        return ClientGroup.from_api(updated)

    async def async_delete_client_group(
        self,
        router_id: str,
        group_id: str,
    ) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_group = _require_non_empty(group_id, "Client Group ID")
        data = await self.execute_operation(
            ops.DELETE_DEVICE_GROUP,
            {"input": {"id": cleaned_group, "routerId": cleaned_router}},
        )
        deleted = _as_dict(data.get("deleteDeviceGroup"))
        return {
            "id": deleted.get("id") or cleaned_group,
            "router_id": deleted.get("routerId") or cleaned_router,
        }

    async def async_set_group_pause(
        self,
        router_id: str,
        group_id: str,
        *,
        paused: bool,
    ) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_group = _require_non_empty(group_id, "Client Group ID")
        state = "PAUSED" if paused else "UNPAUSED"
        data = await self.execute_operation(
            ops.SET_GROUP_ACCESS_POLICY_STATE,
            {
                "input": {
                    "routerId": cleaned_router,
                    "state": state,
                    "target": {"id": cleaned_group, "targetType": "DEVICE_GROUP"},
                }
            },
        )
        payload = _as_dict(data.get("setInternetAccessPolicyState"))
        return {
            "group_id": cleaned_group,
            "state": payload.get("state") or state,
        }

    async def async_set_group_schedule(
        self,
        router_id: str,
        group_id: str,
        *,
        name: str,
        start_time: str,
        end_time: str,
        days_of_week: Sequence[str],
        enabled: bool = True,
        create: bool = False,
    ) -> AccessSchedule:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        cleaned_group = _require_non_empty(group_id, "Client Group ID")
        cleaned_name = _require_non_empty(name, "Access Schedule name")
        valid_start = _validate_hhmm(start_time, "start_time")
        valid_end = _validate_hhmm(end_time, "end_time")
        norm_days = _normalize_days(days_of_week)
        op = ops.CREATE_GROUP_SCHEDULE if create else ops.UPDATE_GROUP_SCHEDULE
        data = await self.execute_operation(
            op,
            {
                "input": {
                    "routerId": cleaned_router,
                    "enabled": enabled,
                    "name": cleaned_name,
                    "startTime": valid_start,
                    "endTime": valid_end,
                    "daysOfWeek": norm_days,
                    "target": {"id": cleaned_group, "targetType": "DEVICE_GROUP"},
                }
            },
        )
        return AccessSchedule.from_api(data.get("setInternetAccessPolicySchedule"))

    async def async_set_ip_reservation(
        self,
        router_id: str,
        client_mac: str,
        ip_address: str,
    ) -> IpReservation:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        valid_ip = _validate_ipv4(ip_address, label="IP Reservation address")
        data = await self.execute_operation(
            ops.CREATE_OR_UPDATE_DHCP_RESERVATION,
            {
                "input": {
                    "deviceMacAddress": mac,
                    "dhcpAddressV4": valid_ip,
                    "routerId": cleaned_router,
                }
            },
        )
        raw_res = _as_dict(data.get("createOrUpdateDhcpReservation")).get("dhcpReservation")
        reservation = IpReservation.from_api(raw_res, mac_address=mac, router_id=cleaned_router)
        if not reservation.ip_address:
            reservation.ip_address = valid_ip
        return reservation

    async def async_delete_ip_reservation(
        self,
        router_id: str,
        client_mac: str,
    ) -> dict[str, Any]:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        data = await self.execute_operation(
            ops.DELETE_DHCP_RESERVATION,
            {"input": {"routerId": cleaned_router, "deviceMacAddress": mac}},
        )
        payload = _as_dict(data.get("deleteDhcpReservation"))
        return {
            "router_id": cleaned_router,
            "mac_address": payload.get("deviceMacAddress") or mac,
        }

    async def async_add_port_forward(
        self,
        router_id: str,
        client_mac: str,
        *,
        external_port: int,
        internal_port: int | None = None,
        protocol: str = "TCP",
        name: str | None = None,
        ip_address: str | None = None,
        auto_reserve: bool = False,
    ) -> PortForwardCreateResult:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        ext_port = _validate_port(external_port, "external_port")
        int_port = _validate_port(
            internal_port if internal_port is not None else ext_port,
            "internal_port",
        )
        norm_protocol = _normalize_protocol(protocol)

        reservation: IpReservation | None = None
        auto_reserved = False
        if auto_reserve:
            if not ip_address:
                raise SpectrumValidationError("An IPv4 address is required when auto_reserve=True.")
            reservation = await self.async_set_ip_reservation(cleaned_router, mac, ip_address)
            auto_reserved = True

        pf_name = (name or f"port-{ext_port}").strip()
        pf_data = await self.execute_operation(
            ops.CREATE_PORT_FORWARD,
            {
                "input": {
                    "routerId": cleaned_router,
                    "deviceMacAddress": mac,
                    "name": pf_name,
                    "portExternal": ext_port,
                    "portInternal": int_port,
                    "protocol": norm_protocol,
                }
            },
        )
        raw_pf = _as_dict(pf_data.get("createPortForward")).get("portForward") or {
            "name": pf_name,
            "portExternal": ext_port,
            "portInternal": int_port,
            "protocol": norm_protocol,
        }
        pf = PortForward.from_api(
            raw_pf,
            ip_address=reservation.ip_address if reservation else ip_address,
            mac_address=mac,
        )
        return PortForwardCreateResult(
            port_forward=pf,
            ip_reservation=reservation,
            auto_reserved=auto_reserved,
        )

    async def async_update_port_forward(
        self,
        router_id: str,
        client_mac: str,
        external_port: int,
        *,
        internal_port: int | None = None,
        protocol: str | None = None,
        name: str | None = None,
        new_external_port: int | None = None,
        recreate: bool = False,
    ) -> PortForward:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        ext_port = _validate_port(external_port, "external_port")
        if new_external_port is not None:
            _validate_port(new_external_port, "new_external_port")

        existing: PortForward | None = None
        if internal_port is None or protocol is None or name is None:
            for item in await self.async_list_port_forwards(cleaned_router, mac):
                if item.external_port == ext_port:
                    existing = item
                    break
            if existing is None:
                raise ResolutionError(
                    f"No Port Forward found on external port {ext_port} for Client '{mac}'.",
                    kind="port_forward",
                    selector=str(ext_port),
                )

        target_internal = _validate_port(
            internal_port
            if internal_port is not None
            else (existing.internal_port if existing else ext_port),
            "internal_port",
        )
        target_protocol = (
            _normalize_protocol(protocol)
            if protocol is not None
            else (existing.protocol if existing else "TCP")
        )
        target_name = (
            name.strip()
            if name is not None
            else ((existing.name if existing else None) or f"port-{new_external_port or ext_port}")
        )

        if new_external_port is not None and new_external_port != ext_port:
            if not recreate:
                raise ExternalPortImmutableError(
                    current_port=ext_port,
                    requested_port=new_external_port,
                )
            await self.async_delete_port_forward(cleaned_router, mac, ext_port)
            created = await self.async_add_port_forward(
                cleaned_router,
                mac,
                external_port=new_external_port,
                internal_port=target_internal,
                protocol=target_protocol,
                name=target_name,
            )
            return created.port_forward

        update_data = await self.execute_operation(
            ops.UPDATE_PORT_FORWARD,
            {
                "input": {
                    "routerId": cleaned_router,
                    "deviceMacAddress": mac,
                    "name": target_name,
                    "portExternal": ext_port,
                    "portInternal": target_internal,
                    "protocol": target_protocol,
                }
            },
        )
        raw_pf = _as_dict(update_data.get("updatePortForward")).get("portForward") or {
            "name": target_name,
            "portExternal": ext_port,
            "portInternal": target_internal,
            "protocol": target_protocol,
        }
        return PortForward.from_api(raw_pf, mac_address=mac)

    async def async_delete_port_forward(
        self,
        router_id: str,
        client_mac: str,
        external_port: int,
    ) -> IpReservation | None:
        cleaned_router = _require_non_empty(router_id, "Router ID")
        mac = _require_non_empty(normalize_mac(client_mac), "Client MAC address")
        ext_port = _validate_port(external_port, "external_port")
        data = await self.execute_operation(
            ops.DELETE_PORT_FORWARD,
            {
                "input": {
                    "routerId": cleaned_router,
                    "deviceMacAddress": mac,
                    "portExternal": ext_port,
                }
            },
        )
        raw_res = _as_dict(data.get("deletePortForward")).get("dhcpReservation")
        if not isinstance(raw_res, dict):
            return None
        return IpReservation.from_api(raw_res, mac_address=mac, router_id=cleaned_router)


def _parse_json_dict(text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None
