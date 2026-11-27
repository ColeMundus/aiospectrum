from __future__ import annotations

import re
from collections.abc import Sequence

from aiospectrum.exceptions import AmbiguousMatchError, ResolutionError
from aiospectrum.models import Client, ClientGroup, Modem, Pod, Router, SetTopBox

_HEX12_RE = re.compile(r"^[0-9a-f]{12}$")

EquipmentItem = Router | Modem | Pod | SetTopBox


def normalize_mac(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[:\-.\s]", "", value.strip().lower())


def is_mac_like(value: str | None) -> bool:
    return bool(_HEX12_RE.match(normalize_mac(value)))


def format_mac(value: str) -> str:
    norm = normalize_mac(value)
    if not _HEX12_RE.match(norm):
        return value.strip()
    upper = norm.upper()
    return ":".join(upper[i : i + 2] for i in range(0, 12, 2))


def _format_equipment_candidate(eq: EquipmentItem) -> str:
    kind = type(eq).__name__
    parts = [f"{kind} id={eq.id}"]
    if eq.nickname:
        parts.append(f"nickname={eq.nickname!r}")
    if eq.model:
        parts.append(f"model={eq.model}")
    if eq.mac_address:
        parts.append(f"mac={eq.mac_address}")
    return " ".join(parts)


def _format_client_candidate(client: Client) -> str:
    parts: list[str] = []
    if client.display_name:
        parts.append(f"name={client.display_name!r}")
    elif client.host_name:
        parts.append(f"host={client.host_name!r}")
    if client.mac_address:
        parts.append(f"mac={client.mac_address}")
    if client.primary_ipv4:
        parts.append(f"ip={client.primary_ipv4}")
    if client.id:
        parts.append(f"id={client.id}")
    return " ".join(parts) or "<unknown client>"


def _match_equipment_selector(
    items: Sequence[EquipmentItem],
    selector: str,
    *,
    kind: str,
) -> EquipmentItem:
    cleaned = selector.strip()
    if not cleaned:
        raise ResolutionError(
            f"{kind.title()} selector cannot be empty.",
            kind=kind,
            selector=selector,
        )

    id_matches = [eq for eq in items if eq.id == cleaned]
    if len(id_matches) == 1:
        return id_matches[0]
    if len(id_matches) > 1:
        formatted = "; ".join(_format_equipment_candidate(c) for c in id_matches)
        raise AmbiguousMatchError(
            f"Multiple {kind}s matched ID {cleaned!r}: {formatted}",
            candidates=list(id_matches),
            kind=kind,
            selector=selector,
        )

    if is_mac_like(cleaned):
        target_mac = normalize_mac(cleaned)
        mac_matches = [
            eq for eq in items if eq.mac_address and normalize_mac(eq.mac_address) == target_mac
        ]
        if len(mac_matches) == 1:
            return mac_matches[0]
        if len(mac_matches) > 1:
            formatted = "; ".join(_format_equipment_candidate(c) for c in mac_matches)
            raise AmbiguousMatchError(
                f"Multiple {kind}s matched MAC {cleaned!r}: {formatted}",
                candidates=list(mac_matches),
                kind=kind,
                selector=selector,
            )

    lower = cleaned.lower()
    matches: list[EquipmentItem] = [
        eq
        for eq in items
        if eq.id.lower() == lower
        or (eq.nickname and eq.nickname.strip().lower() == lower)
        or (eq.model and eq.model.strip().lower() == lower)
    ]

    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        formatted = "; ".join(_format_equipment_candidate(c) for c in matches)
        raise AmbiguousMatchError(
            f"Ambiguous {kind} selector {cleaned!r} matched {len(matches)} candidates: {formatted}",
            candidates=matches,
            kind=kind,
            selector=selector,
        )

    available = "; ".join(_format_equipment_candidate(c) for c in items)
    raise ResolutionError(
        f"No {kind} matched selector {cleaned!r}.{f' Available: {available}' if available else ''}",
        kind=kind,
        selector=selector,
    )


def resolve_router(
    routers: Sequence[Router],
    selector: str | None = None,
    default_router_id: str | None = None,
) -> Router:
    if not routers:
        raise ResolutionError(
            "No Routers found on this Spectrum Account.",
            kind="router",
            selector=selector,
        )

    if selector and selector.strip():
        matched = _match_equipment_selector(routers, selector, kind="router")
        if not isinstance(matched, Router):
            raise ResolutionError(
                "Matched equipment is not a Router.", kind="router", selector=selector
            )
        return matched

    if len(routers) == 1:
        return routers[0]

    if default_router_id:
        for router in routers:
            if router.id == default_router_id:
                return router

    formatted = "; ".join(_format_equipment_candidate(r) for r in routers)
    raise AmbiguousMatchError(
        f"Multiple Routers found ({len(routers)}); specify a Router selector: {formatted}",
        candidates=list(routers),
        kind="router",
        selector=selector,
    )


def resolve_equipment(
    equipment_list: Sequence[EquipmentItem],
    selector: str | None = None,
    equipment_type: str | None = None,
    *,
    default_router_id: str | None = None,
) -> EquipmentItem:
    filtered: list[EquipmentItem] = list(equipment_list)
    kind = "equipment"

    if equipment_type:
        norm_type = equipment_type.strip().lower()
        if norm_type == "router":
            filtered = [eq for eq in filtered if isinstance(eq, Router)]
            kind = "router"
        elif norm_type == "modem":
            filtered = [eq for eq in filtered if isinstance(eq, Modem)]
            kind = "modem"
        elif norm_type == "pod":
            filtered = [eq for eq in filtered if isinstance(eq, Pod)]
            kind = "pod"
        elif norm_type in {"stb", "set_top_box", "settopbox"}:
            filtered = [eq for eq in filtered if isinstance(eq, SetTopBox)]
            kind = "set_top_box"
        else:
            filtered = [
                eq for eq in filtered if (eq.equipment_type or "").strip().lower() == norm_type
            ]
            kind = norm_type

    if not filtered:
        raise ResolutionError(
            f"No {kind} found on this Spectrum Account.",
            kind=kind,
            selector=selector,
        )

    if selector and selector.strip():
        return _match_equipment_selector(filtered, selector, kind=kind)

    if len(filtered) == 1:
        return filtered[0]

    if default_router_id and kind in {"equipment", "router"}:
        for eq in filtered:
            if isinstance(eq, Router) and eq.id == default_router_id:
                return eq

    formatted = "; ".join(_format_equipment_candidate(eq) for eq in filtered)
    raise AmbiguousMatchError(
        f"Multiple {kind} candidates found ({len(filtered)}); specify a selector: {formatted}",
        candidates=filtered,
        kind=kind,
        selector=selector,
    )


def resolve_client(clients: Sequence[Client], selector: str) -> Client:
    cleaned = selector.strip() if selector else ""
    if not cleaned:
        raise ResolutionError("Client selector cannot be empty.", kind="client", selector=selector)
    if not clients:
        raise ResolutionError("No Clients found on this Network.", kind="client", selector=selector)

    id_matches = [c for c in clients if c.id and c.id == cleaned]
    if len(id_matches) == 1:
        return id_matches[0]
    if len(id_matches) > 1:
        formatted = "; ".join(_format_client_candidate(c) for c in id_matches)
        raise AmbiguousMatchError(
            f"Multiple Clients matched ID {cleaned!r}: {formatted}",
            candidates=id_matches,
            kind="client",
            selector=selector,
        )

    if is_mac_like(cleaned):
        target_mac = normalize_mac(cleaned)
        mac_matches = [
            c for c in clients if c.mac_address and normalize_mac(c.mac_address) == target_mac
        ]
        if len(mac_matches) == 1:
            return mac_matches[0]
        if len(mac_matches) > 1:
            formatted = "; ".join(_format_client_candidate(c) for c in mac_matches)
            raise AmbiguousMatchError(
                f"Multiple Clients matched MAC {cleaned!r}: {formatted}",
                candidates=mac_matches,
                kind="client",
                selector=selector,
            )

    ip_matches = [c for c in clients if cleaned in c.all_ipv4_addresses]
    if len(ip_matches) == 1:
        return ip_matches[0]
    if len(ip_matches) > 1:
        formatted = "; ".join(_format_client_candidate(c) for c in ip_matches)
        raise AmbiguousMatchError(
            f"Multiple Clients matched IPv4 {cleaned!r}: {formatted}",
            candidates=ip_matches,
            kind="client",
            selector=selector,
        )

    lower = cleaned.lower()
    name_matches = [
        c
        for c in clients
        if (c.display_name and c.display_name.strip().lower() == lower)
        or (c.nickname and c.nickname.strip().lower() == lower)
        or (c.host_name and c.host_name.strip().lower() == lower)
    ]
    if len(name_matches) == 1:
        return name_matches[0]
    if len(name_matches) > 1:
        formatted = "; ".join(_format_client_candidate(c) for c in name_matches)
        raise AmbiguousMatchError(
            f"Ambiguous Client selector {cleaned!r} matched "
            f"{len(name_matches)} Clients: {formatted}",
            candidates=name_matches,
            kind="client",
            selector=selector,
        )

    raise ResolutionError(
        f"No Client matched selector {cleaned!r} "
        "(checked ID, MAC, IPv4, display name, and hostname).",
        kind="client",
        selector=selector,
    )


def resolve_client_group(groups: Sequence[ClientGroup], selector: str) -> ClientGroup:
    cleaned = selector.strip() if selector else ""
    if not cleaned:
        raise ResolutionError(
            "Client Group selector cannot be empty.",
            kind="client_group",
            selector=selector,
        )
    if not groups:
        raise ResolutionError(
            "No Client Groups found on this Network.",
            kind="client_group",
            selector=selector,
        )

    id_matches = [g for g in groups if g.id == cleaned]
    if len(id_matches) == 1:
        return id_matches[0]

    lower = cleaned.lower()
    name_matches = [g for g in groups if g.name.strip().lower() == lower]
    if len(name_matches) == 1:
        return name_matches[0]
    if len(name_matches) > 1:
        formatted = "; ".join(f"id={g.id} name={g.name!r}" for g in name_matches)
        raise AmbiguousMatchError(
            f"Ambiguous Client Group selector {cleaned!r} matched "
            f"{len(name_matches)} groups: {formatted}",
            candidates=name_matches,
            kind="client_group",
            selector=selector,
        )

    raise ResolutionError(
        f"No Client Group matched selector {cleaned!r}.",
        kind="client_group",
        selector=selector,
    )
