from __future__ import annotations

import pytest

from aiospectrum.exceptions import AmbiguousMatchError, ResolutionError
from aiospectrum.models import Client, ClientGroup, IpReservation, Modem, Pod, Router, SetTopBox
from aiospectrum.resolvers import (
    format_mac,
    is_mac_like,
    normalize_mac,
    resolve_client,
    resolve_client_group,
    resolve_equipment,
    resolve_router,
)


def test_mac_helpers() -> None:
    assert normalize_mac("00:00:5E:00:53:01") == "00005e005301"
    assert normalize_mac(None) == ""
    assert is_mac_like("00-00-5e-00-53-01") is True
    assert is_mac_like("not-a-mac") is False
    assert format_mac("00005e005301") == "00:00:5E:00:53:01"
    assert format_mac("bad") == "bad"


def test_resolve_router_and_equipment() -> None:
    r1 = Router(id="r1", nickname="Main", model="SAX2V1S", mac_address="00:00:5E:00:53:01")
    r2 = Router(id="r2", nickname="Office", model="SAX2V1S", mac_address="00:00:5E:00:53:02")
    m1 = Modem(id="m1", nickname="Cable", model="EN2251", mac_address="00:00:5E:00:53:03")
    p1 = Pod(id="p1", nickname="Hallway", model="POD1", mac_address="00:00:5E:00:53:04")
    s1 = SetTopBox(id="s1", nickname="TV", model="STB1", mac_address="00:00:5E:00:53:05")

    assert resolve_router([r1]) == r1
    assert resolve_router([r1, r2], default_router_id="r2") == r2
    assert resolve_router([r1, r2], "00-00-5e-00-53-01") == r1
    assert resolve_router([r1, r2], "office") == r2

    with pytest.raises(ResolutionError):
        resolve_router([])
    with pytest.raises(AmbiguousMatchError):
        resolve_router([r1, r2])
    with pytest.raises(AmbiguousMatchError):
        resolve_router([r1, r2], "SAX2V1S")
    with pytest.raises(ResolutionError):
        resolve_router([r1], "missing")

    items: list[Router | Modem | Pod | SetTopBox] = [r1, m1, p1, s1]
    assert resolve_equipment(items, equipment_type="modem") == m1
    assert resolve_equipment(items, equipment_type="pod") == p1
    assert resolve_equipment(items, equipment_type="stb") == s1
    assert resolve_equipment(items, "m1") == m1
    assert resolve_equipment(items, default_router_id="r1") == r1

    with pytest.raises(ResolutionError):
        resolve_equipment(items, equipment_type="unknown_kind")
    with pytest.raises(AmbiguousMatchError):
        resolve_equipment([r1, r2])


def test_resolve_client_and_group() -> None:
    c1 = Client(
        id="c1",
        mac_address="00:00:5E:00:53:10",
        display_name="Laptop",
        host_name="laptop-1",
        ipv4_addresses=["192.0.2.10"],
        ip_reservation=IpReservation(mac_address="00005e005310", ip_address="192.0.2.11"),
    )
    c2 = Client(
        id="c2",
        mac_address="00:00:5E:00:53:11",
        display_name="Laptop",
        host_name="laptop-2",
        ipv4_addresses=["192.0.2.12"],
    )

    assert resolve_client([c1, c2], "c1") == c1
    assert resolve_client([c1, c2], "00-00-5e-00-53-11") == c2
    assert resolve_client([c1, c2], "192.0.2.11") == c1
    assert resolve_client([c1, c2], "laptop-2") == c2

    with pytest.raises(ResolutionError):
        resolve_client([c1], "  ")
    with pytest.raises(ResolutionError):
        resolve_client([], "c1")
    with pytest.raises(AmbiguousMatchError):
        resolve_client([c1, c2], "Laptop")
    with pytest.raises(ResolutionError):
        resolve_client([c1, c2], "unknown")

    g1 = ClientGroup(id="g1", name="Kids")
    g2 = ClientGroup(id="g2", name="Kids")
    assert resolve_client_group([g1], "g1") == g1
    assert resolve_client_group([g1], "kids") == g1

    with pytest.raises(ResolutionError):
        resolve_client_group([g1], "")
    with pytest.raises(ResolutionError):
        resolve_client_group([], "Kids")
    with pytest.raises(AmbiguousMatchError):
        resolve_client_group([g1, g2], "Kids")
    with pytest.raises(ResolutionError):
        resolve_client_group([g1], "Guests")
