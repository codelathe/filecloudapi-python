# Copyright (c) 2024 FileCloud. All Rights Reserved.

import xml.etree.ElementTree as ET

from filecloudapi.datastructures import PolicyList, ServerSettings


def _policies(*names: str) -> ET.Element:
    policies = "".join(
        f"<policy><policyid>id_{name}</policyid><policyname>{name}</policyname></policy>"
        for name in names
    )
    return ET.fromstring(f"<policies>{policies}</policies>")


def _settings(**settings: str) -> ET.Element:
    entries = "".join(
        f"<setting><param>{name}</param><value>{value}</value></setting>"
        for name, value in settings.items()
    )
    return ET.fromstring(f"<settings>{entries}</settings>")


def test_policy_list_holds_only_its_own_response():
    first = PolicyList(_policies("a"))
    second = PolicyList(_policies("b"))

    assert [p.policyname for p in first] == ["a"]
    assert [p.policyname for p in second] == ["b"]
    assert second.first().policyid == "id_b"  # type: ignore


def test_server_settings_hold_only_their_own_response():
    first = ServerSettings(_settings(TONIDOCLOUD_A="1"))
    second = ServerSettings(_settings(TONIDOCLOUD_B="2"))

    assert first.entries == {"TONIDOCLOUD_A": "1"}
    assert second.entries == {"TONIDOCLOUD_B": "2"}
