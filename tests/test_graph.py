"""Tests for the attack-path graph."""

import pytest

from cloudsentinel.engine.graph import build_graph, find_attack_paths
from cloudsentinel.scanner.collectors.ec2_collector import _public_addresses


def _toxic_combo():
    return [
        {"resource_id": "sg-open", "resource_type": "aws.ec2.security_group", "name": "web-sg",
         "configuration": {"ingress_rules": [{"open_to_world": True, "from_port": 22, "to_port": 22}]}},
        {"resource_id": "i-vuln", "resource_type": "aws.ec2.instance", "name": "web-server",
         "configuration": {"security_group_ids": ["sg-open"],
                           "iam_instance_profile": "arn:aws:iam::111:instance-profile/AdminRole"}},
        {"resource_id": "arn:aws:iam::111:role/AdminRole", "resource_type": "aws.iam.role",
         "name": "AdminRole", "context": {"blast_radius": "high"}},
    ]


def test_detects_full_attack_path():
    paths = find_attack_paths(build_graph(_toxic_combo()))
    assert len(paths) == 1
    chain = [s["name"] for s in paths[0]["steps"]]
    assert chain == ["internet", "web-sg", "web-server", "AdminRole"]


def test_no_path_when_role_not_admin():
    resources = _toxic_combo()
    resources[2]["context"]["blast_radius"] = "low"
    assert find_attack_paths(build_graph(resources)) == []


def test_no_path_when_instance_has_no_role():
    resources = _toxic_combo()
    resources[1]["configuration"]["iam_instance_profile"] = None
    assert find_attack_paths(build_graph(resources)) == []


def test_no_path_when_sg_closed():
    resources = _toxic_combo()
    resources[0]["configuration"]["ingress_rules"] = [{"open_to_world": False}]
    assert find_attack_paths(build_graph(resources)) == []


def test_empty_account_no_paths():
    assert find_attack_paths(build_graph([])) == []


def test_role_is_matched_by_instance_profile_not_by_name():
    resources = _toxic_combo()
    resources[1]["configuration"]["iam_instance_profile"] = "arn:aws:iam::111:instance-profile/web"
    resources[2]["configuration"] = {"instance_profile_arns": ["arn:aws:iam::111:instance-profile/web"]}
    assert len(find_attack_paths(build_graph(resources))) == 1


def test_same_name_is_not_enough_when_the_scan_knows_better():
    resources = _toxic_combo()
    resources[2]["configuration"] = {"instance_profile_arns": []}
    assert find_attack_paths(build_graph(resources)) == []


@pytest.mark.parametrize(
    "state, has_public_ip, path_count",
    [("running", True, 1), ("stopped", True, 0), ("running", False, 0)],
)
def test_instance_has_to_be_reachable(state, has_public_ip, path_count):
    resources = _toxic_combo()
    resources[1]["configuration"] |= {"state": state, "has_public_ip": has_public_ip}
    assert len(find_attack_paths(build_graph(resources))) == path_count


def test_ipv6_and_extra_network_cards_count_as_public():
    card = {"Association": {"PublicIp": "203.0.113.5"}, "Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]}
    private_card = {"Ipv6Addresses": [{"Ipv6Address": "fd00::1"}]}
    assert _public_addresses({"NetworkInterfaces": [card]}) == ["203.0.113.5", "2600:1f18::1"]
    assert _public_addresses({"NetworkInterfaces": [private_card]}) == []
