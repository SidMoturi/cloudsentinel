"""Tests for the attack-path graph."""

from cloudsentinel.engine.graph import build_graph, find_attack_paths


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
