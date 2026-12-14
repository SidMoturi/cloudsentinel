"""Attack-path graph.

Builds a directed graph of resources and the relationships that matter for an
attacker, then detects attack paths: chains where an internet-reachable entry
point leads, through concrete infrastructure links, to powerful access.

Minimal v1 scope (deliberate): we model concrete infrastructure links that
already exist in the snapshot data:

    internet --> security group (has a world-open ingress rule)
    security group --> ec2 instance (instance uses the group)
    ec2 instance --> iam role (via the instance profile)
    iam role --> [broad access]  (role has wildcard/admin permissions)

The canonical detected path is:
    internet -> open SG -> instance -> instance's role -> role has admin

meaning an attacker who compromises the internet-reachable instance inherits
powerful credentials. Each link is data we already collect; the graph connects
it. Tracing arbitrary permission relationships (role assumes role assumes ...)
is the harder v2 and is intentionally out of scope here.
"""

from __future__ import annotations

import networkx as nx

INTERNET = "internet"


def build_graph(resources: list[dict]) -> nx.DiGraph:
    """Construct the directed relationship graph from snapshot resources."""
    graph = nx.DiGraph()
    graph.add_node(INTERNET, kind="internet")

    by_id = {r["resource_id"]: r for r in resources}

    # Index security groups by their short GroupId, since instances reference
    # groups by that id (not by ARN).
    sg_by_group_id = {}
    for r in resources:
        if r["resource_type"] == "aws.ec2.security_group":
            sg_by_group_id[r["resource_id"]] = r

    for r in resources:
        rtype = r["resource_type"]
        rid = r["resource_id"]
        cfg = r.get("configuration", {})

        if rtype == "aws.ec2.security_group":
            graph.add_node(rid, kind="security_group", name=r.get("name"))
            # internet -> SG if any ingress rule is open to the world
            if any(rule.get("open_to_world") for rule in cfg.get("ingress_rules", [])):
                graph.add_edge(INTERNET, rid, relation="reachable_from_internet")

        elif rtype == "aws.ec2.instance":
            graph.add_node(rid, kind="instance", name=r.get("name"))
            # SG -> instance for each security group the instance uses
            for sg_id in cfg.get("security_group_ids", []):
                if sg_id in sg_by_group_id:
                    graph.add_edge(sg_id, rid, relation="protects")
            # instance -> role via the instance profile ARN
            profile_arn = cfg.get("iam_instance_profile")
            if profile_arn:
                role_id = _match_role_for_profile(profile_arn, by_id)
                if role_id:
                    graph.add_edge(rid, role_id, relation="assumes_role")

        elif rtype == "aws.iam.role":
            graph.add_node(rid, kind="role", name=r.get("name"))
            # Mark roles with broad access using the precomputed context signal.
            if r.get("context", {}).get("blast_radius") == "high":
                graph.nodes[rid]["admin"] = True

    return graph


def _match_role_for_profile(profile_arn: str, by_id: dict) -> str | None:
    """Map an instance profile ARN to a role resource_id.

    Instance profiles and roles usually share a name. The profile ARN looks like
    arn:aws:iam::ACCT:instance-profile/NAME; we match a role whose ARN ends with
    role/NAME. This is a heuristic that covers the common case where the profile
    and role share a name.
    """
    profile_name = profile_arn.rsplit("/", 1)[-1]
    for rid, r in by_id.items():
        if r["resource_type"] == "aws.iam.role":
            if rid.endswith(f"role/{profile_name}") or r.get("name") == profile_name:
                return rid
    return None


def find_attack_paths(graph: nx.DiGraph) -> list[dict]:
    """Find attack paths: internet -> ... -> an admin role.

    Returns one entry per distinct internet-to-admin-role path, describing the
    chain and the resources involved.
    """
    paths = []
    admin_roles = [
        n for n, data in graph.nodes(data=True)
        if data.get("kind") == "role" and data.get("admin")
    ]

    for role in admin_roles:
        if not graph.has_node(INTERNET):
            continue
        # All simple paths from the internet to this admin role.
        for node_path in nx.all_simple_paths(graph, INTERNET, role):
            # A meaningful path must traverse an instance (compromise point).
            kinds = [graph.nodes[n].get("kind") for n in node_path]
            if "instance" not in kinds:
                continue
            paths.append(_describe_path(graph, node_path))

    return paths


def _describe_path(graph: nx.DiGraph, node_path: list[str]) -> dict:
    """Turn a raw node path into a described attack path."""
    steps = []
    for node in node_path:
        data = graph.nodes[node]
        steps.append(
            {
                "id": node,
                "kind": data.get("kind"),
                "name": data.get("name") or node,
            }
        )

    # The compromise point is the instance; the target is the admin role.
    instance = next((s for s in steps if s["kind"] == "instance"), None)
    role = steps[-1]

    return {
        "steps": steps,
        "summary": (
            f"An internet-reachable instance ({instance['name'] if instance else '?'}) "
            f"can be compromised, granting the attacker the powerful role "
            f"'{role['name']}' attached to it."
        ),
        "entry": INTERNET,
        "compromise": instance["id"] if instance else None,
        "target": role["id"],
    }
