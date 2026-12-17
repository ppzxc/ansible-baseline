"""Pure bidirectional firewall reconciliation helpers for the security role.

The role declares allowed TCP ports, services, sources and ingress rich rules.
These helpers parse the current UFW/firewalld state and return the entries that
were removed from the declaration so the role can prune them when
``baseline_security_firewall_prune_stale`` is enabled.  They are deliberately
pure (no Ansible imports) so both the Debian and RedHat paths and the tests use
the same contract.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import xml.etree.ElementTree as ET

UFW_ALLOW_PORTS: list[tuple[str, str]] = []
_RICH_SHAPE = re.compile(
    r'^rule family="ipv4" source address="[^"]+" port port="[0-9]+" protocol="(?:tcp|udp)" accept$'
)


def _norm_port(value) -> str:
    text = str(value).strip().lower()
    if not text:
        return text
    if "/" not in text:
        text = f"{text}/tcp"
    return text


def _norm_port_pair(value) -> tuple[str, str]:
    port, proto = _norm_port(value).split("/", 1)
    return port, proto


def _norm_source(value) -> str:
    text = str(value).strip()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text


def desired_firewall_state(cfg: dict) -> dict:
    """Desired per-zone services/ports/sources/rich rules derived from role variables."""
    interface_zone = str(cfg.get("interface_zone", "public"))
    source_zone = str(cfg.get("source_zone", "work"))
    ssh_port = str(cfg.get("ssh_port", 22))
    ssh_ips = [str(ip) for ip in (cfg.get("ssh_allowed_source_ips") or [])]
    allowed_tcp = [str(port) for port in (cfg.get("allowed_tcp_ports") or [])]
    allowed_services = [str(service) for service in (cfg.get("allowed_services") or [])]

    general_ports = {_norm_port(port) for port in allowed_tcp}
    if ssh_ips:
        general_ports.discard(_norm_port(ssh_port))
    port_zone = source_zone if ssh_ips else interface_zone

    services: dict[str, set[str]] = {}
    ports: dict[str, set[str]] = {}
    sources: dict[str, set[str]] = {}
    rich_rules: dict[str, set[str]] = {}

    def add_zone(target: dict[str, set[str]], zone: str) -> set[str]:
        target.setdefault(str(zone), set())
        return target[str(zone)]

    add_zone(services, interface_zone).update(allowed_services)
    # Keep the implicit ssh service in the interface zone only when ssh is not
    # source-restricted; otherwise the source zone owns ssh.
    if ssh_ips:
        add_zone(services, source_zone).add("ssh")
    elif _norm_port(ssh_port) in {_norm_port(port) for port in allowed_tcp}:
        add_zone(services, interface_zone).add("ssh")
    add_zone(services, source_zone)

    add_zone(ports, interface_zone)
    add_zone(ports, source_zone)
    add_zone(ports, "dmz").update(_norm_port(port) for port in (cfg.get("dmz_ports") or []))
    add_zone(ports, "internal").update(_norm_port(port) for port in (cfg.get("internal_ports") or []))
    add_zone(ports, port_zone).update(general_ports)

    add_zone(sources, source_zone).update(ssh_ips)
    add_zone(sources, "dmz").update(str(item) for item in (cfg.get("monitoring_subnets") or []))
    add_zone(sources, "internal").update(str(item) for item in (cfg.get("internal_subnets") or []))

    add_zone(rich_rules, source_zone)
    add_zone(rich_rules, "public")
    ingress = list(cfg.get("ingress_rules") or [])
    if ssh_ips:
        ingress.append({"port": ssh_port, "proto": "tcp", "sources": ssh_ips})
    for rule in ingress:
        port = str(rule["port"])
        proto = str(rule.get("proto") or "tcp")
        for source in rule.get("sources") or []:
            add_zone(rich_rules, source_zone).add(
                f'rule family="ipv4" source address="{source}" port port="{port}" protocol="{proto}" accept'
            )

    return {
        "services": services,
        "ports": ports,
        "sources": sources,
        "rich_rules": rich_rules,
        "managed_zones": sorted({interface_zone, source_zone, "public", "dmz", "internal"}),
    }


def _ufw_protocols(rest: list[str]) -> list[str]:
    """Resolve a UFW rule's protocol. An omitted protocol means both TCP and UDP."""
    if "proto" in rest:
        index = rest.index("proto")
        if index + 1 < len(rest):
            return [str(rest[index + 1]).lower()]
    return ["tcp", "udp"]


def _ufw_port_rule(rest: list[str], direction: str | None = None, source: str | None = None, to_ip: str | None = None) -> list[dict]:
    """Parse the port/proto part of a UFW allow line, expanding omitted protocols."""
    proto_omitted = False
    if "port" in rest:
        index = rest.index("port")
        if index + 1 >= len(rest):
            return []
        port = rest[index + 1]
        proto_omitted = "proto" not in rest
    else:
        first = rest[0] if rest else ""
        if "/" in first:
            port, proto = first.split("/", 1)
            rule = {"port": port, "proto": proto.lower()}
            if direction:
                rule["direction"] = direction
            if source is not None:
                rule["from_ip"] = source
            if to_ip is not None:
                rule["to_ip"] = to_ip
            return [rule]
        if first.isdigit():
            port = first
            proto_omitted = "proto" not in rest
        else:
            return []
    rules = []
    for proto in _ufw_protocols(rest):
        rule = {"port": port, "proto": proto}
        if proto_omitted:
            rule["proto_omitted"] = True
        if direction:
            rule["direction"] = direction
        if source is not None:
            rule["from_ip"] = source
        if to_ip is not None:
            rule["to_ip"] = to_ip
        rules.append(rule)
    return rules


def parse_ufw_added(stdout: str) -> list[dict]:
    """Parse the ``ufw allow ...`` lines printed by ``ufw show added``.

    Rules without an explicit protocol are expanded into TCP and UDP entries
    for comparison, with ``proto_omitted`` set so stale deletion can preserve
    the original protocol-less UFW rule shape.
    """
    rules: list[dict] = []
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if not line.startswith("ufw "):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if len(tokens) < 3 or tokens[0] != "ufw" or tokens[1] != "allow":
            continue
        rest = tokens[2:]
        direction = None
        if rest and rest[0] == "out":
            direction = "out"
            rest = rest[1:]
        elif rest and rest[0] == "in":
            rest = rest[1:]
        if "#" in rest:
            rest = rest[: rest.index("#")]
        if not rest:
            continue
        if direction == "out":
            # SEC-163 manages outgoing port rules only. Preserve a specific
            # destination so deletion can match UFW's address-scoped rule.
            to_ip = None
            if rest[0] == "to":
                if len(rest) < 2:
                    continue
                if rest[1] != "any":
                    to_ip = rest[1]
                rest = rest[2:]
            rules.extend(_ufw_port_rule(rest, direction="out", to_ip=to_ip))
            continue
        if rest[0] == "from":
            if len(rest) < 2:
                continue
            source = rest[1]
            if "port" in rest:
                rules.extend(_ufw_port_rule(rest, source=source))
            else:
                rules.append({"from_ip": source})
            continue
        if rest[0] == "to":
            rules.extend(_ufw_port_rule(rest))
            continue
        first = rest[0]
        if "/" in first:
            port, proto = first.split("/", 1)
            rules.append({"port": port, "proto": proto.lower()})
        elif first.isdigit():
            rules.extend(_ufw_port_rule(rest))
        else:
            rules.append({"name": first})
    return rules


def ufw_stale_rules(stdout: str, cfg: dict) -> list[dict]:
    """Return UFW allow rules not present in the declared ports/services/ingress."""
    ssh_port = str(cfg.get("ssh_port", 22))
    ssh_ips = [str(ip) for ip in (cfg.get("ssh_allowed_source_ips") or [])]
    want_ports = {
        _norm_port_pair(port)
        for port in (cfg.get("allowed_tcp_ports") or [])
        if not (ssh_ips and str(port) == ssh_port)
    }
    want_services = {str(item) for item in (cfg.get("allowed_services") or [])}
    want_ingress: set[tuple[str, str, str]] = set()
    ingress = list(cfg.get("ingress_rules") or [])
    if ssh_ips:
        ingress.append({"port": ssh_port, "proto": "tcp", "sources": ssh_ips})
    for rule in ingress:
        port = str(rule["port"])
        proto = str(rule.get("proto") or "tcp").lower()
        for source in rule.get("sources") or []:
            want_ingress.add((port, proto, _norm_source(source)))
    want_outgoing = {_norm_port_pair(port) for port in (cfg.get("allowed_outgoing_tcp_ports") or [])}

    parsed = parse_ufw_added(stdout)
    explicit_ports: set[tuple[str, str]] = set()
    explicit_ingress: set[tuple[str, str, str]] = set()
    explicit_out: set[tuple[str, str, str]] = set()
    for item in parsed:
        if item.get("proto_omitted") or "port" not in item:
            continue
        proto = str(item.get("proto", "tcp")).lower()
        if item.get("direction") == "out":
            dest = _norm_source(item["to_ip"]) if item.get("to_ip") else ""
            explicit_out.add((str(item["port"]), proto, dest))
        elif "from_ip" in item:
            explicit_ingress.add((str(item["port"]), proto, _norm_source(item["from_ip"])))
        elif "to_ip" not in item:
            explicit_ports.add((str(item["port"]), proto))

    def declared(item: dict, proto: str) -> bool:
        port = str(item["port"])
        if item.get("direction") == "out":
            return not item.get("to_ip") and (port, proto) in want_outgoing
        if "from_ip" in item:
            return (port, proto, _norm_source(item["from_ip"])) in want_ingress
        return (port, proto) in want_ports

    def stale_entry(item: dict, include_proto: bool) -> dict:
        if "name" in item:
            return {"kind": "service", "name": item["name"]}
        entry = {"kind": "ingress" if "from_ip" in item else "port"}
        if "port" in item:
            entry["port"] = item["port"]
        if include_proto:
            entry["proto"] = item.get("proto", "tcp")
        if item.get("direction"):
            entry["direction"] = item["direction"]
        if item.get("from_ip") is not None:
            entry["from_ip"] = item["from_ip"]
        if item.get("to_ip") is not None:
            entry["to_ip"] = item["to_ip"]
        return entry

    stale: list[dict] = []
    seen_omitted: set[tuple] = set()
    for item in parsed:
        if "name" in item:
            if item["name"] not in want_services:
                stale.append({"kind": "service", "name": item["name"]})
            continue
        if "from_ip" in item and "port" not in item:
            stale.append({"kind": "ingress", "from_ip": item["from_ip"]})
            continue
        if "port" not in item:
            continue
        omitted = bool(item.get("proto_omitted"))
        if not omitted:
            proto = str(item.get("proto", "tcp")).lower()
            if not declared(item, proto):
                stale.append(stale_entry(item, include_proto=True))
            continue
        group_key = (
            item.get("direction"),
            str(item["port"]),
            item.get("from_ip"),
            item.get("to_ip"),
        )
        if group_key in seen_omitted:
            continue
        seen_omitted.add(group_key)
        missing = [proto for proto in ("tcp", "udp") if not declared(item, proto)]
        if not missing:
            continue
        declared_protos = [proto for proto in ("tcp", "udp") if proto not in missing]
        if declared_protos:
            port = str(item["port"])
            if item.get("direction") == "out":
                dest = _norm_source(item["to_ip"]) if item.get("to_ip") else ""
                if not all((port, proto, dest) in explicit_out for proto in declared_protos):
                    continue
            elif "from_ip" in item:
                source = _norm_source(item["from_ip"])
                if not all((port, proto, source) in explicit_ingress for proto in declared_protos):
                    continue
            elif not all((port, proto) in explicit_ports for proto in declared_protos):
                continue
        stale.append(stale_entry(item, include_proto=False))
    return stale

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_firewalld_zone_xml(zone: str, xml_text: str) -> dict:
    """Extract the fields used for reconciliation from one firewalld zone XML file."""
    info = {"services": [], "ports": [], "sources": [], "rich_rules": [], "target": ""}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return info
    if _local(root.tag) != "zone":
        return info
    info["target"] = root.attrib.get("target", "")
    for child in root:
        tag = _local(child.tag)
        if tag == "service" and child.attrib.get("name"):
            info["services"].append(child.attrib["name"])
        elif tag == "port" and child.attrib.get("port"):
            info["ports"].append(f'{child.attrib["port"]}/{child.attrib.get("protocol", "tcp")}')
        elif tag == "source" and child.attrib.get("address"):
            info["sources"].append(child.attrib["address"])
        elif tag == "rule":
            family = child.attrib.get("family", "ipv4")
            source = ""
            port = protocol = action = ""
            for part in child:
                ptag = _local(part.tag)
                if ptag == "source":
                    source = part.attrib.get("address", "")
                elif ptag == "port":
                    port = part.attrib.get("port", "")
                    protocol = part.attrib.get("protocol", "tcp")
                elif ptag in ("accept", "reject", "drop", "mark"):
                    action = ptag
            if source and port and action:
                info["rich_rules"].append(
                    f'rule family="{family}" source address="{source}" port port="{port}" protocol="{protocol}" {action}'
                )
    return info


ZONE_MARKER = "__BASELINE_ZONEFILE__"


def parse_firewalld_zone_dump(stdout: str) -> dict[str, dict]:
    """Parse the read-only shell dump of ``/etc/firewalld/zones/*.xml``."""
    zones: dict[str, dict] = {}
    current: str | None = None
    body: list[str] = []

    def flush() -> None:
        if current is not None:
            zones[current] = parse_firewalld_zone_xml(current, "\n".join(body))

    for line in (stdout or "").splitlines():
        if line.startswith(ZONE_MARKER + " "):
            flush()
            name = line[len(ZONE_MARKER) + 1 :].strip()
            current = name.rsplit("/", 1)[-1].removesuffix(".xml")
            body = []
        elif current is not None:
            body.append(line)
    flush()
    return zones


def _zone_values(zones: dict, zone: str, field: str) -> list[str]:
    info = zones.get(zone) or {}
    values = info.get(field) or []
    result: list[str] = []
    for value in values:
        if field == "ports":
            if isinstance(value, (list, tuple)) and len(value) >= 2:
                result.append(_norm_port(f"{value[0]}/{value[1]}"))
            else:
                result.append(_norm_port(value))
        else:
            result.append(str(value))
    return result


def firewalld_stale_rules(zones: dict, cfg: dict) -> list[dict]:
    """Return permanent firewalld entries not present in the declared policy.

    ``zones`` is either the ``firewalld_info.zones`` mapping returned by
    ``ansible.posix.firewalld_info`` or the canonical mapping produced by
    :func:`parse_firewalld_zone_dump`.
    """
    desired = desired_firewall_state(cfg)
    stale: list[dict] = []
    for zone in sorted(desired["managed_zones"]):
        info = zones.get(zone) or {}

        if zone in desired["services"]:
            want_services = desired["services"][zone]
            for service in _zone_values(zones, zone, "services"):
                if service not in want_services:
                    stale.append({"zone": zone, "kind": "service", "value": service})

        if zone in desired["ports"]:
            want_ports = desired["ports"][zone]
            for port in _zone_values(zones, zone, "ports"):
                if _norm_port(port) not in want_ports:
                    stale.append({"zone": zone, "kind": "port", "value": port})

        if zone in desired["sources"]:
            want_sources = {_norm_source(item) for item in desired["sources"][zone]}
            for source in _zone_values(zones, zone, "sources"):
                if _norm_source(source) not in want_sources:
                    stale.append({"zone": zone, "kind": "source", "value": source})

        if zone in desired["rich_rules"]:
            want_rules = desired["rich_rules"][zone]
            for rich_rule in _zone_values(zones, zone, "rich_rules"):
                normalized = " ".join(str(rich_rule).split())
                if _RICH_SHAPE.match(normalized) and normalized not in want_rules:
                    stale.append({"zone": zone, "kind": "rich_rule", "value": normalized})
    return stale


def merge_firewalld_zones(*zone_sets: dict) -> dict[str, dict]:
    """Merge runtime and permanent firewalld zone views into one reconciliation input.

    In live mode the runtime view can be missing entries that exist only in the
    permanent zone XML (for example after a failed reload).  Taking the union
    ensures the stale-rule computation sees permanent-only allow entries too.
    """
    merged: dict[str, dict] = {}
    for zones in zone_sets:
        for zone, info in (zones or {}).items():
            entry = merged.setdefault(
                zone, {"services": [], "ports": [], "sources": [], "rich_rules": [], "target": ""}
            )
            if not entry.get("target") and info.get("target"):
                entry["target"] = info.get("target", "")
            for field in ("services", "ports", "sources", "rich_rules"):
                for value in _zone_values(zones, zone, field):
                    if value not in entry[field]:
                        entry[field].append(value)
    return merged
