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


def parse_ufw_added(stdout: str) -> list[dict]:
    """Parse the ``ufw allow ...`` lines printed by ``ufw show added``."""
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
        if rest and rest[0] == "out":
            continue
        if rest and rest[0] == "in":
            rest = rest[1:]
        if "#" in rest:
            rest = rest[: rest.index("#")]
        if not rest:
            continue
        if rest[0] == "from":
            if len(rest) < 2:
                continue
            source = rest[1]
            rule: dict = {"from_ip": source}
            if "port" in rest:
                index = rest.index("port")
                if index + 1 < len(rest):
                    rule["port"] = rest[index + 1]
                    rule["proto"] = rest[rest.index("proto") + 1] if "proto" in rest else "tcp"
            rules.append(rule)
            continue
        first = rest[0]
        if "/" in first:
            port, proto = first.split("/", 1)
            rules.append({"port": port, "proto": proto.lower()})
        elif first.isdigit():
            rules.append({"port": first, "proto": "tcp"})
        elif first not in ("to",):
            rules.append({"name": first})
    return rules


def ufw_stale_rules(stdout: str, cfg: dict) -> list[dict]:
    """Return UFW allow rules not present in the declared ports/services/ingress."""
    ssh_port = str(cfg.get("ssh_port", 22))
    ssh_ips = [str(ip) for ip in (cfg.get("ssh_allowed_source_ips") or [])]
    want_ports = {
        (_norm_port(port).split("/")[0], _norm_port(port).split("/")[1])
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

    stale: list[dict] = []
    for rule in parse_ufw_added(stdout):
        if "name" in rule:
            if rule["name"] not in want_services:
                stale.append({"kind": "service", "name": rule["name"]})
            continue
        if "from_ip" in rule:
            if "port" not in rule:
                stale.append({"kind": "ingress", "from_ip": rule["from_ip"]})
                continue
            key = (str(rule["port"]), str(rule.get("proto", "tcp")).lower(), _norm_source(rule["from_ip"]))
            if key not in want_ingress:
                stale.append(
                    {
                        "kind": "ingress",
                        "port": rule["port"],
                        "proto": rule.get("proto", "tcp"),
                        "from_ip": rule["from_ip"],
                    }
                )
            continue
        key = (str(rule["port"]), str(rule.get("proto", "tcp")).lower())
        if key not in want_ports:
            stale.append({"kind": "port", "port": rule["port"], "proto": rule.get("proto", "tcp")})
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
