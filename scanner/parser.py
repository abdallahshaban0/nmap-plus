"""
scanner/parser.py
Parses Nmap XML output into structured Python dicts.
"""

import xml.etree.ElementTree as ET
from typing import List, Dict, Any


class NmapParser:
    """Convert raw Nmap XML → list of host dicts."""

    def parse(self, xml_string: str) -> List[Dict[str, Any]]:
        """Parse XML string; return list of host records."""
        try:
            root = ET.fromstring(xml_string)
        except ET.ParseError as e:
            raise ValueError(f"Invalid Nmap XML: {e}")

        hosts = []
        for host_el in root.findall("host"):
            host = self._parse_host(host_el)
            if host:
                hosts.append(host)
        return hosts

    # ── private ──────────────────────────────────────────────────────────────

    def _parse_host(self, host_el: ET.Element) -> Dict[str, Any]:
        status = host_el.find("status")
        if status is None or status.get("state") != "up":
            return None

        address_el = host_el.find("address[@addrtype='ipv4']")
        ip = address_el.get("addr") if address_el is not None else "unknown"

        hostname_el = host_el.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else ""

        os_name = self._parse_os(host_el)
        ports = self._parse_ports(host_el)

        return {
            "ip": ip,
            "hostname": hostname,
            "os": os_name,
            "ports": ports,
        }

    def _parse_os(self, host_el: ET.Element) -> str:
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None:
            return osmatch.get("name", "")
        return ""

    def _parse_ports(self, host_el: ET.Element) -> List[Dict[str, Any]]:
        ports = []
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            service_el = port_el.find("service")
            port_num = int(port_el.get("portid", 0))
            protocol = port_el.get("protocol", "tcp")
            service_name = ""
            product = ""
            version = ""
            extra_info = ""

            if service_el is not None:
                service_name = service_el.get("name", "")
                product = service_el.get("product", "")
                version = service_el.get("version", "")
                extra_info = service_el.get("extrainfo", "")

            ports.append({
                "port": port_num,
                "protocol": protocol,
                "service": service_name,
                "product": product,
                "version": version,
                "extra_info": extra_info,
                "banner": f"{product} {version}".strip(),
            })
        return ports
