"""
scanner/nmap_runner.py
Executes Nmap as a subprocess and returns raw XML output.
Falls back to a realistic Demo Mode when Nmap is not installed.
"""

import subprocess
import shutil
import time
import random
import hashlib


# ── Demo-mode service database ─────────────────────────────────────────────────
# Keyed by port → (service, product, version)
_DEMO_SERVICES = {
    21:    ("ftp",       "vsftpd",        "2.3.4"),
    22:    ("ssh",       "OpenSSH",       "7.2p2"),
    23:    ("telnet",    "Linux telnetd", ""),
    25:    ("smtp",      "Postfix smtpd", "3.4.6"),
    53:    ("domain",    "ISC BIND",      "9.16.1"),
    80:    ("http",      "Apache httpd",  "2.4.49"),
    110:   ("pop3",      "Dovecot pop3d", "2.3.13"),
    139:   ("netbios-ssn","Samba smbd",   "3.5.0"),
    143:   ("imap",      "Dovecot imapd", "2.3.13"),
    161:   ("snmp",      "net-snmp",      "5.9.1"),
    389:   ("ldap",      "OpenLDAP",      "2.4.50"),
    443:   ("https",     "nginx",         "1.18.0"),
    445:   ("microsoft-ds","Samba smbd",  "4.11.6"),
    1433:  ("ms-sql-s",  "Microsoft SQL Server", "2019"),
    2375:  ("docker",    "Docker daemon", "20.10.8"),
    3306:  ("mysql",     "MySQL",         "5.7.35"),
    3389:  ("ms-wbt-server","xrdp",       "0.9.15"),
    5432:  ("postgresql","PostgreSQL DB", "13.4"),
    5900:  ("vnc",       "RealVNC",       "5.3.2"),
    6379:  ("redis",     "Redis key-value store", "6.2.5"),
    8080:  ("http-proxy","Apache Tomcat", "9.0.52"),
    8443:  ("https-alt", "nginx",         "1.20.1"),
    8888:  ("http",      "Jupyter Notebook", "6.4.3"),
    9200:  ("elasticsearch","Elasticsearch REST API", "7.14.0"),
    27017: ("mongodb",   "MongoDB",       "4.4.9"),
}

# Profiles: which port sets to expose per scan type
_DEMO_PORT_SETS = {
    "quick":   [22, 80, 443, 8080],
    "basic":   [22, 80, 443, 3306, 8080],
    "stealth": [21, 22, 80, 443, 3306, 3389, 8080],
    "full":    [21, 22, 23, 25, 53, 80, 139, 143, 443, 445, 1433, 3306, 3389,
                5432, 5900, 6379, 8080, 8443, 8888, 9200, 27017],
}

_DEMO_OS_MAP = {
    "amazon.com":    "Linux 4.15",
    "google.com":    "Linux 5.4",
    "microsoft.com": "Windows Server 2019",
    "192.168.1.1":   "Linux 3.10 (DD-WRT)",
    "10.0.0.1":      "Linux 3.10",
}


def _demo_xml(target: str, scan_type: str) -> str:
    """Generate deterministic-but-realistic Nmap XML for demo mode."""
    # Use target hash for determinism (same target → same ports)
    seed = int(hashlib.md5(target.encode()).hexdigest(), 16) % (2**32)
    rng  = random.Random(seed)

    base_ports = list(_DEMO_PORT_SETS.get(scan_type, _DEMO_PORT_SETS["basic"]))
    # Add a couple of random ports for variety
    extra = rng.sample([161, 389, 2375, 5432], k=min(2, 4))
    ports  = sorted(set(base_ports + extra))

    ip = f"93.{rng.randint(100,200)}.{rng.randint(1,254)}.{rng.randint(1,254)}"
    os_name = _DEMO_OS_MAP.get(target.lower(), f"Linux {rng.randint(4,5)}.{rng.randint(0,19)}")
    hostname = target if not target.replace('.','').isdigit() else ""

    port_xml = ""
    for port in ports:
        svc, prod, ver = _DEMO_SERVICES.get(port, ("unknown", "", ""))
        port_xml += f"""
      <port protocol="tcp" portid="{port}">
        <state state="open" reason="syn-ack"/>
        <service name="{svc}" product="{prod}" version="{ver}" method="probed"/>
      </port>"""

    return f"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - {target}" version="7.95"
         start="1700000000" startstr="2024-01-01 00:00:00">
  <host starttime="1700000000" endtime="1700000010">
    <status state="up" reason="echo-reply"/>
    <address addr="{ip}" addrtype="ipv4"/>
    {'<hostnames><hostname name="' + hostname + '" type="PTR"/></hostnames>' if hostname else '<hostnames/>'}
    <os>
      <osmatch name="{os_name}" accuracy="96">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux"/>
      </osmatch>
    </os>
    <ports>{port_xml}
    </ports>
  </host>
  <runstats>
    <finished time="1700000010" timestr="2024-01-01 00:00:10" elapsed="10.00"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>"""


# ── Runner ─────────────────────────────────────────────────────────────────────

class NmapRunner:
    """Wraps Nmap CLI; falls back to Demo Mode if Nmap is unavailable."""

    SCAN_PROFILES = {
        "basic":   ["-sV"],
        "stealth": ["-sS", "-sV"],
        "full":    ["-sS", "-sV", "-O", "-A"],
        "quick":   ["-T4", "-F"],
        "udp":     ["-sU", "--top-ports", "100"],
    }

    def __init__(self):
        self.nmap_path = shutil.which("nmap")
        self.demo_mode = (self.nmap_path is None)

    @property
    def is_demo(self) -> bool:
        return self.demo_mode

    def run(self, target: str, scan_type: str = "basic", options: dict = None) -> str:
        """Run real Nmap scan or return demo XML if Nmap is absent."""
        if self.demo_mode:
            # Simulate realistic scan delay
            profile_delay = {"quick": 1.5, "basic": 2.5, "stealth": 3, "full": 5}
            time.sleep(profile_delay.get(scan_type, 2.5))
            return _demo_xml(target, scan_type)

        return self._real_run(target, scan_type, options or {})

    def _real_run(self, target: str, scan_type: str, options: dict) -> str:
        args = [self.nmap_path, "-oX", "-"]

        profile_flags = self.SCAN_PROFILES.get(scan_type, self.SCAN_PROFILES["basic"])
        args.extend(profile_flags)

        if options.get("os_detection") and "-O" not in args:
            args.append("-O")
        if options.get("aggressive") and "-A" not in args:
            args.append("-A")
        if "-T4" not in args and "-T" not in " ".join(args):
            args.extend(["-T3"])

        args.append(target)

        try:
            result = subprocess.run(
                args, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("Nmap scan timed out after 5 minutes.")

        if result.returncode not in (0, 1):
            raise RuntimeError(f"Nmap error (exit {result.returncode}): {result.stderr.strip()}")

        xml = result.stdout
        if not xml.strip():
            raise RuntimeError("Nmap produced no output. Check target and permissions.")

        return xml
