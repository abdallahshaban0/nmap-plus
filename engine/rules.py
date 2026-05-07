"""
engine/rules.py
All deterministic IF-THEN rules used by the rule engine.
Each rule is a dict with:
  - id         : unique identifier
  - description: human-readable label
  - match()    : callable(port_dict) -> bool
  - risk       : "Critical" | "High" | "Medium" | "Low" | "Info"
  - issue      : short description of the finding
  - recommendation : remediation advice
"""

from typing import List, Dict, Any, Callable


def _svc(*names):
    """Helper: True if service name matches any of *names* (case-insensitive)."""
    names_lower = [n.lower() for n in names]
    return lambda p: p.get("service", "").lower() in names_lower


def _port(*ports):
    return lambda p: p.get("port") in ports


def _banner_contains(fragment: str):
    return lambda p: fragment.lower() in (p.get("banner") or "").lower()


def _and(*fns):
    return lambda p: all(f(p) for f in fns)


def _or(*fns):
    return lambda p: any(f(p) for f in fns)


# ── CVE / version mappings ────────────────────────────────────────────────────

CVE_MAP: List[Dict[str, Any]] = [
    {
        "product": "Apache httpd",
        "version_fragment": "2.4.49",
        "cve": "CVE-2021-41773",
        "description": "Path traversal and RCE in Apache 2.4.49",
        "severity": "Critical",
    },
    {
        "product": "Apache httpd",
        "version_fragment": "2.4.50",
        "cve": "CVE-2021-42013",
        "description": "Path traversal bypass in Apache 2.4.50",
        "severity": "Critical",
    },
    {
        "product": "OpenSSH",
        "version_fragment": "7.2",
        "cve": "CVE-2016-6210",
        "description": "Username enumeration via timing attack",
        "severity": "Medium",
    },
    {
        "product": "vsftpd",
        "version_fragment": "2.3.4",
        "cve": "CVE-2011-2523",
        "description": "vsftpd 2.3.4 backdoor command execution",
        "severity": "Critical",
    },
    {
        "product": "ProFTPD",
        "version_fragment": "1.3.5",
        "cve": "CVE-2015-3306",
        "description": "ProFTPD mod_copy arbitrary file copy",
        "severity": "Critical",
    },
    {
        "product": "Samba",
        "version_fragment": "3.5",
        "cve": "CVE-2017-7494",
        "description": "EternalBlue / SambaCry remote code execution",
        "severity": "Critical",
    },
]


# ── Rule definitions ──────────────────────────────────────────────────────────

RULES: List[Dict[str, Any]] = [

    # ── Web / HTTP ──────────────────────────────────────────────────────────
    {
        "id": "R001",
        "description": "HTTP web server exposed",
        "match": _or(_port(80, 8080, 8000, 8888), _svc("http")),
        "risk": "Medium",
        "issue": "Unencrypted HTTP service is accessible.",
        "recommendation": "Redirect HTTP to HTTPS. Ensure the web application is hardened.",
    },
    {
        "id": "R002",
        "description": "HTTPS web server exposed",
        "match": _or(_port(443, 8443), _svc("https")),
        "risk": "Low",
        "issue": "HTTPS service detected.",
        "recommendation": "Verify TLS configuration. Use strong cipher suites and a valid certificate.",
    },
    {
        "id": "R003",
        "description": "HTTP proxy detected",
        "match": _or(_port(3128, 8080, 8118), _svc("http-proxy", "squid-http")),
        "risk": "High",
        "issue": "HTTP proxy is publicly exposed.",
        "recommendation": "Restrict proxy access. Unauthenticated proxies can be abused for traffic relay.",
    },

    # ── Remote Access ───────────────────────────────────────────────────────
    {
        "id": "R010",
        "description": "SSH exposed to network",
        "match": _or(_port(22), _svc("ssh")),
        "risk": "Medium",
        "issue": "SSH service detected. Brute-force and credential-stuffing risk.",
        "recommendation": "Disable password auth; use key-based auth only. Consider port knocking or VPN.",
    },
    {
        "id": "R011",
        "description": "Telnet (cleartext) detected",
        "match": _or(_port(23), _svc("telnet")),
        "risk": "Critical",
        "issue": "Telnet transmits credentials and data in plaintext.",
        "recommendation": "Disable Telnet immediately and replace with SSH.",
    },
    {
        "id": "R012",
        "description": "RDP exposed",
        "match": _or(_port(3389), _svc("ms-wbt-server", "rdp")),
        "risk": "High",
        "issue": "Remote Desktop Protocol directly accessible. BlueKeep and DejaBlue risk.",
        "recommendation": "Place RDP behind VPN. Apply all Windows security patches. Enable NLA.",
    },
    {
        "id": "R013",
        "description": "VNC exposed",
        "match": _or(_port(5900, 5901, 5902), _svc("vnc")),
        "risk": "High",
        "issue": "VNC service detected. Often misconfigured with weak or no authentication.",
        "recommendation": "Restrict VNC to localhost and tunnel over SSH. Set a strong password.",
    },

    # ── File Transfer ───────────────────────────────────────────────────────
    {
        "id": "R020",
        "description": "FTP (cleartext) detected",
        "match": _or(_port(21), _svc("ftp")),
        "risk": "High",
        "issue": "FTP transmits credentials in plaintext and is prone to misconfiguration.",
        "recommendation": "Replace with SFTP or FTPS. Disable anonymous FTP.",
    },
    {
        "id": "R021",
        "description": "TFTP (UDP) detected",
        "match": _or(_port(69), _svc("tftp")),
        "risk": "High",
        "issue": "TFTP has no authentication and is commonly exploited for config exfiltration.",
        "recommendation": "Disable TFTP unless required. Restrict to management VLAN.",
    },
    {
        "id": "R022",
        "description": "SMB / file sharing exposed",
        "match": _or(_port(139, 445), _svc("netbios-ssn", "microsoft-ds")),
        "risk": "High",
        "issue": "SMB exposed to network. EternalBlue / ransomware propagation risk.",
        "recommendation": "Block SMB at the perimeter. Apply all MS patches. Disable SMBv1.",
    },
    {
        "id": "R023",
        "description": "NFS exposed",
        "match": _or(_port(2049), _svc("nfs")),
        "risk": "High",
        "issue": "Network File System exposed. Misconfigured exports allow unauthenticated access.",
        "recommendation": "Restrict NFS exports. Use Kerberos authentication. Block at perimeter.",
    },

    # ── Database ────────────────────────────────────────────────────────────
    {
        "id": "R030",
        "description": "MySQL / MariaDB exposed",
        "match": _or(_port(3306), _svc("mysql")),
        "risk": "Critical",
        "issue": "Database server directly accessible from the network.",
        "recommendation": "Bind MySQL to localhost only. Access via SSH tunnel or VPN.",
    },
    {
        "id": "R031",
        "description": "MSSQL exposed",
        "match": _or(_port(1433, 1434), _svc("ms-sql-s", "ms-sql-m")),
        "risk": "Critical",
        "issue": "Microsoft SQL Server publicly accessible.",
        "recommendation": "Restrict MSSQL to internal networks. Use Windows Authentication.",
    },
    {
        "id": "R032",
        "description": "PostgreSQL exposed",
        "match": _or(_port(5432), _svc("postgresql")),
        "risk": "Critical",
        "issue": "PostgreSQL database publicly reachable.",
        "recommendation": "Bind to 127.0.0.1. Use pg_hba.conf to restrict connections.",
    },
    {
        "id": "R033",
        "description": "MongoDB exposed",
        "match": _or(_port(27017, 27018), _svc("mongodb")),
        "risk": "Critical",
        "issue": "MongoDB without authentication is a frequent data breach cause.",
        "recommendation": "Enable MongoDB auth. Bind to localhost. Block port at firewall.",
    },
    {
        "id": "R034",
        "description": "Redis exposed",
        "match": _or(_port(6379), _svc("redis")),
        "risk": "Critical",
        "issue": "Redis has no authentication by default and allows arbitrary data access.",
        "recommendation": "Set requirepass in redis.conf. Bind to 127.0.0.1.",
    },
    {
        "id": "R035",
        "description": "Elasticsearch exposed",
        "match": _or(_port(9200, 9300), _svc("elasticsearch", "wap-wsp")),
        "risk": "Critical",
        "issue": "Elasticsearch is publicly accessible and may expose sensitive index data.",
        "recommendation": "Enable X-Pack security. Restrict to private networks.",
    },

    # ── Mail ────────────────────────────────────────────────────────────────
    {
        "id": "R040",
        "description": "SMTP exposed",
        "match": _or(_port(25), _svc("smtp")),
        "risk": "Medium",
        "issue": "SMTP server accessible. Open relay or enumeration risk.",
        "recommendation": "Disable open relay. Apply SPF, DKIM, DMARC. Use TLS.",
    },
    {
        "id": "R041",
        "description": "IMAP / POP3 exposed",
        "match": _or(_port(110, 143, 993, 995), _svc("imap", "pop3")),
        "risk": "Medium",
        "issue": "Mail retrieval protocols exposed. Credential interception risk if unencrypted.",
        "recommendation": "Enforce IMAPS/POP3S. Disable plaintext variants.",
    },

    # ── DNS / Infrastructure ────────────────────────────────────────────────
    {
        "id": "R050",
        "description": "DNS server exposed",
        "match": _or(_port(53), _svc("domain")),
        "risk": "Medium",
        "issue": "DNS service detected. Zone transfer and amplification attack risk.",
        "recommendation": "Restrict zone transfers. Rate-limit recursive queries.",
    },
    {
        "id": "R051",
        "description": "SNMP exposed",
        "match": _or(_port(161, 162), _svc("snmp")),
        "risk": "High",
        "issue": "SNMP uses default community strings (public/private) and leaks device info.",
        "recommendation": "Use SNMPv3 with authentication. Change community strings. Block at perimeter.",
    },
    {
        "id": "R052",
        "description": "LDAP exposed",
        "match": _or(_port(389, 636), _svc("ldap", "ldaps")),
        "risk": "High",
        "issue": "LDAP/Directory service exposed. Enumeration of users and groups is possible.",
        "recommendation": "Restrict LDAP to internal networks. Enforce authentication.",
    },

    # ── Admin panels ────────────────────────────────────────────────────────
    {
        "id": "R060",
        "description": "Kubernetes API exposed",
        "match": _port(6443, 8443),
        "risk": "Critical",
        "issue": "Kubernetes API server accessible from outside the cluster.",
        "recommendation": "Restrict API access with network policies and RBAC.",
    },
    {
        "id": "R061",
        "description": "Docker daemon exposed",
        "match": _port(2375, 2376),
        "risk": "Critical",
        "issue": "Docker remote API exposed. Full host compromise is trivial.",
        "recommendation": "Never expose Docker daemon without TLS auth. Use Unix socket.",
    },
    {
        "id": "R062",
        "description": "Jupyter Notebook exposed",
        "match": _or(_port(8888, 8889), _svc("jupyter")),
        "risk": "Critical",
        "issue": "Jupyter Notebook allows arbitrary code execution in the browser.",
        "recommendation": "Password protect Jupyter. Run behind reverse proxy with auth.",
    },

]
