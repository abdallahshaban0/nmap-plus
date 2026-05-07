"""
engine/analyzer.py
Applies rule engine and CVE mapping to parsed Nmap data.
"""

from typing import List, Dict, Any
from engine.rules import RULES, CVE_MAP

RISK_WEIGHT = {"Critical": 40, "High": 20, "Medium": 10, "Low": 3, "Info": 0}


class RuleEngine:
    """Deterministic IF-THEN analysis over parsed scan data."""

    def analyze(self, hosts: List[Dict[str, Any]]) -> Dict[str, Any]:
        enriched_hosts = []
        total_score = 0
        all_findings = []

        for host in hosts:
            host_score = 0
            enriched_ports = []

            for port in host.get("ports", []):
                port_findings = []

                # Rule matching
                for rule in RULES:
                    if rule["match"](port):
                        port_findings.append({
                            "rule_id": rule["id"],
                            "risk": rule["risk"],
                            "issue": rule["issue"],
                            "recommendation": rule["recommendation"],
                        })
                        host_score += RISK_WEIGHT.get(rule["risk"], 0)

                # CVE matching
                cves = self._match_cves(port)
                for cve in cves:
                    port_findings.append({
                        "rule_id": cve["cve"],
                        "risk": cve["severity"],
                        "issue": cve["description"],
                        "recommendation": f"Patch immediately. See {cve['cve']} advisory.",
                    })
                    host_score += RISK_WEIGHT.get(cve["severity"], 0) * 2  # CVEs weighted double

                port_risk = self._aggregate_port_risk(port_findings)
                enriched_ports.append({**port, "findings": port_findings, "risk": port_risk})
                all_findings.extend(port_findings)

            host_risk = self._score_to_label(host_score)
            total_score += host_score
            enriched_hosts.append({
                **host,
                "ports": enriched_ports,
                "risk": host_risk,
                "score": host_score,
            })

        summary = self._build_summary(enriched_hosts, all_findings)

        return {
            "hosts": enriched_hosts,
            "summary": summary,
            "risk_score": total_score,
        }

    # ── private ──────────────────────────────────────────────────────────────

    def _match_cves(self, port: Dict[str, Any]) -> List[Dict[str, Any]]:
        matches = []
        product = port.get("product", "")
        version = port.get("version", "")
        banner = port.get("banner", "")
        for entry in CVE_MAP:
            if entry["product"].lower() in product.lower():
                if entry["version_fragment"] in version or entry["version_fragment"] in banner:
                    matches.append(entry)
        return matches

    def _aggregate_port_risk(self, findings: List[Dict]) -> str:
        if not findings:
            return "Info"
        priorities = ["Critical", "High", "Medium", "Low", "Info"]
        for level in priorities:
            if any(f["risk"] == level for f in findings):
                return level
        return "Info"

    def _score_to_label(self, score: int) -> str:
        if score >= 80:
            return "Critical"
        if score >= 40:
            return "High"
        if score >= 20:
            return "Medium"
        if score >= 5:
            return "Low"
        return "Info"

    def _build_summary(self, hosts, all_findings) -> Dict[str, Any]:
        risk_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in all_findings:
            risk_counts[f.get("risk", "Info")] = risk_counts.get(f.get("risk", "Info"), 0) + 1

        total_ports = sum(len(h.get("ports", [])) for h in hosts)

        return {
            "hosts_up": len(hosts),
            "total_open_ports": total_ports,
            "findings": risk_counts,
            "total_findings": len(all_findings),
        }
