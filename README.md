# ◈ Nmap+
### Intelligent Network Reconnaissance Framework

> A rule-based security analysis platform that wraps Nmap with automated parsing, a deterministic rule engine, CVE correlation, risk scoring, and a full web-based GUI.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square)
![Flask](https://img.shields.io/badge/Flask-3.x-green?style=flat-square)
![Nmap](https://img.shields.io/badge/Nmap-7.x-orange?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

---

## ⚠️ Legal Disclaimer

**You must have explicit written authorization before scanning any host or network.**
Unauthorized port scanning may be illegal in your jurisdiction. This tool is intended for authorized penetration testing, CTF competitions, and home-lab use only.

---

## ✨ Features

| Feature | Details |
|---|---|
| **Web GUI** | Responsive dark dashboard — no CLI required |
| **Scan Profiles** | Basic · Stealth (SYN) · Full (OS+Aggressive) · Quick |
| **Rule Engine** | 30+ deterministic IF-THEN rules across services |
| **CVE Mapping** | Static mapping of known vulnerable versions |
| **Risk Scoring** | Per-port, per-host, and global risk quantification |
| **Scan History** | SQLite-backed; browse, view, and delete past scans |
| **Reports** | Export standalone HTML reports (PDF optional) |
| **Real-time Log** | Terminal widget shows live scan progress |

---

## 🏗️ Architecture

```
[ Web GUI ]
    │  HTTP POST /api/scan
    ▼
[ Flask API ]  ──→  Background thread
    │
    ├─ NmapRunner    — subprocess wrapper (nmap -oX -)
    ├─ NmapParser    — XML → structured Python dicts
    ├─ RuleEngine    — IF-THEN rules + CVE matching
    └─ ReportGen     — Jinja2 HTML / WeasyPrint PDF
```

---

## 📁 Project Structure

```
nmap-plus/
├── app.py                   Flask entry point + API routes
│
├── scanner/
│   ├── nmap_runner.py       Nmap subprocess execution
│   └── parser.py            XML output → Python dicts
│
├── engine/
│   ├── rules.py             All IF-THEN rule definitions + CVE map
│   └── analyzer.py          Rule engine orchestrator + risk scoring
│
├── reports/
│   └── generator.py         HTML/PDF report generation
│
├── templates/
│   ├── index.html           Dashboard (scan form + results)
│   ├── history.html         Scan history table
│   ├── report.html          In-app report view
│   └── report_export.html   Standalone HTML export template
│
├── static/
│   ├── css/style.css        Dark cyber-terminal theme
│   └── js/main.js           Scan orchestration + result rendering
│
├── data/
│   └── scans.json           Scan history store
│
├── requirements.txt
├── run.sh                   Linux/macOS launcher
├── run.bat                  Windows launcher
└── README.md
```

---

## 🚀 Installation & Running

### Prerequisites

- **Python 3.9+**
- **Nmap 7.x** installed and in `PATH`
  - Ubuntu/Debian: `sudo apt install nmap`
  - macOS: `brew install nmap`
  - Windows: [nmap.org/download](https://nmap.org/download.html)

> **Note:** Some scan types (SYN scan `-sS`, OS detection `-O`) require root/admin privileges. Run as `sudo python3 app.py` or `Run as Administrator` on Windows if needed.

---

### Linux / macOS

```bash
git clone https://github.com/abdallahshaban0/nmap-plus.git
cd nmap-plus
chmod +x run.sh
./run.sh
```

Then open → **http://127.0.0.1:5000**

---

### Windows

```bat
git clone https://github.com/abdallahshaban0/nmap-plus.git
cd nmap-plus
run.bat
```

Then open → **http://127.0.0.1:5000**

---

### Manual Setup (any OS)

```bash
git clone https://github.com/abdallahshaban0/nmap-plus.git
cd nmap-plus
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 app.py
```

---

## 🔍 Scan Profiles

| Profile | Nmap Flags | Use Case |
|---|---|---|
| **Basic** | `-sV` | General service enumeration |
| **Stealth** | `-sS -sV` | Low-noise SYN scan + service detection |
| **Full** | `-sS -sV -O -A` | Comprehensive OS + service + scripting |
| **Quick** | `-T4 -F` | Fast scan of top 100 ports |

---

## 🧱 Rule Engine

Rules live in `engine/rules.py`. Each rule is a Python dict with:

```python
{
    "id":             "R022",
    "description":    "SMB / file sharing exposed",
    "match":          lambda port: port["port"] in (139, 445),
    "risk":           "High",
    "issue":          "SMB exposed to network. EternalBlue risk.",
    "recommendation": "Block SMB at the perimeter. Disable SMBv1.",
}
```

**Adding a custom rule** — just append to the `RULES` list:

```python
{
    "id":             "R100",
    "description":    "Custom rule — my service",
    "match":          lambda p: p.get("port") == 9999,
    "risk":           "Medium",
    "issue":          "Custom service on port 9999 detected.",
    "recommendation": "Review service necessity and restrict access.",
},
```

---

## 📊 Risk Scoring

| Score Range | Label |
|---|---|
| ≥ 80 | 🔴 Critical |
| 40–79 | 🟠 High |
| 20–39 | 🟡 Medium |
| 5–19  | 🔵 Low |
| < 5   | ⚪ Info |

- Each triggered rule adds its weight (Critical=40, High=20, Medium=10, Low=3).
- CVE matches are double-weighted.
- Score is aggregated per-host and globally.

---

## 🔌 API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Submit a scan job |
| `GET` | `/api/status/<job_id>` | Poll job progress |
| `GET` | `/api/scans` | List all stored scans |
| `GET` | `/api/scan/<id>` | Get scan by ID |
| `DELETE` | `/api/scan/<id>` | Delete a scan |
| `GET` | `/api/report/<id>/html` | Download HTML report |
| `GET` | `/api/report/<id>/pdf` | Download PDF report |

---

## 📦 Dependencies

```
flask>=3.0.0
jinja2>=3.1.0
```

Optional PDF export:
```bash
pip install weasyprint
```

---

## 🤝 Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/my-rule`
3. Commit your changes
4. Open a Pull Request

---

## 📜 License

MIT © [abdallahshaban0](https://github.com/abdallahshaban0)

---

*Nmap+ — transforming raw scan data into actionable intelligence.*
