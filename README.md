# 🔍 Advanced Website Threat & Port Scanner

> A Python-based cybersecurity tool for real-time open port detection, service banner grabbing, vulnerability risk flagging, and web threat analysis.

Built as part of the **3MTT NextGen Knowledge Showcase** — Digital Inclusion Pillar | Cybersecurity Track

---

## 📸 Preview

```
╔══════════════════════════════════════════════════════════╗
║        ADVANCED WEBSITE THREAT & PORT SCANNER            ║
║        3MTT NextGen │ Cybersecurity Tool                 ║
╚══════════════════════════════════════════════════════════╝

  Enter target domain or IP: example.com

  Target resolved : example.com → 93.184.216.34

  ✅ Port  80/tcp  │ Service: HTTP    │ Risk: MEDIUM
  ✅ Port 443/tcp  │ Service: HTTPS   │ Risk: LOW
  ❌ Port  21/tcp  │ Service: FTP     │ Risk: HIGH  ⚠️
```

---

## 🚀 Features

| Feature | Description |
|---|---|
| 🔓 Open Port Detection | Threaded scan of up to 1,024 ports simultaneously |
| 📡 Banner Grabbing | Pulls service name and version from each open port |
| ⚠️ Vulnerability Flagging | Maps ports to risk levels: HIGH / MEDIUM / LOW |
| 🌐 Web Threat Detection | Checks HTTP headers, SSL/TLS, HTTPS redirect, info leakage |
| 🎨 Colour-coded Report | RED = high risk, YELLOW = medium, GREEN = safe |

---

## 🛠️ Installation

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/port-scanner.git
cd port-scanner
```

### 2. Install dependencies
```bash
pip install requests colorama
```

### 3. Run the scanner
```bash
python port_scanner.py
```

---

## 📖 Usage

```
  Select scan range:
    [1]  Quick Scan     — Top 20 common ports
    [2]  Standard Scan  — Top 100 ports
    [3]  Full Scan      — Ports 1–1024
    [4]  Custom range
```

Enter a domain you own (e.g. `mywebsite.com`) and select your scan depth.

### Example output
```
  Port  : 22/tcp  │  Service: SSH
  Banner: OpenSSH_8.9p1 Ubuntu
  Risk  : MEDIUM
  Note  : Older SSH versions have known exploits. Keep updated.

  ── Web Threat Analysis ──
  HTTP → HTTPS Redirect  :  Yes ✓
  TLS Version            :  TLSv1.3
  Missing Security Headers:
    ✗  Content-Security-Policy
    ✗  Permissions-Policy
```

---

## 🔐 Vulnerability Database

The tool checks against a built-in risk database covering:

| Port | Service | Risk Level |
|------|---------|------------|
| 21 | FTP | 🔴 HIGH |
| 23 | Telnet | 🔴 HIGH |
| 445 | SMB | 🔴 HIGH |
| 3306 | MySQL | 🔴 HIGH |
| 6379 | Redis | 🔴 HIGH |
| 22 | SSH | 🟡 MEDIUM |
| 80 | HTTP | 🟡 MEDIUM |
| 443 | HTTPS | 🟢 LOW |

---

## 📁 Project Structure

```
port-scanner/
│
├── port_scanner.py       # Main scanner script
├── README.md             # This file
└── requirements.txt      # Python dependencies
```

---

## 📦 Requirements

```
requests>=2.28.0
colorama>=0.4.6
```

> Python 3.8 or higher required

---

## ⚠️ Legal Disclaimer

**Only scan domains and IP addresses that you own or have explicit written permission to test.**
Unauthorized port scanning may be illegal under cybersecurity and computer misuse laws in Nigeria and internationally.
This tool is intended for educational purposes and authorised security auditing only.

---

## 🗺️ Roadmap

- [ ] Web dashboard (Flask) for non-technical users
- [ ] Scheduled scans with email/SMS alerts
- [ ] Live CVE feed integration (ngCERT)
- [ ] API endpoint for CI/CD pipeline integration
- [ ] Export scan report as PDF

---

## 👤 Author

**[Your Full Name]**
3MTT NextGen Fellow — Cybersecurity Track
[Your State] | Cohort 4

---

## 🏆 3MTT NextGen Knowledge Showcase

This project was submitted under the **Digital Inclusion** pillar of the
3MTT Special Edition Open Challenge — focused on expanding cybersecurity
awareness and capability for Nigerian developers and digital entrepreneurs.

---

*Built with Python 🐍 | Assisted by Claude AI (Anthropic)*
