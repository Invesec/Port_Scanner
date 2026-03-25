"""
╔══════════════════════════════════════════════════════════╗
║        ADVANCED WEBSITE THREAT & PORT SCANNER            ║
║        By: Cybersecurity Tool | 3MTT NextGen             ║
╠══════════════════════════════════════════════════════════╣
║  Features:                                               ║
║   • Open Port Detection                                  ║
║   • Service & Banner Grabbing                            ║
║   • Vulnerability Risk Flagging                          ║
║   • Existing Threat Detection (HTTP headers, misconfig)  ║
║   • Color-coded Terminal Report                          ║
╚══════════════════════════════════════════════════════════╝
"""

import socket
import ssl
import concurrent.futures
import time
import re
import sys
from datetime import datetime

# ── Try to import optional libs ──
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    RED    = Fore.RED
    GREEN  = Fore.GREEN
    YELLOW = Fore.YELLOW
    CYAN   = Fore.CYAN
    WHITE  = Fore.WHITE
    BOLD   = Style.BRIGHT
    RESET  = Style.RESET_ALL
except ImportError:
    RED = GREEN = YELLOW = CYAN = WHITE = BOLD = RESET = ""


# ─────────────────────────────────────────────────────────
# KNOWN SERVICES & VULNERABILITY DATABASE
# ─────────────────────────────────────────────────────────
KNOWN_SERVICES = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}

# Risk levels: HIGH / MEDIUM / LOW + reason
VULNERABILITY_DB = {
    21:   ("HIGH",   "FTP transmits credentials in plaintext. Susceptible to sniffing & brute force."),
    22:   ("MEDIUM", "SSH is secure but older versions have known exploits (CVE-2023-38408). Keep updated."),
    23:   ("HIGH",   "Telnet is unencrypted. All data including passwords sent in plaintext. Disable immediately."),
    25:   ("HIGH",   "SMTP open relay can be exploited for spam/phishing. Ensure authentication is enforced."),
    53:   ("MEDIUM", "DNS can be exploited for amplification DDoS attacks or zone transfer abuse."),
    80:   ("MEDIUM", "HTTP lacks encryption. Sensitive data in transit can be intercepted. Redirect to HTTPS."),
    110:  ("HIGH",   "POP3 transmits emails and credentials in cleartext. Use POP3S (port 995) instead."),
    143:  ("HIGH",   "IMAP without TLS exposes email content. Upgrade to IMAPS (port 993)."),
    443:  ("LOW",    "HTTPS is standard. Verify TLS version — TLS 1.0/1.1 are deprecated."),
    445:  ("HIGH",   "SMB port. Exploited by WannaCry, EternalBlue. Never expose to public internet."),
    3306: ("HIGH",   "MySQL exposed to public. High risk of data breach or remote code execution."),
    3389: ("HIGH",   "RDP exposed publicly is a major attack vector. Use VPN + NLA. Patch BlueKeep."),
    5432: ("HIGH",   "PostgreSQL should NEVER be publicly accessible. Restrict to localhost or VPN."),
    6379: ("HIGH",   "Redis has no authentication by default. Public exposure = full data access."),
    8080: ("MEDIUM", "HTTP alternate port. Often used for admin panels — should be access-controlled."),
    8443: ("LOW",    "HTTPS alternate. Verify certificate validity and TLS configuration."),
    27017:("HIGH",   "MongoDB without auth exposed. Notorious for mass data breach incidents."),
}

# Common web security header checks
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

DANGEROUS_HEADERS = [
    "Server",       # Reveals server software version
    "X-Powered-By", # Reveals backend tech (PHP version, etc.)
    "X-AspNet-Version",
]


# ─────────────────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────────────────
def divider(char="─", length=60):
    print(char * length)

def risk_color(level):
    return {
        "HIGH":   RED + BOLD,
        "MEDIUM": YELLOW + BOLD,
        "LOW":    GREEN + BOLD,
    }.get(level, WHITE)

def resolve_host(target: str) -> str:
    """Strip protocol, resolve hostname to IP."""
    target = re.sub(r'^https?://', '', target).split('/')[0]
    try:
        ip = socket.gethostbyname(target)
        return target, ip
    except socket.gaierror:
        return target, None


# ─────────────────────────────────────────────────────────
# FEATURE 1: OPEN PORT DETECTION (Threaded)
# ─────────────────────────────────────────────────────────
def scan_port(host: str, port: int, timeout: float = 1.0):
    """Returns (port, is_open, banner)"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result == 0:
            banner = grab_banner(sock, port)
            sock.close()
            return port, True, banner
        sock.close()
        return port, False, None
    except Exception:
        return port, False, None

def scan_ports(host: str, ports: list, timeout: float = 1.0) -> list:
    """Threaded port scan. Returns list of open (port, banner) tuples."""
    open_ports = []
    print(f"\n  {CYAN}Scanning {len(ports)} ports on {host}...{RESET}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            port, is_open, banner = future.result()
            if is_open:
                open_ports.append((port, banner))
            # Progress indicator
            if i % 50 == 0 or i == len(ports):
                print(f"  Progress: {i}/{len(ports)} ports checked...", end="\r")
    print(" " * 55, end="\r")
    return sorted(open_ports)


# ─────────────────────────────────────────────────────────
# FEATURE 2: BANNER / SERVICE GRABBING
# ─────────────────────────────────────────────────────────
def grab_banner(sock, port: int) -> str:
    """Attempt to grab service banner from open port."""
    try:
        sock.settimeout(2)
        if port in (80, 8080):
            sock.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
        elif port == 21:
            pass  # FTP sends banner automatically
        raw = sock.recv(1024).decode(errors="ignore").strip()
        # Return first non-empty line
        for line in raw.splitlines():
            if line.strip():
                return line.strip()[:120]
    except Exception:
        pass
    return ""


# ─────────────────────────────────────────────────────────
# FEATURE 3: VULNERABILITY RISK FLAGGING
# ─────────────────────────────────────────────────────────
def assess_vulnerabilities(open_ports: list) -> list:
    """Map open ports to known vulnerabilities."""
    findings = []
    for port, banner in open_ports:
        service = KNOWN_SERVICES.get(port, "Unknown")
        if port in VULNERABILITY_DB:
            risk_level, description = VULNERABILITY_DB[port]
        else:
            risk_level, description = ("LOW", "No known critical vulnerability. Monitor for unusual activity.")
        findings.append({
            "port":        port,
            "service":     service,
            "banner":      banner,
            "risk":        risk_level,
            "description": description,
        })
    return findings


# ─────────────────────────────────────────────────────────
# FEATURE 4: WEB THREAT DETECTION (HTTP Headers)
# ─────────────────────────────────────────────────────────
def check_web_threats(target: str) -> dict:
    """Inspect HTTP response headers for misconfigurations and threats."""
    if not REQUESTS_AVAILABLE:
        return {"error": "requests library not installed. Run: pip install requests"}

    results = {
        "missing_security_headers": [],
        "dangerous_headers":        [],
        "ssl_info":                 {},
        "redirect_http_to_https":   False,
        "status_code":              None,
    }

    for scheme in ["https", "http"]:
        url = f"{scheme}://{target}"
        try:
            resp = requests.get(url, timeout=5, allow_redirects=True,
                                headers={"User-Agent": "SecurityScanner/1.0"})
            results["status_code"] = resp.status_code
            headers = resp.headers

            # Check missing security headers
            for h in SECURITY_HEADERS:
                if h not in headers:
                    results["missing_security_headers"].append(h)

            # Check dangerous headers (info leakage)
            for h in DANGEROUS_HEADERS:
                if h in headers:
                    results["dangerous_headers"].append(
                        f"{h}: {headers[h]}"
                    )

            # Check HTTP → HTTPS redirect
            if scheme == "http":
                results["redirect_http_to_https"] = resp.url.startswith("https://")

            # SSL info
            if scheme == "https":
                results["ssl_info"] = get_ssl_info(target)

            break
        except Exception as e:
            results["error"] = str(e)

    return results

def get_ssl_info(host: str) -> dict:
    """Check SSL certificate details."""
    info = {}
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(3)
            s.connect((host, 443))
            cert = s.getpeercert()
            info["subject"]    = dict(x[0] for x in cert.get("subject", []))
            info["issuer"]     = dict(x[0] for x in cert.get("issuer", []))
            info["expires"]    = cert.get("notAfter", "Unknown")
            info["tls_version"]= s.version()
    except ssl.SSLError as e:
        info["ssl_error"] = str(e)
    except Exception as e:
        info["error"] = str(e)
    return info


# ─────────────────────────────────────────────────────────
# REPORT PRINTER
# ─────────────────────────────────────────────────────────
def print_report(hostname, ip, findings, web_threats, scan_time):
    print()
    divider("═")
    print(f"{BOLD}{CYAN}  SCAN REPORT  │  {hostname}  ({ip}){RESET}")
    print(f"  Generated   :  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Scan Time   :  {scan_time:.2f} seconds")
    divider("═")

    # ── Open Ports & Vulnerabilities ──
    print(f"\n{BOLD}  [ OPEN PORTS & VULNERABILITY ASSESSMENT ]{RESET}\n")
    if not findings:
        print(f"  {GREEN}No open ports detected in the scanned range.{RESET}")
    else:
        for f in findings:
            rc = risk_color(f["risk"])
            print(f"  Port  : {BOLD}{f['port']}/tcp{RESET}  │  Service: {CYAN}{f['service']}{RESET}")
            if f["banner"]:
                print(f"  Banner: {f['banner']}")
            print(f"  Risk  : {rc}{f['risk']}{RESET}")
            print(f"  Note  : {f['description']}")
            divider("·")

    # ── Web Threat Analysis ──
    print(f"\n{BOLD}  [ WEB THREAT ANALYSIS ]{RESET}\n")

    if "error" in web_threats:
        print(f"  {YELLOW}Web scan skipped: {web_threats['error']}{RESET}")
    else:
        status = web_threats.get("status_code")
        print(f"  HTTP Status Code    :  {status}")

        redirect = web_threats.get("redirect_http_to_https", False)
        redirect_str = f"{GREEN}Yes ✓{RESET}" if redirect else f"{RED}No ✗ — HTTP not redirected to HTTPS{RESET}"
        print(f"  HTTP → HTTPS Redirect :  {redirect_str}")

        # SSL
        ssl_info = web_threats.get("ssl_info", {})
        if ssl_info and "ssl_error" not in ssl_info and "error" not in ssl_info:
            print(f"  TLS Version         :  {ssl_info.get('tls_version', 'Unknown')}")
            print(f"  Certificate Issuer  :  {ssl_info.get('issuer', {}).get('organizationName', 'Unknown')}")
            print(f"  Certificate Expires :  {ssl_info.get('expires', 'Unknown')}")
        elif "ssl_error" in ssl_info:
            print(f"  {RED}SSL Error: {ssl_info['ssl_error']}{RESET}")

        # Missing security headers
        missing = web_threats.get("missing_security_headers", [])
        print(f"\n  {BOLD}Missing Security Headers:{RESET}")
        if missing:
            for h in missing:
                print(f"    {RED}✗  {h}{RESET}")
        else:
            print(f"    {GREEN}✓  All critical security headers present{RESET}")

        # Dangerous headers
        dangerous = web_threats.get("dangerous_headers", [])
        print(f"\n  {BOLD}Information Leakage (Dangerous Headers):{RESET}")
        if dangerous:
            for h in dangerous:
                print(f"    {YELLOW}⚠  {h}{RESET}")
        else:
            print(f"    {GREEN}✓  No sensitive server info exposed{RESET}")

    # ── Summary ──
    print()
    divider("═")
    high   = sum(1 for f in findings if f["risk"] == "HIGH")
    medium = sum(1 for f in findings if f["risk"] == "MEDIUM")
    low    = sum(1 for f in findings if f["risk"] == "LOW")
    total  = len(findings)

    print(f"{BOLD}  SUMMARY{RESET}")
    print(f"  Total Open Ports : {total}")
    print(f"  {RED}HIGH   Risk : {high}{RESET}")
    print(f"  {YELLOW}MEDIUM Risk : {medium}{RESET}")
    print(f"  {GREEN}LOW    Risk : {low}{RESET}")
    divider("═")

    if high > 0:
        print(f"\n  {RED}{BOLD}⚠  HIGH RISK PORTS DETECTED. Immediate action recommended.{RESET}")
    elif medium > 0:
        print(f"\n  {YELLOW}{BOLD}⚠  Medium risk findings. Review and remediate soon.{RESET}")
    else:
        print(f"\n  {GREEN}{BOLD}✓  No critical threats detected in scanned range.{RESET}")
    print()


# ─────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────
def main():
    print(f"""
{BOLD}{CYAN}
╔══════════════════════════════════════════════════════════╗
║        ADVANCED WEBSITE THREAT & PORT SCANNER            ║
║        3MTT NextGen │ Cybersecurity Tool                 ║
╚══════════════════════════════════════════════════════════╝{RESET}

  {YELLOW}⚠  LEGAL NOTICE: Only scan domains/IPs you own or have
     explicit written permission to test. Unauthorized
     scanning is illegal under cybersecurity laws.{RESET}
""")

    target_input = input("  Enter target domain or IP (e.g. example.com): ").strip()
    if not target_input:
        print("  No target entered. Exiting.")
        sys.exit(1)

    hostname, ip = resolve_host(target_input)

    if not ip:
        print(f"\n  {RED}Could not resolve host: {hostname}{RESET}")
        sys.exit(1)

    print(f"\n  {GREEN}Target resolved  :  {hostname}  →  {ip}{RESET}")

    # Port range selection
    print(f"""
  Select scan range:
    [1]  Quick Scan     — Top 20 common ports
    [2]  Standard Scan  — Top 100 ports
    [3]  Full Scan      — Ports 1–1024
    [4]  Custom range
""")
    choice = input("  Choice [1-4]: ").strip()

    if choice == "1":
        ports = [21,22,23,25,53,80,110,143,443,445,
                 3306,3389,5432,6379,8080,8443,27017,8888,9200,11211]
    elif choice == "2":
        ports = list(range(1, 101)) + [443,3306,3389,5432,6379,8080,8443,27017]
    elif choice == "3":
        ports = list(range(1, 1025))
    elif choice == "4":
        try:
            start = int(input("  Start port: "))
            end   = int(input("  End port  : "))
            ports = list(range(start, end + 1))
        except ValueError:
            print("  Invalid range.")
            sys.exit(1)
    else:
        ports = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,27017]

    start_time = time.time()

    # Run scans
    open_ports   = scan_ports(ip, ports)
    findings     = assess_vulnerabilities(open_ports)
    web_threats  = check_web_threats(hostname)

    scan_time = time.time() - start_time

    # Print report
    print_report(hostname, ip, findings, web_threats, scan_time)


if __name__ == "__main__":
    main()
