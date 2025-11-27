# Advanced Security Scanner

🔍 Professional security reconnaissance tool with comprehensive network and web security scanning capabilities.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)

## ✨ Features

### 🔌 Port Scanning
- **TCP & UDP Scanning** - Scan all 65,535 ports
- **Service Detection** - Identify running services
- **Banner Grabbing** - Extract service banners for fingerprinting
- **Scan Profiles** - Quick (common ports), Standard (1-1024), Deep (all ports)
- **Multi-threaded** - Fast concurrent scanning

### 🔐 SSL/TLS Certificate Analysis
- **Certificate Extraction** - Retrieve and parse SSL/TLS certificates
- **Validity Checking** - Detect expired or soon-to-expire certificates
- **Cipher Suite Analysis** - Identify weak ciphers and protocols
- **Vulnerability Detection** - Check for SSLv3/POODLE, TLS 1.0, weak keys
- **SAN Extraction** - Get Subject Alternative Names for subdomain discovery

### 🌐 Network Discovery
- **CIDR Support** - Scan entire network ranges (e.g., 192.168.1.0/24)
- **Ping Sweep** - ICMP host discovery
- **Hostname Resolution** - Reverse DNS lookups
- **Quick Port Scan** - Rapid open port detection on discovered hosts

### 🎯 Subdomain Enumeration
- **Passive Reconnaissance** - Certificate Transparency, DNS databases, Search engines, Web archives
- **Active Brute-Forcing** - DNS-based subdomain discovery
- **Permutation Generation** - Automatic subdomain variations

### 📂 Web Directory Scanning
- **HTTP Fuzzing** - Discover hidden paths and files
- **Technology Detection** - Identify frameworks, CMS, servers, libraries
- **Async Scanning** - Fast concurrent HTTP requests
- **Smart Filtering** - Adaptive 404 detection

### 🛠️ Technology Detection
- **Framework Detection** - Django, Flask, Laravel, Express.js, ASP.NET, Ruby on Rails
- **CMS Identification** - WordPress, Joomla, Drupal
- **Server Detection** - Apache, Nginx, IIS, LiteSpeed
- **JavaScript Libraries** - jQuery, React, Vue.js, Angular, Bootstrap

### 💾 Data Management
- **SQLite Database** - Persistent storage of all scan results
- **Multiple Export Formats** - CSV, JSON, HTML reports
- **Scan History** - Track and review previous scans

### 🎨 Beautiful Console Interface
- **ASCII Art Banner** - Professional branding
- **Colored Output** - Easy-to-read results with Rich library
- **Real-time Progress** - Live progress bars and statistics
- **Formatted Tables** - Clean result presentation

## 📦 Installation

### Requirements
- Python 3.8 or higher
- Windows, Linux, or macOS

### Automated Setup (Recommended)

```bash
# Navigate to the project directory
cd security_tool

# Run the automated installer
python setup_installer.py
```

The installer will:
- ✅ Check Python version
- ✅ Install all required dependencies
- ✅ Download necessary wordlists
- ✅ Create required directories
- ✅ Verify installation

### Manual Setup

```bash
# Create virtual environment (recommended)
python -m venv venv

# Activate virtual environment
# Windows:
venv\\Scripts\\activate
# Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## 🚀 Usage

### Port Scanning

```bash
# Quick scan (common ports)
python main_enhanced.py --target 192.168.1.1 --mode port --profile quick

# Standard scan (ports 1-1024)
python main_enhanced.py --target example.com --mode port --profile standard

# Deep scan (all 65535 ports)
python main_enhanced.py --target example.com --mode port --profile deep

# Custom port range
python main_enhanced.py --target example.com --mode port --ports 80,443,8080

# UDP scan
python main_enhanced.py --target 192.168.1.1 --mode port --profile quick --udp
```

### SSL/TLS Certificate Analysis

```bash
# Scan HTTPS website
python main_enhanced.py --target example.com --mode ssl

# Custom port
python main_enhanced.py --target example.com --mode ssl --port 8443
```

### Network Discovery

```bash
# Scan local network
python main_enhanced.py --network 192.168.1.0/24 --mode network

# Scan custom network range
python main_enhanced.py --network 10.0.0.0/24 --mode network
```

### Subdomain Enumeration

```bash
# Passive enumeration (no active scanning)
python main_enhanced.py --domain example.com --mode subdomain --passive

# Active brute-forcing
python main_enhanced.py --domain example.com --mode subdomain --active

# Both passive and active
python main_enhanced.py --domain example.com --mode subdomain --passive --active

# With custom wordlist
python main_enhanced.py --domain example.com --mode subdomain --active --wordlist custom.txt

# With permutations
python main_enhanced.py --domain example.com --mode subdomain --active --permutations
```

### Web Directory Scanning

```bash
# Scan website for directories
python main_enhanced.py --url https://example.com --mode directory

# Custom wordlist
python main_enhanced.py --url https://example.com --mode directory --wordlist paths.txt
```

### Technology Detection

```bash
# Detect web technologies
python main_enhanced.py --url https://example.com --mode tech
```

### Comprehensive Scan

```bash
# Full security assessment
python main_enhanced.py --target example.com --mode comprehensive
```

This will perform:
1. Port scanning
2. SSL/TLS analysis
3. Subdomain enumeration
4. Technology detection
5. Web directory scanning

### Output Options

```bash
# Export to CSV
python main_enhanced.py --target example.com --mode port --output results.csv --format csv

# Export to JSON
python main_enhanced.py --target example.com --mode ssl --output results.json --format json

# Don't save to database
python main_enhanced.py --target example.com --mode port --no-db
```

## 📊 Example Output

### Port Scan Results
```
╔═══════════════════════════════════════╗
║ Found 15 Open Ports                   ║
╚═══════════════════════════════════════╝

┌──────┬──────────┬────────┬──────────┬────────────────────┐
│ Port │ Protocol │ State  │ Service  │ Banner             │
├──────┼──────────┼────────┼──────────┼────────────────────┤
│   22 │ TCP      │ open   │ SSH      │ OpenSSH 8.2        │
│   80 │ TCP      │ open   │ HTTP     │ nginx/1.18.0       │
│  443 │ TCP      │ open   │ HTTPS    │ nginx/1.18.0       │
└──────┴──────────┴────────┴──────────┴────────────────────┘
```

### SSL Certificate Analysis
```
╔═══════════════════════════════════════╗
║ SSL/TLS Certificate - example.com     ║
╚═══════════════════════════════════════╝

Subject CN     : example.com
Issuer CN      : Let's Encrypt Authority
Valid From     : 2024-01-01
Valid To       : 2024-12-31
Status         : ✓ Valid (245 days)
Key Size       : 2048 bits

TLS Version    : TLS 1.3
Cipher Suite   : TLS_AES_256_GCM_SHA384

✓ No vulnerabilities detected
```

## ⚙️ Configuration

Edit `config.yaml` to customize scanner settings:

```yaml
port_scanner:
  max_workers: 100
  timeout: 3
  scan_profiles:
    quick: [21, 22, 23, 25, 53, 80, 110, 143, 443,  ...]
    standard: [1, 1024]
    deep: [1, 65535]

ssl_scanner:
  check_vulnerabilities: true
  check_cipher_strength: true
  minimum_tls_version: "1.2"

network_scanner:
  ping_enabled: true
  max_workers: 50
```

## 🔧 Advanced Features

### Custom Scan Profiles

Create custom port scan profiles in `config.yaml`:

```yaml
port_scanner:
  scan_profiles:
    web: [80, 443, 8080, 8443, 8000, 8888]
    database: [3306, 5432, 27017, 6379, 1433]
    custom: [1, 65535]  # All ports
```

### Database Queries

All results are stored in SQLite database (`outputs/scans.db`). Query directly:

```python
import sqlite3
conn = sqlite3.connect('outputs/scans.db')
cursor = conn.cursor()

# Get all open ports from last scan
cursor.execute('SELECT * FROM ports WHERE state = "open" ORDER BY port')
results = cursor.fetchall()
```

## ⚠️ Legal Disclaimer

**IMPORTANT**: This tool is designed for AUTHORIZED security testing ONLY.

- ✅ Use ONLY on systems you own or have explicit written permission to test
- ✅ Obtain proper authorization before any security assessment
- ❌ DO NOT use for unauthorized access or illegal activities
- ❌ Authors are NOT responsible for misuse

Unauthorized port scanning, network scanning, or security testing may be illegal in your jurisdiction.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

## 📝 License

MIT License - Use freely and responsibly.

## 🙏 Credits

Inspired by:
- **Amass** - Subdomain enumeration
- **Subfinder** - DNS discovery
- **Gobuster** - Directory brute-forcing
- **Nmap** - Port scanning
- **testssl.sh** - SSL/TLS testing

---

**Made with ❤️ for the cybersecurity community**

_For authorized security testing only. Always follow responsible disclosure practices._
