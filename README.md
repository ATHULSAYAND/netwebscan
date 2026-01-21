# NetWebScan 🔍

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Platform](https://img.shields.io/badge/platform-linux-lightgrey.svg)](https://www.kali.org/)

**Professional Integrated Network & Web Security Scanner**

NetWebScan combines the power of **Nmap** (network scanning) and **OWASP ZAP** (web application scanning) into a single, unified security assessment tool.

## ✨ Features

- 🌐 **Network Reconnaissance** - Comprehensive port scanning with Nmap
- 🕷️ **Web Application Scanning** - Automated vulnerability detection with OWASP ZAP
- 🎯 **Integrated Workflow** - Seamless combination of network and web scanning
- 📊 **Multiple Scan Profiles** - Quick, standard, comprehensive, web, and vuln scans
- 📝 **Detailed Reporting** - JSON and text format reports
- 🎨 **Color-Coded Output** - Easy-to-read terminal interface

## 🚀 Installation
```bash
# Clone the repository
git clone https://github.com/yourusername/netwebscan.git
cd netwebscan

# Run installation script
sudo ./install.sh
```

## 📖 Quick Start

### Start OWASP ZAP (Required for web scanning)

Open a **separate terminal** and run:
```bash
zaproxy -daemon -config api.key=netwebscan-api-key -port 8080
```

### Run Your First Scan
```bash
# Basic scan
sudo netwebscan scanme.nmap.org

# Network scan only
sudo netwebscan 192.168.1.1 --nmap-only

# Web scan only
netwebscan https://example.com --zap-only
```

## 📋 Usage Examples
```bash
# Quick scan
sudo netwebscan scanme.nmap.org --nmap-profile quick

# Comprehensive network scan
sudo netwebscan 192.168.1.100 --nmap-profile comprehensive

# Web-focused scan
sudo netwebscan example.com --nmap-profile web

# Vulnerability scan
sudo netwebscan target.com --nmap-profile vuln

# Custom Nmap arguments
sudo netwebscan 10.0.0.5 --nmap-args "-sS -O -p-"

# Save results to specific file
sudo netwebscan target.com -o /tmp/results.json

# Text format report
sudo netwebscan target.com --format txt
```

## 🎯 Scan Profiles

| Profile | Description | Use Case |
|---------|-------------|----------|
| `quick` | Fast scan of common ports | Initial reconnaissance |
| `standard` | Service version detection | Balanced scan |
| `comprehensive` | All ports with OS detection | Deep analysis |
| `web` | Focus on web service ports | Web application assessment |
| `vuln` | Vulnerability script scanning | Security audit |

## 📊 Command Options
```
positional arguments:
  target                Target IP address or hostname

scan options:
  --nmap-only          Run only Nmap scan
  --zap-only           Run only ZAP scan
  --no-zap             Disable ZAP scanning
  --nmap-profile       Scan profile: quick, standard, comprehensive, web, vuln
  --nmap-args          Custom Nmap arguments
  --zap-url            Specific URL for ZAP scan

output options:
  -o, --output         Output file path
  --format             Output format: json or txt
  
configuration:
  --config             Show current configuration
  --set-zap-key KEY    Set ZAP API key
```

## 🛡️ Legal Notice

⚠️ **IMPORTANT**: Only scan systems you own or have explicit written permission to test.

- Unauthorized scanning is **illegal** in most jurisdictions
- This tool is for **legitimate security testing only**
- Use `scanme.nmap.org` for practice (provided by Nmap project)
- Always obtain proper authorization before scanning
- The authors are not responsible for misuse

## 🐛 Troubleshooting

**ZAP Connection Failed:**
```bash
# Make sure ZAP is running
zaproxy -daemon -config api.key=netwebscan-api-key -port 8080

# Check if ZAP is listening
netstat -tlnp | grep 8080
```

**Permission Denied:**
```bash
# Run with sudo for Nmap scans
sudo netwebscan target.com
```

**Module Not Found:**
```bash
# Reinstall dependencies
pip3 install -r requirements.txt --force-reinstall
```

## 📁 Project Structure
```
netwebscan/
├── netwebscan.py       # Main application
├── requirements.txt    # Python dependencies
├── install.sh         # Installation script
├── README.md          # Documentation
├── LICENSE            # MIT License
├── .gitignore        # Git ignore rules
└── examples/         # Example outputs
```

## 👨‍💻 Author

**Your Name**
- GitHub: [@yourusername](https://github.com/yourusername)
- Email: your.email@example.com

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- [Nmap Project](https://nmap.org/)
- [OWASP ZAP](https://www.zaproxy.org/)
- Kali Linux community

---

⭐ **Star this repo if you find it useful!** ⭐
