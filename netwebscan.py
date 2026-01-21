#!/usr/bin/env python3
"""
NetWebScan - Integrated Network & Web Security Scanner
Author: Your Name
License: MIT
Description: Professional security scanning tool combining Nmap and OWASP ZAP
"""

import subprocess
import sys
import json
import time
import argparse
import os
from datetime import datetime
from pathlib import Path
import logging
from typing import List, Dict, Optional

try:
    from zaproxy import ZAPv2
    ZAP_AVAILABLE = True
except ImportError:
    ZAP_AVAILABLE = False

__version__ = "1.0.0"

class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class ScannerConfig:
    """Configuration management for the scanner"""
    def __init__(self):
        self.config_dir = Path.home() / '.netwebscan'
        self.config_file = self.config_dir / 'config.json'
        self.default_config = {
            'zap_api_key': 'netwebscan-api-key',
            'zap_proxy': 'http://127.0.0.1:8080',
            'output_dir': str(Path.home() / 'scan_results'),
            'log_level': 'INFO',
            'timeout': 600
        }
        self.load_config()
    
    def load_config(self):
        """Load configuration from file or create default"""
        if self.config_file.exists():
            with open(self.config_file, 'r') as f:
                self.config = {**self.default_config, **json.load(f)}
        else:
            self.config = self.default_config
            self.save_config()
    
    def save_config(self):
        """Save configuration to file"""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        with open(self.config_file, 'w') as f:
            json.dump(self.config, f, indent=2)
    
    def get(self, key, default=None):
        return self.config.get(key, default)
    
    def set(self, key, value):
        self.config[key] = value
        self.save_config()

class Logger:
    """Custom logger with color support"""
    def __init__(self, name: str, level: str = 'INFO'):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(getattr(logging, level))
        
        ch = logging.StreamHandler()
        ch.setLevel(getattr(logging, level))
        formatter = logging.Formatter('%(message)s')
        ch.setFormatter(formatter)
        self.logger.addHandler(ch)
    
    def info(self, msg):
        self.logger.info(f"{Colors.CYAN}[*]{Colors.END} {msg}")
    
    def success(self, msg):
        self.logger.info(f"{Colors.GREEN}[✓]{Colors.END} {msg}")
    
    def warning(self, msg):
        self.logger.warning(f"{Colors.YELLOW}[!]{Colors.END} {msg}")
    
    def error(self, msg):
        self.logger.error(f"{Colors.RED}[✗]{Colors.END} {msg}")
    
    def header(self, msg):
        self.logger.info(f"{Colors.BOLD}{Colors.BLUE}[+]{Colors.END} {msg}")

class NmapScanner:
    """Nmap network scanning module"""
    
    SCAN_PROFILES = {
        'quick': {
            'args': '-T4 -F',
            'description': 'Quick scan of common ports'
        },
        'standard': {
            'args': '-sV -sC',
            'description': 'Standard scan with version and script detection'
        },
        'comprehensive': {
            'args': '-sS -sV -O -A -p-',
            'description': 'Comprehensive scan of all ports'
        },
        'web': {
            'args': '-p 80,443,8080,8443,8000,8888 -sV -sC',
            'description': 'Scan common web ports'
        },
        'vuln': {
            'args': '-sV --script vuln',
            'description': 'Vulnerability scan'
        }
    }
    
    def __init__(self, target: str, logger: Logger, timeout: int = 600):
        self.target = target
        self.logger = logger
        self.timeout = timeout
        self.results = {}
    
    def check_nmap_installed(self) -> bool:
        try:
            subprocess.run(['nmap', '--version'], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def scan(self, profile: str = 'quick', custom_args: str = None) -> Dict:
        if not self.check_nmap_installed():
            self.logger.error("Nmap is not installed!")
            return {}
        
        if custom_args:
            args = custom_args
        elif profile in self.SCAN_PROFILES:
            args = self.SCAN_PROFILES[profile]['args']
        else:
            self.logger.warning(f"Unknown profile '{profile}', using 'quick'")
            args = self.SCAN_PROFILES['quick']['args']
        
        cmd = f"nmap {args} {self.target}"
        self.logger.header(f"Starting Nmap scan on {self.target}")
        self.logger.info(f"Profile: {profile}")
        self.logger.info(f"Command: {cmd}")
        
        try:
            result = subprocess.run(cmd.split(), capture_output=True, text=True, timeout=self.timeout)
            
            self.results = {
                'target': self.target,
                'profile': profile,
                'command': cmd,
                'output': result.stdout,
                'error': result.stderr,
                'return_code': result.returncode,
                'open_ports': self._parse_ports(result.stdout),
                'os_detection': self._parse_os(result.stdout),
                'services': self._parse_services(result.stdout)
            }
            
            if result.returncode == 0:
                self.logger.success(f"Nmap scan completed - Found {len(self.results['open_ports'])} open ports")
            else:
                self.logger.warning("Nmap scan completed with errors")
            
            return self.results
            
        except subprocess.TimeoutExpired:
            self.logger.error(f"Nmap scan timed out after {self.timeout} seconds")
            return {}
        except Exception as e:
            self.logger.error(f"Nmap scan failed: {e}")
            return {}
    
    def _parse_ports(self, output: str) -> List[Dict]:
        ports = []
        for line in output.split('\n'):
            if '/tcp' in line and 'open' in line:
                parts = line.split()
                if len(parts) >= 3:
                    port_num = parts[0].split('/')[0]
                    state = parts[1]
                    service = parts[2] if len(parts) > 2 else 'unknown'
                    version = ' '.join(parts[3:]) if len(parts) > 3 else ''
                    ports.append({'port': port_num, 'state': state, 'service': service, 'version': version})
        return ports
    
    def _parse_os(self, output: str) -> List[str]:
        os_matches = []
        for line in output.split('\n'):
            if 'OS details:' in line:
                os_matches.append(line.split('OS details:')[1].strip())
        return os_matches
    
    def _parse_services(self, output: str) -> Dict:
        services = {}
        for port_info in self._parse_ports(output):
            services[port_info['port']] = {'service': port_info['service'], 'version': port_info['version']}
        return services

class ZAPScanner:
    """OWASP ZAP web scanning module"""
    
    def __init__(self, target_url: str, logger: Logger, config: ScannerConfig):
        self.target_url = target_url
        self.logger = logger
        self.config = config
        self.zap = None
        self.results = {}
    
    def check_zap_available(self) -> bool:
        return ZAP_AVAILABLE
    
    def connect(self) -> bool:
        if not self.check_zap_available():
            self.logger.error("ZAP Python API not installed")
            self.logger.info("Install with: pip3 install python-owasp-zap-v2")
            return False
        
        try:
            self.zap = ZAPv2(
                apikey=self.config.get('zap_api_key'),
                proxies={'http': self.config.get('zap_proxy'), 'https': self.config.get('zap_proxy')}
            )
            self.zap.core.version
            self.logger.success("Connected to OWASP ZAP")
            return True
        except Exception as e:
            self.logger.error(f"Failed to connect to ZAP: {e}")
            self.logger.info(f"Make sure ZAP is running:")
            self.logger.info(f"  zaproxy -daemon -config api.key={self.config.get('zap_api_key')} -port 8080")
            return False
    
    def spider_scan(self) -> bool:
        if not self.zap:
            return False
        
        self.logger.header(f"Starting ZAP Spider on {self.target_url}")
        
        try:
            scan_id = self.zap.spider.scan(self.target_url)
            self.logger.info(f"Spider scan ID: {scan_id}")
            
            while int(self.zap.spider.status(scan_id)) < 100:
                progress = self.zap.spider.status(scan_id)
                print(f"\r{Colors.CYAN}[*]{Colors.END} Spider progress: {progress}%", end='', flush=True)
                time.sleep(2)
            
            print()
            urls_found = self.zap.spider.results(scan_id)
            self.results['spider'] = {'scan_id': scan_id, 'urls_found': len(urls_found), 'urls': urls_found}
            self.logger.success(f"Spider completed - Found {len(urls_found)} URLs")
            return True
        except Exception as e:
            self.logger.error(f"Spider scan failed: {e}")
            return False
    
    def active_scan(self) -> bool:
        if not self.zap:
            return False
        
        self.logger.header(f"Starting ZAP Active Scan on {self.target_url}")
        
        try:
            scan_id = self.zap.ascan.scan(self.target_url)
            self.logger.info(f"Active scan ID: {scan_id}")
            
            while int(self.zap.ascan.status(scan_id)) < 100:
                progress = self.zap.ascan.status(scan_id)
                print(f"\r{Colors.CYAN}[*]{Colors.END} Active scan progress: {progress}%", end='', flush=True)
                time.sleep(5)
            
            print()
            self.results['active_scan'] = {'scan_id': scan_id}
            self.logger.success("Active scan completed")
            return True
        except Exception as e:
            self.logger.error(f"Active scan failed: {e}")
            return False
    
    def get_alerts(self) -> List[Dict]:
        if not self.zap:
            return []
        
        self.logger.header("Retrieving ZAP alerts")
        
        try:
            alerts = self.zap.core.alerts(baseurl=self.target_url)
            risk_counts = {'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0}
            for alert in alerts:
                risk = alert.get('risk', 'Informational')
                risk_counts[risk] = risk_counts.get(risk, 0) + 1
            
            self.results['alerts'] = {'total': len(alerts), 'risk_summary': risk_counts, 'details': alerts}
            self.logger.success(f"Found {len(alerts)} alerts")
            self.logger.info(f"  High: {risk_counts['High']}, Medium: {risk_counts['Medium']}, Low: {risk_counts['Low']}, Info: {risk_counts['Informational']}")
            return alerts
        except Exception as e:
            self.logger.error(f"Failed to retrieve alerts: {e}")
            return []

class IntegratedScanner:
    """Main integrated scanner orchestrator"""
    
    def __init__(self, target: str, config: ScannerConfig = None):
        self.target = target
        self.config = config or ScannerConfig()
        self.logger = Logger('NetWebScan', self.config.get('log_level'))
        self.results = {
            'metadata': {'target': target, 'timestamp': datetime.now().isoformat(), 'version': __version__},
            'nmap': {},
            'zap': {}
        }
    
    def print_banner(self):
        banner = f"""
{Colors.BOLD}{Colors.CYAN}
╔═══════════════════════════════════════════════════════════╗
║                    NetWebScan v{__version__}                    ║
║          Integrated Network & Web Security Scanner        ║
║                  Nmap + OWASP ZAP Integration             ║
╚═══════════════════════════════════════════════════════════╝
{Colors.END}
{Colors.YELLOW}Target: {self.target}{Colors.END}
{Colors.YELLOW}Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.END}
        """
        print(banner)
    
    def run_nmap(self, profile: str = 'quick', custom_args: str = None) -> Dict:
        scanner = NmapScanner(self.target, self.logger, self.config.get('timeout'))
        self.results['nmap'] = scanner.scan(profile, custom_args)
        return self.results['nmap']
    
    def run_zap(self, target_url: str = None, spider: bool = True, active: bool = True) -> Dict:
        if not target_url:
            target_url = f"http://{self.target}"
        
        scanner = ZAPScanner(target_url, self.logger, self.config)
        
        if not scanner.connect():
            return {}
        
        if spider:
            scanner.spider_scan()
        if active:
            scanner.active_scan()
        
        scanner.get_alerts()
        self.results['zap'] = scanner.results
        return self.results['zap']
    
    def run_full_scan(self, nmap_profile: str = 'web', zap_enabled: bool = True) -> Dict:
        self.print_banner()
        
        print(f"\n{Colors.BOLD}{'='*60}")
        print(f"PHASE 1: NETWORK RECONNAISSANCE")
        print(f"{'='*60}{Colors.END}\n")
        
        nmap_results = self.run_nmap(profile=nmap_profile)
        
        if zap_enabled and nmap_results:
            print(f"\n{Colors.BOLD}{'='*60}")
            print(f"PHASE 2: WEB APPLICATION SCANNING")
            print(f"{'='*60}{Colors.END}\n")
            
            web_urls = self._identify_web_services(nmap_results)
            
            if web_urls:
                for url in web_urls:
                    self.run_zap(target_url=url)
            else:
                self.logger.warning("No web services detected, trying default HTTP")
                self.run_zap()
        
        return self.results
    
    def _identify_web_services(self, nmap_results: Dict) -> List[str]:
        web_ports = {'80': 'http', '443': 'https', '8080': 'http', '8443': 'https', '8000': 'http', '8888': 'http'}
        urls = []
        for port_info in nmap_results.get('open_ports', []):
            port = port_info['port']
            if port in web_ports:
                protocol = web_ports[port]
                url = f"{protocol}://{self.target}:{port}"
                urls.append(url)
                self.logger.info(f"Detected web service: {url}")
        return urls
    
    def display_summary(self):
        print(f"\n{Colors.BOLD}{'='*60}")
        print(f"SCAN RESULTS SUMMARY")
        print(f"{'='*60}{Colors.END}\n")
        
        if self.results.get('nmap'):
            print(f"{Colors.BOLD}{Colors.BLUE}[NETWORK SCAN RESULTS]{Colors.END}")
            print(f"Target: {self.target}")
            
            open_ports = self.results['nmap'].get('open_ports', [])
            print(f"Open Ports: {len(open_ports)}")
            
            for port in open_ports:
                service_info = f"{port['service']}"
                if port.get('version'):
                    service_info += f" ({port['version']})"
                print(f"  • Port {port['port']}: {service_info}")
        
        if self.results.get('zap', {}).get('alerts'):
            print(f"\n{Colors.BOLD}{Colors.BLUE}[WEB SCAN RESULTS]{Colors.END}")
            
            alert_info = self.results['zap'].get('alerts', {})
            print(f"Total Vulnerabilities: {alert_info.get('total', 0)}")
            
            risk_summary = alert_info.get('risk_summary', {})
            if risk_summary:
                print(f"\nVulnerability Breakdown:")
                if risk_summary.get('High', 0) > 0:
                    print(f"  {Colors.RED}• High: {risk_summary['High']}{Colors.END}")
                if risk_summary.get('Medium', 0) > 0:
                    print(f"  {Colors.YELLOW}• Medium: {risk_summary['Medium']}{Colors.END}")
                if risk_summary.get('Low', 0) > 0:
                    print(f"  • Low: {risk_summary['Low']}")
    
    def save_report(self, output_format: str = 'json', output_file: str = None) -> str:
        output_dir = Path(self.config.get('output_dir'))
        output_dir.mkdir(parents=True, exist_ok=True)
        
        if not output_file:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            safe_target = self.target.replace(':', '_').replace('/', '_')
            output_file = output_dir / f"scan_{safe_target}_{timestamp}.{output_format}"
        else:
            output_file = Path(output_file)
        
        try:
            if output_format == 'json':
                with open(output_file, 'w') as f:
                    json.dump(self.results, f, indent=2)
            
            self.logger.success(f"Report saved: {output_file}")
            return str(output_file)
        except Exception as e:
            self.logger.error(f"Failed to save report: {e}")
            return ""

def main():
    parser = argparse.ArgumentParser(
        description='NetWebScan - Integrated Network & Web Security Scanner',
        epilog='Examples:\n  %(prog)s scanme.nmap.org\n  %(prog)s 192.168.1.1 --nmap-profile comprehensive',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('target', help='Target IP address or hostname')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('--nmap-only', action='store_true', help='Run only Nmap scan')
    parser.add_argument('--zap-only', action='store_true', help='Run only ZAP scan')
    parser.add_argument('--no-zap', action='store_true', help='Disable ZAP scanning')
    parser.add_argument('--nmap-profile', choices=['quick', 'standard', 'comprehensive', 'web', 'vuln'], 
                       default='web', help='Nmap scan profile (default: web)')
    parser.add_argument('--nmap-args', help='Custom Nmap arguments')
    parser.add_argument('--zap-url', help='Specific URL for ZAP scan')
    parser.add_argument('-o', '--output', help='Output file path')
    parser.add_argument('--format', choices=['json', 'txt'], default='json', help='Output format (default: json)')
    parser.add_argument('--config', action='store_true', help='Show current configuration')
    parser.add_argument('--set-zap-key', metavar='KEY', help='Set ZAP API key')
    
    args = parser.parse_args()
    
    config = ScannerConfig()
    
    if args.config:
        print(json.dumps(config.config, indent=2))
        return 0
    
    if args.set_zap_key:
        config.set('zap_api_key', args.set_zap_key)
        print(f"ZAP API key updated: {args.set_zap_key}")
        return 0
    
    if not args.zap_only and os.geteuid() != 0:
        print(f"{Colors.YELLOW}[!] Warning: Some Nmap scans require root. Run with sudo{Colors.END}\n")
    
    scanner = IntegratedScanner(args.target, config)
    
    try:
        if args.zap_only:
            scanner.print_banner()
            scanner.run_zap(target_url=args.zap_url or f"http://{args.target}")
        elif args.nmap_only:
            scanner.print_banner()
            scanner.run_nmap(profile=args.nmap_profile, custom_args=args.nmap_args)
        else:
            scanner.run_full_scan(nmap_profile=args.nmap_profile, zap_enabled=not args.no_zap)
        
        scanner.display_summary()
        scanner.save_report(output_format=args.format, output_file=args.output)
        
        print(f"\n{Colors.GREEN}✓ Scan completed successfully!{Colors.END}\n")
        return 0
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Scan interrupted by user{Colors.END}")
        return 130
    except Exception as e:
        print(f"\n{Colors.RED}Error: {e}{Colors.END}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
