#!/usr/bin/env python3
"""
UltraRecon - Advanced All-in-One Reconnaissance & Vulnerability Scanner
"""

import sys
import os
import argparse
import time
from colorama import Fore, init
import urllib3
from urllib.parse import urlparse

# Add modules path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.dns_infra import DNSInfraModule
from modules.network import NetworkModule
from modules.ssl_analyzer import SSLAnalyzerModule
from modules.web_tech import WebTechModule
from modules.exposed_assets import ExposedAssetsModule
from modules.identity import IdentityModule
from modules.api_tester import APITesterModule
from modules.vuln_scanner import VulnScannerModule
from modules.cloud_enum import CloudEnumModule
from modules.cve_mapper import CVEMapperModule
from modules.report_gen import ReportGenerator

init(autoreset=True)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class UltraRecon:
    def __init__(self, target, output_dir='ultra_recon_output', threads=50, api_key=None, full_scan=True):
        self.target = self._clean_target(target)
        self.output_dir = output_dir
        self.threads = threads
        self.api_key = api_key
        self.full_scan = full_scan
        self.all_results = {
            'target': self.target,
            'scan_time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'dns': {},
            'network': {},
            'ssl': {},
            'web_tech': {},
            'exposed_assets': {},
            'identity': {},
            'api': {},
            'vulnerabilities': [],
            'cloud': {},
            'cves': []
        }

        # Create output directory
        os.makedirs(output_dir, exist_ok=True)

    def _clean_target(self, target):
        """Clean target URL/domain"""
        if target.startswith('http'):
            return urlparse(target).netloc
        return target.replace('www.', '').split('/')[0]

    def print_banner(self):
        """Print tool banner"""
        banner = """
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ██╗   ██╗██╗  ████████╗██████╗  █████╗ ██████╗ ███████╗      ║
║   ██║   ██║██║  ╚══██╔══╝██╔══██╗██╔══██╗██╔══██╗██╔════╝      ║
║   ██║   ██║██║     ██║   ██████╔╝███████║██████╔╝█████╗        ║
║   ██║   ██║██║     ██║   ██╔══██╗██╔══██║██╔══██╗██╔══╝        ║
║   ╚██████╔╝███████╗██║   ██║  ██║██║  ██║██║  ██║███████╗      ║
║    ╚═════╝ ╚══════╝╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝      ║
║                                                                  ║
║              ULTRARECON - Advanced Security Scanner              ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
        """
        print(Fore.CYAN + banner)
        print(Fore.MAGENTA + f"                    Target: {self.target}")
        print(Fore.MAGENTA + f"                    Time: {self.all_results['scan_time']}")
        print(Fore.MAGENTA + f"                    Threads: {self.threads}")
        print()

    def run_full_scan(self):
        """Run complete reconnaissance"""
        self.print_banner()

        print(Fore.RED + "[!] DISCLAIMER: Use only on systems you own or have permission to test!")
        print(Fore.RED + "[!] Unauthorized scanning may be illegal in your jurisdiction.")
        print()
        time.sleep(2)

        scan_modules = [
            ('DNS & Infrastructure', self.run_dns),
            ('Network & Topology', self.run_network),
            ('SSL/TLS Analysis', self.run_ssl),
            ('Web Technology Detection', self.run_web_tech),
            ('Exposed Assets Discovery', self.run_exposed_assets),
            ('Identity & OSINT', self.run_identity),
            ('API Security Testing', self.run_api),
            ('Vulnerability Scanning', self.run_vuln),
            ('Cloud Enumeration', self.run_cloud),
            ('CVE Mapping', self.run_cve),
        ]

        for module_name, module_func in scan_modules:
            print(Fore.YELLOW + '=' * 70)
            print(Fore.YELLOW + f"[+] Running: {module_name}")
            print(Fore.YELLOW + '=' * 70)

            start_time = time.time()
            try:
                module_func()
            except Exception as e:
                print(Fore.RED + f"[!] Error in {module_name}: {e}")
                import traceback
                traceback.print_exc()

            elapsed = time.time() - start_time
            print(Fore.CYAN + f"[*] {module_name} completed in {elapsed:.2f}s")
            print()

        # Generate reports
        self.generate_reports()

        # Print final summary
        self.print_summary()

    def run_dns(self):
        """Run DNS reconnaissance"""
        try:
            dns_module = DNSInfraModule(self.target, self.threads)
            self.all_results['dns'] = dns_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] DNS module error: {e}")

    def run_network(self):
        """Run network scanning"""
        try:
            network_module = NetworkModule(self.target, self.threads)
            self.all_results['network'] = network_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] Network module error: {e}")

    def run_ssl(self):
        """Run SSL/TLS analysis"""
        try:
            ssl_module = SSLAnalyzerModule(self.target)
            self.all_results['ssl'] = ssl_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] SSL module error: {e}")

    def run_web_tech(self):
        """Detect web technologies"""
        try:
            web_tech_module = WebTechModule(self.target)
            self.all_results['web_tech'] = web_tech_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] Web tech module error: {e}")

    def run_exposed_assets(self):
        """Discover exposed assets"""
        try:
            exposed_module = ExposedAssetsModule(self.target, self.threads)
            self.all_results['exposed_assets'] = exposed_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] Exposed assets module error: {e}")

    def run_identity(self):
        """Run identity reconnaissance"""
        try:
            identity_module = IdentityModule(self.target)
            self.all_results['identity'] = identity_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] Identity module error: {e}")

    def run_api(self):
        """Test API security"""
        try:
            api_module = APITesterModule(self.target)
            self.all_results['api'] = api_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] API module error: {e}")

    def run_vuln(self):
        """Scan for vulnerabilities"""
        try:
            vuln_module = VulnScannerModule(self.target, self.threads)
            url = f"https://{self.target}"
            self.all_results['vulnerabilities'] = vuln_module.run_all(url)
        except Exception as e:
            print(Fore.RED + f"[!] Vulnerability module error: {e}")

    def run_cloud(self):
        """Enumerate cloud services"""
        try:
            cloud_module = CloudEnumModule(self.target)
            self.all_results['cloud'] = cloud_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] Cloud module error: {e}")

    def run_cve(self):
        """Map CVEs"""
        try:
            cve_module = CVEMapperModule(self.target)
            self.all_results['cves'] = cve_module.run_all()
        except Exception as e:
            print(Fore.RED + f"[!] CVE module error: {e}")

    def generate_reports(self):
        """Generate all reports"""
        try:
            report_gen = ReportGenerator(self.target, self.output_dir)
            report_gen.generate_html_report(self.all_results)
            report_gen.generate_json_report(self.all_results)

            # Try PDF if available
            try:
                report_gen.generate_pdf_report(self.all_results)
            except:
                pass
        except Exception as e:
            print(Fore.RED + f"[!] Report generation error: {e}")

    def print_summary(self):
        """Print scan summary"""
        print(Fore.GREEN + '=' * 70)
        print(Fore.GREEN + "ULTRARECON - SCAN COMPLETE")
        print(Fore.GREEN + '=' * 70)

        # DNS Summary
        dns = self.all_results.get('dns', {})
        subdomains = dns.get('subdomains', [])
        print(Fore.CYAN + f"\n[DNS] Subdomains found: {len(subdomains)}")

        # Network Summary
        network = self.all_results.get('network', {})
        ip_addresses = network.get('ip_addresses', [])
        open_ports = network.get('open_ports', {})
        total_ports = sum(len(ports) for ports in open_ports.values())
        print(Fore.CYAN + f"[Network] IPs: {len(ip_addresses)}, Open Ports: {total_ports}")

        # SSL Summary
        ssl = self.all_results.get('ssl', {})
        cert_info = ssl.get('certificate', {})
        if cert_info:
            print(Fore.CYAN + f"[SSL] Certificate expires: {cert_info.get('not_after', 'Unknown')}")

        # Web Tech Summary
        web_tech = self.all_results.get('web_tech', {})
        technologies = web_tech.get('technologies', {})
        tech_count = sum(len(v) for v in technologies.values())
        print(Fore.CYAN + f"[Tech] Technologies detected: {tech_count}")

        # Vulnerabilities Summary
        vulns = self.all_results.get('vulnerabilities', [])
        if vulns:
            critical = len([v for v in vulns if v.get('severity') == 'CRITICAL'])
            high = len([v for v in vulns if v.get('severity') == 'HIGH'])
            medium = len([v for v in vulns if v.get('severity') == 'MEDIUM'])
            low = len([v for v in vulns if v.get('severity') == 'LOW'])

            print(Fore.RED + f"\n[Vulnerabilities] Total: {len(vulns)}")
            print(Fore.RED + f"  Critical: {critical}")
            print(Fore.YELLOW + f"  High: {high}")
            print(Fore.YELLOW + f"  Medium: {medium}")
            print(Fore.BLUE + f"  Low: {low}")

            # Show top vulnerabilities
            if vulns:
                print(Fore.YELLOW + "\n[Top Findings]")
                for i, vuln in enumerate(vulns[:3], 1):
                    print(f"  {i}. [{vuln.get('severity', 'Unknown')}] {vuln.get('type', 'Unknown')}")
                    print(f"     URL: {vuln.get('url', 'N/A')[:60]}")
        else:
            print(Fore.GREEN + "\n[Vulnerabilities] None found")

        # Exposed Assets Summary
        exposed = self.all_results.get('exposed_assets', {})
        dirs = exposed.get('directories', [])
        files = exposed.get('files', [])
        api_keys = exposed.get('api_keys', [])
        print(Fore.CYAN + f"\n[Exposed] Directories: {len(dirs)}, Files: {len(files)}, API Keys: {len(api_keys)}")

        # Identity Summary
        identity = self.all_results.get('identity', {})
        emails = identity.get('emails', [])
        social = identity.get('social_media', [])
        print(Fore.CYAN + f"[Identity] Emails: {len(emails)}, Social profiles: {len(social)}")

        # Reports location
        print(Fore.MAGENTA + f"\n[Reports] Saved in: {self.output_dir}/")
        print(Fore.MAGENTA + f"  - HTML Report: report_{self.target}_*.html")
        print(Fore.MAGENTA + f"  - JSON Report: report_{self.target}_*.json")

        print(Fore.GREEN + "\nThank you for using UltraRecon!")
        print()

def main():
    parser = argparse.ArgumentParser(
        description='UltraRecon - Advanced All-in-One Reconnaissance & Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 ultrarecon.py example.com
  python3 ultrarecon.py example.com -o scan_results -t 100
  python3 ultrarecon.py https://example.com --no-full-scan

For testing (legal targets only):
  python3 ultrarecon.py testphp.vulnweb.com
  python3 ultrarecon.py httpbin.org
        """
    )

    parser.add_argument('target', help='Target domain or URL to scan')
    parser.add_argument('-o', '--output', default='ultra_recon_output', help='Output directory')
    parser.add_argument('-t', '--threads', type=int, default=50, help='Number of threads (default: 50)')
    parser.add_argument('--api-key', help='API key for external services')
    parser.add_argument('--no-full-scan', action='store_true', help='Skip vulnerability scanning')

    # If no arguments provided, show help
    if len(sys.argv) == 1:
        parser.print_help()
        print(Fore.YELLOW + "\n[*] Quick test targets (legal):")
        print(Fore.GREEN + "  - testphp.vulnweb.com (Acunetix test site)")
        print(Fore.GREEN + "  - httpbin.org (HTTP testing service)")
        print(Fore.GREEN + "  - example.com (IANA example domain)")
        sys.exit(0)

    args = parser.parse_args()

    scanner = UltraRecon(
        args.target,
        args.output,
        args.threads,
        args.api_key,
        full_scan=not args.no_full_scan
    )

    try:
        scanner.run_full_scan()
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n[!] Scan interrupted. Generating partial report...")
        scanner.generate_reports()
        sys.exit(0)
    except Exception as e:
        print(Fore.RED + f"\n[!] Fatal error: {e}")
        import traceback
        traceback.print_exc()
        scanner.generate_reports()
        sys.exit(1)

if __name__ == '__main__':
    main()
