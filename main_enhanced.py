"""
Advanced Security Scanner - Main Application
Comprehensive network, port, SSL/TLS, subdomain, and web scanning tool
"""

import argparse
import sys
from pathlib import Path
from datetime import datetime

from config import get_config
from logger import get_logger
from console_ui import get_console_ui
from database import Database
from passive_recon import PassiveReconAggregator
from active_recon import (
    ActiveSubdomainScanner, 
    DirectoryScanner,
    PortScanner,
    SSLScanner,
    NetworkScanner
)
from active_recon.technology_detector import TechnologyDetector
from utils import validate_domain, check_network_connectivity

# Initialize components
config = get_config()
logger = get_logger()
ui = get_console_ui()


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='Advanced Security Scanner - Network, Port, SSL, Subdomain, and Web Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Subdomain Enumeration
  python main.py --domain example.com --mode subdomain --passive
  python main.py --domain example.com --mode subdomain --active
  
  # Port Scanning
  python main.py --target 192.168.1.1 --mode port --profile quick
  python main.py --target example.com --mode port --profile deep
  
  # SSL/TLS Certificate Analysis
  python main.py --target example.com --mode ssl
  
  # Network Discovery
  python main.py --network 192.168.1.0/24 --mode network
  
  # Web Directory Scanning
  python main.py --url https://example.com --mode directory
  
  # Comprehensive Scan
  python main.py --target example.com --mode comprehensive
  
  # Technology Detection
  python main.py --url https://example.com --mode tech
        '''
    )
    
    # Target specification
    parser.add_argument('--target', '-t', help='Target IP address or hostname')
    parser.add_argument('--domain', '-d', help='Target domain for subdomain scanning')
    parser.add_argument('--url', '-u', help='Target URL for web scanning')
    parser.add_argument('--network', '-n', help='Network range in CIDR notation (e.g., 192.168.1.0/24)')
    
    # Scan mode
    parser.add_argument('--mode', '-m', 
                       choices=['subdomain', 'port', 'ssl', 'network', 'directory', 'tech', 'comprehensive'],
                       required=True,
                       help='Scan mode')
    
    # Subdomain scan options
    parser.add_argument('--passive', action='store_true', help='Passive subdomain enumeration')
    parser.add_argument('--active', action='store_true', help='Active subdomain brute-forcing')
    parser.add_argument('--permutations', action='store_true', help='Generate subdomain permutations')
    
    # Port scan options
    parser.add_argument('--profile', choices=['quick', 'standard', 'deep'], default='standard',
                       help='Port scan profile (default: standard)')
    parser.add_argument('--ports', help='Custom port list or range (e.g., 80,443 or 1-1000)')
    parser.add_argument('--udp', action='store_true', help='Scan UDP ports instead of TCP')
    
    # SSL options
    parser.add_argument('--port', type=int, help='Port number (default: 443 for SSL)')
    
    # General options
    parser.add_argument('--wordlist', '-w', help='Custom wordlist file')
    parser.add_argument('--threads', type=int, default=50, help='Number of threads (default: 50)')
    parser.add_argument('--timeout', type=int, help='Request timeout in seconds')
    
    # Output options
    parser.add_argument('--output', '-o', help='Output file')
    parser.add_argument('--format', choices=['csv', 'json', 'html'], default='csv',
                       help='Output format (default: csv)')
    parser.add_argument('--no-db', action='store_true', help='Do not save to database')
    
    # Display options
    parser.add_argument('--no-banner', action='store_true', help='Hide banner')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--quiet', '-q', action='store_true', help='Quiet mode')
    
    return parser.parse_args()


def scan_ports(target: str, profile: str = 'standard', ports=None, protocol='tcp'):
    """Scan ports on target."""
    ui.print_section(f"Port Scanning - {protocol.upper()}", "bold cyan")
    ui.info(f"Target: {target}")
    ui.info(f"Profile: {profile}")
    print()
    
    scanner = PortScanner()
    
    # Parse custom ports if provided
    port_list = None
    if ports:
        if '-' in ports:
            start, end = map(int, ports.split('-'))
            port_list = list(range(start, end + 1))
        elif ',' in ports:
            port_list = [int(p.strip()) for p in ports.split(',')]
        else:
            port_list = [int(ports)]
    
    results = scanner.scan(target, ports=port_list, profile=profile, protocol=protocol)
    
    return results


def scan_ssl(target: str, port: int = 443):
    """Scan SSL/TLS certificate."""
    ui.print_section("SSL/TLS Certificate Analysis", "bold cyan")
    ui.info(f"Target: {target}:{port}")
    print()
    
    scanner = SSLScanner()
    result = scanner.scan(target, port)
    
    return [result] if result else []


def scan_network(network_range: str):
    """Scan network range."""
    ui.print_section("Network Discovery", "bold cyan")
    ui.info(f"Network: {network_range}")
    print()
    
    scanner = NetworkScanner()
    results = scanner.scan_network(network_range, quick_port_scan=True)
    
    return results


def scan_subdomains(domain: str, passive: bool = True, active: bool = False, 
                   wordlist_path=None, use_permutations=False):
    """Scan subdomains."""
    ui.print_section("Subdomain Enumeration", "bold cyan")
    ui.info(f"Domain: {domain}")
    ui.info(f"Mode: {'Passive' if passive else ''}{' + ' if passive and active else ''}{'Active' if active else ''}")
    print()
    
    results = []
    
    if passive:
        aggregator = PassiveReconAggregator()
        passive_results = aggregator.scan(domain, verify_alive=True)
        results.extend(passive_results)
        ui.success(f"Passive scan found {len(passive_results)} subdomains")
    
    if active:
        scanner = ActiveSubdomainScanner()
        active_results = scanner.scan(domain, wordlist_path=wordlist_path, 
                                     use_permutations=use_permutations)
        results.extend(active_results)
        ui.success(f"Active scan found {len(active_results)} subdomains")
    
    # Deduplicate
    seen = set()
    unique_results = []
    for r in results:
        domain_key = r.get('domain')
        if domain_key not in seen:
            seen.add(domain_key)
            unique_results.append(r)
    
    return unique_results


def scan_directory(url: str, wordlist_path=None):
    """Scan web directories."""
    ui.print_section("Directory Scanning", "bold cyan")
    ui.info(f"URL: {url}")
    print()
    
    scanner = DirectoryScanner()
    results = scanner.scan(url, wordlist_path=wordlist_path)
    
    return results


def detect_technologies(url: str):
    """Detect web technologies."""
    ui.print_section("Technology Detection", "bold cyan")
    ui.info(f"URL: {url}")
    print()
    
    detector = TechnologyDetector()
    tech_results = detector.detect_all(url)
    
    # Convert to list format for consistency
    results = []
    for tech in tech_results.get('all', []):
        category = 'unknown'
        if tech in tech_results.get('frameworks', []):
            category = 'framework'
        elif tech in tech_results.get('cms', []):
            category = 'cms'
        elif tech in tech_results.get('servers', []):
            category = 'server'
        elif tech in tech_results.get('libraries', []):
            category = 'library'
        
        results.append({
            'url': url,
            'technology': tech,
            'category': category,
            'confidence': 100
        })
    
    return results


def scan_comprehensive(target: str):
    """Perform comprehensive scan on target."""
    ui.print_section("Comprehensive Security Scan", "bold magenta")
    ui.info(f"Target: {target}")
    print()
    
    all_results = {}
    
    # 1. Port scan
    ui.info("[1/5] Port Scanning...")
    port_scanner = PortScanner()
    all_results['ports'] = port_scanner.scan(target, profile='standard')
    ui.success(f"Found {len(all_results['ports'])} open ports")
    
    # 2. SSL scan on HTTPS port
    ui.info("[2/5] SSL/TLS Analysis...")
    ssl_scanner = SSLScanner()
    ssl_result = ssl_scanner.scan(target, 443)
    all_results['ssl'] = [ssl_result] if ssl_result else []
    if ssl_result:
        ui.success("SSL certificate retrieved and analyzed")
    
    # 3. Subdomain enumeration
    ui.info("[3/5] Subdomain Enumeration...")
    if validate_domain(target):
        subdomain_results = scan_subdomains(target, passive=True, active=False)
        all_results['subdomains'] = subdomain_results
        ui.success(f"Found {len(subdomain_results)} subdomains")
    else:
        all_results['subdomains'] = []
    
    # 4. Technology detection
    ui.info("[4/5] Technology Detection...")
    try:
        tech_results = detect_technologies(f"https://{target}")
        all_results['technologies'] = tech_results
        ui.success(f"Detected {len(tech_results)} technologies")
    except:
        all_results['technologies'] = []
    
    # 5. Directory scanning (on main domain)
    ui.info("[5/5] Web Directory Scanning...")
    try:
        dir_results = scan_directory(f"https://{target}")
        all_results['directories'] = dir_results
        ui.success(f"Found {len(dir_results)} paths")
    except:
        all_results['directories'] = []
    
    return all_results


def save_scan_results(db, scan_id, mode, results):
    """Save scan results to database."""
    if mode == 'port':
        for r in results:
            db.add_port(scan_id, r['ip'], r['port'], r['protocol'], 
                       r['state'], r.get('service'), r.get('version'), r.get('banner'))
    
    elif mode == 'ssl':
        for r in results:
            if 'certificate' in r and r['certificate']:
                cert_data = r['certificate'].copy()
                cert_data['tls_version'] = r.get('cipher_info', {}).get('tls_version')
                cert_data['cipher_suite'] = r.get('cipher_info', {}).get('cipher_suite')
                cert_data['vulnerabilities'] = ','.join(r.get('vulnerabilities', []))
                db.add_ssl_certificate(scan_id, r['host'], r['port'], cert_data)
    
    elif mode == 'network':
        for r in results:
            db.add_network_host(scan_id, r['ip'], r.get('mac_address'), 
                               r.get('hostname'), r['is_alive'], 
                               r.get('response_time'), r.get('open_ports', 0))
    
    elif mode == 'subdomain':
        for r in results:
            db.add_subdomain(scan_id, r.get('domain'), r.get('ip'), 
                           r.get('source'), r.get('alive', False))
    
    elif mode == 'directory':
        for r in results:
            db.add_directory(scan_id, r['url'], r['status_code'], 
                           r.get('size'), r.get('title'))
    
    elif mode == 'tech':
        for r in results:
            db.add_web_technology(scan_id, r['url'], r['technology'], 
                                None, r['category'], r['confidence'])


def main():
    """Main application function."""
    args = parse_arguments()
    
    # Print banner
    if not args.no_banner:
        ui.print_banner()
    
    # Check network connectivity
    if not check_network_connectivity():
        ui.error("No network connectivity detected!")
        sys.exit(1)
    
    # Initialize database
    db = None if args.no_db else Database()
    
    try:
        results = []
        scan_id = None
        target = args.target or args.domain or args.url or args.network
        
        # Create scan entry
        if db:
            scan_id = db.create_scan(target, args.mode)
        
        # Execute scan based on mode
        if args.mode == 'port':
            if not args.target:
                ui.error("--target required for port scanning")
                sys.exit(1)
            protocol = 'udp' if args.udp else 'tcp'
            results = scan_ports(args.target, args.profile, args.ports, protocol)
            
            # Display results
            if results:
                ui.print_port_results(results)
        
        elif args.mode == 'ssl':
            if not args.target:
                ui.error("--target required for SSL scanning")
                sys.exit(1)
            port = args.port or 443
            results = scan_ssl(args.target, port)
            
            # Display results
            if results:
                ui.print_ssl_results(results)
        
        elif args.mode == 'network':
            if not args.network:
                ui.error("--network required for network scanning")
                sys.exit(1)
            results = scan_network(args.network)
            
            # Display results
            if results:
                ui.print_network_results(results)
        
        elif args.mode == 'subdomain':
            if not args.domain:
                ui.error("--domain required for subdomain scanning")
                sys.exit(1)
            
            passive = args.passive or (not args.active)  # Default to passive
            active = args.active
            
            wordlist = Path(args.wordlist) if args.wordlist else None
            results = scan_subdomains(args.domain, passive, active, 
                                     wordlist, args.permutations)
            
            # Display results
            if results:
                ui.print_subdomain_results(results)
        
        elif args.mode == 'directory':
            if not args.url:
                ui.error("--url required for directory scanning")
                sys.exit(1)
            
            wordlist = Path(args.wordlist) if args.wordlist else None
            results = scan_directory(args.url, wordlist)
            
            # Display results
            if results:
                ui.print_directory_results(results)
        
        elif args.mode == 'tech':
            if not args.url:
                ui.error("--url required for technology detection")
                sys.exit(1)
            
            results = detect_technologies(args.url)
            
            # Display results
            if results:
                ui.print_technology_results(results)
        
        elif args.mode == 'comprehensive':
            if not args.target:
                ui.error("--target required for comprehensive scan")
                sys.exit(1)
            
            comp_results = scan_comprehensive(args.target)
            
            # Save each type of result
            if db and scan_id:
                if comp_results.get('ports'):
                    save_scan_results(db, scan_id, 'port', comp_results['ports'])
                if comp_results.get('ssl'):
                    save_scan_results(db, scan_id, 'ssl', comp_results['ssl'])
                if comp_results.get('subdomains'):
                    save_scan_results(db, scan_id, 'subdomain', comp_results['subdomains'])
                if comp_results.get('technologies'):
                    save_scan_results(db, scan_id, 'tech', comp_results['technologies'])
                if comp_results.get('directories'):
                    save_scan_results(db, scan_id, 'directory', comp_results['directories'])
            
            # Display summary
            ui.print_comprehensive_summary(comp_results)
        
        # Save results to database
        if db and scan_id and results and args.mode != 'comprehensive':
            save_scan_results(db, scan_id, args.mode, results)
            db.update_scan(scan_id, 'completed', len(results))
            
            # Export if requested
            if args.output:
                output_path = Path(args.output)
                if args.format == 'csv':
                    db.export_to_csv(scan_id, output_path)
                elif args.format == 'json':
                    db.export_to_json(scan_id, output_path)
                ui.success(f"Results exported to {output_path}")
        
        ui.success("\\nScan completed successfully!")
        
    except KeyboardInterrupt:
        ui.warning("\\nScan interrupted by user")
        if db and scan_id:
            db.update_scan(scan_id, 'interrupted', 0)
        sys.exit(1)
    
    except Exception as e:
        ui.error(f"Fatal error: {e}")
        logger.exception("Fatal error occurred")
        if db and scan_id:
            db.update_scan(scan_id, 'failed', 0)
        sys.exit(1)
    
    finally:
        if db:
            db.close()


if __name__ == '__main__':
    main()
