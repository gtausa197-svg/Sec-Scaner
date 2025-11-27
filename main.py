"""
Main application entry point for Security Scanner.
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
from active_recon import ActiveSubdomainScanner, DirectoryScanner
from utils import validate_domain, check_network_connectivity

# Initialize components
config = get_config()
logger = get_logger()
ui = get_console_ui()


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='Professional Security Reconnaissance Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Passive subdomain enumeration
  python main.py -d example.com -m passive

  # Active subdomain brute-forcing
  python main.py -d example.com -m active

  # Full scan (passive + active)
  python main.py -d example.com -m full

  # Directory scanning
  python main.py -u https://example.com -m directory

  # Custom wordlist
  python main.py -d example.com -m active -w custom_wordlist.txt
        '''
    )
    
    # Target specification
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument('-d', '--domain', help='Target domain for subdomain scanning')
    target_group.add_argument('-u', '--url', help='Target URL for directory scanning')
    
    # Scan mode
    parser.add_argument('-m', '--mode', 
                       choices=['passive', 'active', 'full', 'directory'],
                       default='passive',
                       help='Scan mode (default: passive)')
    
    # Wordlist options
    parser.add_argument('-w', '--wordlist', help='Custom wordlist file')
    parser.add_argument('--permutations', action='store_true', 
                       help='Generate subdomain permutations (active mode)')
    
    # Output options
    parser.add_argument('-o', '--output', help='Output file (CSV or JSON)')
    parser.add_argument('--format', choices=['csv', 'json'], default='csv',
                       help='Output format (default: csv)')
    parser.add_argument('--no-db', action='store_true', help='Do not save to database')
    
    # Scanning options
    parser.add_argument('--no-verify', action='store_true', 
                       help='Do not verify if subdomains are alive')
    parser.add_argument('--threads', type=int, default=50,
                       help='Number of threads (default: 50)')
    parser.add_argument('--timeout', type=int, help='Request timeout in seconds')
    
    # Display options
    parser.add_argument('--no-banner', action='store_true', help='Hide banner')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--quiet', '-q', action='store_true', help='Quiet mode')
    
    return parser.parse_args()


def scan_subdomains_passive(domain: str, verify_alive: bool = True):
    """
    Perform passive subdomain enumeration.
    
    Args:
        domain: Target domain
        verify_alive: Whether to verify subdomains are alive
        
    Returns:
        List of results
    """
    ui.print_section("Passive Subdomain Enumeration", "bold cyan")
    ui.info(f"Target: {domain}")
    ui.info("Sources: Certificate Transparency, DNS Databases, Search Engines, Web Archives")
    print()
    
    aggregator = PassiveReconAggregator()
    
    with ui.create_progress("Passive reconnaissance...") as progress:
        task = progress.add_task("Scanning...", total=None)
        results = aggregator.scan(domain, verify_alive=verify_alive)
        progress.update(task, completed=True)
    
    return results


def scan_subdomains_active(domain: str, wordlist_path=None, use_permutations=False):
    """
    Perform active subdomain brute-forcing.
    
    Args:
        domain: Target domain
        wordlist_path: Optional custom wordlist
        use_permutations: Generate permutations
        
    Returns:
        List of results
    """
    ui.print_section("Active Subdomain Brute-Forcing", "bold cyan")
    ui.info(f"Target: {domain}")
    print()
    
    scanner = ActiveSubdomainScanner()
    
    with ui.create_progress("DNS brute-forcing...") as progress:
        task = progress.add_task("Scanning...", total=None)
        results = scanner.scan(domain, wordlist_path=wordlist_path, 
                             use_permutations=use_permutations)
        progress.update(task, completed=True)
    
    return results


def scan_directories(url: str, wordlist_path=None):
    """
    Perform directory scanning.
    
    Args:
        url: Target URL
        wordlist_path: Optional custom wordlist
        
    Returns:
        List of results
    """
    ui.print_section("Directory Scanning", "bold cyan")
    ui.info(f"Target: {url}")
    print()
    
    scanner = DirectoryScanner()
    
    with ui.create_progress("HTTP fuzzing...") as progress:
        task = progress.add_task("Scanning...", total=None)
        results = scanner.scan(url, wordlist_path=wordlist_path)
        progress.update(task, completed=True)
    
    return results


def save_results(scan_id, results, scan_type, db, output_file=None, output_format='csv'):
    """
    Save scan results.
    
    Args:
        scan_id: Database scan ID
        results: List of results
        scan_type: Type of scan
        db: Database instance
        output_file: Optional output file
        output_format: Output format
    """
    # Save to database
    if 'subdomain' in scan_type or 'passive' in scan_type or 'active' in scan_type:
        for result in results:
            db.add_subdomain(
                scan_id,
                result.get('domain'),
                result.get('ip'),
                result.get('source'),
                result.get('alive', False)
            )
    elif 'directory' in scan_type:
        for result in results:
            db.add_directory(
                scan_id,
                result.get('url'),
                result.get('status_code'),
                result.get('size'),
                result.get('title')
            )
    
    # Update scan status
    db.update_scan(scan_id, 'completed', len(results))
    
    # Export to file if specified
    if output_file:
        output_path = Path(output_file)
        
        if output_format == 'csv':
            db.export_to_csv(scan_id, output_path)
        elif output_format == 'json':
            db.export_to_json(scan_id, output_path)
        
        ui.success(f"Results exported to {output_path}")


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
        
        # Subdomain scanning modes
        if args.domain:
            domain = args.domain
            
            if not validate_domain(domain):
                ui.error(f"Invalid domain: {domain}")
                sys.exit(1)
            
            # Create scan entry
            if db:
                scan_id = db.create_scan(domain, args.mode)
            
            # Passive mode
            if args.mode == 'passive':
                results = scan_subdomains_passive(domain, verify_alive=not args.no_verify)
            
            # Active mode
            elif args.mode == 'active':
                wordlist = Path(args.wordlist) if args.wordlist else None
                results = scan_subdomains_active(domain, wordlist, args.permutations)
            
            # Full mode (passive + active)
            elif args.mode == 'full':
                ui.info("Running full scan (passive + active)")
                print()
                
                passive_results = scan_subdomains_passive(domain, verify_alive=False)
                
                wordlist = Path(args.wordlist) if args.wordlist else None
                active_results = scan_subdomains_active(domain, wordlist, args.permutations)
                
                # Merge and deduplicate
                from validators import deduplicate_results
                results = deduplicate_results(passive_results + active_results, key='domain')
                
                ui.success(f"Total unique subdomains: {len(results)}")
            
            # Display results
            if results:
                ui.print_subdomain_results(results)
                
                # Statistics
                alive_count = sum(1 for r in results if r.get('alive', False))
                stats = {
                    'Total Subdomains': len(results),
                    'Alive Subdomains': alive_count,
                    'Passive Sources': len(set(r.get('source') for r in results)),
                }
                ui.print_statistics(stats)
        
        # Directory scanning mode
        elif args.url:
            url = args.url
            
            # Create scan entry
            if db:
                scan_id = db.create_scan(url, 'directory')
            
            wordlist = Path(args.wordlist) if args.wordlist else None
            results = scan_directories(url, wordlist)
            
            # Display results
            if results:
                ui.print_directory_results(results)
                
                # Statistics
                status_counts = {}
                for r in results:
                    status = r.get('status_code')
                    status_counts[status] = status_counts.get(status, 0) + 1
                
                stats = {
                    'Total Paths': len(results),
                    **{f'Status {k}': v for k, v in sorted(status_counts.items())}
                }
                ui.print_statistics(stats)
        
        # Save results
        if db and scan_id and results:
            save_results(scan_id, results, args.mode, db, args.output, args.format)
        
        ui.success("Scan completed!")
        
    except KeyboardInterrupt:
        ui.warning("\nScan interrupted by user")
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
