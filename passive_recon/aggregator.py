"""
Passive reconnaissance aggregator.
Coordinates all passive sources and merges results.
"""

from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from logger import get_logger
from validators import deduplicate_results
from utils import resolve_domain
from .cert_transparency import CertTransparencyScanner
from .dns_databases import DNSDatabaseScanner
from .search_engines import SearchEngineScanner
from .web_archives import WebArchiveScanner

logger = get_logger()


class PassiveReconAggregator:
    """Aggregates results from all passive reconnaissance sources."""
    
    def __init__(self):
        """Initialize aggregator."""
        self.ct_scanner = CertTransparencyScanner()
        self.dns_scanner = DNSDatabaseScanner()
        self.search_scanner = SearchEngineScanner()
        self.archive_scanner = WebArchiveScanner()
    
    def scan(self, domain: str, verify_alive: bool = True, max_workers: int = 4) -> List[Dict[str, Any]]:
        """
        Run all passive reconnaissance scans concurrently.
        
        Args:
            domain: Target domain
            verify_alive: Whether to verify subdomains are alive
            max_workers: Maximum concurrent scanner workers
            
        Returns:
            List of subdomain result dictionaries
        """
        logger.info(f"Starting passive reconnaissance for {domain}")
        
        all_results = []
        
        # Define scan tasks
        scan_tasks = {
            'Certificate Transparency': lambda: self.ct_scanner.scan(domain),
            'DNS Databases': lambda: self.dns_scanner.scan(domain),
            'Search Engines': lambda: self.search_scanner.scan(domain),
            'Web Archives': lambda: self.archive_scanner.scan(domain),
        }
        
        # Run scanners concurrently
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_source = {
                executor.submit(task): source
                for source, task in scan_tasks.items()
            }
            
            for future in as_completed(future_to_source):
                source = future_to_source[future]
                try:
                    results = future.result()
                    all_results.extend(results)
                    logger.success(f"{source}: {len(results)} results")
                except Exception as e:
                    logger.error(f"{source} failed: {e}")
        
        # Deduplicate results
        unique_results = deduplicate_results(all_results, key='domain')
        
        logger.info(f"Total unique subdomains found: {len(unique_results)}")
        
        # Optionally verify which subdomains are alive
        if verify_alive:
            unique_results = self._verify_alive(unique_results)
        
        return unique_results
    
    def _verify_alive(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Verify which subdomains are alive by resolving them.
        
        Args:
            results: List of subdomain results
            
        Returns:
            Updated results with alive status and IPs
        """
        logger.info(f"Verifying {len(results)} subdomains...")
        
        def check_subdomain(result):
            domain = result['domain']
            ips = resolve_domain(domain)
            
            if ips:
                result['ip'] = ips[0]  # Use first IP
                result['alive'] = True
                logger.debug(f"✓ {domain} → {ips[0]}")
            else:
                result['alive'] = False
                logger.debug(f"✗ {domain} (no resolution)")
            
            return result
        
        # Verify in parallel
        verified = []
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(check_subdomain, result) for result in results]
            
            for future in as_completed(futures):
                try:
                    verified.append(future.result())
                except Exception as e:
                    logger.debug(f"Verification error: {e}")
        
        alive_count = sum(1 for r in verified if r.get('alive', False))
        logger.success(f"Verified: {alive_count}/{len(verified)} subdomains are alive")
        
        return verified
