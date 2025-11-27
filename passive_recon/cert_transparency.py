"""
Certificate Transparency log scanner for passive subdomain enumeration.
"""

import requests
import json
from typing import List, Set
from logger import get_logger
from utils import normalize_domain

logger = get_logger()


class CertTransparencyScanner:
    """Scanner for Certificate Transparency logs."""
    
    def __init__(self):
        """Initialize CT scanner."""
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Security Scanner)'
        })
    
    def scan_crtsh(self, domain: str) -> Set[str]:
        """
        Query crt.sh for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            logger.info(f"Querying crt.sh for {domain}")
            
            response = self.session.get(url, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            
            for entry in data:
                common_name = entry.get('common_name', '')
                name_value = entry.get('name_value', '')
                
                # Extract subdomains from common name
                if common_name:
                    for subdomain in common_name.split('\n'):
                        subdomain = subdomain.strip().lower()
                        if subdomain.endswith(domain) and '*' not in subdomain:
                            subdomains.add(subdomain)
                
                # Extract from name_value field
                if name_value:
                    for subdomain in name_value.split('\n'):
                        subdomain = subdomain.strip().lower()
                        if subdomain.endswith(domain) and '*' not in subdomain:
                            subdomains.add(subdomain)
            
            logger.success(f"Found {len(subdomains)} subdomains from crt.sh")
            
        except Exception as e:
            logger.error(f"Error querying crt.sh: {e}")
        
        return subdomains
    
    def scan_certspotter(self, domain: str) -> Set[str]:
        """
        Query Certspotter API for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
            logger.info(f"Querying Certspotter for {domain}")
            
            response = self.session.get(url, timeout=30)
            
            if response.status_code == 429:
                logger.warning("Certspotter rate limit reached")
                return subdomains
            
            response.raise_for_status()
            data = response.json()
            
            for entry in data:
                dns_names = entry.get('dns_names', [])
                for subdomain in dns_names:
                    subdomain = subdomain.strip().lower()
                    if subdomain.endswith(domain) and '*' not in subdomain:
                        subdomains.add(subdomain)
            
            logger.success(f"Found {len(subdomains)} subdomains from Certspotter")
            
        except requests.exceptions.RequestException as e:
            logger.debug(f"Certspotter query failed: {e}")
        except Exception as e:
            logger.error(f"Error querying Certspotter: {e}")
        
        return subdomains
    
    def scan(self, domain: str) -> List[dict]:
        """
        Scan all CT log sources.
        
        Args:
            domain: Target domain
            
        Returns:
            List of subdomain result dictionaries
        """
        domain = normalize_domain(domain)
        all_subdomains = set()
        
        # Query crt.sh
        crtsh_results = self.scan_crtsh(domain)
        all_subdomains.update(crtsh_results)
        
        # Query Certspotter
        certspotter_results = self.scan_certspotter(domain)
        all_subdomains.update(certspotter_results)
        
        # Convert to result dictionaries
        results = []
        for subdomain in all_subdomains:
            results.append({
                'domain': subdomain,
                'source': 'cert_transparency',
                'ip': None,
                'alive': False
            })
        
        return results
