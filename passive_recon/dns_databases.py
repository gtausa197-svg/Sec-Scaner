"""
DNS database scanner for passive subdomain enumeration.
Queries VirusTotal, SecurityTrails, and other DNS databases.
"""

import requests
import time
from typing import List, Set, Optional
from config import get_config
from logger import get_logger
from utils import normalize_domain

logger = get_logger()


class DNSDatabaseScanner:
    """Scanner for DNS databases."""
    
    def __init__(self):
        """Initialize DNS database scanner."""
        self.config = get_config()
        self.api_keys = self.config.api_keys
        self.session = requests.Session()
    
    def scan_virustotal(self, domain: str) -> Set[str]:
        """
        Query VirusTotal for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        api_key = self.api_keys.get('virustotal')
        
        if not api_key:
            logger.warning("VirusTotal API key not configured")
            return subdomains
        
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
            headers = {'x-apikey': api_key}
            
            logger.info(f"Querying VirusTotal for {domain}")
            
            response = self.session.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            
            for item in data.get('data', []):
                subdomain = item.get('id', '').lower()
                if subdomain and subdomain.endswith(domain):
                    subdomains.add(subdomain)
            
            logger.success(f"Found {len(subdomains)} subdomains from VirusTotal")
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 401:
                logger.error("Invalid VirusTotal API key")
            elif e.response.status_code == 429:
                logger.warning("VirusTotal rate limit reached")
            else:
                logger.error(f"VirusTotal HTTP error: {e}")
        except Exception as e:
            logger.error(f"Error querying VirusTotal: {e}")
        
        return subdomains
    
    def scan_securitytrails(self, domain: str) -> Set[str]:
        """
        Query SecurityTrails for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        api_key = self.api_keys.get('securitytrails')
        
        if not api_key:
            logger.warning("SecurityTrails API key not configured")
            return subdomains
        
        try:
            url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
            headers = {'APIKEY': api_key}
            
            logger.info(f"Querying SecurityTrails for {domain}")
            
            response = self.session.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            
            for subdomain_prefix in data.get('subdomains', []):
                subdomain = f"{subdomain_prefix}.{domain}".lower()
                subdomains.add(subdomain)
            
            logger.success(f"Found {len(subdomains)} subdomains from SecurityTrails")
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 401:
                logger.error("Invalid SecurityTrails API key")
            elif e.response.status_code == 429:
                logger.warning("SecurityTrails rate limit reached")
            else:
                logger.error(f"SecurityTrails HTTP error: {e}")
        except Exception as e:
            logger.error(f"Error querying SecurityTrails: {e}")
        
        return subdomains
    
    def scan_hackertarget(self, domain: str) -> Set[str]:
        """
        Query HackerTarget for subdomains (free, no API key needed).
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
            logger.info(f"Querying HackerTarget for {domain}")
            
            response = self.session.get(url, timeout=30)
            
            if response.status_code == 200:
                lines = response.text.split('\n')
                for line in lines:
                    if ',' in line:
                        subdomain = line.split(',')[0].strip().lower()
                        if subdomain and subdomain.endswith(domain):
                            subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from HackerTarget")
            
        except Exception as e:
            logger.debug(f"HackerTarget query failed: {e}")
        
        return subdomains
    
    def scan_rapiddns(self, domain: str) -> Set[str]:
        """
        Query RapidDNS for subdomains (free, no API key needed).
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            url = f"https://rapiddns.io/subdomain/{domain}?full=1"
            logger.info(f"Querying RapidDNS for {domain}")
            
            response = self.session.get(url, timeout=30)
            
            if response.status_code == 200:
                import re
                # Extract subdomains from HTML table
                pattern = rf'<td>([a-zA-Z0-9.-]+\.{re.escape(domain)})</td>'
                matches = re.findall(pattern, response.text)
                
                for subdomain in matches:
                    subdomain = subdomain.lower()
                    if subdomain.endswith(domain):
                        subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from RapidDNS")
            
        except Exception as e:
            logger.debug(f"RapidDNS query failed: {e}")
        
        return subdomains
    
    def scan(self, domain: str) -> List[dict]:
        """
        Scan all DNS databases.
        
        Args:
            domain: Target domain
            
        Returns:
            List of subdomain result dictionaries
        """
        domain = normalize_domain(domain)
        all_subdomains = set()
        
        # Query free sources
        all_subdomains.update(self.scan_hackertarget(domain))
        time.sleep(1)  # Rate limiting
        
        all_subdomains.update(self.scan_rapiddns(domain))
        time.sleep(1)
        
        # Query API-based sources if keys available
        if self.api_keys.get('virustotal'):
            all_subdomains.update(self.scan_virustotal(domain))
            time.sleep(1)
        
        if self.api_keys.get('securitytrails'):
            all_subdomains.update(self.scan_securitytrails(domain))
        
        # Convert to result dictionaries
        results = []
        for subdomain in all_subdomains:
            results.append({
                'domain': subdomain,
                'source': 'dns_database',
                'ip': None,
                'alive': False
            })
        
        return results
