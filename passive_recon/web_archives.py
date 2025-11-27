"""
Web archive scanner for passive subdomain enumeration.
Uses Wayback Machine and Common Crawl.
"""

import requests
import re
from typing import List, Set
from logger import get_logger
from utils import normalize_domain

logger = get_logger()


class WebArchiveScanner:
    """Scanner for web archives."""
    
    def __init__(self):
        """Initialize web archive scanner."""
        self.session = requests.Session()
    
    def scan_wayback(self, domain: str) -> Set[str]:
        """
        Query Wayback Machine for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey"
            logger.info(f"Querying Wayback Machine for {domain}")
            
            response = self.session.get(url, timeout=60)
            
            if response.status_code == 200:
                data = response.json()
                
                for entry in data[1:]:  # Skip header
                    if entry and len(entry) > 0:
                        url_str = entry[0]
                        
                        # Extract domain from URL
                        match = re.search(rf'https?://([a-zA-Z0-9.-]+\.{re.escape(domain)})', url_str)
                        if match:
                            subdomain = match.group(1).lower()
                            if subdomain.endswith(domain):
                                subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from Wayback Machine")
            
        except Exception as e:
            logger.debug(f"Wayback Machine query failed: {e}")
        
        return subdomains
    
    def scan_commoncrawl(self, domain: str) -> Set[str]:
        """
        Query Common Crawl index for subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            # Get latest index
            index_url = "https://index.commoncrawl.org/collinfo.json"
            response = self.session.get(index_url, timeout=30)
            
            if response.status_code != 200:
                logger.debug("Failed to get Common Crawl index")
                return subdomains
            
            indexes = response.json()
            if not indexes:
                return subdomains
            
            # Use most recent index
            latest_index = indexes[0]['cdx-api']
            
            logger.info(f"Querying Common Crawl for {domain}")
            
            search_url = f"{latest_index}?url=*.{domain}/*&output=json&fl=url"
            response = self.session.get(search_url, timeout=60)
            
            if response.status_code == 200:
                lines = response.text.strip().split('\n')
                
                for line in lines:
                    try:
                        data = eval(line)  # JSON-like format
                        url_str = data.get('url', '')
                        
                        match = re.search(rf'https?://([a-zA-Z0-9.-]+\.{re.escape(domain)})', url_str)
                        if match:
                            subdomain = match.group(1).lower()
                            if subdomain.endswith(domain):
                                subdomains.add(subdomain)
                    except:
                        continue
                
                logger.success(f"Found {len(subdomains)} subdomains from Common Crawl")
            
        except Exception as e:
            logger.debug(f"Common Crawl query failed: {e}")
        
        return subdomains
    
    def scan(self, domain: str) -> List[dict]:
        """
        Scan all web archives.
        
        Args:
            domain: Target domain
            
        Returns:
            List of subdomain result dictionaries
        """
        domain = normalize_domain(domain)
        all_subdomains = set()
        
        # Query Wayback Machine
        all_subdomains.update(self.scan_wayback(domain))
        
        # Query Common Crawl (can be slow/unreliable)
        # Commented out by default due to performance
        # all_subdomains.update(self.scan_commoncrawl(domain))
        
        # Convert to result dictionaries
        results = []
        for subdomain in all_subdomains:
            results.append({
                'domain': subdomain,
                'source': 'web_archive',
                'ip': None,
                'alive': False
            })
        
        return results
