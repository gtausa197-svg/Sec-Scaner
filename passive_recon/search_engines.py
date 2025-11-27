"""
Search engine scanner for passive subdomain enumeration.
Uses Google, Bing, and DuckDuckGo.
"""

import requests
import re
import time
from typing import List, Set
from urllib.parse import quote
from logger import get_logger
from utils import normalize_domain, get_random_user_agent

logger = get_logger()


class SearchEngineScanner:
    """Scanner using search engines for subdomain discovery."""
    
    def __init__(self):
        """Initialize search engine scanner."""
        self.session = requests.Session()
    
    def search_google(self, domain: str, max_results: int = 100) -> Set[str]:
        """
        Use Google dorks to find subdomains.
        
        Args:
            domain: Target domain
            max_results: Maximum results to retrieve
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            query = f"site:*.{domain} -www"
            encoded_query = quote(query)
            
            logger.info(f"Searching Google for subdomains of {domain}")
            
            # Note: Google actively blocks automated searches
            # This is a simplified example - real implementation would need
            # more sophisticated techniques or Google Custom Search API
            
            url = f"https://www.google.com/search?q={encoded_query}&num=100"
            headers = {'User-Agent': get_random_user_agent()}
            
            response = self.session.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                # Extract URLs from search results
                pattern = rf'https?://([a-zA-Z0-9.-]+\.{re.escape(domain)})'
                matches = re.findall(pattern, response.text)
                
                for subdomain in matches:
                    subdomain = subdomain.lower()
                    if subdomain.endswith(domain) and subdomain != f"www.{domain}":
                        subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from Google")
            else:
                logger.warning(f"Google search returned status {response.status_code}")
            
        except Exception as e:
            logger.debug(f"Google search failed: {e}")
        
        return subdomains
    
    def search_bing(self, domain: str, max_results: int = 100) -> Set[str]:
        """
        Use Bing to find subdomains.
        
        Args:
            domain: Target domain
            max_results: Maximum results to retrieve
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            query = f"site:.{domain} -www"
            encoded_query = quote(query)
            
            logger.info(f"Searching Bing for subdomains of {domain}")
            
            url = f"https://www.bing.com/search?q={encoded_query}&count=50"
            headers = {'User-Agent': get_random_user_agent()}
            
            response = self.session.get(url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                pattern = rf'https?://([a-zA-Z0-9.-]+\.{re.escape(domain)})'
                matches = re.findall(pattern, response.text)
                
                for subdomain in matches:
                    subdomain = subdomain.lower()
                    if subdomain.endswith(domain):
                        subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from Bing")
            
        except Exception as e:
            logger.debug(f"Bing search failed: {e}")
        
        return subdomains
    
    def search_duckduckgo(self, domain: str) -> Set[str]:
        """
        Use DuckDuckGo to find subdomains.
        
        Args:
            domain: Target domain
            
        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        
        try:
            query = f"site:.{domain}"
            
            logger.info(f"Searching DuckDuckGo for subdomains of {domain}")
            
            url = "https://html.duckduckgo.com/html/"
            headers = {'User-Agent': get_random_user_agent()}
            data = {'q': query}
            
            response = self.session.post(url, headers=headers, data=data, timeout=30)
            
            if response.status_code == 200:
                pattern = rf'https?://([a-zA-Z0-9.-]+\.{re.escape(domain)})'
                matches = re.findall(pattern, response.text)
                
                for subdomain in matches:
                    subdomain = subdomain.lower()
                    if subdomain.endswith(domain):
                        subdomains.add(subdomain)
                
                logger.success(f"Found {len(subdomains)} subdomains from DuckDuckGo")
            
        except Exception as e:
            logger.debug(f"DuckDuckGo search failed: {e}")
        
        return subdomains
    
    def scan(self, domain: str) -> List[dict]:
        """
        Scan all search engines.
        
        Args:
            domain: Target domain
            
        Returns:
            List of subdomain result dictionaries
        """
        domain = normalize_domain(domain)
        all_subdomains = set()
        
        # Search Bing (more permissive than Google)
        all_subdomains.update(self.search_bing(domain))
        time.sleep(2)  # Rate limiting
        
        # Search DuckDuckGo
        all_subdomains.update(self.search_duckduckgo(domain))
        time.sleep(2)
        
        # Optionally search Google (may be blocked)
        # all_subdomains.update(self.search_google(domain))
        
        # Convert to result dictionaries
        results = []
        for subdomain in all_subdomains:
            results.append({
                'domain': subdomain,
                'source': 'search_engine',
                'ip': None,
                'alive': False
            })
        
        return results
