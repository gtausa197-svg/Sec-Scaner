"""
Active subdomain scanner using DNS brute-forcing.
"""

import asyncio
import aiodns
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from concurrent.futures import ThreadPoolExecutor
from logger import get_logger
from config import get_config
from validators import WildcardDetector, deduplicate_results
from utils import normalize_domain

logger = get_logger()


class ActiveSubdomainScanner:
    """Active subdomain scanner using DNS brute-forcing."""
    
    def __init__(self):
        """Initialize active subdomain scanner."""
        self.config = get_config()
        self.dns_servers = self.config.dns_servers
        self.timeout = self.config.dns_timeout
    
    def load_wordlist(self, wordlist_path: Path) -> List[str]:
        """
        Load subdomain wordlist from file.
        
        Args:
            wordlist_path: Path to wordlist file
            
        Returns:
            List of subdomain prefixes
        """
        if not wordlist_path.exists():
            logger.warning(f"Wordlist not found: {wordlist_path}")
            return []
        
        try:
            with open(wordlist_path, 'r', encoding='utf-8') as f:
                wordlist = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            
            logger.info(f"Loaded {len(wordlist)} entries from wordlist")
            return wordlist
        except Exception as e:
            logger.error(f"Error loading wordlist: {e}")
            return []
    
    async def resolve_subdomain(self, subdomain: str, resolver: aiodns.DNSResolver) -> Optional[Dict[str, Any]]:
        """
        Resolve a single subdomain asynchronously.
        
        Args:
            subdomain: Subdomain to resolve
            resolver: DNS resolver instance
            
        Returns:
            Result dictionary or None
        """
        try:
            result = await resolver.query(subdomain, 'A')
            
            if result:
                ip = result[0].host
                return {
                    'domain': subdomain,
                    'ip': ip,
                    'source': 'active_dns',
                    'alive': True
                }
        except (aiodns.error.DNSError, asyncio.TimeoutError):
            pass
        except Exception as e:
            logger.debug(f"Error resolving {subdomain}: {e}")
        
        return None
    
    async def scan_async(self, domain: str, wordlist: List[str], dns_server: str) -> List[Dict[str, Any]]:
        """
        Scan subdomains asynchronously.
        
        Args:
            domain: Base domain
            wordlist: List of subdomain prefixes
            dns_server: DNS server to use
            
        Returns:
            List of discovered subdomains
        """
        results = []
        resolver = aiodns.DNSResolver(nameservers=[dns_server], timeout=self.timeout)
        
        # Create tasks
        tasks = []
        for prefix in wordlist:
            subdomain = f"{prefix}.{domain}"
            tasks.append(self.resolve_subdomain(subdomain, resolver))
        
        # Process results
        completed = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in completed:
            if isinstance(result, dict):
                results.append(result)
        
        return results
    
    def generate_permutations(self, domain: str, wordlist: List[str]) -> List[str]:
        """
        Generate subdomain permutations with common patterns.
        
        Args:
            domain: Base domain
            wordlist: Base wordlist
            
        Returns:
            Extended wordlist with permutations
        """
        permutations = set(wordlist)
        
        # Common prefixes and suffixes
        common_affixes = ['dev', 'prod', 'staging', 'test', 'qa', 'old', 'new', '1', '2']
        
        for word in wordlist[:50]:  # Limit to avoid explosion
            for affix in common_affixes:
                permutations.add(f"{affix}-{word}")
                permutations.add(f"{word}-{affix}")
                permutations.add(f"{affix}{word}")
        
        logger.info(f"Generated {len(permutations)} permutations")
        return list(permutations)
    
    def scan(self, domain: str, wordlist_path: Optional[Path] = None, 
            use_permutations: bool = False, check_wildcard: bool = True) -> List[Dict[str, Any]]:
        """
        Scan for subdomains using active DNS brute-forcing.
        
        Args:
            domain: Target domain
            wordlist_path: Optional custom wordlist path
            use_permutations: Generate and test permutations
            check_wildcard: Check for wildcard DNS
            
        Returns:
            List of discovered subdomains
        """
        domain = normalize_domain(domain)
        logger.info(f"Starting active subdomain scan for {domain}")
        
        # Check for wildcard DNS
        wildcard_detector = None
        if check_wildcard:
            wildcard_detector = WildcardDetector(domain)
            if wildcard_detector.has_wildcard():
                logger.warning(f"Wildcard DNS detected - results may include false positives")
        
        # Load wordlist
        if wordlist_path is None:
            wordlist_path = self.config.subdomain_wordlist
        
        wordlist = self.load_wordlist(wordlist_path)
        
        if not wordlist:
            logger.error("No wordlist available for scanning")
            return []
        
        # Generate permutations if enabled
        if use_permutations:
            wordlist = self.generate_permutations(domain, wordlist)
        
        logger.info(f"Testing {len(wordlist)} subdomains...")
        
        # Run async scan
        all_results = []
        
        # Use multiple DNS servers for redundancy
        for dns_server in self.dns_servers[:2]:  # Use first 2 DNS servers
            logger.info(f"Using DNS server: {dns_server}")
            
            try:
                results = asyncio.run(self.scan_async(domain, wordlist, dns_server))
                all_results.extend(results)
            except Exception as e:
                logger.error(f"Scan error with DNS server {dns_server}: {e}")
        
        # Deduplicate
        unique_results = deduplicate_results(all_results, key='domain')
        
        # Filter wildcards
        if wildcard_detector and wildcard_detector.has_wildcard():
            filtered_results = []
            for result in unique_results:
                if not wildcard_detector.is_wildcard(result['domain'], result['ip']):
                    filtered_results.append(result)
            
            logger.info(f"Filtered {len(unique_results) - len(filtered_results)} wildcard responses")
            unique_results = filtered_results
        
        logger.success(f"Found {len(unique_results)} subdomains via active scanning")
        
        return unique_results
