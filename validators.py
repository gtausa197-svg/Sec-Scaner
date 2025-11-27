"""
Validators module for input and response validation.
"""

import re
import dns.resolver
from typing import Optional, List
from utils import validate_domain, resolve_domain
from logger import get_logger

logger = get_logger()


class WildcardDetector:
    """Detects and filters wildcard DNS responses."""
    
    def __init__(self, domain: str):
        """
        Initialize wildcard detector.
        
        Args:
            domain: Base domain to check
        """
        self.domain = domain
        self.wildcard_ips = set()
        self._detect_wildcard()
    
    def _detect_wildcard(self):
        """Detect if domain has wildcard DNS."""
        # Generate random subdomain
        import random
        import string
        
        random_subdomains = [
            ''.join(random.choices(string.ascii_lowercase + string.digits, k=20)),
            ''.join(random.choices(string.ascii_lowercase + string.digits, k=20)),
            ''.join(random.choices(string.ascii_lowercase + string.digits, k=20))
        ]
        
        for subdomain in random_subdomains:
            test_domain = f"{subdomain}.{self.domain}"
            ips = resolve_domain(test_domain)
            
            if ips:
                self.wildcard_ips.update(ips)
        
        if self.wildcard_ips:
            logger.warning(f"Wildcard DNS detected for {self.domain}: {self.wildcard_ips}")
    
    def is_wildcard(self, subdomain: str, ip: str) -> bool:
        """
        Check if subdomain/IP is a wildcard response.
        
        Args:
            subdomain: Subdomain to check
            ip: IP address
            
        Returns:
            True if wildcard, False otherwise
        """
        return ip in self.wildcard_ips
    
    def has_wildcard(self) -> bool:
        """Check if domain has wildcard DNS."""
        return len(self.wildcard_ips) > 0


def validate_http_response(status_code: int, content_length: int,
                          valid_status_codes: Optional[List[int]] = None,
                          min_content_length: int = 0) -> bool:
    """
    Validate HTTP response.
    
    Args:
        status_code: HTTP status code
        content_length: Content length
        valid_status_codes: List of valid status codes
        min_content_length: Minimum content length
        
    Returns:
        True if valid, False otherwise
    """
    if valid_status_codes and status_code not in valid_status_codes:
        return False
    
    if content_length < min_content_length:
        return False
    
    return True


def is_interesting_status(status_code: int) -> bool:
    """
    Check if status code is interesting for security analysis.
    
    Args:
        status_code: HTTP status code
        
    Returns:
        True if interesting, False otherwise
    """
    interesting_codes = {
        200, 201, 204,  # Success
        301, 302, 307, 308,  # Redirects
        401, 403,  # Authentication/Authorization
        500, 501, 502, 503  # Server errors
    }
    
    return status_code in interesting_codes


def deduplicate_results(results: List[dict], key: str = 'domain') -> List[dict]:
    """
    Remove duplicate results based on key.
    
    Args:
        results: List of result dictionaries
        key: Key to use for deduplication
        
    Returns:
        Deduplicated list
    """
    seen = set()
    unique_results = []
    
    for result in results:
        value = result.get(key)
        if value and value not in seen:
            seen.add(value)
            unique_results.append(result)
    
    return unique_results


def validate_subdomain_format(subdomain: str, base_domain: str) -> bool:
    """
    Validate subdomain format.
    
    Args:
        subdomain: Full subdomain
        base_domain: Base domain
        
    Returns:
        True if valid, False otherwise
    """
    if not validate_domain(subdomain):
        return False
    
    if not subdomain.endswith(base_domain):
        return False
    
    return True


def extract_title_from_html(html: str) -> Optional[str]:
    """
    Extract title from HTML content.
    
    Args:
        html: HTML content
        
    Returns:
        Page title or None
    """
    match = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
    if match:
        title = match.group(1).strip()
        # Clean up title
        title = re.sub(r'\s+', ' ', title)
        return title[:200]  # Limit length
    return None


def is_valid_subdomain_char(char: str) -> bool:
    """
    Check if character is valid for subdomain.
    
    Args:
        char: Character to check
        
    Returns:
        True if valid, False otherwise
    """
    return char.isalnum() or char in ['-', '.']
