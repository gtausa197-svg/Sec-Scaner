"""
Utility functions for the security scanner.
"""

import re
import socket
import random
from typing import Optional, List
from urllib.parse import urlparse
import dns.resolver
from logger import get_logger

logger = get_logger()


def validate_domain(domain: str) -> bool:
    """
    Validate domain name format.
    
    Args:
        domain: Domain name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not domain or len(domain) > 253:
        return False
    
    # Remove protocol if present
    domain = domain.replace('http://', '').replace('https://', '')
    domain = domain.split('/')[0]  # Remove path
    domain = domain.split(':')[0]  # Remove port
    
    # Domain pattern
    pattern = re.compile(
        r'^(?:[a-zA-Z0-9]'  # First character
        r'(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'  # Subdomains
        r'+[a-zA-Z]{2,}$'  # TLD
    )
    
    return bool(pattern.match(domain))


def normalize_domain(domain: str) -> str:
    """
    Normalize domain name by removing protocol, www, and trailing slashes.
    
    Args:
        domain: Domain name to normalize
        
    Returns:
        Normalized domain name
    """
    # Remove protocol
    domain = re.sub(r'^https?://', '', domain)
    
    # Remove www
    domain = re.sub(r'^www\.', '', domain)
    
    # Remove trailing slash and path
    domain = domain.split('/')[0]
    
    # Remove port
    domain = domain.split(':')[0]
    
    return domain.lower().strip()


def validate_url(url: str) -> bool:
    """
    Validate URL format.
    
    Args:
        url: URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        result = urlparse(url)
        return all([result.scheme, result.netloc])
    except Exception:
        return False


def normalize_url(url: str) -> str:
    """
    Normalize URL by ensuring it has a protocol.
    
    Args:
        url: URL to normalize
        
    Returns:
        Normalized URL
    """
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    return url


def check_network_connectivity(host: str = "8.8.8.8", port: int = 53, timeout: int = 3) -> bool:
    """
    Check if network is accessible.
    
    Args:
        host: Host to check
        port: Port to check
        timeout: Timeout in seconds
        
    Returns:
        True if network is accessible, False otherwise
    """
    try:
        socket.setdefaulttimeout(timeout)
        socket.socket(socket.AF_INET, socket.SOCK_STREAM).connect((host, port))
        return True
    except socket.error:
        return False


def get_random_user_agent(user_agents: Optional[List[str]] = None) -> str:
    """
    Get a random user agent string.
    
    Args:
        user_agents: List of user agents to choose from
        
    Returns:
        Random user agent string
    """
    if user_agents is None or len(user_agents) == 0:
        user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0',
        ]
    return random.choice(user_agents)


def is_valid_ip(ip: str) -> bool:
    """
    Check if string is a valid IP address.
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IP, False otherwise
    """
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False


def resolve_domain(domain: str, dns_server: Optional[str] = None, timeout: int = 5) -> Optional[List[str]]:
    """
    Resolve domain to IP addresses.
    
    Args:
        domain: Domain to resolve
        dns_server: Optional DNS server to use
        timeout: Timeout in seconds
        
    Returns:
        List of IP addresses or None if resolution failed
    """
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        
        if dns_server:
            resolver.nameservers = [dns_server]
        
        answers = resolver.resolve(domain, 'A')
        return [str(rdata) for rdata in answers]
    except Exception as e:
        logger.debug(f"Failed to resolve {domain}: {e}")
        return None


def extract_domain_from_url(url: str) -> str:
    """
    Extract domain from URL.
    
    Args:
        url: URL to extract domain from
        
    Returns:
        Domain name
    """
    parsed = urlparse(url)
    return parsed.netloc or parsed.path.split('/')[0]


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename by removing invalid characters.
    
    Args:
        filename: Filename to sanitize
        
    Returns:
        Sanitized filename
    """
    # Remove invalid characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    
    # Limit length
    if len(filename) > 200:
        filename = filename[:200]
    
    return filename


def format_bytes(bytes_size: int) -> str:
    """
    Format bytes to human-readable format.
    
    Args:
        bytes_size: Size in bytes
        
    Returns:
        Formatted string
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_size < 1024.0:
            return f"{bytes_size:.2f} {unit}"
        bytes_size /= 1024.0
    return f"{bytes_size:.2f} PB"


def chunk_list(lst: List, chunk_size: int) -> List[List]:
    """
    Split list into chunks.
    
    Args:
        lst: List to split
        chunk_size: Size of each chunk
        
    Returns:
        List of chunks
    """
    return [lst[i:i + chunk_size] for i in range(0, len(lst), chunk_size)]
