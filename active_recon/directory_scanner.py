"""
Directory and file scanner using HTTP fuzzing.
"""

import asyncio
import aiohttp
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin
from logger import get_logger
from config import get_config
from validators import is_interesting_status, extract_title_from_html
from utils import normalize_url, get_random_user_agent

logger = get_logger()


class DirectoryScanner:
    """Directory and file scanner using HTTP fuzzing."""
    
    def __init__(self):
        """Initialize directory scanner."""
        self.config = get_config()
        self.timeout = self.config.http_timeout
        self.user_agents = self.config.user_agents
    
    def load_wordlist(self, wordlist_path: Path) -> List[str]:
        """
        Load directory wordlist from file.
        
        Args:
            wordlist_path: Path to wordlist file
            
        Returns:
            List of paths to test
        """
        if not wordlist_path.exists():
            logger.warning(f"Wordlist not found: {wordlist_path}")
            return []
        
        try:
            with open(wordlist_path, 'r', encoding='utf-8') as f:
                wordlist = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            
            logger.info(f"Loaded {len(wordlist)} paths from wordlist")
            return wordlist
        except Exception as e:
            logger.error(f"Error loading wordlist: {e}")
            return []
    
    async def check_path(self, session: aiohttp.ClientSession, url: str, 
                        path: str, valid_status_codes: Set[int]) -> Optional[Dict[str, Any]]:
        """
        Check a single path asynchronously.
        
        Args:
            session: aiohttp session
            url: Base URL
            path: Path to check
            valid_status_codes: Set of interesting status codes
            
        Returns:
            Result dictionary or None
        """
        # Ensure path starts with /
        if not path.startswith('/'):
            path = '/' + path
        
        full_url = urljoin(url, path)
        
        try:
            headers = {'User-Agent': get_random_user_agent(self.user_agents)}
            
            async with session.get(full_url, headers=headers, 
                                  allow_redirects=False, 
                                  timeout=aiohttp.ClientTimeout(total=self.timeout)) as response:
                
                status = response.status
                
                # Only process interesting status codes
                if status not in valid_status_codes:
                    return None
                
                content_length = response.headers.get('Content-Length', '0')
                try:
                    content_length = int(content_length)
                except:
                    content_length = 0
                
                # Try to extract title from HTML
                title = None
                if status == 200 and 'text/html' in response.headers.get('Content-Type', ''):
                    try:
                        html = await response.text()
                        title = extract_title_from_html(html)
                    except:
                        pass
                
                logger.debug(f"[{status}] {full_url}")
                
                return {
                    'url': full_url,
                    'status_code': status,
                    'size': content_length,
                    'title': title or ''
                }
        
        except asyncio.TimeoutError:
            logger.debug(f"Timeout: {full_url}")
        except aiohttp.ClientError as e:
            logger.debug(f"Client error for {full_url}: {e}")
        except Exception as e:
            logger.debug(f"Error checking {full_url}: {e}")
        
        return None
    
    async def scan_async(self, url: str, wordlist: List[str], 
                        valid_status_codes: Set[int], max_concurrent: int = 50) -> List[Dict[str, Any]]:
        """
        Scan directories asynchronously.
        
        Args:
            url: Target URL
            wordlist: List of paths to test
            valid_status_codes: Set of interesting status codes
            max_concurrent: Maximum concurrent requests
            
        Returns:
            List of discovered paths
        """
        results = []
        
        # Create semaphore to limit concurrent requests
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def check_with_semaphore(session, path):
            async with semaphore:
                return await self.check_path(session, url, path, valid_status_codes)
        
        # Create session with connection pooling
        connector = aiohttp.TCPConnector(limit=max_concurrent, limit_per_host=max_concurrent)
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            tasks = [check_with_semaphore(session, path) for path in wordlist]
            
            # Process results as they complete
            completed = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in completed:
                if isinstance(result, dict):
                    results.append(result)
        
        return results
    
    def scan(self, url: str, wordlist_path: Optional[Path] = None,
            status_codes: Optional[List[int]] = None) -> List[Dict[str, Any]]:
        """
        Scan for directories and files.
        
        Args:
            url: Target URL
            wordlist_path: Optional custom wordlist path
            status_codes: Optional list of status codes to include
            
        Returns:
            List of discovered paths
        """
        url = normalize_url(url)
        logger.info(f"Starting directory scan for {url}")
        
        # Load wordlist
        if wordlist_path is None:
            wordlist_path = self.config.directory_wordlist
        
        wordlist = self.load_wordlist(wordlist_path)
        
        if not wordlist:
            logger.error("No wordlist available for scanning")
            return []
        
        # Define interesting status codes
        if status_codes is None:
            valid_status_codes = {200, 201, 204, 301, 302, 307, 308, 401, 403, 500, 501, 502, 503}
        else:
            valid_status_codes = set(status_codes)
        
        logger.info(f"Testing {len(wordlist)} paths...")
        
        # Run async scan
        try:
            results = asyncio.run(self.scan_async(url, wordlist, valid_status_codes))
        except Exception as e:
            logger.error(f"Scan error: {e}")
            return []
        
        # Sort by status code
        results.sort(key=lambda x: x['status_code'])
        
        logger.success(f"Found {len(results)} interesting paths")
        
        return results
