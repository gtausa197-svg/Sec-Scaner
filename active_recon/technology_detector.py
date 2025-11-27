"""
Web Technology Detection Module
Detects web frameworks, CMS, servers, and technologies
"""

import re
import hashlib
from typing import Dict, List, Optional, Set
from bs4 import BeautifulSoup
import requests

from logger import get_logger

logger = get_logger()


# Technology fingerprints
TECHNOLOGY_PATTERNS = {
    # Frameworks
    'Django': {
        'headers': [('Server', r'.*django.*', 'server')],
        'html': [
            (r'csrfmiddlewaretoken', 'meta'),
            (r'__admin_media_prefix__', 'script'),
        ],
        'cookies': ['csrftoken', 'sessionid']
    },
    'Flask': {
        'headers': [('Server', r'Werkzeug', 'server')],
        'cookies': ['session']
    },
    'Express.js': {
        'headers': [('X-Powered-By', r'Express', 'framework')],
    },
    'Laravel': {
        'cookies': ['laravel_session'],
        'html': [(r'laravel', 'meta')],
    },
    'Ruby on Rails': {
        'headers': [('X-Powered-By', r'Phusion Passenger', 'server')],
        'cookies': ['_session_id'],
    },
    'ASP.NET': {
        'headers': [
            ('X-AspNet-Version', r'.*', 'framework'),
            ('X-Powered-By', r'ASP\.NET', 'framework'),
        ],
        'cookies': ['ASP.NET_SessionId'],
        'html': [(r'__VIEWSTATE', 'form')],
    },
    
    # CMS
    'WordPress': {
        'html': [
            (r'wp-content', 'link'),
            (r'wp-includes', 'script'),
            (r'WordPress', 'meta'),
        ],
    },
    'Joomla': {
        'html': [
            (r'/components/com_', 'script'),
            (r'Joomla!', 'meta'),
        ],
    },
    'Drupal': {
        'html': [
            (r'Drupal', 'meta'),
            (r'/sites/default/', 'link'),
        ],
        'headers': [('X-Generator', r'Drupal', 'cms')],
    },
    
    # Web Servers
    'Apache': {
        'headers': [('Server', r'Apache', 'server')],
    },
    'Nginx': {
        'headers': [('Server', r'nginx', 'server')],
    },
    'IIS': {
        'headers': [('Server', r'Microsoft-IIS', 'server')],
    },
    'LiteSpeed': {
        'headers': [('Server', r'LiteSpeed', 'server')],
    },
    
    # JavaScript Libraries
    'jQuery': {
        'html': [(r'jquery.*\.js', 'script')],
    },
    'React': {
        'html': [(r'react.*\.js', 'script')],
    },
    'Vue.js': {
        'html': [(r'vue.*\.js', 'script')],
    },
    'Angular': {
        'html': [(r'angular.*\.js', 'script')],
    },
    'Bootstrap': {
        'html': [(r'bootstrap.*\.css', 'link')],
    },
}


class TechnologyDetector:
    """Detect web technologies from HTTP responses"""
    
    def __init__(self):
        self.detected = {}
        
    def detect_from_headers(self, headers: Dict[str, str]) -> Set[str]:
        """Detect technologies from HTTP headers"""
        detected = set()
        
        for tech, patterns in TECHNOLOGY_PATTERNS.items():
            if 'headers' not in patterns:
                continue
                
            for header_name, pattern, category in patterns['headers']:
                if header_name in headers:
                    value = headers[header_name]
                    if re.search(pattern, value, re.IGNORECASE):
                        detected.add(tech)
                        logger.debug(f"Detected {tech} from header {header_name}: {value}")
        
        return detected
    
    def detect_from_cookies(self, cookies: Dict[str, str]) -> Set[str]:
        """Detect technologies from cookies"""
        detected = set()
        
        for tech, patterns in TECHNOLOGY_PATTERNS.items():
            if 'cookies' not in patterns:
                continue
                
            for cookie_name in patterns['cookies']:
                if cookie_name in cookies:
                    detected.add(tech)
                    logger.debug(f"Detected {tech} from cookie: {cookie_name}")
        
        return detected
    
    def detect_from_html(self, html: str) -> Set[str]:
        """Detect technologies from HTML content"""
        detected = set()
        
        try:
            soup = BeautifulSoup(html, 'lxml')
            
            for tech, patterns in TECHNOLOGY_PATTERNS.items():
                if 'html' not in patterns:
                    continue
                    
                for pattern, element_type in patterns['html']:
                    if element_type == 'meta':
                        metas = soup.find_all('meta')
                        for meta in metas:
                            if re.search(pattern, str(meta), re.IGNORECASE):
                                detected.add(tech)
                                break
                    
                    elif element_type == 'script':
                        scripts = soup.find_all('script')
                        for script in scripts:
                            src = script.get('src', '')
                            if re.search(pattern, src, re.IGNORECASE):
                                detected.add(tech)
                                break
                    
                    elif element_type == 'link':
                        links = soup.find_all('link')
                        for link in links:
                            href = link.get('href', '')
                            if re.search(pattern, href, re.IGNORECASE):
                                detected.add(tech)
                                break
                    
                    elif element_type == 'form':
                        forms = soup.find_all(['form', 'input'])
                        for form in forms:
                            if re.search(pattern, str(form), re.IGNORECASE):
                                detected.add(tech)
                                break
                                
        except Exception as e:
            logger.debug(f"Error parsing HTML: {e}")
        
        return detected
    
    def detect_all(self, url: str, timeout: int = 10) -> Dict[str, List[str]]:
        """
        Perform comprehensive technology detection.
        
        Args:
            url: Target URL
            timeout: Request timeout
            
        Returns:
            Dictionary with detected technologies by category
        """
        all_detected = set()
        
        try:
            response = requests.get(url, timeout=timeout, allow_redirects=True)
            
            # Detect from headers
            detected_headers = self.detect_from_headers(dict(response.headers))
            all_detected.update(detected_headers)
            
            # Detect from cookies
            detected_cookies = self.detect_from_cookies(dict(response.cookies))
            all_detected.update(detected_cookies)
            
            # Detect from HTML
            if 'text/html' in response.headers.get('Content-Type', ''):
                detected_html = self.detect_from_html(response.text)
                all_detected.update(detected_html)
            
        except Exception as e:
            logger.error(f"Error detecting technologies from {url}: {e}")
            return {}
        
        # Categorize results
        results = {
            'frameworks': [],
            'cms': [],
            'servers': [],
            'libraries': [],
            'all': list(all_detected)
        }
        
        # Categorize detected technologies
        frameworks = ['Django', 'Flask', 'Express.js', 'Laravel', 'Ruby on Rails', 'ASP.NET']
        cms_list = ['WordPress', 'Joomla', 'Drupal']
        servers = ['Apache', 'Nginx', 'IIS', 'LiteSpeed']
        libraries = ['jQuery', 'React', 'Vue.js', 'Angular', 'Bootstrap']
        
        for tech in all_detected:
            if tech in frameworks:
                results['frameworks'].append(tech)
            elif tech in cms_list:
                results['cms'].append(tech)
            elif tech in servers:
                results['servers'].append(tech)
            elif tech in libraries:
                results['libraries'].append(tech)
        
        if all_detected:
            logger.success(f"Detected technologies: {', '.join(all_detected)}")
        
        return results


def main():
    """Test technology detector"""
    detector = TechnologyDetector()
    
    # Test on popular sites
    urls = [
        'https://wordpress.org',
        'https://github.com',
    ]
    
    for url in urls:
        print(f"\\n=== Testing {url} ===")
        results = detector.detect_all(url)
        
        if results['all']:
            print(f"Detected: {', '.join(results['all'])}")
            if results['frameworks']:
                print(f"  Frameworks: {', '.join(results['frameworks'])}")
            if results['cms']:
                print(f"  CMS: {', '.join(results['cms'])}")
            if results['servers']:
                print(f"  Servers: {', '.join(results['servers'])}")


if __name__ == '__main__':
    main()
