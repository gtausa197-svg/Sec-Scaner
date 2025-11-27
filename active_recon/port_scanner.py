"""
Port Scanner Module
Comprehensive TCP/UDP port scanning with service detection and banner grabbing
"""

import socket
import asyncio
import struct
from typing import List, Dict, Optional, Tuple, Set
from concurrent.futures import ThreadPoolExecutor
import time
from datetime import datetime

from config import get_config
from logger import get_logger

logger = get_logger()


# Common port-to-service mappings
COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
    3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
    8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 27017: 'MongoDB', 6379: 'Redis'
}


class PortScanner:
    """Advanced port scanner with service detection"""
    
    def __init__(self):
        self.config = get_config()
        self.port_config = self.config.get('port_scanner', {})
        self.max_workers = self.port_config.get('max_workers', 100)
        self.timeout = self.port_config.get('timeout', 3)
        self.connect_timeout = self.port_config.get('connect_timeout', 2)
        self.service_detection = self.port_config.get('service_detection', True)
        self.banner_grabbing = self.port_config.get('banner_grabbing', True)
        self.rate_limit = self.port_config.get('rate_limit', 1000)
        
    def parse_port_range(self, port_spec) -> List[int]:
        """
        Parse port specification into list of ports.
        
        Args:
            port_spec: Port spec (single port, list, or range [start, end])
            
        Returns:
            List of port numbers
        """
        if isinstance(port_spec, int):
            return [port_spec]
        elif isinstance(port_spec, list):
            if len(port_spec) == 2 and all(isinstance(x, int) for x in port_spec):
                # Range notation [start, end]
                return list(range(port_spec[0], port_spec[1] + 1))
            else:
                # List of ports
                return port_spec
        elif isinstance(port_spec, str):
            if '-' in port_spec:
                # String range "1-1024"
                start, end = map(int, port_spec.split('-'))
                return list(range(start, end + 1))
            else:
                return [int(port_spec)]
        return []
    
    def get_scan_profile(self, profile: str = 'standard') -> List[int]:
        """
        Get ports for scan profile.
        
        Args:
            profile: Profile name (quick, standard, deep)
            
        Returns:
            List of ports to scan
        """
        profiles = self.port_config.get('scan_profiles', {})
        
        if profile not in profiles:
            logger.warning(f"Unknown profile '{profile}', using 'standard'")
            profile = 'standard'
        
        port_spec = profiles[profile]
        ports = self.parse_port_range(port_spec)
        
        logger.info(f"Using profile '{profile}': {len(ports)} ports")
        return ports
    
    def scan_tcp_port(self, ip: str, port: int) -> Dict[str, any]:
        """
        Scan a single TCP port.
        
        Args:
            ip: Target IP address
            port: Port number
            
        Returns:
            Scan result dictionary
        """
        result = {
            'ip': ip,
            'port': port,
            'protocol': 'tcp',
            'state': 'closed',
            'service': None,
            'banner': None,
            'version': None
        }
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.connect_timeout)
        
        try:
            sock.connect((ip, port))
            result['state'] = 'open'
            
            # Service detection
            if self.service_detection:
                result['service'] = COMMON_PORTS.get(port, 'unknown')
            
            # Banner grabbing
            if self.banner_grabbing and result['state'] == 'open':
                try:
                    sock.send(b'HEAD / HTTP/1.0\\r\\n\\r\\n')
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    if banner:
                        result['banner'] = banner[:200]  # Limit banner length
                        result['version'] = self._extract_version(banner)
                except:
                    pass
                    
        except socket.timeout:
            result['state'] = 'filtered'
        except socket.error:
            result['state'] = 'closed'
        finally:
            sock.close()
            
        return result
    
    def scan_udp_port(self, ip: str, port: int) -> Dict[str, any]:
        """
        Scan a single UDP port.
        
        Args:
            ip: Target IP address
            port: Port number
            
        Returns:
            Scan result dictionary
        """
        result = {
            'ip': ip,
            'port': port,
            'protocol': 'udp',
            'state': 'open|filtered',
            'service': None,
            'banner': None
        }
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        
        try:
            # Send UDP probe
            sock.sendto(b'\\x00', (ip, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                result['state'] = 'open'
                if data:
                    result['banner'] = data.decode('utf-8', errors='ignore')[:200]
            except socket.timeout:
                # No response - likely open or filtered
                result['state'] = 'open|filtered'
                
        except socket.error:
            result['state'] = 'closed'
        finally:
            sock.close()
            
        return result
    
    def _extract_version(self, banner: str) -> Optional[str]:
        """Extract version from banner"""
        # Simple version extraction
        import re
        version_pattern = r'(?:Server|Version|v)[\s:]*([0-9.]+)'
        match = re.search(version_pattern, banner, re.IGNORECASE)
        return match.group(1) if match else None
    
    def scan_ports_threaded(self, ip: str, ports: List[int], 
                          protocol: str = 'tcp', callback=None) -> List[Dict]:
        """
        Scan multiple ports using thread pool.
        
        Args:
            ip: Target IP address
            ports: List of ports to scan
            protocol: Protocol (tcp or udp)
            callback: Optional callback for progress updates
            
        Returns:
            List of scan results (only open/filtered ports)
        """
        results = []
        scan_func = self.scan_tcp_port if protocol == 'tcp' else self.scan_udp_port
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(scan_func, ip, port): port for port in ports}
            
            completed = 0
            for future in futures:
                result = future.result()
                completed += 1
                
                # Only keep open or filtered ports
                if result['state'] in ['open', 'open|filtered', 'filtered']:
                    results.append(result)
                    logger.info(f"Found {result['protocol']}/{result['port']} - {result['state']}")
                
                if callback:
                    callback(completed, len(ports))
                    
                # Rate limiting
                if self.rate_limit:
                    time.sleep(1.0 / self.rate_limit)
        
        return results
    
    def scan(self, target: str, ports: Optional[List[int]] = None, 
             profile: str = 'standard', protocol: str = 'tcp', 
             callback=None) -> List[Dict]:
        """
        Scan target for open ports.
        
        Args:
            target: IP address or hostname
            ports: Optional list of ports (overrides profile)
            profile: Scan profile (quick, standard, deep)
            protocol: Protocol (tcp or udp)
            callback: Progress callback function
            
        Returns:
            List of open ports with details
        """
        # Resolve hostname to IP
        try:
            ip = socket.gethostbyname(target)
            logger.info(f"Resolved {target} to {ip}")
        except socket.gaierror:
            logger.error(f"Could not resolve {target}")
            return []
        
        # Determine ports to scan
        if ports is None:
            ports = self.get_scan_profile(profile)
        
        logger.info(f"Starting {protocol.upper()} port scan on {ip}")
        logger.info(f"Scanning {len(ports)} ports with {self.max_workers} workers")
        
        start_time = time.time()
        results = self.scan_ports_threaded(ip, ports, protocol, callback)
        elapsed = time.time() - start_time
        
        logger.success(f"Scan completed in {elapsed:.2f}s - Found {len(results)} open ports")
        
        return results
    
    def scan_top_ports(self, target: str, top_n: int = 100) -> List[Dict]:
        """
        Scan top N most common ports.
        
        Args:
            target: IP address or hostname
            top_n: Number of top ports to scan
            
        Returns:
            List of open ports
        """
        # Top 100 most common ports
        top_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
            1723, 3306, 3389, 5900, 8080, 8443, 20, 69, 137, 138, 161, 162, 389,
            636, 989, 990, 1433, 1434, 5432, 5800, 5801, 9100, 49, 88, 194, 464,
            515, 548, 554, 631, 636, 902, 1025, 1026, 1027, 1028, 1029, 1194, 1720,
            1723, 2049, 2121, 2222, 3268, 3269, 3690, 3899, 4001, 4045, 4899, 5060,
            5222, 5269, 5357, 5666, 5800, 6001, 6002, 6646, 7070, 8000, 8008, 8009,
            8081, 8089, 8180, 8443, 8888, 9080, 9090, 9100, 9999, 10000, 27017,
            28017, 32768, 32769, 49152, 49153, 49154, 50000
        ][:top_n]
        
        return self.scan(target, ports=top_ports, callback=None)


def main():
    """Test port scanner"""
    scanner = PortScanner()
    
    # Test localhost
    results = scanner.scan('127.0.0.1', profile='quick')
    
    print(f"\\nFound {len(results)} open ports:")
    for r in results:
        print(f"  {r['port']}/{r['protocol']} - {r['service']} - {r['state']}")


if __name__ == '__main__':
    main()
