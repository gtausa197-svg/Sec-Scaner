"""
Network Scanner Module
Discovers hosts on network using ping sweeps, ARP scanning, and CIDR notation
"""

import socket
import struct
import asyncio
import subprocess
import platform
import ipaddress
from typing import List, Dict, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor
import time

from config import get_config
from logger import get_logger

logger = get_logger()


class NetworkScanner:
    """Network discovery and host scanning"""
    
    def __init__(self):
        self.config = get_config()
        self.net_config = self.config.get('network_scanner', {})
        self.ping_timeout = self.net_config.get('ping_timeout', 1)
        self.arp_timeout = self.net_config.get('arp_timeout', 2)
        self.dns_timeout = self.net_config.get('dns_timeout', 3)
        self.max_workers = self.net_config.get('max_workers', 50)
        self.ping_enabled = self.net_config.get('ping_enabled', True)
        
    def parse_cidr(self, cidr: str) -> List[str]:
        """
        Parse CIDR notation into list of IP addresses.
        
        Args:
            cidr: CIDR notation (e.g., '192.168.1.0/24')
            
        Returns:
            List of IP addresses
        """
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            return [str(ip) for ip in network.hosts()]
        except ValueError as e:
            logger.error(f"Invalid CIDR notation: {cidr} - {e}")
            return []
    
    def parse_ip_range(self, ip_range: str) -> List[str]:
        """
        Parse IP range into list of addresses.
        
        Args:
            ip_range: IP range (CIDR, range, or single IP)
            
        Returns:
            List of IP addresses
        """
        # CIDR notation
        if '/' in ip_range:
            return self.parse_cidr(ip_range)
        
        # Range notation (192.168.1.1-192.168.1.254)
        elif '-' in ip_range:
            try:
                start_ip, end_ip = ip_range.split('-')
                start = ipaddress.ip_address(start_ip.strip())
                end = ipaddress.ip_address(end_ip.strip())
                
                ips = []
                current = start
                while current <= end:
                    ips.append(str(current))
                    current += 1
                return ips
            except Exception as e:
                logger.error(f"Invalid IP range: {ip_range} - {e}")
                return []
        
        # Single IP
        else:
            try:
                ipaddress.ip_address(ip_range)
                return [ip_range]
            except ValueError:
                logger.error(f"Invalid IP address: {ip_range}")
                return []
    
    def ping_host(self, ip: str) -> Dict:
        """
        Ping a host to check if it's alive.
        
        Args:
            ip: IP address
            
        Returns:
            Dictionary with ping results
        """
        result = {
            'ip': ip,
            'is_alive': False,
            'response_time': None,
            'hostname': None
        }
        
        # Determine ping command based on OS
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        timeout_param = '-w' if platform.system().lower() == 'windows' else '-W'
        
        command = ['ping', param, '1', timeout_param, str(self.ping_timeout * 1000 if platform.system().lower() == 'windows' else self.ping_timeout), ip]
        
        try:
            start_time = time.time()
            output = subprocess.check_output(command, stderr=subprocess.STDOUT, 
                                            universal_newlines=True, timeout=self.ping_timeout + 1)
            response_time = (time.time() - start_time) * 1000  # Convert to ms
            
            result['is_alive'] = True
            result['response_time'] = round(response_time, 2)
            
            # Try to resolve hostname
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                result['hostname'] = hostname
            except:
                pass
                
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        
        return result
    
    def resolve_hostname(self, ip: str) -> Optional[str]:
        """
        Resolve IP to hostname.
        
        Args:
            ip: IP address
            
        Returns:
            Hostname or None
        """
        try:
            socket.setdefaulttimeout(self.dns_timeout)
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.timeout):
            return None
    
    def ping_sweep(self, ip_range: str, callback=None) -> List[Dict]:
        """
        Perform ping sweep on IP range.
        
        Args:
            ip_range: CIDR notation or IP range
            callback: Optional progress callback
            
        Returns:
            List of alive hosts
        """
        # Parse IP range
        ips = self.parse_ip_range(ip_range)
        
        if not ips:
            logger.error(f"No valid IPs to scan")
            return []
        
        logger.info(f"Starting ping sweep on {len(ips)} hosts")
        
        alive_hosts = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.ping_host, ip): ip for ip in ips}
            
            completed = 0
            for future in futures:
                result = future.result()
                completed += 1
                
                if result['is_alive']:
                    alive_hosts.append(result)
                    logger.info(f"Host alive: {result['ip']} ({result['response_time']}ms)")
                
                if callback:
                    callback(completed, len(ips))
        
        logger.success(f"Ping sweep completed: {len(alive_hosts)}/{len(ips)} hosts alive")
        return alive_hosts
    
    def tcp_connect_scan(self, ip: str, ports: List[int] = None) -> int:
        """
        Quick TCP connect scan to count open ports.
        
        Args:
            ip: IP address
            ports: List of ports to check (default: common ports)
            
        Returns:
            Number of open ports
        """
        if ports is None:
            # Common ports
            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 8080]
        
        open_count = 0
        timeout = 1
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    open_count += 1
            except:
                pass
        
        return open_count
    
    def scan_network(self, network_range: str, quick_port_scan: bool = True, 
                    callback=None) -> List[Dict]:
        """
        Comprehensive network scan.
        
        Args:
            network_range: CIDR notation or IP range
            quick_port_scan: Whether to do quick port scan on alive hosts
            callback: Progress callback
            
        Returns:
            List of discovered hosts with details
        """
        logger.info(f"Scanning network: {network_range}")
        
        # Ping sweep to find alive hosts
        alive_hosts = self.ping_sweep(network_range, callback)
        
        if not alive_hosts:
            logger.warning("No alive hosts found")
            return []
        
        # Optionally scan for open ports
        if quick_port_scan:
            logger.info(f"Scanning ports on {len(alive_hosts)} alive hosts")
            
            for host in alive_hosts:
                open_ports = self.tcp_connect_scan(host['ip'])
                host['open_ports'] = open_ports
                
                if open_ports > 0:
                    logger.info(f"{host['ip']} has {open_ports} open ports")
        
        return alive_hosts
    
    def get_local_network(self) -> Optional[str]:
        """
        Detect local network CIDR.
        
        Returns:
            Local network CIDR or None
        """
        try:
            # Get local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Assume /24 subnet
            network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
            return str(network)
            
        except Exception as e:
            logger.error(f"Could not detect local network: {e}")
            return None
    
    def scan_local_network(self, callback=None) -> List[Dict]:
        """
        Scan the local network.
        
        Returns:
            List of hosts on local network
        """
        local_net = self.get_local_network()
        
        if not local_net:
            logger.error("Could not detect local network")
            return []
        
        logger.info(f"Detected local network: {local_net}")
        return self.scan_network(local_net, callback=callback)


def main():
    """Test network scanner"""
    scanner = NetworkScanner()
    
    # Scan local network
    print("\\n=== Scanning Local Network ===")
    hosts = scanner.scan_local_network()
    
    print(f"\\nFound {len(hosts)} alive hosts:")
    for host in hosts:
        hostname = host.get('hostname', 'Unknown')
        response = host.get('response_time', 'N/A')
        open_ports = host.get('open_ports', 0)
        print(f"  {host['ip']:15} | {hostname:30} | {response}ms | {open_ports} open ports")


if __name__ == '__main__':
    main()
