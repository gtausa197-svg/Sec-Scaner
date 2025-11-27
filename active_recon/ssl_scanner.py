"""
SSL/TLS Certificate Scanner
Analyzes SSL/TLS certificates, cipher suites, and common vulnerabilities
"""

import ssl
import socket
import OpenSSL
from OpenSSL import crypto
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import json

from config import get_config
from logger import get_logger

logger = get_logger()


class SSLScanner:
    """SSL/TLS certificate and security scanner"""
    
    def __init__(self):
        self.config = get_config()
        self.ssl_config = self.config.get('ssl_scanner', {})
        self.default_port = self.ssl_config.get('default_port', 443)
        self.timeout = self.ssl_config.get('timeout', 10)
        self.check_vulnerabilities = self.ssl_config.get('check_vulnerabilities', True)
        
    def get_certificate(self, host: str, port: int = None) -> Optional[crypto.X509]:
        """
        Retrieve SSL certificate from host.
        
        Args:
            host: Hostname
            port: Port number (default: 443)
            
        Returns:
            OpenSSL X509 certificate or None
        """
        if port is None:
            port = self.default_port
            
        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect and get certificate
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    # Get DER-encoded certificate
                    der_cert = ssock.getpeercert(binary_form=True)
                    # Convert to OpenSSL X509
                    cert = crypto.load_certificate(crypto.FILETYPE_ASN1, der_cert)
                    return cert
                    
        except Exception as e:
            logger.error(f"Failed to get certificate from {host}:{port} - {e}")
            return None
    
    def parse_certificate(self, cert: crypto.X509) -> Dict:
        """
        Parse certificate and extract information.
        
        Args:
            cert: OpenSSL X509 certificate
            
        Returns:
            Dictionary with certificate details
        """
        # Extract subject
        subject = cert.get_subject()
        subject_dict = {
            'CN': subject.CN if hasattr(subject, 'CN') else None,
            'O': subject.O if hasattr(subject, 'O') else None,
            'OU': subject.OU if hasattr(subject, 'OU') else None,
            'C': subject.C if hasattr(subject, 'C') else None,
        }
        
        # Extract issuer
        issuer = cert.get_issuer()
        issuer_dict = {
            'CN': issuer.CN if hasattr(issuer, 'CN') else None,
            'O': issuer.O if hasattr(issuer, 'O') else None,
            'C': issuer.C if hasattr(issuer, 'C') else None,
        }
        
        # Get validity dates
        not_before = datetime.strptime(cert.get_notBefore().decode('ascii'), '%Y%m%d%H%M%SZ')
        not_after = datetime.strptime(cert.get_notAfter().decode('ascii'), '%Y%m%d%H%M%SZ')
        
        # Calculate expiration
        now = datetime.utcnow()
        is_expired = now > not_after
        days_until_expiry = (not_after - now).days if not is_expired else 0
        
        # Extract SANs (Subject Alternative Names)
        sans = self._extract_sans(cert)
        
        cert_data = {
            'subject': json.dumps(subject_dict),
            'issuer': json.dumps(issuer_dict),
            'subject_cn': subject_dict.get('CN'),
            'issuer_cn': issuer_dict.get('CN'),
            'valid_from': not_before.isoformat(),
            'valid_to': not_after.isoformat(),
            'is_valid': not is_expired,
            'is_expired': is_expired,
            'days_until_expiry': days_until_expiry,
            'serial_number': str(cert.get_serial_number()),
            'signature_algorithm': cert.get_signature_algorithm().decode('utf-8'),
            'version': cert.get_version() + 1,  # Version is 0-indexed
            'sans': json.dumps(sans) if sans else None,
            'public_key_bits': cert.get_pubkey().bits(),
        }
        
        return cert_data
    
    def _extract_sans(self, cert: crypto.X509) -> List[str]:
        """Extract Subject Alternative Names from certificate"""
        sans = []
        
        try:
            # Get extension count
            ext_count = cert.get_extension_count()
            
            for i in range(ext_count):
                ext = cert.get_extension(i)
                if 'subjectAltName' in str(ext.get_short_name()):
                    # Parse SANs
                    san_str = str(ext)
                    for san in san_str.split(','):
                        san = san.strip()
                        if san.startswith('DNS:'):
                            sans.append(san[4:])
                            
        except Exception as e:
            logger.debug(f"Could not extract SANs: {e}")
            
        return sans
    
    def analyze_cipher_suites(self, host: str, port: int = None) -> Dict:
        """
        Analyze SSL/TLS cipher suites and protocol versions.
        
        Args:
            host: Hostname
            port: Port number
            
        Returns:
            Dictionary with cipher and protocol information
        """
        if port is None:
            port = self.default_port
            
        results = {
            'tls_version': None,
            'cipher_suite': None,
            'key_size': None,
            'protocols_supported': [],
            'weak_ciphers': []
        }
        
        # Test different TLS versions
        protocols = [
            ('TLS 1.3', ssl.PROTOCOL_TLS),
            ('TLS 1.2', ssl.PROTOCOL_TLSv1_2),
            ('TLS 1.1', ssl.PROTOCOL_TLSv1_1),
            ('TLS 1.0', ssl.PROTOCOL_TLSv1),
        ]
        
        for proto_name, proto in protocols:
            try:
                context = ssl.SSLContext(proto)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        results['protocols_supported'].append(proto_name)
                        
                        # Get cipher info
                        if results['tls_version'] is None:
                            cipher = ssock.cipher()
                            if cipher:
                                results['tls_version'] = proto_name
                                results['cipher_suite'] = cipher[0]
                                results['key_size'] = cipher[2]
                                
                                # Check for weak ciphers
                                if self._is_weak_cipher(cipher[0]):
                                    results['weak_ciphers'].append(cipher[0])
                        break
                        
            except Exception as e:
                logger.debug(f"{proto_name} not supported: {e}")
                continue
        
        return results
    
    def _is_weak_cipher(self, cipher_name: str) -> bool:
        """Check if cipher is considered weak"""
        weak_indicators = ['NULL', 'EXPORT', 'DES', 'MD5', 'RC4', 'anon']
        return any(indicator in cipher_name.upper() for indicator in weak_indicators)
    
    def check_vulnerabilities(self, host: str, port: int = None) -> List[str]:
        """
        Check for common SSL/TLS vulnerabilities.
        
        Args:
            host: Hostname
            port: Port number
            
        Returns:
            List of detected vulnerabilities
        """
        if port is None:
            port = self.default_port
            
        vulnerabilities = []
        
        # Check for SSLv2/SSLv3 (POODLE, DROWN)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_SSLv3)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, port), timeout=2) as sock:
                with context.wrap_socket(sock) as ssock:
                    vulnerabilities.append('SSLv3 Enabled (POODLE vulnerability)')
        except:
            pass  # Good, SSLv3 not supported
        
        # Check for TLS 1.0 (deprecated)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, port), timeout=2) as sock:
                with context.wrap_socket(sock) as ssock:
                    vulnerabilities.append('TLS 1.0 Enabled (Deprecated)')
        except:
            pass
        
        # Check certificate expiration
        cert = self.get_certificate(host, port)
        if cert:
            cert_data = self.parse_certificate(cert)
            
            if cert_data['is_expired']:
                vulnerabilities.append('Certificate Expired')
            elif cert_data['days_until_expiry'] < 30:
                vulnerabilities.append(f"Certificate Expiring Soon ({cert_data['days_until_expiry']} days)")
            
            # Check key size
            if cert_data['public_key_bits'] < 2048:
                vulnerabilities.append(f"Weak Key Size ({cert_data['public_key_bits']} bits)")
        
        # Check cipher suites
        cipher_info = self.analyze_cipher_suites(host, port)
        if cipher_info['weak_ciphers']:
            for weak in cipher_info['weak_ciphers']:
                vulnerabilities.append(f"Weak Cipher: {weak}")
        
        return vulnerabilities
    
    def scan(self, host: str, port: int = None) -> Dict:
        """
        Comprehensive SSL/TLS scan.
        
        Args:
            host: Hostname
            port: Port number
            
        Returns:
            Complete scan results
        """
        if port is None:
            port = self.default_port
            
        logger.info(f"Scanning SSL/TLS on {host}:{port}")
        
        results = {
            'host': host,
            'port': port,
            'certificate': None,
            'cipher_info': None,
            'vulnerabilities': [],
            'scan_time': datetime.now().isoformat()
        }
        
        # Get and parse certificate
        cert = self.get_certificate(host, port)
        if cert:
            results['certificate'] = self.parse_certificate(cert)
            logger.success(f"Retrieved certificate for {host}")
        else:
            logger.error(f"Could not retrieve certificate from {host}:{port}")
            return results
        
        # Analyze ciphers
        results['cipher_info'] = self.analyze_cipher_suites(host, port)
        
        # Check vulnerabilities
        if self.check_vulnerabilities:
            results['vulnerabilities'] = self.check_vulnerabilities(host, port)
            
            if results['vulnerabilities']:
                logger.warning(f"Found {len(results['vulnerabilities'])} vulnerabilities")
                for vuln in results['vulnerabilities']:
                    logger.warning(f"  - {vuln}")
            else:
                logger.success("No vulnerabilities detected")
        
        return results


def main():
    """Test SSL scanner"""
    scanner = SSLScanner()
    
    # Test against a public HTTPS site
    results = scanner.scan('google.com', 443)
    
    print(f"\\n=== SSL/TLS Scan Results for {results['host']} ===")
    
    if results['certificate']:
        cert = results['certificate']
        print(f"\\nCertificate:")
        print(f"  Subject: {cert['subject_cn']}")
        print(f"  Issuer: {cert['issuer_cn']}")
        print(f"  Valid From: {cert['valid_from']}")
        print(f"  Valid To: {cert['valid_to']}")
        print(f"  Days Until Expiry: {cert['days_until_expiry']}")
        print(f"  Key Size: {cert['public_key_bits']} bits")
    
    if results['cipher_info']:
        cipher = results['cipher_info']
        print(f"\\nCipher Information:")
        print(f"  TLS Version: {cipher['tls_version']}")
        print(f"  Cipher Suite: {cipher['cipher_suite']}")
        print(f"  Supported Protocols: {', '.join(cipher['protocols_supported'])}")
    
    if results['vulnerabilities']:
        print(f"\\nVulnerabilities:")
        for vuln in results['vulnerabilities']:
            print(f"  - {vuln}")


if __name__ == '__main__':
    main()
