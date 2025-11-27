"""
Database module for storing and managing scan results.
Uses SQLite for persistent storage with CSV/JSON export capabilities.
"""

import sqlite3
import json
import csv
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional
from config import get_config
from logger import get_logger

logger = get_logger()


class Database:
    """Database manager for scan results."""
    
    def __init__(self, db_path: Optional[Path] = None):
        """
        Initialize database.
        
        Args:
            db_path: Optional path to database file
        """
        self.config = get_config()
        
        if db_path is None:
            output_dir = self.config.output_dir
            db_path = output_dir / "scans.db"
        
        self.db_path = db_path
        self.conn = None
        self._connect()
        self._create_tables()
    
    def _connect(self):
        """Connect to database."""
        try:
            self.conn = sqlite3.connect(self.db_path)
            self.conn.row_factory = sqlite3.Row
            logger.debug(f"Connected to database: {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to connect to database: {e}")
            raise
    
    def _create_tables(self):
        """Create database tables if they don't exist."""
        cursor = self.conn.cursor()
        
        # Scans table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT,
                status TEXT DEFAULT 'running',
                total_results INTEGER DEFAULT 0
            )
        ''')
        
        # Subdomains table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS subdomains (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                domain TEXT NOT NULL,
                ip_address TEXT,
                source TEXT,
                alive BOOLEAN DEFAULT 0,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        # Directories table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS directories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                url TEXT NOT NULL,
                status_code INTEGER,
                content_length INTEGER,
                title TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        # DNS records table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS dns_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subdomain_id INTEGER,
                record_type TEXT NOT NULL,
                value TEXT NOT NULL,
                FOREIGN KEY (subdomain_id) REFERENCES subdomains (id)
            )
        ''')
        
        # Port scan results table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                ip_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                state TEXT NOT NULL,
                service TEXT,
                version TEXT,
                banner TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        # SSL/TLS certificates table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ssl_certificates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                host TEXT NOT NULL,
                port INTEGER DEFAULT 443,
                issuer TEXT,
                subject TEXT,
                valid_from TEXT,
                valid_to TEXT,
                is_valid BOOLEAN DEFAULT 0,
                is_expired BOOLEAN DEFAULT 0,
                days_until_expiry INTEGER,
                serial_number TEXT,
                signature_algorithm TEXT,
                tls_version TEXT,
                cipher_suite TEXT,
                key_size INTEGER,
                vulnerabilities TEXT,
                sans TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        # Network hosts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                ip_address TEXT NOT NULL,
                mac_address TEXT,
                hostname TEXT,
                vendor TEXT,
                is_alive BOOLEAN DEFAULT 0,
                response_time REAL,
                open_ports_count INTEGER DEFAULT 0,
                os_guess TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        # Web technologies table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS web_technologies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                url TEXT NOT NULL,
                technology TEXT NOT NULL,
                version TEXT,
                category TEXT,
                confidence INTEGER,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        self.conn.commit()
        logger.debug("Database tables created/verified")
    
    def create_scan(self, target: str, scan_type: str) -> int:
        """
        Create a new scan entry.
        
        Args:
            target: Target domain
            scan_type: Type of scan (subdomain, directory, full)
            
        Returns:
            Scan ID
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO scans (target, scan_type, start_time, status)
            VALUES (?, ?, ?, 'running')
        ''', (target, scan_type, datetime.now().isoformat()))
        
        self.conn.commit()
        scan_id = cursor.lastrowid
        logger.debug(f"Created scan #{scan_id} for {target}")
        return scan_id
    
    def update_scan(self, scan_id: int, status: str, total_results: int):
        """
        Update scan status.
        
        Args:
            scan_id: Scan ID
            status: New status
            total_results: Total number of results
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            UPDATE scans
            SET status = ?, end_time = ?, total_results = ?
            WHERE id = ?
        ''', (status, datetime.now().isoformat(), total_results, scan_id))
        
        self.conn.commit()
        logger.debug(f"Updated scan #{scan_id}: {status}")
    
    def add_subdomain(self, scan_id: int, domain: str, ip: Optional[str] = None,
                     source: str = "unknown", alive: bool = False):
        """
        Add subdomain to database.
        
        Args:
            scan_id: Scan ID
            domain: Subdomain
            ip: IP address
            source: Discovery source
            alive: Whether subdomain is alive
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO subdomains (scan_id, domain, ip_address, source, alive, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (scan_id, domain, ip, source, alive, datetime.now().isoformat()))
        
        self.conn.commit()
    
    def add_directory(self, scan_id: int, url: str, status_code: int,
                     content_length: Optional[int] = None, title: Optional[str] = None):
        """
        Add directory to database.
        
        Args:
            scan_id: Scan ID
            url: URL
            status_code: HTTP status code
            content_length: Content length
            title: Page title
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO directories (scan_id, url, status_code, content_length, title, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (scan_id, url, status_code, content_length, title, datetime.now().isoformat()))
        
        self.conn.commit()
    
    def get_subdomains(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all subdomains for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of subdomain dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM subdomains WHERE scan_id = ?', (scan_id,))
        
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_directories(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all directories for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of directory dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM directories WHERE scan_id = ?', (scan_id,))
        
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def add_port(self, scan_id: int, ip: str, port: int, protocol: str = 'tcp',
                 state: str = 'open', service: Optional[str] = None, 
                 version: Optional[str] = None, banner: Optional[str] = None):
        """
        Add port scan result to database.
        
        Args:
            scan_id: Scan ID
            ip: IP address
            port: Port number
            protocol: Protocol (tcp/udp)
            state: Port state (open/closed/filtered)
            service: Service name
            version: Service version
            banner: Service banner
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO ports (scan_id, ip_address, port, protocol, state, service, version, banner, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, ip, port, protocol, state, service, version, banner, datetime.now().isoformat()))
        self.conn.commit()
    
    def add_ssl_certificate(self, scan_id: int, host: str, port: int, cert_data: Dict[str, Any]):
        """
        Add SSL certificate data to database.
        
        Args:
            scan_id: Scan ID
            host: Hostname
            port: Port number
            cert_data: Certificate data dictionary
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO ssl_certificates 
            (scan_id, host, port, issuer, subject, valid_from, valid_to, is_valid, is_expired,
             days_until_expiry, serial_number, signature_algorithm, tls_version, cipher_suite,
             key_size, vulnerabilities, sans, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            scan_id, host, port,
            cert_data.get('issuer'),
            cert_data.get('subject'),
            cert_data.get('valid_from'),
            cert_data.get('valid_to'),
            cert_data.get('is_valid', False),
            cert_data.get('is_expired', False),
            cert_data.get('days_until_expiry'),
            cert_data.get('serial_number'),
            cert_data.get('signature_algorithm'),
            cert_data.get('tls_version'),
            cert_data.get('cipher_suite'),
            cert_data.get('key_size'),
            cert_data.get('vulnerabilities'),
            cert_data.get('sans'),
            datetime.now().isoformat()
        ))
        self.conn.commit()
    
    def add_network_host(self, scan_id: int, ip: str, mac: Optional[str] = None,
                        hostname: Optional[str] = None, is_alive: bool = False,
                        response_time: Optional[float] = None, open_ports: int = 0):
        """
        Add network host to database.
        
        Args:
            scan_id: Scan ID
            ip: IP address
            mac: MAC address
            hostname: Hostname
            is_alive: Whether host responded
            response_time: Response time in ms
            open_ports: Number of open ports
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO network_hosts 
            (scan_id, ip_address, mac_address, hostname, is_alive, response_time, open_ports_count, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, ip, mac, hostname, is_alive, response_time, open_ports, datetime.now().isoformat()))
        self.conn.commit()
    
    def add_web_technology(self, scan_id: int, url: str, technology: str,
                          version: Optional[str] = None, category: Optional[str] = None,
                          confidence: int = 100):
        """
        Add detected web technology to database.
        
        Args:
            scan_id: Scan ID
            url: URL where technology was detected
            technology: Technology name
            version: Version string
            category: Technology category
            confidence: Detection confidence (0-100)
        """
        cursor = self.conn.cursor()
        cursor.execute('''
            INSERT INTO web_technologies (scan_id, url, technology, version, category, confidence, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, url, technology, version, category, confidence, datetime.now().isoformat()))
        self.conn.commit()
    
    def get_ports(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all port scan results for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of port dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM ports WHERE scan_id = ? ORDER BY port', (scan_id,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_ssl_certificates(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all SSL certificates for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of SSL certificate dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM ssl_certificates WHERE scan_id = ?', (scan_id,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_network_hosts(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all network hosts for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of network host dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM network_hosts WHERE scan_id = ? ORDER BY ip_address', (scan_id,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def get_web_technologies(self, scan_id: int) -> List[Dict[str, Any]]:
        """
        Get all detected web technologies for a scan.
        
        Args:
            scan_id: Scan ID
            
        Returns:
            List of web technology dictionaries
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM web_technologies WHERE scan_id = ?', (scan_id,))
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    
    def export_to_csv(self, scan_id: int, output_file: Path):
        """
        Export scan results to CSV.
        
        Args:
            scan_id: Scan ID
            output_file: Output CSV file path
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT scan_type FROM scans WHERE id = ?', (scan_id,))
        scan = cursor.fetchone()
        
        if not scan:
            logger.error(f"Scan #{scan_id} not found")
            return
        
        scan_type = scan['scan_type']
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            if 'subdomain' in scan_type:
                subdomains = self.get_subdomains(scan_id)
                if subdomains:
                    writer = csv.DictWriter(f, fieldnames=subdomains[0].keys())
                    writer.writeheader()
                    writer.writerows(subdomains)
            
            elif 'directory' in scan_type:
                directories = self.get_directories(scan_id)
                if directories:
                    writer = csv.DictWriter(f, fieldnames=directories[0].keys())
                    writer.writeheader()
                    writer.writerows(directories)
        
        logger.success(f"Exported results to {output_file}")
    
    def export_to_json(self, scan_id: int, output_file: Path):
        """
        Export scan results to JSON.
        
        Args:
            scan_id: Scan ID
            output_file: Output JSON file path
        """
        cursor = self.conn.cursor()
        cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
        scan = dict(cursor.fetchone())
        
        scan_type = scan['scan_type']
        
        data = {
            'scan_info': scan,
            'results': []
        }
        
        if 'subdomain' in scan_type:
            data['results'] = self.get_subdomains(scan_id)
        elif 'directory' in scan_type:
            data['results'] = self.get_directories(scan_id)
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        
        logger.success(f"Exported results to {output_file}")
    
    def close(self):
        """Close database connection."""
        if self.conn:
            self.conn.close()
            logger.debug("Database connection closed")
