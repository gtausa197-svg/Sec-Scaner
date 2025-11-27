"""
Configuration management module for the security scanner.
Loads and manages settings from config.yaml and environment variables.
"""

import os
import yaml
from pathlib import Path
from typing import Dict, Any, List
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class Config:
    """Configuration manager for the security scanner."""
    
    def __init__(self, config_file: str = "config.yaml"):
        """
        Initialize configuration.
        
        Args:
            config_file: Path to the YAML configuration file
        """
        self.base_dir = Path(__file__).parent
        self.config_file = self.base_dir / config_file
        self.config = self._load_config()
        self._override_with_env()
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        if not self.config_file.exists():
            raise FileNotFoundError(f"Configuration file not found: {self.config_file}")
        
        with open(self.config_file, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    
    def _override_with_env(self):
        """Override configuration with environment variables."""
        # API keys from environment
        env_keys = {
            'VIRUSTOTAL_API_KEY': ('api_keys', 'virustotal'),
            'SECURITYTRAILS_API_KEY': ('api_keys', 'securitytrails'),
            'SHODAN_API_KEY': ('api_keys', 'shodan'),
            'CENSYS_API_ID': ('api_keys', 'censys_id'),
            'CENSYS_API_SECRET': ('api_keys', 'censys_secret'),
        }
        
        for env_var, (section, key) in env_keys.items():
            value = os.getenv(env_var)
            if value:
                self.config[section][key] = value
    
    def get(self, *keys, default=None) -> Any:
        """
        Get configuration value by nested keys.
        
        Args:
            *keys: Nested keys to traverse
            default: Default value if key not found
            
        Returns:
            Configuration value or default
        """
        value = self.config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return default
            if value is None:
                return default
        return value
    
    @property
    def api_keys(self) -> Dict[str, str]:
        """Get all API keys."""
        return self.config.get('api_keys', {})
    
    @property
    def max_workers(self) -> int:
        """Get maximum number of workers."""
        return self.get('scanner', 'max_workers', default=50)
    
    @property
    def dns_timeout(self) -> int:
        """Get DNS query timeout."""
        return self.get('scanner', 'dns_timeout', default=5)
    
    @property
    def http_timeout(self) -> int:
        """Get HTTP request timeout."""
        return self.get('scanner', 'http_timeout', default=10)
    
    @property
    def dns_servers(self) -> List[str]:
        """Get DNS servers list."""
        return self.get('scanner', 'subdomain', 'dns_servers', 
                       default=['8.8.8.8', '1.1.1.1'])
    
    @property
    def user_agents(self) -> List[str]:
        """Get user agents list."""
        return self.config.get('user_agents', [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        ])
    
    @property
    def output_dir(self) -> Path:
        """Get output directory path."""
        output_dir = Path(self.get('output', 'output_dir', default='outputs'))
        output_dir.mkdir(exist_ok=True)
        return output_dir
    
    @property
    def log_dir(self) -> Path:
        """Get log directory path."""
        log_dir = Path(self.get('logging', 'log_dir', default='logs'))
        log_dir.mkdir(exist_ok=True)
        return log_dir
    
    def get_wordlist_path(self, wordlist_name: str) -> Path:
        """
        Get full path to a wordlist file.
        
        Args:
            wordlist_name: Name or path of the wordlist
            
        Returns:
            Path to the wordlist file
        """
        wordlist_path = Path(wordlist_name)
        if not wordlist_path.is_absolute():
            wordlist_path = self.base_dir / wordlist_path
        return wordlist_path
    
    @property
    def subdomain_wordlist(self) -> Path:
        """Get subdomain wordlist path."""
        wordlist = self.get('scanner', 'subdomain', 'wordlist',
                          default='wordlists/subdomains-top1000.txt')
        return self.get_wordlist_path(wordlist)
    
    @property
    def directory_wordlist(self) -> Path:
        """Get directory wordlist path."""
        wordlist = self.get('scanner', 'directory', 'wordlist',
                          default='wordlists/directories-common.txt')
        return self.get_wordlist_path(wordlist)
    
    @property
    def passive_enabled(self) -> bool:
        """Check if passive reconnaissance is enabled."""
        return self.get('passive_recon', 'enabled', default=True)
    
    @property
    def console_colors_enabled(self) -> bool:
        """Check if console colors are enabled."""
        return self.get('console', 'use_colors', default=True)
    
    @property
    def show_banner(self) -> bool:
        """Check if banner should be shown."""
        return self.get('console', 'show_banner', default=True)


# Global configuration instance
_config = None

def get_config(config_file: str = "config.yaml") -> Config:
    """
    Get or create global configuration instance.
    
    Args:
        config_file: Path to configuration file
        
    Returns:
        Config instance
    """
    global _config
    if _config is None:
        _config = Config(config_file)
    return _config
