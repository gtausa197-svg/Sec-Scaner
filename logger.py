"""
Logging module for the security scanner.
Provides centralized logging with color-coded console output and file logging.
"""

import logging
import sys
from pathlib import Path
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Optional
from rich.logging import RichHandler
from config import get_config


class ColoredFormatter(logging.Formatter):
    """Custom formatter with colors for different log levels."""
    
    COLORS = {
        'DEBUG': '\033[36m',     # Cyan
        'INFO': '\033[32m',      # Green
        'WARNING': '\033[33m',   # Yellow
        'ERROR': '\033[31m',     # Red
        'CRITICAL': '\033[35m',  # Magenta
    }
    RESET = '\033[0m'
    
    def format(self, record):
        if hasattr(record, 'levelname'):
            levelname = record.levelname
            if levelname in self.COLORS:
                record.levelname = f"{self.COLORS[levelname]}{levelname}{self.RESET}"
        return super().format(record)


class Logger:
    """Centralized logger for the security scanner."""
    
    def __init__(self, name: str = "SecurityScanner", log_file: Optional[str] = None):
        """
        Initialize logger.
        
        Args:
            name: Logger name
            log_file: Optional log file path
        """
        self.config = get_config()
        self.logger = logging.getLogger(name)
        
        # Get log level from config
        log_level_str = self.config.get('logging', 'level', default='INFO')
        log_level = getattr(logging, log_level_str.upper(), logging.INFO)
        self.logger.setLevel(log_level)
        
        # Remove existing handlers
        self.logger.handlers.clear()
        
        # Console handler with rich formatting
        if self.config.console_colors_enabled:
            console_handler = RichHandler(
                rich_tracebacks=True,
                show_time=False,
                show_path=False
            )
        else:
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setFormatter(
                logging.Formatter('%(levelname)s - %(message)s')
            )
        
        console_handler.setLevel(log_level)
        self.logger.addHandler(console_handler)
        
        # File handler with rotation
        if self.config.get('logging', 'save_logs', default=True):
            log_dir = self.config.log_dir
            
            if log_file is None:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                log_file = log_dir / f"scan_{timestamp}.log"
            else:
                log_file = log_dir / log_file
            
            max_bytes = self.config.get('logging', 'max_log_size_mb', default=50) * 1024 * 1024
            backup_count = self.config.get('logging', 'backup_count', default=5)
            
            file_handler = RotatingFileHandler(
                log_file,
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding='utf-8'
            )
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(
                logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                    datefmt='%Y-%m-%d %H:%M:%S'
                )
            )
            self.logger.addHandler(file_handler)
    
    def debug(self, message: str):
        """Log debug message."""
        self.logger.debug(message)
    
    def info(self, message: str):
        """Log info message."""
        self.logger.info(message)
    
    def warning(self, message: str):
        """Log warning message."""
        self.logger.warning(message)
    
    def error(self, message: str):
        """Log error message."""
        self.logger.error(message)
    
    def critical(self, message: str):
        """Log critical message."""
        self.logger.critical(message)
    
    def success(self, message: str):
        """Log success message (as INFO with special prefix)."""
        self.logger.info(f"✓ {message}")
    
    def exception(self, message: str):
        """Log exception with traceback."""
        self.logger.exception(message)


# Global logger instance
_logger = None

def get_logger(name: str = "SecurityScanner", log_file: Optional[str] = None) -> Logger:
    """
    Get or create global logger instance.
    
    Args:
        name: Logger name
        log_file: Optional log file path
        
    Returns:
        Logger instance
    """
    global _logger
    if _logger is None:
        _logger = Logger(name, log_file)
    return _logger
