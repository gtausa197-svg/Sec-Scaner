"""
Automated Setup Installer for Security Scanner
Automatically installs dependencies and sets up the environment
"""

import subprocess
import sys
import os
from pathlib import Path
import urllib.request
import platform

class SetupInstaller:
    """Automated installer for security scanner dependencies"""
    
    def __init__(self):
        self.project_root = Path(__file__).parent
        self.requirements_file = self.project_root / "requirements.txt"
        self.wordlists_dir = self.project_root / "wordlists"
        self.outputs_dir = self.project_root / "outputs"
        self.logs_dir = self.project_root / "logs"
        
    def print_banner(self):
        """Print setup banner"""
        print("=" * 60)
        print("  Security Scanner - Automated Setup Installer")
        print("=" * 60)
        print()
        
    def check_python_version(self):
        """Check if Python version is compatible"""
        print("[*] Checking Python version...")
        version = sys.version_info
        
        if version.major < 3 or (version.major == 3 and version.minor < 8):
            print(f"[!] Error: Python 3.8+ required. You have {version.major}.{version.minor}")
            return False
        
        print(f"[✓] Python {version.major}.{version.minor}.{version.micro} detected")
        return True
        
    def upgrade_pip(self):
        """Upgrade pip to latest version"""
        print("\n[*] Upgrading pip...")
        try:
            subprocess.check_call([
                sys.executable, "-m", "pip", "install", "--upgrade", "pip"
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print("[✓] pip upgraded successfully")
            return True
        except subprocess.CalledProcessError:
            print("[!] Warning: Could not upgrade pip (continuing anyway)")
            return True
            
    def install_requirements(self):
        """Install all requirements from requirements.txt"""
        print("\n[*] Installing dependencies from requirements.txt...")
        print("    This may take a few minutes...")
        
        if not self.requirements_file.exists():
            print(f"[!] Error: {self.requirements_file} not found")
            return False
            
        try:
            subprocess.check_call([
                sys.executable, "-m", "pip", "install", "-r", 
                str(self.requirements_file)
            ])
            print("[✓] All dependencies installed successfully")
            return True
        except subprocess.CalledProcessError as e:
            print(f"[!] Error installing dependencies: {e}")
            return False
            
    def create_directories(self):
        """Create necessary directories"""
        print("\n[*] Creating necessary directories...")
        
        directories = [
            self.wordlists_dir,
            self.outputs_dir,
            self.logs_dir,
            self.project_root / "active_recon",
            self.project_root / "passive_recon",
            self.project_root / "reporting",
            self.project_root / "reporting" / "templates"
        ]
        
        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)
            print(f"[✓] Created: {directory.name}/")
            
        return True
        
    def download_wordlists(self):
        """Download wordlists if they don't exist"""
        print("\n[*] Checking wordlists...")
        
        wordlists = {
            "subdomains-top1000.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
            "directories-common.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"
        }
        
        for filename, url in wordlists.items():
            filepath = self.wordlists_dir / filename
            
            if filepath.exists():
                print(f"[✓] {filename} already exists")
                continue
                
            try:
                print(f"[*] Downloading {filename}...")
                urllib.request.urlretrieve(url, filepath)
                print(f"[✓] Downloaded {filename}")
            except Exception as e:
                print(f"[!] Warning: Could not download {filename}: {e}")
                # Create minimal wordlist
                self._create_minimal_wordlist(filepath, filename)
                
        return True
        
    def _create_minimal_wordlist(self, filepath, filename):
        """Create minimal wordlist if download fails"""
        print(f"[*] Creating minimal {filename}...")
        
        if "subdomain" in filename:
            items = ["www", "mail", "ftp", "admin", "api", "dev", "staging", 
                    "test", "portal", "vpn", "remote", "blog", "shop", "store"]
        else:  # directories
            items = ["admin", "login", "api", "backup", "config", "test", 
                    "private", "public", "files", "uploads", "images", "css", "js"]
        
        with open(filepath, 'w') as f:
            f.write('\n'.join(items))
        
        print(f"[✓] Created minimal {filename}")
        
    def verify_installation(self):
        """Verify critical packages are installed"""
        print("\n[*] Verifying installation...")
        
        critical_packages = [
            "dns.resolver",
            "aiohttp",
            "requests",
            "rich",
            "yaml",
            "bs4",
            "OpenSSL",
            "cryptography",
            "jinja2"
        ]
        
        failed = []
        
        for package in critical_packages:
            try:
                __import__(package)
                print(f"[✓] {package}")
            except ImportError:
                print(f"[✗] {package} - FAILED")
                failed.append(package)
                
        if failed:
            print(f"\n[!] Failed to import: {', '.join(failed)}")
            return False
            
        print("\n[✓] All critical packages verified")
        return True
        
    def check_nmap(self):
        """Check if nmap is installed on system"""
        print("\n[*] Checking for nmap installation...")
        
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["where", "nmap"], 
                                      capture_output=True, text=True)
            else:
                result = subprocess.run(["which", "nmap"], 
                                      capture_output=True, text=True)
            
            if result.returncode == 0:
                print("[✓] nmap is installed")
                return True
            else:
                print("[!] Warning: nmap not found on system")
                print("    Port scanning will use Python implementation")
                print("    For better performance, install nmap:")
                if platform.system() == "Windows":
                    print("    Download from: https://nmap.org/download.html")
                else:
                    print("    sudo apt-get install nmap  # Debian/Ubuntu")
                    print("    sudo yum install nmap      # RedHat/CentOS")
                return False
        except Exception as e:
            print(f"[!] Could not check for nmap: {e}")
            return False
            
    def run(self):
        """Run complete setup process"""
        self.print_banner()
        
        steps = [
            ("Checking Python version", self.check_python_version),
            ("Upgrading pip", self.upgrade_pip),
            ("Installing requirements", self.install_requirements),
            ("Creating directories", self.create_directories),
            ("Downloading wordlists", self.download_wordlists),
            ("Verifying installation", self.verify_installation),
            ("Checking nmap", self.check_nmap)
        ]
        
        for step_name, step_func in steps:
            if not step_func():
                if step_name in ["Checking Python version", "Installing requirements", "Verifying installation"]:
                    print(f"\n[✗] Setup failed at: {step_name}")
                    return False
                    
        print("\n" + "=" * 60)
        print("  ✓ Setup completed successfully!")
        print("=" * 60)
        print("\nYou can now run the scanner:")
        print("  python main.py -d example.com -m passive")
        print("\nFor help:")
        print("  python main.py --help")
        print()
        
        return True


if __name__ == "__main__":
    installer = SetupInstaller()
    success = installer.run()
    sys.exit(0 if success else 1)
