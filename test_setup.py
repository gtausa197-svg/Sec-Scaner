"""
Quick test script to verify the security scanner setup.
"""

import sys
from pathlib import Path

def test_imports():
    """Test that all required modules can be imported."""
    print("Testing imports...")
    
    try:
        import dns.resolver
        print("✓ dnspython")
    except ImportError as e:
        print(f"✗ dnspython: {e}")
        return False
    
    try:
        import aiohttp
        print("✓ aiohttp")
    except ImportError as e:
        print(f"✗ aiohttp: {e}")
        return False
    
    try:
        import requests
        print("✓ requests")
    except ImportError as e:
        print(f"✗ requests: {e}")
        return False
    
    try:
        from rich.console import Console
        print("✓ rich")
    except ImportError as e:
        print(f"✗ rich: {e}")
        return False
    
    try:
        import yaml
        print("✓ pyyaml")
    except ImportError as e:
        print(f"✗ pyyaml: {e}")
        return False
    
    try:
        import aiodns
        print("✓ aiodns")
    except ImportError as e:
        print(f"✗ aiodns: {e}")
        return False
    
    print("\nAll imports successful!")
    return True


def test_config():
    """Test configuration loading."""
    print("\nTesting configuration...")
    
    try:
        from config import get_config
        config = get_config()
        print(f"✓ Config loaded")
        print(f"  - Max workers: {config.max_workers}")
        print(f"  - DNS timeout: {config.dns_timeout}")
        print(f"  - Output dir: {config.output_dir}")
        return True
    except Exception as e:
        print(f"✗ Config error: {e}")
        return False


def test_wordlists():
    """Test that wordlists exist."""
    print("\nTesting wordlists...")
    
    wordlists = [
        "wordlists/subdomains-top1000.txt",
        "wordlists/directories-common.txt"
    ]
    
    all_exist = True
    for wl in wordlists:
        path = Path(wl)
        if path.exists():
            lines = len(path.read_text().strip().split('\n'))
            print(f"✓ {wl} ({lines} entries)")
        else:
            print(f"✗ {wl} not found")
            all_exist = False
    
    return all_exist


def test_modules():
    """Test that custom modules load."""
    print("\nTesting custom modules...")
    
    try:
        from logger import get_logger
        logger = get_logger()
        print("✓ logger")
    except Exception as e:
        print(f"✗ logger: {e}")
        return False
    
    try:
        from console_ui import get_console_ui
        ui = get_console_ui()
        print("✓ console_ui")
    except Exception as e:
        print(f"✗ console_ui: {e}")
        return False
    
    try:
        from database import Database
        print("✓ database")
    except Exception as e:
        print(f"✗ database: {e}")
        return False
    
    try:
        from passive_recon import PassiveReconAggregator
        print("✓ passive_recon")
    except Exception as e:
        print(f"✗ passive_recon: {e}")
        return False
    
    try:
        from active_recon import ActiveSubdomainScanner, DirectoryScanner
        print("✓ active_recon")
    except Exception as e:
        print(f"✗ active_recon: {e}")
        return False
    
    return True


def main():
    """Run all tests."""
    print("="*60)
    print("SecScanner - Setup Verification")
    print("="*60)
    
    tests = [
        ("Imports", test_imports),
        ("Configuration", test_config),
        ("Wordlists", test_wordlists),
        ("Modules", test_modules),
    ]
    
    results = {}
    for name, test_func in tests:
        try:
            results[name] = test_func()
        except Exception as e:
            print(f"\n✗ {name} test failed: {e}")
            results[name] = False
    
    print("\n" + "="*60)
    print("Test Summary")
    print("="*60)
    
    for name, passed in results.items():
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{status} - {name}")
    
    all_passed = all(results.values())
    
    print("\n" + "="*60)
    if all_passed:
        print("✓ All tests passed! Scanner is ready to use.")
        print("\nTry running:")
        print("  python main.py -d example.com -m passive")
    else:
        print("✗ Some tests failed. Please install missing dependencies:")
        print("  pip install -r requirements.txt")
    print("="*60)
    
    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())
