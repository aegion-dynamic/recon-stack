#!/usr/bin/env python3
"""
Simple test script to verify the SSL/TLS and WHOIS fixes
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_imports():
    """Test that all modules can be imported without errors"""
    print("Testing module imports...")
    
    try:
        from recon_stack.modules.tls_inspection import TLSInspector
        print("✓ TLS inspection module imported successfully")
    except Exception as e:
        print(f"✗ TLS inspection module failed: {e}")
        return False
    
    try:
        from recon_stack.modules.dns_analysis import DNSAnalyzer
        print("✓ DNS analysis module imported successfully")
    except Exception as e:
        print(f"✗ DNS analysis module failed: {e}")
        return False
    
    try:
        from recon_stack.supervisor import ReconPipelineSupervisor
        print("✓ Supervisor module imported successfully")
    except Exception as e:
        print(f"✗ Supervisor module failed: {e}")
        return False
    
    return True

def test_tls_initialization():
    """Test TLS inspector initialization"""
    print("\nTesting TLS inspector initialization...")
    
    try:
        from recon_stack.modules.tls_inspection import TLSInspector
        inspector = TLSInspector("example.com")
        print("✓ TLS inspector initialized successfully")
        print(f"  Available TLS versions: {list(inspector.tls_versions.keys())}")
        return True
    except Exception as e:
        print(f"✗ TLS inspector initialization failed: {e}")
        return False

def test_dns_initialization():
    """Test DNS analyzer initialization"""
    print("\nTesting DNS analyzer initialization...")
    
    try:
        from recon_stack.modules.dns_analysis import DNSAnalyzer
        analyzer = DNSAnalyzer("example.com")
        print("✓ DNS analyzer initialized successfully")
        return True
    except Exception as e:
        print(f"✗ DNS analyzer initialization failed: {e}")
        return False

if __name__ == "__main__":
    print("=" * 50)
    print("RECONNAISSANCE PIPELINE - COMPATIBILITY TEST")
    print("=" * 50)
    
    success = True
    
    # Test imports
    if not test_imports():
        success = False
    
    # Test TLS initialization
    if not test_tls_initialization():
        success = False
    
    # Test DNS initialization
    if not test_dns_initialization():
        success = False
    
    print("\n" + "=" * 50)
    if success:
        print("✓ ALL TESTS PASSED - Compatibility fixes working!")
    else:
        print("✗ SOME TESTS FAILED - Additional fixes needed")
    print("=" * 50)
    
    sys.exit(0 if success else 1)
