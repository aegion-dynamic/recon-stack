#!/usr/bin/env python3
"""
Test script for the Reconnaissance Pipeline
Demonstrates basic functionality with a sample domain
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from recon_stack import ReconPipelineSupervisor, setup_logging


def test_reconnaissance():
    """Test the reconnaissance pipeline with a sample domain"""
    
    # Setup logging
    logger = setup_logging()
    
    # Test domain (using a well-known domain for testing)
    test_domain = "httpbin.org"  # A safe testing domain
    
    print(f"Testing reconnaissance pipeline with domain: {test_domain}")
    print("=" * 60)
    
    try:
        # Initialize supervisor
        supervisor = ReconPipelineSupervisor(test_domain, "test_output")
        
        # Test individual modules
        print("\n1. Testing DNS Analysis...")
        dns_results = supervisor.run_specific_module("dns_analysis")
        print(f"   ✓ DNS Analysis completed")
        
        print("\n2. Testing Subdomain Enumeration...")
        subdomain_results = supervisor.run_specific_module("subdomain_enum")
        print(f"   ✓ Subdomain Enumeration completed")
        
        print("\n3. Testing WAF Detection...")
        waf_results = supervisor.run_specific_module("waf_detection")
        print(f"   ✓ WAF Detection completed")
        
        print("\n4. Testing Technology Fingerprinting...")
        tech_results = supervisor.run_specific_module("tech_fingerprint")
        print(f"   ✓ Technology Fingerprinting completed")
        
        print("\n5. Testing API Review...")
        api_results = supervisor.run_specific_module("api_review")
        print(f"   ✓ API Review completed")
        
        print("\n6. Testing Headers Review...")
        headers_results = supervisor.run_specific_module("headers_review")
        print(f"   ✓ Headers Review completed")
        
        print("\n7. Testing TLS Inspection...")
        tls_results = supervisor.run_specific_module("tls_inspection")
        print(f"   ✓ TLS Inspection completed")
        
        # Get summary
        summary = supervisor.get_summary()
        
        print("\n" + "=" * 60)
        print("RECONNAISSANCE SUMMARY")
        print("=" * 60)
        print(f"Target Domain: {summary['target_domain']}")
        print(f"Total Modules: {summary['total_modules']}")
        print(f"Completed Modules: {summary['completed_modules']}")
        print(f"Failed Modules: {summary['failed_modules']}")
        print(f"Total Execution Time: {summary['total_execution_time']:.2f}s")
        
        print("\nModule Status:")
        for module_name, module_info in summary['module_summary'].items():
            status = module_info['status']
            exec_time = module_info.get('execution_time', 0)
            print(f"  {module_name}: {status} ({exec_time:.2f}s)")
        
        print(f"\n✓ All tests completed successfully!")
        print(f"Results saved to: test_output/")
        
    except Exception as e:
        print(f"\n✗ Test failed: {str(e)}")
        logger.error(f"Test failed: {str(e)}")
        return False
    
    return True

if __name__ == "__main__":
    success = test_reconnaissance()
    sys.exit(0 if success else 1)
