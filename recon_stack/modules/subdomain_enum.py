"""
Subdomain Enumeration Module
Implements subdomain discovery using multiple techniques.
Equivalent to amass, crt.sh, and subfinder functionality.
"""
import concurrent.futures
import socket
from datetime import datetime
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

import dns.resolver
import requests

from ..logging_config import get_module_logger
from ..types import SubdomainEnumerationResults


class SubdomainEnumerator:
    """
    Enumerates subdomains using various techniques.
    Implements functionality similar to amass, crt.sh, and subfinder.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize subdomain enumerator.
        
        Args:
            target_domain: Target domain to enumerate subdomains for (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = self._extract_domain(target_domain)
        self.logger = get_module_logger("subdomain_enum")
        
        # Common subdomain wordlist
        self.common_subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk', 'ns2',
            'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test', 'ns', 'blog',
            'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn', 'ns3', 'mail2', 'new',
            'mysql', 'old', 'www1', 'beta', 'api', 'staging', 'app', 'media', 'support',
            'secure', 'shop', 'demo', 'test1', 'mail1', 'sites', 'proxy', 'cdn', 'stats',
            'dns2', 'api1', 'www3', 'dns1', 'intranet', 'portal', 'video', 'smtp2', 'mail3',
            'search', 'staging2', 'ns4', 'mail4', 'www4', 'app1', 'app2', 'app3', 'app4',
            'dev1', 'dev2', 'dev3', 'dev4', 'test2', 'test3', 'test4', 'test5', 'test6',
            'test7', 'test8', 'test9', 'test10', 'stage', 'stage1', 'stage2', 'stage3',
            'preview', 'preview1', 'preview2', 'preview3', 'demo1', 'demo2', 'demo3',
            'sandbox', 'sandbox1', 'sandbox2', 'sandbox3', 'uat', 'uat1', 'uat2', 'uat3'
        ]
        
        # Certificate transparency sources
        self.cert_sources = [
            "https://crt.sh/?q=%.{domain}&output=json",
            "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
            "https://dns.bufferover.run/dns?q=.{domain}&type=ANY"
        ]
    
    def _extract_domain(self, target: str) -> str:
        """
        Extract domain name from URL or return domain as-is.
        
        Args:
            target: URL or domain name
            
        Returns:
            Clean domain name
        """
        # If it looks like a URL, parse it
        if target.startswith(('http://', 'https://', 'ftp://', 'ftps://')):
            try:
                parsed = urlparse(target)
                domain = parsed.netloc
                # Remove port if present
                if ':' in domain:
                    domain = domain.split(':')[0]
                return domain
            except Exception:
                # If parsing fails, return original
                return target
        
        # If it's already a domain, return as-is
        return target
    
    def run(self) -> SubdomainEnumerationResults:
        """
        Execute subdomain enumeration.
        
        Returns:
            SubdomainEnumerationResults containing subdomain enumeration results
        """
        self.logger.info(f"Starting subdomain enumeration for {self.target_domain}")
        
        results: SubdomainEnumerationResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "subdomains": [],
            "enumeration_methods": {},
            "summary": {}
        }
        
        try:
            # DNS bruteforce
            results["enumeration_methods"]["dns_bruteforce"] = self._dns_bruteforce()
            
            # Certificate transparency
            results["enumeration_methods"]["cert_transparency"] = self._certificate_transparency()
            
            # Search engines (basic implementation)
            results["enumeration_methods"]["search_engines"] = self._search_engine_enum()
            
            # DNS zone transfer attempt
            results["enumeration_methods"]["zone_transfer"] = self._attempt_zone_transfer()
            
            # Combine all results
            all_subdomains = set()
            for method, subdomains in results["enumeration_methods"].items():
                if isinstance(subdomains, list):
                    all_subdomains.update(subdomains)
            
            results["subdomains"] = sorted(list(all_subdomains))
            
            # Generate summary
            results["summary"] = self._generate_summary(results)
            
            self.logger.info(f"Subdomain enumeration completed. Found {len(results['subdomains'])} subdomains")
            
        except Exception as e:
            self.logger.error(f"Subdomain enumeration failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}
        
        return results
    
    def _dns_bruteforce(self) -> List[str]:
        """
        Perform DNS bruteforce enumeration.
        
        Returns:
            List of discovered subdomains
        """
        self.logger.info("Performing DNS bruteforce enumeration")
        discovered_subdomains = []
        
        def check_subdomain(subdomain):
            try:
                full_domain = f"{subdomain}.{self.target_domain}"
                socket.gethostbyname(full_domain)
                self.logger.debug(f"Found subdomain: {full_domain}")
                return full_domain
            except socket.gaierror:
                return None
        
        # Use thread pool for concurrent DNS lookups
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = [executor.submit(check_subdomain, sub) for sub in self.common_subdomains]
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    discovered_subdomains.append(result)
        
        return discovered_subdomains
    
    def _certificate_transparency(self) -> List[str]:
        """
        Query certificate transparency logs.
        
        Returns:
            List of discovered subdomains
        """
        self.logger.info("Querying certificate transparency logs")
        discovered_subdomains = []
        
        for source_url in self.cert_sources:
            try:
                if "crt.sh" in source_url:
                    url = source_url.format(domain=self.target_domain)
                    response = requests.get(url, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        for cert in data:
                            if 'name_value' in cert:
                                names = cert['name_value'].split('\n')
                                for name in names:
                                    name = name.strip()
                                    if name.endswith(f".{self.target_domain}") and name != self.target_domain:
                                        discovered_subdomains.append(name)
                
                elif "certspotter" in source_url:
                    url = source_url.format(domain=self.target_domain)
                    response = requests.get(url, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        for cert in data:
                            if 'dns_names' in cert:
                                for dns_name in cert['dns_names']:
                                    if dns_name.endswith(f".{self.target_domain}") and dns_name != self.target_domain:
                                        discovered_subdomains.append(dns_name)
                
                elif "bufferover" in source_url:
                    url = source_url.format(domain=self.target_domain)
                    response = requests.get(url, timeout=10)
                    
                    if response.status_code == 200:
                        data = response.json()
                        if 'RDNS' in data:
                            for record in data['RDNS']:
                                if record.endswith(f".{self.target_domain}") and record != self.target_domain:
                                    discovered_subdomains.append(record)
                
            except Exception as e:
                self.logger.warning(f"Certificate transparency query failed for {source_url}: {str(e)}")
        
        return list(set(discovered_subdomains))
    
    def _search_engine_enum(self) -> List[str]:
        """
        Basic search engine enumeration (simplified implementation).
        
        Returns:
            List of discovered subdomains
        """
        self.logger.info("Performing search engine enumeration")
        discovered_subdomains = []
        
        # This is a simplified implementation
        # In a real scenario, you would use APIs like Google Custom Search, Bing Search API, etc.
        search_queries = [
            f"site:{self.target_domain}",
            f"site:*.{self.target_domain}",
            f"inurl:{self.target_domain}"
        ]
        
        # For demonstration, we'll just return some common patterns
        # In practice, you would parse search results
        common_patterns = [
            f"www.{self.target_domain}",
            f"mail.{self.target_domain}",
            f"ftp.{self.target_domain}",
            f"dev.{self.target_domain}",
            f"staging.{self.target_domain}",
            f"test.{self.target_domain}",
            f"api.{self.target_domain}",
            f"admin.{self.target_domain}",
            f"blog.{self.target_domain}",
            f"shop.{self.target_domain}"
        ]
        
        # Check which patterns actually resolve
        for pattern in common_patterns:
            try:
                socket.gethostbyname(pattern)
                discovered_subdomains.append(pattern)
            except socket.gaierror:
                pass
        
        return discovered_subdomains
    
    def _attempt_zone_transfer(self) -> Dict[str, Any]:
        """
        Attempt DNS zone transfer.
        
        Returns:
            Dict containing zone transfer results
        """
        self.logger.info("Attempting DNS zone transfer")
        
        result = {
            "successful": False,
            "nameservers": [],
            "subdomains": [],
            "error": None
        }
        
        try:
            # Get nameservers
            nameservers = dns.resolver.resolve(self.target_domain, 'NS')
            ns_list = [str(ns) for ns in nameservers]
            result["nameservers"] = ns_list
            
            # Attempt zone transfer for each nameserver
            for ns in ns_list:
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.nameservers = [ns]
                    
                    # Try to get all records
                    records = resolver.resolve(self.target_domain, 'AXFR')
                    
                    for record in records:
                        if hasattr(record, 'target') and str(record.target).endswith(f".{self.target_domain}"):
                            result["subdomains"].append(str(record.target))
                    
                    result["successful"] = True
                    self.logger.info(f"Zone transfer successful from {ns}")
                    break
                    
                except Exception as e:
                    self.logger.debug(f"Zone transfer failed for {ns}: {str(e)}")
                    continue
            
            if not result["successful"]:
                result["error"] = "Zone transfer not allowed or failed for all nameservers"
        
        except Exception as e:
            self.logger.warning(f"Zone transfer attempt failed: {str(e)}")
            result["error"] = str(e)
        
        return result
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of subdomain enumeration results.
        
        Args:
            results: Complete subdomain enumeration results
            
        Returns:
            Dict containing summary information
        """
        summary = {
            "total_subdomains": len(results.get("subdomains", [])),
            "methods_used": list(results.get("enumeration_methods", {}).keys()),
            "zone_transfer_successful": False,
            "development_subdomains": [],
            "production_subdomains": [],
            "risk_level": "Low"
        }
        
        # Check zone transfer results
        zone_transfer = results.get("enumeration_methods", {}).get("zone_transfer", {})
        summary["zone_transfer_successful"] = zone_transfer.get("successful", False)
        
        # Categorize subdomains
        subdomains = results.get("subdomains", [])
        dev_keywords = ['dev', 'development', 'staging', 'test', 'beta', 'preview', 'sandbox', 'uat']
        prod_keywords = ['www', 'mail', 'ftp', 'api', 'admin', 'blog', 'shop']
        
        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            
            if any(keyword in subdomain_lower for keyword in dev_keywords):
                summary["development_subdomains"].append(subdomain)
            elif any(keyword in subdomain_lower for keyword in prod_keywords):
                summary["production_subdomains"].append(subdomain)
        
        # Determine risk level
        if summary["zone_transfer_successful"]:
            summary["risk_level"] = "High"
        elif len(summary["development_subdomains"]) > 0:
            summary["risk_level"] = "Medium"
        
        return summary
