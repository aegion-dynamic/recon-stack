"""
WAF and CDN Detection Module
Implements Web Application Firewall and Content Delivery Network detection.
Equivalent to wafw00f functionality.
"""
import re
import socket
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from ..logging_config import get_module_logger
from ..types import WAFDetectionResults, WAFResponse, TestedURL


class WAFDetector:
    """
    Detects Web Application Firewalls and Content Delivery Networks.
    Implements functionality similar to wafw00f.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize WAF detector.
        
        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = self._extract_domain(target_domain)
        self.logger = get_module_logger("waf_detection")
        
        # WAF signatures and detection patterns
        self.waf_signatures = {
            "Cloudflare": {
                "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
                "server": ["cloudflare"],
                "patterns": [r"cf-ray", r"cloudflare"]
            },
            "AWS WAF": {
                "headers": ["x-amz-cf-id", "x-amz-cf-pop"],
                "server": ["cloudfront"],
                "patterns": [r"x-amz-cf-id", r"cloudfront"]
            },
            "Akamai": {
                "headers": ["akamai-origin-hop", "akamai-request-id"],
                "server": ["akamai"],
                "patterns": [r"akamai"]
            },
            "Incapsula": {
                "headers": ["x-iinfo", "x-cdn"],
                "server": ["incap"],
                "patterns": [r"incap", r"incapsula"]
            },
            "Sucuri": {
                "headers": ["x-sucuri-id", "x-sucuri-cache"],
                "server": ["sucuri"],
                "patterns": [r"sucuri"]
            },
            "Barracuda": {
                "headers": ["barracuda"],
                "server": ["barracuda"],
                "patterns": [r"barracuda"]
            },
            "F5 BIG-IP": {
                "headers": ["x-f5-*"],
                "server": ["bigip"],
                "patterns": [r"bigip", r"f5"]
            },
            "ModSecurity": {
                "headers": ["x-modsecurity"],
                "server": ["mod_security"],
                "patterns": [r"mod_security"]
            }
        }
        
        # CDN detection patterns
        self.cdn_patterns = {
            "Cloudflare": ["cloudflare.com", "cf-ray"],
            "AWS CloudFront": ["cloudfront.net", "x-amz-cf-id"],
            "Akamai": ["akamai.net", "akamaihd.net"],
            "Fastly": ["fastly.com", "fastly.net"],
            "KeyCDN": ["keycdn.com"],
            "MaxCDN": ["maxcdn.com"],
            "Incapsula": ["incapdns.net"],
            "Sucuri": ["sucuri.net"]
        }
    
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
    
    def run(self) -> WAFDetectionResults:
        """
        Execute WAF and CDN detection.
        
        Returns:
            WAFDetectionResults containing WAF and CDN detection results
        """
        self.logger.info(f"Starting WAF and CDN detection for {self.target_domain}")
        
        results: WAFDetectionResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "waf_detected": False,
            "waf_type": None,
            "waf_responses": [],
            "tested_urls": [],
            "cdn_detected": False,
            "cdn_type": None,
            "summary": {}
        }
        
        try:
            # HTTP response analysis
            http_response = self._analyze_http_response()
            
            # Error page analysis
            error_pages = self._analyze_error_pages()
            
            # Header analysis
            header_analysis = self._analyze_headers()
            
            # Server fingerprinting
            server_fingerprint = self._server_fingerprint()
            
            # Determine WAF/CDN presence
            waf_result = self._determine_waf_presence({
                "http_response": http_response,
                "error_pages": error_pages,
                "header_analysis": header_analysis,
                "server_fingerprint": server_fingerprint
            })
            results["waf_detected"] = waf_result["detected"]
            results["waf_type"] = waf_result["type"]
            
            cdn_result = self._determine_cdn_presence({
                "http_response": http_response,
                "error_pages": error_pages,
                "header_analysis": header_analysis,
                "server_fingerprint": server_fingerprint
            })
            results["cdn_detected"] = cdn_result["detected"]
            results["cdn_type"] = cdn_result["type"]
            
            # Extract WAF responses and tested URLs from error pages
            if "waf_responses" in error_pages:
                results["waf_responses"] = error_pages["waf_responses"]
            if "tested_urls" in error_pages:
                results["tested_urls"] = error_pages["tested_urls"]
            
            # Generate summary
            results["summary"] = self._generate_summary(results)
            
            self.logger.info(f"WAF/CDN detection completed. WAF: {results['waf_detected']}, CDN: {results['cdn_detected']}")
            
        except Exception as e:
            self.logger.error(f"WAF/CDN detection failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}
        
        return results
    
    def _analyze_http_response(self) -> Dict[str, Any]:
        """
        Analyze HTTP response for WAF/CDN indicators.
        
        Returns:
            Dict containing HTTP response analysis
        """
        self.logger.info("Analyzing HTTP response")
        
        response_info = {
            "status_code": None,
            "headers": {},
            "server": None,
            "waf_indicators": [],
            "cdn_indicators": []
        }
        
        try:
            # Make HTTP request
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10, allow_redirects=True)
            
            response_info["status_code"] = response.status_code
            response_info["headers"] = dict(response.headers)
            response_info["server"] = response.headers.get("server", "").lower()
            
            # Check for WAF indicators in headers
            for waf_name, waf_info in self.waf_signatures.items():
                for header in waf_info["headers"]:
                    if header in response.headers:
                        response_info["waf_indicators"].append({
                            "waf": waf_name,
                            "indicator": header,
                            "value": response.headers[header]
                        })
            
            # Check for CDN indicators
            for cdn_name, cdn_patterns in self.cdn_patterns.items():
                for pattern in cdn_patterns:
                    for header_name, header_value in response.headers.items():
                        if pattern.lower() in header_value.lower() or pattern.lower() in header_name.lower():
                            response_info["cdn_indicators"].append({
                                "cdn": cdn_name,
                                "indicator": pattern,
                                "location": f"{header_name}: {header_value}"
                            })
            
        except Exception as e:
            self.logger.warning(f"HTTP response analysis failed: {str(e)}")
            response_info["error"] = str(e)
        
        return response_info
    
    def _analyze_error_pages(self) -> Dict[str, Any]:
        """
        Analyze error pages for WAF signatures.
        
        Returns:
            Dict containing error page analysis
        """
        self.logger.info("Analyzing error pages")
        
        error_analysis = {
            "tested_urls": [],
            "waf_responses": [],
            "blocked_patterns": []
        }
        
        # Test various malicious patterns
        test_payloads = [
            "../../../etc/passwd",
            "<script>alert('xss')</script>",
            "' OR '1'='1",
            "UNION SELECT * FROM users",
            "../../../windows/system32/drivers/etc/hosts",
            "<?php system($_GET['cmd']); ?>",
            "javascript:alert('xss')",
            "eval(",
            "base64_decode(",
            "file_get_contents("
        ]
        
        for payload in test_payloads:
            try:
                url = f"https://{self.target_domain}/{payload}"
                response = requests.get(url, timeout=5, allow_redirects=False)
                
                error_analysis["tested_urls"].append({
                    "url": url,
                    "status_code": response.status_code,
                    "response_length": len(response.text)
                })
                
                # Check for WAF-specific error responses
                response_text = response.text.lower()
                
                waf_error_patterns = {
                    "Cloudflare": ["cloudflare", "cf-ray", "checking your browser"],
                    "AWS WAF": ["aws waf", "cloudfront", "access denied"],
                    "Akamai": ["akamai", "access denied"],
                    "Incapsula": ["incapsula", "incap"],
                    "Sucuri": ["sucuri", "access denied"],
                    "Barracuda": ["barracuda", "blocked"],
                    "F5 BIG-IP": ["bigip", "f5", "access denied"]
                }
                
                for waf_name, patterns in waf_error_patterns.items():
                    if any(pattern in response_text for pattern in patterns):
                        error_analysis["waf_responses"].append({
                            "waf": waf_name,
                            "payload": payload,
                            "status_code": response.status_code,
                            "indicators": [p for p in patterns if p in response_text]
                        })
                
                # Check for generic blocking patterns
                blocking_patterns = [
                    "access denied", "blocked", "forbidden", "not allowed",
                    "security", "firewall", "protection", "malicious"
                ]
                
                for pattern in blocking_patterns:
                    if pattern in response_text:
                        error_analysis["blocked_patterns"].append({
                            "pattern": pattern,
                            "payload": payload,
                            "status_code": response.status_code
                        })
                
            except Exception as e:
                self.logger.debug(f"Error page test failed for payload {payload}: {str(e)}")
        
        return error_analysis
    
    def _analyze_headers(self) -> Dict[str, Any]:
        """
        Analyze HTTP headers for WAF/CDN signatures.
        
        Returns:
            Dict containing header analysis
        """
        self.logger.info("Analyzing HTTP headers")
        
        header_analysis = {
            "security_headers": [],
            "waf_headers": [],
            "cdn_headers": [],
            "custom_headers": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.head(url, timeout=10)
            
            headers = dict(response.headers)
            
            # Categorize headers
            security_headers = [
                "x-frame-options", "x-content-type-options", "x-xss-protection",
                "strict-transport-security", "content-security-policy", "referrer-policy"
            ]
            
            for header_name, header_value in headers.items():
                header_lower = header_name.lower()
                
                # Security headers
                if header_lower in security_headers:
                    header_analysis["security_headers"].append({
                        "header": header_name,
                        "value": header_value,
                        "present": True
                    })
                
                # WAF-specific headers
                for waf_name, waf_info in self.waf_signatures.items():
                    for waf_header in waf_info["headers"]:
                        if waf_header.lower() in header_lower:
                            header_analysis["waf_headers"].append({
                                "waf": waf_name,
                                "header": header_name,
                                "value": header_value
                            })
                
                # CDN-specific headers
                for cdn_name, cdn_patterns in self.cdn_patterns.items():
                    for pattern in cdn_patterns:
                        if pattern.lower() in header_lower or pattern.lower() in header_value.lower():
                            header_analysis["cdn_headers"].append({
                                "cdn": cdn_name,
                                "header": header_name,
                                "value": header_value,
                                "pattern": pattern
                            })
                
                # Custom/unusual headers
                if not any(common in header_lower for common in [
                    "content-", "cache-", "x-", "server", "date", "connection"
                ]):
                    header_analysis["custom_headers"].append({
                        "header": header_name,
                        "value": header_value
                    })
        
        except Exception as e:
            self.logger.warning(f"Header analysis failed: {str(e)}")
            header_analysis["error"] = str(e)
        
        return header_analysis
    
    def _server_fingerprint(self) -> Dict[str, Any]:
        """
        Perform server fingerprinting.
        
        Returns:
            Dict containing server fingerprint information
        """
        self.logger.info("Performing server fingerprinting")
        
        fingerprint = {
            "server_header": None,
            "powered_by": None,
            "server_software": None,
            "os_indicators": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10)
            
            headers = dict(response.headers)
            
            # Server header
            fingerprint["server_header"] = headers.get("server", "")
            
            # X-Powered-By header
            fingerprint["powered_by"] = headers.get("x-powered-by", "")
            
            # Determine server software
            server_header = fingerprint["server_header"].lower()
            powered_by = fingerprint["powered_by"].lower()
            
            server_indicators = {
                "nginx": ["nginx"],
                "apache": ["apache", "httpd"],
                "iis": ["microsoft-iis", "iis"],
                "cloudflare": ["cloudflare"],
                "cloudfront": ["cloudfront"],
                "akamai": ["akamai"]
            }
            
            for software, indicators in server_indicators.items():
                if any(indicator in server_header or indicator in powered_by for indicator in indicators):
                    fingerprint["server_software"] = software
                    break
            
            # OS indicators
            os_patterns = {
                "linux": ["linux", "ubuntu", "centos", "debian"],
                "windows": ["windows", "microsoft"],
                "freebsd": ["freebsd"],
                "openbsd": ["openbsd"]
            }
            
            for os_name, patterns in os_patterns.items():
                if any(pattern in server_header for pattern in patterns):
                    fingerprint["os_indicators"].append(os_name)
        
        except Exception as e:
            self.logger.warning(f"Server fingerprinting failed: {str(e)}")
            fingerprint["error"] = str(e)
        
        return fingerprint
    
    def _determine_waf_presence(self, detection_methods: Dict[str, Any]) -> Dict[str, Any]:
        """
        Determine WAF presence based on detection methods.
        
        Args:
            detection_methods: Results from all detection methods
            
        Returns:
            Dict containing WAF detection result
        """
        waf_scores = {}
        
        # Score based on HTTP response indicators
        http_response = detection_methods.get("http_response", {})
        for indicator in http_response.get("waf_indicators", []):
            waf_name = indicator["waf"]
            waf_scores[waf_name] = waf_scores.get(waf_name, 0) + 2
        
        # Score based on error page responses
        error_pages = detection_methods.get("error_pages", {})
        for response in error_pages.get("waf_responses", []):
            waf_name = response["waf"]
            waf_scores[waf_name] = waf_scores.get(waf_name, 0) + 3
        
        # Score based on header analysis
        header_analysis = detection_methods.get("header_analysis", {})
        for header in header_analysis.get("waf_headers", []):
            waf_name = header["waf"]
            waf_scores[waf_name] = waf_scores.get(waf_name, 0) + 1
        
        # Determine the most likely WAF
        if waf_scores:
            detected_waf = max(waf_scores, key=waf_scores.get)
            return {
                "detected": True,
                "type": detected_waf,
                "confidence": min(waf_scores[detected_waf] / 5.0, 1.0),
                "scores": waf_scores
            }
        else:
            return {
                "detected": False,
                "type": None,
                "confidence": 0.0,
                "scores": {}
            }
    
    def _determine_cdn_presence(self, detection_methods: Dict[str, Any]) -> Dict[str, Any]:
        """
        Determine CDN presence based on detection methods.
        
        Args:
            detection_methods: Results from all detection methods
            
        Returns:
            Dict containing CDN detection result
        """
        cdn_scores = {}
        
        # Score based on HTTP response indicators
        http_response = detection_methods.get("http_response", {})
        for indicator in http_response.get("cdn_indicators", []):
            cdn_name = indicator["cdn"]
            cdn_scores[cdn_name] = cdn_scores.get(cdn_name, 0) + 2
        
        # Score based on header analysis
        header_analysis = detection_methods.get("header_analysis", {})
        for header in header_analysis.get("cdn_headers", []):
            cdn_name = header["cdn"]
            cdn_scores[cdn_name] = cdn_scores.get(cdn_name, 0) + 1
        
        # Score based on server fingerprint
        server_fingerprint = detection_methods.get("server_fingerprint", {})
        server_software = server_fingerprint.get("server_software", "")
        if server_software in ["cloudflare", "cloudfront", "akamai"]:
            cdn_scores[server_software] = cdn_scores.get(server_software, 0) + 3
        
        # Determine the most likely CDN
        if cdn_scores:
            detected_cdn = max(cdn_scores, key=cdn_scores.get)
            return {
                "detected": True,
                "type": detected_cdn,
                "confidence": min(cdn_scores[detected_cdn] / 5.0, 1.0),
                "scores": cdn_scores
            }
        else:
            return {
                "detected": False,
                "type": None,
                "confidence": 0.0,
                "scores": {}
            }
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of WAF/CDN detection results.
        
        Args:
            results: Complete WAF/CDN detection results
            
        Returns:
            Dict containing summary information
        """
        summary = {
            "waf_protection": results.get("waf_detected", False),
            "waf_type": results.get("waf_type"),
            "cdn_protection": results.get("cdn_detected", False),
            "cdn_type": results.get("cdn_type"),
            "security_headers_count": 0,
            "risk_level": "Low"
        }
        
        # Count security headers
        header_analysis = results.get("detection_methods", {}).get("header_analysis", {})
        summary["security_headers_count"] = len(header_analysis.get("security_headers", []))
        
        # Determine risk level
        if not results.get("waf_detected", False):
            summary["risk_level"] = "Medium"
        elif summary["security_headers_count"] < 3:
            summary["risk_level"] = "Low-Medium"
        
        return summary
