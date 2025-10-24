"""
API Exposure Review Module
Implements API endpoint discovery and analysis.
Equivalent to curl-based API probing functionality.
"""
import concurrent.futures
import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from recon_stack.logging_config import get_module_logger
from recon_stack.utils import extract_domain
from recon_stack.types import APIReviewResults, EndpointInfo


class APIReviewer:
    """
    Reviews API exposure and discovers available endpoints.
    Implements functionality similar to curl-based API probing.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize API reviewer.
        
        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = extract_domain(target_domain)
        self.logger = get_module_logger("api_review")
        
        # Common API endpoints to test
        self.common_api_endpoints = [
            # REST API patterns
            "/api",
            "/api/v1",
            "/api/v2",
            "/api/v3",
            "/api/health",
            "/api/status",
            "/api/info",
            "/api/version",
            "/api/docs",
            "/api/swagger",
            "/api/openapi",
            "/api/schema",
            "/api/users",
            "/api/auth",
            "/api/login",
            "/api/logout",
            "/api/session",
            "/api/token",
            "/api/oauth",
            "/api/admin",
            "/api/config",
            "/api/settings",
            "/api/data",
            "/api/files",
            "/api/upload",
            "/api/download",
            "/api/search",
            "/api/query",
            "/api/test",
            "/api/debug",
            
            # GraphQL patterns
            "/graphql",
            "/graphql/",
            "/api/graphql",
            "/graphql/v1",
            
            # SOAP patterns
            "/soap",
            "/soap/",
            "/api/soap",
            "/services",
            "/wsdl",
            
            # Other common patterns
            "/rest",
            "/rest/",
            "/api/rest",
            "/json",
            "/xml",
            "/rpc",
            "/rpc/",
            "/api/rpc",
            "/endpoint",
            "/endpoints",
            "/webhook",
            "/webhooks",
            "/callback",
            "/callbacks",
            "/notify",
            "/notification",
            "/push",
            "/subscribe",
            "/unsubscribe",
            
            # Authentication endpoints
            "/auth/session",
            "/auth/token",
            "/auth/refresh",
            "/auth/verify",
            "/auth/validate",
            "/auth/check",
            "/auth/user",
            "/auth/profile",
            "/auth/me",
            "/auth/info",
            
            # Admin endpoints
            "/admin/api",
            "/admin/rest",
            "/admin/graphql",
            "/admin/users",
            "/admin/config",
            "/admin/settings",
            "/admin/logs",
            "/admin/stats",
            "/admin/health",
            "/admin/status",
            
            # Development endpoints
            "/dev/api",
            "/dev/rest",
            "/dev/graphql",
            "/dev/test",
            "/dev/debug",
            "/dev/logs",
            "/dev/stats",
            "/dev/health",
            "/dev/status",
            
            # Internal endpoints
            "/internal/api",
            "/internal/rest",
            "/internal/graphql",
            "/internal/health",
            "/internal/status",
            "/internal/logs",
            "/internal/stats",
            "/internal/config",
            "/internal/settings"
        ]
        
        # HTTP methods to test
        self.http_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    
    def run(self) -> APIReviewResults:
        """
        Execute API exposure review.
        
        Returns:
            APIReviewResults containing API exposure review results
        """
        self.logger.info(f"Starting API exposure review for {self.target_domain}")
        
        results: APIReviewResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "endpoints_tested": 0,
            "endpoints_found": [],
            "endpoints_by_method": {},
            "authentication_required": [],
            "public_endpoints": [],
            "error_responses": [],
            "summary": {}
        }
        
        try:
            # Test common API endpoints
            results["endpoints_found"] = self._test_api_endpoints()
            results["endpoints_tested"] = len(self.common_api_endpoints)
            
            # Analyze authentication requirements
            results["authentication_required"] = self._analyze_authentication(results["endpoints_found"])
            
            # Identify public endpoints
            results["public_endpoints"] = self._identify_public_endpoints(results["endpoints_found"])
            
            # Group endpoints by HTTP method
            results["endpoints_by_method"] = self._group_by_method(results["endpoints_found"])
            
            # Generate summary
            results["summary"] = self._generate_summary(results)
            
            self.logger.info(f"API exposure review completed. Found {len(results['endpoints_found'])} endpoints")
            
        except Exception as e:
            self.logger.error(f"API exposure review failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}
        
        return results
    
    def _test_api_endpoints(self) -> List[EndpointInfo]:
        """
        Test common API endpoints for availability.
        
        Returns:
            List of discovered API endpoints
        """
        self.logger.info("Testing common API endpoints")
        discovered_endpoints = []
        
        def test_endpoint(endpoint):
            try:
                url = f"https://{self.target_domain}{endpoint}"
                
                # Test with GET method first
                response = requests.get(url, timeout=5, allow_redirects=False)
                
                endpoint_info = {
                    "endpoint": endpoint,
                    "url": url,
                    "status_code": response.status_code,
                    "response_size": len(response.content),
                    "content_type": response.headers.get("content-type", ""),
                    "methods_supported": [],
                    "requires_auth": False,
                    "response_preview": response.text[:200] if response.text else ""
                }
                
                # Determine if this looks like an API endpoint
                if self._is_api_endpoint(response, endpoint):
                    # Test other HTTP methods
                    for method in self.http_methods[1:]:  # Skip GET as already tested
                        try:
                            method_response = requests.request(
                                method, url, timeout=3, allow_redirects=False
                            )
                            if method_response.status_code not in [404, 405]:
                                endpoint_info["methods_supported"].append(method)
                        except:
                            pass
                    
                    # Check if authentication is required
                    endpoint_info["requires_auth"] = self._check_auth_required(response)
                    
                    discovered_endpoints.append(endpoint_info)
                    self.logger.debug(f"Found API endpoint: {endpoint} (Status: {response.status_code})")
                
            except Exception as e:
                self.logger.debug(f"Failed to test endpoint {endpoint}: {str(e)}")
        
        # Use thread pool for concurrent testing
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(test_endpoint, endpoint) for endpoint in self.common_api_endpoints]
            
            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    self.logger.debug(f"Endpoint test failed: {str(e)}")
        
        return discovered_endpoints
    
    def _is_api_endpoint(self, response: requests.Response, endpoint: str) -> bool:
        """
        Determine if a response indicates an API endpoint.
        
        Args:
            response: HTTP response object
            endpoint: The endpoint path
            
        Returns:
            True if this appears to be an API endpoint
        """
        # Check status codes that indicate API presence
        if response.status_code in [200, 201, 400, 401, 403, 405, 422, 500]:
            # Check content type
            content_type = response.headers.get("content-type", "").lower()
            if any(api_type in content_type for api_type in ["json", "xml", "application/"]):
                return True
            
            # Check response content
            if response.text:
                text_lower = response.text.lower()
                api_indicators = [
                    "error", "message", "code", "status", "data", "result",
                    "success", "failure", "invalid", "unauthorized", "forbidden",
                    "not found", "method not allowed", "bad request"
                ]
                
                if any(indicator in text_lower for indicator in api_indicators):
                    return True
            
            # Check for API-specific headers
            api_headers = [
                "x-api-version", "x-rate-limit", "x-request-id", "x-correlation-id",
                "x-total-count", "x-page-count", "x-next-page", "x-prev-page"
            ]
            
            if any(header in response.headers for header in api_headers):
                return True
        
        return False
    
    def _check_auth_required(self, response: requests.Response) -> bool:
        """
        Check if an endpoint requires authentication.
        
        Args:
            response: HTTP response object
            
        Returns:
            True if authentication appears to be required
        """
        # Status codes that typically indicate auth requirement
        if response.status_code in [401, 403]:
            return True
        
        # Check response content for auth-related messages
        if response.text:
            text_lower = response.text.lower()
            auth_indicators = [
                "unauthorized", "forbidden", "authentication", "login", "token",
                "api key", "bearer", "oauth", "jwt", "session", "credential"
            ]
            
            if any(indicator in text_lower for indicator in auth_indicators):
                return True
        
        # Check headers for auth-related information
        auth_headers = [
            "www-authenticate", "x-auth-required", "x-api-key-required"
        ]
        
        if any(header in response.headers for header in auth_headers):
            return True
        
        return False
    
    def _analyze_authentication(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze authentication requirements for discovered endpoints.
        
        Args:
            endpoints: List of discovered endpoints
            
        Returns:
            List of endpoints requiring authentication
        """
        self.logger.info("Analyzing authentication requirements")
        
        auth_required = []
        for endpoint in endpoints:
            if endpoint.get("requires_auth", False):
                auth_required.append({
                    "endpoint": endpoint["endpoint"],
                    "url": endpoint["url"],
                    "status_code": endpoint["status_code"],
                    "auth_indicators": self._extract_auth_indicators(endpoint)
                })
        
        return auth_required
    
    def _extract_auth_indicators(self, endpoint: Dict[str, Any]) -> List[str]:
        """
        Extract authentication indicators from endpoint response.
        
        Args:
            endpoint: Endpoint information
            
        Returns:
            List of authentication indicators found
        """
        indicators = []
        
        # Check status code
        if endpoint["status_code"] in [401, 403]:
            indicators.append(f"Status code: {endpoint['status_code']}")
        
        # Check response content
        if endpoint.get("response_preview"):
            text_lower = endpoint["response_preview"].lower()
            auth_keywords = [
                "unauthorized", "forbidden", "authentication", "login", "token",
                "api key", "bearer", "oauth", "jwt", "session", "credential"
            ]
            
            for keyword in auth_keywords:
                if keyword in text_lower:
                    indicators.append(f"Response contains: {keyword}")
        
        return indicators
    
    def _identify_public_endpoints(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Identify publicly accessible endpoints.
        
        Args:
            endpoints: List of discovered endpoints
            
        Returns:
            List of public endpoints
        """
        self.logger.info("Identifying public endpoints")
        
        public_endpoints = []
        for endpoint in endpoints:
            # Endpoints that return 200 and don't require auth are likely public
            if endpoint["status_code"] == 200 and not endpoint.get("requires_auth", False):
                public_endpoints.append({
                    "endpoint": endpoint["endpoint"],
                    "url": endpoint["url"],
                    "methods_supported": endpoint.get("methods_supported", ["GET"]),
                    "content_type": endpoint["content_type"],
                    "response_size": endpoint["response_size"]
                })
        
        return public_endpoints
    
    def _group_by_method(self, endpoints: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        """
        Group endpoints by supported HTTP methods.
        
        Args:
            endpoints: List of discovered endpoints
            
        Returns:
            Dict grouping endpoints by HTTP method
        """
        method_groups = {}
        
        for endpoint in endpoints:
            methods = endpoint.get("methods_supported", ["GET"])
            for method in methods:
                if method not in method_groups:
                    method_groups[method] = []
                method_groups[method].append(endpoint["endpoint"])
        
        return method_groups
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of API exposure review results.
        
        Args:
            results: Complete API exposure review results
            
        Returns:
            Dict containing summary information
        """
        summary = {
            "total_endpoints_tested": results.get("endpoints_tested", 0),
            "total_endpoints_found": len(results.get("endpoints_found", [])),
            "public_endpoints_count": len(results.get("public_endpoints", [])),
            "auth_required_count": len(results.get("authentication_required", [])),
            "methods_supported": list(results.get("endpoints_by_method", {}).keys()),
            "risk_level": "None",
            "api_types_detected": []
        }
        
        # Determine API types based on endpoints found
        endpoints = results.get("endpoints_found", [])
        api_types = set()
        
        for endpoint in endpoints:
            endpoint_path = endpoint["endpoint"].lower()
            
            if "graphql" in endpoint_path:
                api_types.add("GraphQL")
            elif "soap" in endpoint_path or "wsdl" in endpoint_path:
                api_types.add("SOAP")
            elif "rest" in endpoint_path or "/api/" in endpoint_path:
                api_types.add("REST")
            elif "rpc" in endpoint_path:
                api_types.add("RPC")
            else:
                api_types.add("Unknown")
        
        summary["api_types_detected"] = list(api_types)
        
        # Determine risk level
        public_count = summary["public_endpoints_count"]
        auth_count = summary["auth_required_count"]
        
        if public_count > 0:
            summary["risk_level"] = "Medium"
        elif auth_count > 0:
            summary["risk_level"] = "Low"
        
        return summary
