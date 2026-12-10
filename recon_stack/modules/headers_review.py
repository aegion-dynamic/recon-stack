"""
HTTP Headers and Security Policy Review Module
Implements HTTP response headers analysis and security policy review.
Equivalent to curl -I functionality with security header analysis.
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Mapping
from urllib.parse import urlparse

import requests
from requests.structures import CaseInsensitiveDict

from ..logging_config import get_module_logger
from ..types import HeadersReviewResults, SecurityHeader


class HeadersReviewer:
    """
    Reviews HTTP response headers and security policies.
    Implements functionality similar to curl -I with security analysis.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize headers reviewer.
        
        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.original_target = target_domain
        self.target_domain = self._extract_domain(target_domain)
        self.logger = get_module_logger("headers_review")
        
        # Security headers to check
        self.security_headers: Dict[str, Dict[str, Any]] = {
            "Content-Security-Policy": {
                "description": "Prevents XSS attacks by controlling resource loading",
                "required": True,
                "severity": "High"
            },
            "Strict-Transport-Security": {
                "description": "Forces HTTPS connections",
                "required": True,
                "severity": "High"
            },
            "X-Frame-Options": {
                "description": "Prevents clickjacking attacks",
                "required": True,
                "severity": "Medium"
            },
            "X-Content-Type-Options": {
                "description": "Prevents MIME type sniffing",
                "required": True,
                "severity": "Medium"
            },
            "X-XSS-Protection": {
                "description": "Enables XSS filtering in browsers",
                "required": False,
                "severity": "Low"
            },
            "Referrer-Policy": {
                "description": "Controls referrer information",
                "required": True,
                "severity": "Medium"
            },
            "Permissions-Policy": {
                "description": "Controls browser features and APIs",
                "required": True,
                "severity": "Medium"
            },
            "Cross-Origin-Embedder-Policy": {
                "description": "Controls cross-origin embedding",
                "required": False,
                "severity": "Low"
            },
            "Cross-Origin-Opener-Policy": {
                "description": "Controls cross-origin window access",
                "required": False,
                "severity": "Low"
            },
            "Cross-Origin-Resource-Policy": {
                "description": "Controls cross-origin resource access",
                "required": False,
                "severity": "Low"
            }
        }
        
        # Information disclosure headers to check
        self.disclosure_headers = [
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version",
            "X-Generator",
            "X-Drupal-Cache",
            "X-Mod-Pagespeed",
            "X-Served-By",
            "X-Cache",
            "X-Cache-Hits",
            "X-Served-By",
            "X-Cache-Status"
        ]
    
    def _resolve_target_url(self, target: str) -> str:
        """Preserve the requested HTTP endpoint without following redirects."""
        target = target.strip()

        if "://" not in target:
            target = f"https://{target}"

        parsed = urlparse(target)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS targets are supported")

        if not parsed.hostname:
            raise ValueError("Invalid target hostname")

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials in target URLs are not supported")

        return parsed._replace(fragment="").geturl()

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
    
    def run(self) -> HeadersReviewResults:
        """
        Execute HTTP headers and security policy review.
        
        Returns:
            HeadersReviewResults containing headers review results
        """
        self.logger.info(f"Starting HTTP headers review for {self.target_domain}")
        
        results: HeadersReviewResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "security_headers": {},
            "server_info": {},
            "cookie_analysis": {},
            "cache_analysis": {},
            "cors_analysis": {},
            "security_score": None,
            "recommendations": [],
            "summary": {}
        }
        
        try:
            # Get HTTP headers
            self._raw_cookie_headers: Optional[List[str]] = None
            all_headers = CaseInsensitiveDict(self._get_http_headers())
            
            # Analyze security headers
            results["security_headers"] = self._analyze_security_headers(all_headers)
            
            # Analyze server information
            results["server_info"] = self._analyze_server_info(all_headers)
            
            # Analyze cookies
            results["cookie_analysis"] = self._analyze_cookies(all_headers)
            results["cache_analysis"] = self._analyze_cache_headers(all_headers)
            results["cors_analysis"] = self._analyze_cors_headers(all_headers)
            
            # Calculate security score
            results["security_score"] = self._calculate_security_score(results["security_headers"])
            
            # Generate recommendations
            results["recommendations"] = self._generate_recommendations(results["security_headers"])
            
            # Generate summary
            results["summary"] = self._generate_summary({
                **results,
                "all_headers": all_headers,
                "missing_security_headers": self._check_missing_security_headers(all_headers),
                "information_disclosure": self._check_information_disclosure(all_headers)
            })
            
            self.logger.info("HTTP headers review completed successfully")
            
        except Exception as e:
            self.logger.error(f"HTTP headers review failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["security_score"] = None
            results["summary"] = {
                "status": "failed",
                "error": str(e),
                "risk_level": "Unknown",
                "security_score": None
            }
        
        return results
    
    def _get_http_headers(self) -> CaseInsensitiveDict[str]:
        """
        Get HTTP response headers.
        
        Returns:
            Dict containing HTTP headers
        """
        self.logger.info("Retrieving HTTP headers")
        
        try:
            url = self._resolve_target_url(self.original_target)
            response = requests.head(
                url, timeout=10, allow_redirects=False
            )

            if not 200 <= response.status_code < 300:
                raise ValueError(
                    f"HTTP status {response.status_code}: "
                    "header coverage not assessed"
                )
            
            headers = CaseInsensitiveDict(response.headers)
            raw_headers = getattr(response.raw, "headers", None)
            getlist = getattr(raw_headers, "getlist", None)
            self._raw_cookie_headers = (
                list(getlist("Set-Cookie"))
                if callable(getlist) else None
            )
            self.logger.debug(f"Retrieved {len(headers)} headers")
            
            return headers
            
        except Exception as e:
            self.logger.warning(f"Failed to retrieve headers: {str(e)}")
            raise
    
    def _analyze_security_headers(self, headers: Mapping[str, str]) -> Dict[str, SecurityHeader]:
        """
        Analyze security headers present in the response.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            Dict containing security header analysis
        """
        self.logger.info("Analyzing security headers")
        headers = CaseInsensitiveDict(headers)
        
        security_analysis = {}
        
        for header_name, header_info in self.security_headers.items():
            if header_name in headers:
                header_value = headers[header_name]
                
                security_analysis[header_name] = SecurityHeader(
                    header=header_name,
                    present=True,
                    value=header_value,
                    security_level=header_info["severity"],
                    recommendation=self._format_header_recommendation(header_name, header_value)
                )
                
                self.logger.debug(f"Found security header: {header_name}")
            else:
                security_analysis[header_name] = SecurityHeader(
                    header=header_name,
                    present=False,
                    value=None,
                    security_level=header_info["severity"],
                    recommendation=(
                        f"Review applicability of {header_name}"
                        if header_info["required"] else None
                    )
                )
        
        return security_analysis
    
    def _analyze_server_info(self, headers: Mapping[str, str]) -> Dict[str, Any]:
        """
        Analyze server information from headers.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            Dict containing server information
        """
        server_info = {}
        
        # Server header
        if "Server" in headers:
            server_info["server"] = headers["Server"]
        
        # X-Powered-By header
        if "X-Powered-By" in headers:
            server_info["powered_by"] = headers["X-Powered-By"]
        
        # X-AspNet-Version header
        if "X-AspNet-Version" in headers:
            server_info["aspnet_version"] = headers["X-AspNet-Version"]
        
        return server_info
    
    def _analyze_cookies(self, headers: Mapping[str, str]) -> Dict[str, Any]:
        """Analyze cookie attributes without exposing cookie values."""
        cookie_analysis: Dict[str, Any] = {
            "cookies": [],
            "security_flags": {},
            "recommendations": []
        }

        headers = CaseInsensitiveDict(headers)
        raw_headers = getattr(self, "_raw_cookie_headers", None)

        if raw_headers is not None:
            set_cookie_headers = raw_headers
        else:
            value = headers.get("Set-Cookie")
            set_cookie_headers = [value] if value else []

        for cookie_header in set_cookie_headers:
            parts = cookie_header.split(";")
            name, separator, _ = parts[0].partition("=")

            if not separator or not name.strip():
                continue

            cookie_name = name.strip()
            attributes = {}

            for part in parts[1:]:
                key, _, value = part.strip().partition("=")
                attributes[key.lower()] = value.strip()

            cookie_info = {
                "name": cookie_name,
                "secure": "secure" in attributes,
                "http_only": "httponly" in attributes,
                "same_site": attributes.get("samesite") or None
            }

            cookie_analysis["cookies"].append(cookie_info)

            if not cookie_info["secure"]:
                cookie_analysis["recommendations"].append(
                    f"Review Secure flag for cookie '{cookie_name}'"
                )

            if not cookie_info["http_only"]:
                cookie_analysis["recommendations"].append(
                    f"Review HttpOnly applicability for cookie '{cookie_name}'"
                )

        return cookie_analysis

    def _calculate_security_score(
        self, security_headers: Dict[str, SecurityHeader]
    ) -> int:
        """Calculate baseline header presence coverage, not vulnerability risk."""
        baseline = [
            name for name, config in self.security_headers.items()
            if config["required"]
        ]

        present = sum(
            1 for name in baseline
            if name in security_headers
            and security_headers[name]["present"]
        )

        return int(100 * present / len(baseline)) if baseline else 0

    def _generate_recommendations(self, security_headers: Dict[str, SecurityHeader]) -> List[str]:
        """
        Generate security recommendations based on headers.
        
        Args:
            security_headers: Security headers analysis
            
        Returns:
            List of recommendations
        """
        recommendations = []
        
        for header_name, header_info in security_headers.items():
            if header_info["recommendation"]:
                recommendations.append(header_info["recommendation"])
        
        return recommendations
    
    def _format_header_recommendation(
        self, header_name: str, header_value: str
    ) -> Optional[str]:
        """Convert structured analysis into a textual recommendation."""
        analysis = self._analyze_header_value(header_name, header_value)
        recommendations = analysis.get("recommendations", [])
        return "; ".join(recommendations) if recommendations else None

    def _analyze_header_value(self, header_name: str, header_value: str) -> Dict[str, Any]:
        """
        Analyze the value of a specific security header.
        
        Args:
            header_name: Name of the security header
            header_value: Value of the security header
            
        Returns:
            Dict containing header value analysis
        """
        analysis: Dict[str, Any] = {
            "valid": True,
            "recommendations": [],
            "issues": []
        }
        
        header_lower = header_value.lower()
        
        if header_name == "Content-Security-Policy":
            # Check for unsafe directives
            unsafe_directives = ["unsafe-inline", "unsafe-eval", "*"]
            for directive in unsafe_directives:
                if directive in header_lower:
                    analysis["issues"].append(f"Unsafe directive found: {directive}")
                    analysis["recommendations"].append(f"Remove or restrict {directive} directive")
            
            # Check for missing important directives
            important_directives = ["default-src", "script-src", "style-src"]
            for directive in important_directives:
                if directive not in header_lower:
                    analysis["recommendations"].append(f"Consider adding {directive} directive")
        
        elif header_name == "Strict-Transport-Security":
            # Check for max-age
            if not re.search(
                r"(?:^|;)\s*max-age\s*=\s*\d+\s*(?:;|$)",
                header_lower
            ):
                analysis["issues"].append("Missing max-age directive")
                analysis["recommendations"].append("Add max-age directive (recommended: 31536000)")
            
            # Check for includeSubDomains
            if "includesubdomains" not in header_lower:
                analysis["recommendations"].append("Consider adding includeSubDomains directive")
        
        elif header_name == "X-Frame-Options":
            # Check for valid values
            valid_values = ["deny", "sameorigin"]
            if header_lower.strip() not in valid_values:
                analysis["issues"].append("Invalid X-Frame-Options value")
                analysis["recommendations"].append("Use 'deny' or 'sameorigin'")
        
        elif header_name == "X-Content-Type-Options":
            # Should be nosniff
            if header_lower.strip() != "nosniff":
                analysis["issues"].append("X-Content-Type-Options should be 'nosniff'")
                analysis["recommendations"].append("Set value to 'nosniff'")
        
        elif header_name == "X-XSS-Protection":
            # Check for proper configuration
            if header_lower.strip() != "0":
                analysis["recommendations"].append(
                    "Legacy browser XSS filtering is deprecated; prefer a well-configured CSP"
                )
        
        elif header_name == "Referrer-Policy":
            # Check for valid values
            valid_values = ["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"]
            if header_lower.strip() not in valid_values:
                analysis["issues"].append("Invalid Referrer-Policy value")
                analysis["recommendations"].append("Use a valid referrer policy value")
        
        analysis["valid"] = not bool(analysis["issues"])
        return analysis
    
    def _check_missing_security_headers(self, headers: Mapping[str, str]) -> List[Dict[str, Any]]:
        """
        Check for missing security headers.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            List of missing security headers
        """
        self.logger.info("Checking for missing security headers")
        
        missing_headers = []
        
        for header_name, header_info in self.security_headers.items():
            if header_name not in headers and header_info["required"]:
                missing_headers.append({
                    "header": header_name,
                    "description": header_info["description"],
                    "severity": header_info["severity"],
                    "recommendation": f"Add {header_name} header"
                })
        
        return missing_headers
    
    def _check_information_disclosure(self, headers: Mapping[str, str]) -> List[Dict[str, Any]]:
        """
        Check for information disclosure through headers.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            List of information disclosure issues
        """
        self.logger.info("Checking for information disclosure")
        
        disclosure_issues = []
        
        for header_name in self.disclosure_headers:
            if header_name in headers:
                header_value = headers[header_name]
                
                disclosure_issues.append({
                    "header": header_name,
                    "value": header_value,
                    "risk": "Information disclosure",
                    "recommendation": f"Remove or obfuscate {header_name} header"
                })
        
        return disclosure_issues
    
    def _analyze_cache_headers(self, headers: Mapping[str, str]) -> Dict[str, Any]:
        """
        Analyze cache-related headers.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            Dict containing cache header analysis
        """
        self.logger.info("Analyzing cache headers")
        
        cache_analysis: Dict[str, Any] = {
            "cache_control": None,
            "etag": None,
            "last_modified": None,
            "expires": None,
            "age": None,
            "analysis": {}
        }
        
        # Extract cache headers
        cache_headers = ["Cache-Control", "ETag", "Last-Modified", "Expires", "Age"]
        for header in cache_headers:
            if header in headers:
                cache_analysis[header.lower().replace("-", "_")] = headers[header]
        
        # Analyze Cache-Control
        if "Cache-Control" in headers:
            cache_control = headers["Cache-Control"].lower()
            
            cache_analysis["analysis"]["cache_control"] = {
                "present": True,
                "value": headers["Cache-Control"],
                "public": "public" in cache_control,
                "private": "private" in cache_control,
                "no_cache": "no-cache" in cache_control,
                "no_store": "no-store" in cache_control,
                "max_age": self._extract_max_age(cache_control)
            }
        
        return cache_analysis
    
    def _extract_max_age(self, cache_control: str) -> Optional[int]:
        """
        Extract max-age value from Cache-Control header.
        
        Args:
            cache_control: Cache-Control header value
            
        Returns:
            Max-age value in seconds or None
        """
        match = re.search(r'max-age=(\d+)', cache_control)
        if match:
            return int(match.group(1))
        return None
    
    def _analyze_cors_headers(self, headers: Mapping[str, str]) -> Dict[str, Any]:
        """
        Analyze CORS-related headers.
        
        Args:
            headers: HTTP response headers
            
        Returns:
            Dict containing CORS header analysis
        """
        self.logger.info("Analyzing CORS headers")
        
        cors_analysis: Dict[str, Any] = {
            "access_control_allow_origin": None,
            "access_control_allow_methods": None,
            "access_control_allow_headers": None,
            "access_control_allow_credentials": None,
            "access_control_max_age": None,
            "analysis": {}
        }
        
        # Extract CORS headers
        cors_headers = [
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers",
            "Access-Control-Allow-Credentials",
            "Access-Control-Max-Age"
        ]
        
        for header in cors_headers:
            if header in headers:
                key = header.lower().replace("-", "_")
                cors_analysis[key] = headers[header]
        
        # Analyze CORS configuration
        if "Access-Control-Allow-Origin" in headers:
            origin = headers["Access-Control-Allow-Origin"]
            cors_analysis["analysis"]["origin"] = {
                "value": origin,
                "wildcard": origin == "*",
                "specific_origin": origin != "*" and origin != "null",
                "risk": "Unknown"
            }
        
        if "Access-Control-Allow-Credentials" in headers:
            credentials = headers["Access-Control-Allow-Credentials"]
            cors_analysis["analysis"]["credentials"] = {
                "value": credentials,
                "enabled": credentials.lower() == "true",
                "risk": "Unknown"
            }
        
        return cors_analysis
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of headers review results.
        
        Args:
            results: Complete headers review results
            
        Returns:
            Dict containing summary information
        """
        summary: Dict[str, Any] = {
            "total_headers": len(results.get("all_headers", {})),
            "security_headers_present": 0,
            "security_headers_missing": len(results.get("missing_security_headers", [])),
            "information_disclosure_count": len(results.get("information_disclosure", [])),
            "risk_level": "Low",
            "security_score": 0,
            "recommendations": []
        }
        
        # Count present security headers
        security_headers = results.get("security_headers", {})
        for header_name, header_info in security_headers.items():
            if header_info.get("present", False):
                summary["security_headers_present"] += 1
        
        # Calculate security score (0-100)
        summary["security_score"] = results["security_score"]
        summary["status"] = "completed"
        
        # Determine risk level
        missing_count = summary["security_headers_missing"]
        disclosure_count = summary["information_disclosure_count"]
        
        # Header observations alone cannot establish vulnerability severity.
        summary["risk_level"] = "Unknown"
        
        # Generate recommendations
        if missing_count > 0:
            summary["recommendations"].append(f"Review applicability of {missing_count} missing baseline headers")
        
        if disclosure_count > 0:
            summary["recommendations"].append(f"Review necessity of {disclosure_count} information disclosure headers")
        
        
        return summary
