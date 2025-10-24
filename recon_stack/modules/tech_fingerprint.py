"""
Technology Stack Fingerprinting Module
Implements technology stack identification and fingerprinting.
Equivalent to whatweb and Wappalyzer functionality.
"""
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from ..logging_config import get_module_logger
from ..types import TechFingerprintResults, TechnologyInfo, TechSignature


class TechFingerprinter:
    """
    Identifies technologies and frameworks used by web applications.
    Implements functionality similar to whatweb and Wappalyzer.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize technology fingerprinter.
        
        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = self._extract_domain(target_domain)
        self.logger = get_module_logger("tech_fingerprint")
        
        # Technology signatures
        self.tech_signatures = {
            "frameworks": {
                "React": {
                    "headers": ["x-react-version"],
                    "scripts": [r"react\.js", r"react-dom\.js"],
                    "meta": [r"react"],
                    "comments": [r"React", r"react"]
                },
                "Vue.js": {
                    "scripts": [r"vue\.js", r"vue\.min\.js"],
                    "meta": [r"vue"],
                    "comments": [r"Vue\.js", r"vue"]
                },
                "Angular": {
                    "scripts": [r"angular\.js", r"angular\.min\.js"],
                    "meta": [r"angular"],
                    "comments": [r"Angular", r"angular"]
                },
                "Next.js": {
                    "headers": ["x-powered-by"],
                    "scripts": [r"_next/static"],
                    "meta": [r"next"],
                    "comments": [r"Next\.js", r"next"]
                },
                "Express": {
                    "headers": ["x-powered-by"],
                    "server": ["express"],
                    "comments": [r"Express", r"express"]
                },
                "Django": {
                    "headers": ["x-frame-options"],
                    "cookies": ["csrftoken", "sessionid"],
                    "comments": [r"Django", r"django"]
                },
                "Flask": {
                    "headers": ["x-powered-by"],
                    "comments": [r"Flask", r"flask"]
                },
                "Laravel": {
                    "headers": ["x-powered-by"],
                    "cookies": ["laravel_session"],
                    "comments": [r"Laravel", r"laravel"]
                },
                "WordPress": {
                    "scripts": [r"wp-content", r"wp-includes"],
                    "meta": [r"WordPress", r"wp-json"],
                    "comments": [r"WordPress", r"wp-content"]
                }
            },
            "ui_libraries": {
                "Bootstrap": {
                    "css": [r"bootstrap\.css", r"bootstrap\.min\.css"],
                    "scripts": [r"bootstrap\.js"],
                    "classes": [r"container", r"row", r"col-"],
                    "comments": [r"Bootstrap", r"bootstrap"]
                },
                "Tailwind CSS": {
                    "css": [r"tailwind\.css"],
                    "classes": [r"bg-", r"text-", r"p-", r"m-"],
                    "comments": [r"Tailwind", r"tailwind"]
                },
                "Material-UI": {
                    "scripts": [r"material-ui", r"@mui"],
                    "classes": [r"Mui", r"material"],
                    "comments": [r"Material-UI", r"@mui"]
                },
                "Ant Design": {
                    "scripts": [r"antd", r"ant-design"],
                    "classes": [r"ant-"],
                    "comments": [r"Ant Design", r"antd"]
                }
            },
            "javascript_libraries": {
                "jQuery": {
                    "scripts": [r"jquery\.js", r"jquery\.min\.js"],
                    "global_vars": ["jQuery", "$"],
                    "comments": [r"jQuery", r"jquery"]
                },
                "Lodash": {
                    "scripts": [r"lodash\.js", r"lodash\.min\.js"],
                    "global_vars": ["_", "lodash"],
                    "comments": [r"Lodash", r"lodash"]
                },
                "Moment.js": {
                    "scripts": [r"moment\.js", r"moment\.min\.js"],
                    "global_vars": ["moment"],
                    "comments": [r"Moment\.js", r"moment"]
                },
                "Chart.js": {
                    "scripts": [r"chart\.js", r"chart\.min\.js"],
                    "global_vars": ["Chart"],
                    "comments": [r"Chart\.js", r"chart"]
                }
            },
            "analytics": {
                "Google Analytics": {
                    "scripts": [r"google-analytics\.com", r"gtag\.js", r"ga\.js"],
                    "global_vars": ["ga", "gtag", "dataLayer"],
                    "comments": [r"Google Analytics", r"gtag"]
                },
                "Google Tag Manager": {
                    "scripts": [r"googletagmanager\.com", r"gtm\.js"],
                    "global_vars": ["dataLayer"],
                    "comments": [r"Google Tag Manager", r"GTM"]
                },
                "Facebook Pixel": {
                    "scripts": [r"facebook\.net", r"fbevents\.js"],
                    "global_vars": ["fbq"],
                    "comments": [r"Facebook Pixel", r"fbevents"]
                }
            },
            "cms": {
                "WordPress": {
                    "scripts": [r"wp-content", r"wp-includes"],
                    "meta": [r"WordPress", r"wp-json"],
                    "comments": [r"WordPress", r"wp-content"]
                },
                "Drupal": {
                    "scripts": [r"sites/default/files"],
                    "meta": [r"Drupal"],
                    "comments": [r"Drupal", r"drupal"]
                },
                "Joomla": {
                    "scripts": [r"media/jui", r"templates"],
                    "meta": [r"Joomla"],
                    "comments": [r"Joomla", r"joomla"]
                }
            }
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
    
    def run(self) -> TechFingerprintResults:
        """
        Execute technology fingerprinting.
        
        Returns:
            TechFingerprintResults containing technology fingerprinting results
        """
        self.logger.info(f"Starting technology fingerprinting for {self.target_domain}")
        
        results: TechFingerprintResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "technologies": {},
            "fingerprint_methods": {},
            "summary": {}
        }
        
        try:
            # HTML content analysis
            results["fingerprint_methods"]["html_analysis"] = self._analyze_html_content()
            
            # HTTP headers analysis
            results["fingerprint_methods"]["headers_analysis"] = self._analyze_headers()
            
            # JavaScript analysis
            results["fingerprint_methods"]["javascript_analysis"] = self._analyze_javascript()
            
            # CSS analysis
            results["fingerprint_methods"]["css_analysis"] = self._analyze_css()
            
            # Cookie analysis
            results["fingerprint_methods"]["cookie_analysis"] = self._analyze_cookies()
            
            # Combine all findings
            results["technologies"] = self._combine_findings(results["fingerprint_methods"])
            
            # Generate summary
            results["summary"] = self._generate_summary(results)
            
            self.logger.info(f"Technology fingerprinting completed. Found {len(results['technologies'])} technologies")
            
        except Exception as e:
            self.logger.error(f"Technology fingerprinting failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}
        
        return results
    
    def _analyze_html_content(self) -> Dict[str, Any]:
        """
        Analyze HTML content for technology signatures.
        
        Returns:
            Dict containing HTML analysis results
        """
        self.logger.info("Analyzing HTML content")
        
        html_analysis = {
            "title": None,
            "meta_tags": {},
            "scripts": [],
            "css_files": [],
            "technologies_found": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10)
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Extract title
            title_tag = soup.find('title')
            if title_tag:
                html_analysis["title"] = title_tag.get_text().strip()
            
            # Extract meta tags
            meta_tags = soup.find_all('meta')
            for meta in meta_tags:
                name = meta.get('name') or meta.get('property') or meta.get('http-equiv')
                content = meta.get('content')
                if name and content:
                    html_analysis["meta_tags"][name] = content
            
            # Extract script sources
            scripts = soup.find_all('script', src=True)
            for script in scripts:
                src = script.get('src')
                if src:
                    html_analysis["scripts"].append(src)
            
            # Extract CSS files
            css_links = soup.find_all('link', rel='stylesheet')
            for link in css_links:
                href = link.get('href')
                if href:
                    html_analysis["css_files"].append(href)
            
            # Check for technology signatures in HTML
            html_text = response.text.lower()
            for category, technologies in self.tech_signatures.items():
                for tech_name, signatures in technologies.items():
                    for signature_type, patterns in signatures.items():
                        if signature_type in ["meta", "comments"]:
                            for pattern in patterns:
                                if re.search(pattern.lower(), html_text):
                                    html_analysis["technologies_found"].append({
                                        "technology": tech_name,
                                        "category": category,
                                        "signature": pattern,
                                        "type": signature_type
                                    })
            
        except Exception as e:
            self.logger.warning(f"HTML analysis failed: {str(e)}")
            html_analysis["error"] = str(e)
        
        return html_analysis
    
    def _analyze_headers(self) -> Dict[str, Any]:
        """
        Analyze HTTP headers for technology signatures.
        
        Returns:
            Dict containing headers analysis results
        """
        self.logger.info("Analyzing HTTP headers")
        
        headers_analysis = {
            "headers": {},
            "technologies_found": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.head(url, timeout=10)
            
            headers_analysis["headers"] = dict(response.headers)
            
            # Check for technology signatures in headers
            for category, technologies in self.tech_signatures.items():
                for tech_name, signatures in technologies.items():
                    if "headers" in signatures:
                        for header_pattern in signatures["headers"]:
                            for header_name, header_value in response.headers.items():
                                if re.search(header_pattern.lower(), header_name.lower()) or \
                                   re.search(header_pattern.lower(), header_value.lower()):
                                    headers_analysis["technologies_found"].append({
                                        "technology": tech_name,
                                        "category": category,
                                        "signature": header_pattern,
                                        "header": f"{header_name}: {header_value}"
                                    })
            
        except Exception as e:
            self.logger.warning(f"Headers analysis failed: {str(e)}")
            headers_analysis["error"] = str(e)
        
        return headers_analysis
    
    def _analyze_javascript(self) -> Dict[str, Any]:
        """
        Analyze JavaScript files and inline scripts.
        
        Returns:
            Dict containing JavaScript analysis results
        """
        self.logger.info("Analyzing JavaScript")
        
        js_analysis = {
            "external_scripts": [],
            "inline_scripts": [],
            "global_variables": [],
            "technologies_found": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Analyze external scripts
            scripts = soup.find_all('script', src=True)
            for script in scripts:
                src = script.get('src')
                if src:
                    js_analysis["external_scripts"].append(src)
                    
                    # Check for technology signatures in script URLs
                    for category, technologies in self.tech_signatures.items():
                        for tech_name, signatures in technologies.items():
                            if "scripts" in signatures:
                                for pattern in signatures["scripts"]:
                                    if re.search(pattern.lower(), src.lower()):
                                        js_analysis["technologies_found"].append({
                                            "technology": tech_name,
                                            "category": category,
                                            "signature": pattern,
                                            "script_url": src
                                        })
            
            # Analyze inline scripts
            inline_scripts = soup.find_all('script', src=False)
            for script in inline_scripts:
                script_content = script.get_text()
                if script_content.strip():
                    js_analysis["inline_scripts"].append(script_content[:200] + "..." if len(script_content) > 200 else script_content)
                    
                    # Check for global variables
                    for category, technologies in self.tech_signatures.items():
                        for tech_name, signatures in technologies.items():
                            if "global_vars" in signatures:
                                for var_pattern in signatures["global_vars"]:
                                    if re.search(rf"\b{var_pattern}\b", script_content):
                                        js_analysis["technologies_found"].append({
                                            "technology": tech_name,
                                            "category": category,
                                            "signature": var_pattern,
                                            "type": "global_variable"
                                        })
            
        except Exception as e:
            self.logger.warning(f"JavaScript analysis failed: {str(e)}")
            js_analysis["error"] = str(e)
        
        return js_analysis
    
    def _analyze_css(self) -> Dict[str, Any]:
        """
        Analyze CSS files and styles.
        
        Returns:
            Dict containing CSS analysis results
        """
        self.logger.info("Analyzing CSS")
        
        css_analysis = {
            "css_files": [],
            "inline_styles": [],
            "technologies_found": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Analyze CSS files
            css_links = soup.find_all('link', rel='stylesheet')
            for link in css_links:
                href = link.get('href')
                if href:
                    css_analysis["css_files"].append(href)
                    
                    # Check for technology signatures in CSS URLs
                    for category, technologies in self.tech_signatures.items():
                        for tech_name, signatures in technologies.items():
                            if "css" in signatures:
                                for pattern in signatures["css"]:
                                    if re.search(pattern.lower(), href.lower()):
                                        css_analysis["technologies_found"].append({
                                            "technology": tech_name,
                                            "category": category,
                                            "signature": pattern,
                                            "css_url": href
                                        })
            
            # Analyze inline styles
            elements_with_style = soup.find_all(attrs={"style": True})
            for element in elements_with_style:
                style_content = element.get('style')
                if style_content:
                    css_analysis["inline_styles"].append(style_content)
            
            # Check for CSS class patterns
            all_classes = []
            for element in soup.find_all(class_=True):
                all_classes.extend(element.get('class', []))
            
            # Check for UI framework class patterns
            for category, technologies in self.tech_signatures.items():
                for tech_name, signatures in technologies.items():
                    if "classes" in signatures:
                        for pattern in signatures["classes"]:
                            matching_classes = [cls for cls in all_classes if re.search(pattern.lower(), cls.lower())]
                            if matching_classes:
                                css_analysis["technologies_found"].append({
                                    "technology": tech_name,
                                    "category": category,
                                    "signature": pattern,
                                    "matching_classes": matching_classes[:5]  # Limit to first 5 matches
                                })
            
        except Exception as e:
            self.logger.warning(f"CSS analysis failed: {str(e)}")
            css_analysis["error"] = str(e)
        
        return css_analysis
    
    def _analyze_cookies(self) -> Dict[str, Any]:
        """
        Analyze cookies for technology signatures.
        
        Returns:
            Dict containing cookie analysis results
        """
        self.logger.info("Analyzing cookies")
        
        cookie_analysis = {
            "cookies": {},
            "technologies_found": []
        }
        
        try:
            url = f"https://{self.target_domain}"
            response = requests.get(url, timeout=10)
            
            cookie_analysis["cookies"] = dict(response.cookies)
            
            # Check for technology signatures in cookies
            for category, technologies in self.tech_signatures.items():
                for tech_name, signatures in technologies.items():
                    if "cookies" in signatures:
                        for cookie_pattern in signatures["cookies"]:
                            for cookie_name in response.cookies.keys():
                                if re.search(cookie_pattern.lower(), cookie_name.lower()):
                                    cookie_analysis["technologies_found"].append({
                                        "technology": tech_name,
                                        "category": category,
                                        "signature": cookie_pattern,
                                        "cookie_name": cookie_name
                                    })
            
        except Exception as e:
            self.logger.warning(f"Cookie analysis failed: {str(e)}")
            cookie_analysis["error"] = str(e)
        
        return cookie_analysis
    
    def _combine_findings(self, fingerprint_methods: Dict[str, Any]) -> Dict[str, Any]:
        """
        Combine findings from all fingerprinting methods.
        
        Args:
            fingerprint_methods: Results from all fingerprinting methods
            
        Returns:
            Dict containing combined technology findings
        """
        combined_technologies = {}
        
        # Collect all technology findings
        all_findings = []
        for method_name, method_results in fingerprint_methods.items():
            if "technologies_found" in method_results:
                for finding in method_results["technologies_found"]:
                    finding["detection_method"] = method_name
                    all_findings.append(finding)
        
        # Group by technology
        for finding in all_findings:
            tech_name = finding["technology"]
            category = finding["category"]
            
            if tech_name not in combined_technologies:
                combined_technologies[tech_name] = {
                    "category": category,
                    "confidence": 0,
                    "detection_methods": [],
                    "signatures": []
                }
            
            combined_technologies[tech_name]["detection_methods"].append(finding["detection_method"])
            combined_technologies[tech_name]["signatures"].append({
                "signature": finding["signature"],
                "type": finding.get("type", "unknown"),
                "method": finding["detection_method"]
            })
        
        # Calculate confidence scores
        for tech_name, tech_info in combined_technologies.items():
            unique_methods = len(set(tech_info["detection_methods"]))
            signature_count = len(tech_info["signatures"])
            
            # Confidence based on number of detection methods and signatures
            confidence = min((unique_methods * 0.3 + signature_count * 0.1), 1.0)
            tech_info["confidence"] = round(confidence, 2)
        
        return combined_technologies
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of technology fingerprinting results.
        
        Args:
            results: Complete technology fingerprinting results
            
        Returns:
            Dict containing summary information
        """
        technologies = results.get("technologies", {})
        
        summary = {
            "total_technologies": len(technologies),
            "categories": {},
            "high_confidence_technologies": [],
            "frameworks": [],
            "ui_libraries": [],
            "javascript_libraries": [],
            "analytics": [],
            "cms": []
        }
        
        # Categorize technologies
        for tech_name, tech_info in technologies.items():
            category = tech_info["category"]
            confidence = tech_info["confidence"]
            
            if category not in summary["categories"]:
                summary["categories"][category] = 0
            summary["categories"][category] += 1
            
            if confidence >= 0.7:
                summary["high_confidence_technologies"].append({
                    "name": tech_name,
                    "category": category,
                    "confidence": confidence
                })
            
            # Add to specific category lists
            if category == "frameworks":
                summary["frameworks"].append(tech_name)
            elif category == "ui_libraries":
                summary["ui_libraries"].append(tech_name)
            elif category == "javascript_libraries":
                summary["javascript_libraries"].append(tech_name)
            elif category == "analytics":
                summary["analytics"].append(tech_name)
            elif category == "cms":
                summary["cms"].append(tech_name)
        
        return summary
