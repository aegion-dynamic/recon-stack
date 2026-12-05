"""
DNS and Domain Analysis Module
Implements domain registration details and DNS configuration analysis.
"""

import socket
import ipaddress
from datetime import datetime
from typing import Any, Dict, List, Optional

import dns.resolver
import dns.reversename
import whois  # type: ignore[import-untyped]

from recon_stack.logging_config import get_module_logger
from recon_stack.utils import extract_domain
from recon_stack.types import DNSAnalysisResults, WhoisInfo


class DNSAnalyzer:
    """
    Analyzes domain registration details and DNS configuration.
    Equivalent to dig and
     tools functionality.
    """

    def __init__(self, target_domain: str):
        """
        Initialize DNS analyzer.

        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = extract_domain(target_domain)
        self.logger = get_module_logger("dns_analysis")

        # Common DNS record types to check
        self.dns_record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR"]

    def run(self) -> DNSAnalysisResults:
        """
        Execute DNS analysis.

        Returns:
            DNSAnalysisResults containing DNS analysis results
        """
        self.logger.info(f"Starting DNS analysis for {self.target_domain}")

        results: DNSAnalysisResults = {
            "domain": self.target_domain,
            "timestamp": datetime.now().isoformat(),
            "dns_records": {},
            "whois_info": {
                "error": None,
                "domain_name": None,
                "registrar": None,
                "registrar_url": None,
                "reseller": None,
                "whois_server": None,
                "referral_url": None,
                "updated_date": None,
                "creation_date": None,
                "expiration_date": None,
                "name_servers": None,
                "status": None,
                "emails": None,
                "dnssec": None,
                "name": None,
                "org": None,
                "address": None,
                "city": None,
                "state": None,
                "zipcode": None,
                "country": None,
            },
            "summary": {},
        }

        try:
            # DNS Record Analysis
            results["dns_records"] = self._analyze_dns_records()

            # WHOIS Information
            results["whois_info"] = self._get_whois_info()

            # Generate summary
            results["summary"] = self._generate_summary(results)

            self.logger.info("DNS analysis completed successfully")

        except Exception as e:
            self.logger.error(f"DNS analysis failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}

        return results

    def _analyze_dns_records(self) -> Dict[str, Any]:
        """
        Analyze DNS records for the target domain.

        Returns:
            Dict containing DNS record information
        """
        self.logger.info("Analyzing DNS records")
        dns_results: Dict[str, Any] = {}

        for record_type in self.dns_record_types:
            try:
                if record_type == "PTR":
                    records = self._query_ptr_records(dns_results)
                else:
                    records = self._query_dns_record(record_type)
                if records:
                    dns_results[record_type] = records
                    self.logger.debug(f"Found {len(records)} {record_type} records")
            except Exception as e:
                self.logger.warning(f"Failed to query {record_type} records: {str(e)}")
                dns_results[record_type] = {"error": str(e)}

        return dns_results

    def _query_ptr_records(self, dns_results):
        """Resolve PTR records from collected IP addresses."""
        resolver = dns.resolver.Resolver()
        resolver.timeout = 10
        resolver.lifetime = 10

        addresses = []
        records = []
        errors = []

        for record_type in ("A", "AAAA"):
            values = dns_results.get(record_type, [])
            if isinstance(values, list):
                addresses.extend(values)

        for address in dict.fromkeys(addresses):
            try:
                reverse_name = dns.reversename.from_address(address)
                answers = resolver.resolve(reverse_name, "PTR")
                records.extend(str(answer) for answer in answers)

            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue

            except Exception as exc:
                errors.append(f"{address}: {exc}")
                self.logger.warning(f"PTR lookup failed for {address}: {exc}")

        if errors and not records:
            raise RuntimeError("; ".join(errors))

        return list(dict.fromkeys(records))

    def _query_dns_record(self, record_type: str) -> List[str]:
        """
        Query specific DNS record type.

        Args:
            record_type: Type of DNS record to query

        Returns:
            List of record values
        """
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 10
            resolver.lifetime = 10

            answers = resolver.resolve(self.target_domain, record_type)
            return [str(answer) for answer in answers]

        except dns.resolver.NXDOMAIN:
            self.logger.warning(f"Domain {self.target_domain} does not exist")
            return []
        except dns.resolver.NoAnswer:
            self.logger.debug(
                f"No {record_type} records found for {self.target_domain}"
            )
            return []
        except Exception as e:
            self.logger.error(f"DNS query failed for {record_type}: {str(e)}")
            raise

    def _get_whois_info(self) -> WhoisInfo:
        """
        Get WHOIS information for the domain.

        Returns:
            WhoisInfo containing WHOIS information
        """
        self.logger.info("Retrieving WHOIS information")

        try:
            domain_info = whois.whois(self.target_domain)

            # Convert to WhoisInfo format
            whois_data: WhoisInfo = {
                "error": None,
                "domain_name": None,
                "registrar": None,
                "registrar_url": None,
                "reseller": None,
                "whois_server": None,
                "referral_url": None,
                "updated_date": None,
                "creation_date": None,
                "expiration_date": None,
                "name_servers": None,
                "status": None,
                "emails": None,
                "dnssec": None,
                "name": None,
                "org": None,
                "address": None,
                "city": None,
                "state": None,
                "zipcode": None,
                "country": None,
            }

            if domain_info:
                # Map common fields
                whois_data["domain_name"] = (
                    str(domain_info.get("domain_name", ""))
                    if domain_info.get("domain_name")
                    else None
                )
                whois_data["registrar"] = (
                    str(domain_info.get("registrar", ""))
                    if domain_info.get("registrar")
                    else None
                )
                value = domain_info.get("registrar_url")
                if isinstance(value, list):
                    whois_data["registrar_url"] = [str(item) for item in value]
                elif isinstance(value, str) and value.strip():
                    whois_data["registrar_url"] = [value]
                else:
                    whois_data["registrar_url"] = None
                whois_data["reseller"] = (
                    str(domain_info.get("reseller", ""))
                    if domain_info.get("reseller")
                    else None
                )
                whois_data["whois_server"] = (
                    str(domain_info.get("whois_server", ""))
                    if domain_info.get("whois_server")
                    else None
                )
                whois_data["referral_url"] = (
                    str(domain_info.get("referral_url", ""))
                    if domain_info.get("referral_url")
                    else None
                )
                whois_data["updated_date"] = (
                    str(domain_info.get("updated_date", ""))
                    if domain_info.get("updated_date")
                    else None
                )
                whois_data["creation_date"] = (
                    str(domain_info.get("creation_date", ""))
                    if domain_info.get("creation_date")
                    else None
                )
                whois_data["expiration_date"] = (
                    str(domain_info.get("expiration_date", ""))
                    if domain_info.get("expiration_date")
                    else None
                )
                value = domain_info.get("name_servers")
                if isinstance(value, list):
                    whois_data["name_servers"] = [str(item) for item in value]
                elif isinstance(value, str) and value.strip():
                    whois_data["name_servers"] = [value]
                else:
                    whois_data["name_servers"] = None
                value = domain_info.get("status")
                if isinstance(value, list):
                    whois_data["status"] = [str(item) for item in value]
                elif isinstance(value, str) and value.strip():
                    whois_data["status"] = [value]
                else:
                    whois_data["status"] = None
                value = domain_info.get("emails")
                if isinstance(value, list):
                    whois_data["emails"] = [str(item) for item in value]
                elif isinstance(value, str) and value.strip():
                    whois_data["emails"] = [value]
                else:
                    whois_data["emails"] = None
                whois_data["dnssec"] = (
                    str(domain_info.get("dnssec", ""))
                    if domain_info.get("dnssec")
                    else None
                )
                whois_data["name"] = (
                    str(domain_info.get("name", ""))
                    if domain_info.get("name")
                    else None
                )
                whois_data["org"] = (
                    str(domain_info.get("org", "")) if domain_info.get("org") else None
                )
                whois_data["address"] = (
                    str(domain_info.get("address", ""))
                    if domain_info.get("address")
                    else None
                )
                whois_data["city"] = (
                    str(domain_info.get("city", ""))
                    if domain_info.get("city")
                    else None
                )
                whois_data["state"] = (
                    str(domain_info.get("state", ""))
                    if domain_info.get("state")
                    else None
                )
                whois_data["zipcode"] = (
                    str(domain_info.get("zipcode", ""))
                    if domain_info.get("zipcode")
                    else None
                )
                whois_data["country"] = (
                    str(domain_info.get("country", ""))
                    if domain_info.get("country")
                    else None
                )

            return whois_data

        except Exception as e:
            self.logger.error(f"WHOIS lookup failed: {str(e)}")
            # Return empty WhoisInfo with error in a field that can handle it
            return {
                "error": str(e),
                "domain_name": None,
                "registrar": None,
                "registrar_url": None,
                "reseller": None,
                "whois_server": None,
                "referral_url": None,
                "updated_date": None,
                "creation_date": None,
                "expiration_date": None,
                "name_servers": None,
                "status": None,
                "emails": None,
                "dnssec": None,
                "name": None,
                "org": None,
                "address": None,
                "city": None,
                "state": None,
                "zipcode": None,
                "country": None,
            }

    def _generate_summary(self, results: DNSAnalysisResults) -> Dict[str, Any]:
        """
        Generate summary of DNS analysis results.

        Args:
            results: Complete DNS analysis results

        Returns:
            Dict containing summary information
        """
        summary: Dict[str, Any] = {
            "total_dns_records": 0,
            "record_types_found": [],
            "has_ipv6": False,
            "cdn_detected": False,
            "cloud_provider": None,
            "risk_level": "Unknown",
        }

        # Count DNS records
        for record_type, records in results.get("dns_records", {}).items():
            if isinstance(records, list) and records:
                summary["total_dns_records"] += len(records)
                summary["record_types_found"].append(record_type)

        # Check for IPv6 in AAAA records
        aaaa_records = results.get("dns_records", {}).get("AAAA", [])
        summary["has_ipv6"] = isinstance(aaaa_records, list) and len(aaaa_records) > 0

        # Detect CDN/Cloud providers from A records
        a_records = results.get("dns_records", {}).get("A", [])
        summary["cloud_provider"] = (
            self._detect_cloud_provider(a_records)
            if isinstance(a_records, list)
            else None
        )

        # Check for CDN indicators
        cname_records = results.get("dns_records", {}).get("CNAME", [])
        summary["cdn_detected"] = (
            self._detect_cdn(cname_records)
            if isinstance(cname_records, list)
            else False
        )

        return summary

    def _detect_cloud_provider(self, ip_addresses: List[str]) -> Optional[str]:
        """
        Detect cloud provider based on IP addresses.

        Args:
            ip_addresses: List of IP addresses

        Returns:
            Detected cloud provider or None
        """
        cloud_providers = {
            "13.32": "AWS CloudFront",
            "13.107": "Microsoft Azure",
            "35.192": "Google Cloud",
            "104.16": "Cloudflare",
            "151.101": "Fastly",
        }

        for ip in ip_addresses:
            try:
                address = ipaddress.ip_address(ip)
            except (ValueError, TypeError):
                continue

            if address.version != 4:
                continue

            for prefix, provider in cloud_providers.items():
                if str(address).startswith(prefix + "."):
                    return provider

        return None

    def _detect_cdn(self, cname_records: List[str]) -> bool:
        """
        Detect CDN usage based on CNAME records.

        Args:
            cname_records: List of CNAME records

        Returns:
            True if CDN is detected
        """
        cdn_indicators = [
            "cloudfront.net",
            "cloudflare.com",
            "fastly.com",
            "akamai.net",
            "edgecast.com",
        ]

        for cname in cname_records:
            for indicator in cdn_indicators:
                if cname.lower().rstrip(".") == indicator or cname.lower().rstrip(
                    "."
                ).endswith("." + indicator):
                    return True

        return False
