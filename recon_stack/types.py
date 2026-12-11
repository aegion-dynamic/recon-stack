"""
Type definitions for Recon Stack modules.
Provides TypedDict definitions for all module outputs to ensure type safety.
"""
from typing import TypedDict, List, Dict, Optional, Any, Union
from datetime import datetime


# DNS Analysis Types
class DNSRecordInfo(TypedDict):
    """DNS record information"""
    type: str
    value: Union[str, List[str]]
    ttl: Optional[int]


class WhoisInfo(TypedDict):
    """WHOIS information"""
    error: Optional[str]
    domain_name: Optional[str]
    registrar: Optional[str]
    registrar_url: Optional[List[str]]
    reseller: Optional[str]
    whois_server: Optional[str]
    referral_url: Optional[str]
    updated_date: Optional[str]
    creation_date: Optional[str]
    expiration_date: Optional[str]
    name_servers: Optional[List[str]]
    status: Optional[List[str]]
    emails: Optional[List[str]]
    dnssec: Optional[str]
    name: Optional[str]
    org: Optional[str]
    address: Optional[str]
    city: Optional[str]
    state: Optional[str]
    zipcode: Optional[str]
    country: Optional[str]


class DNSAnalysisResults(TypedDict):
    """DNS analysis results"""
    domain: str
    timestamp: str
    dns_records: Dict[str, Union[List[str], Dict[str, str]]]
    whois_info: WhoisInfo
    summary: Dict[str, Any]


# Subdomain Enumeration Types
class SubdomainMethodResults(TypedDict):
    """Results from a specific subdomain enumeration method"""
    method: str
    subdomains: List[str]
    count: int
    execution_time: float


class SubdomainEnumerationResults(TypedDict):
    """Subdomain enumeration results"""
    domain: str
    timestamp: str
    subdomains: List[str]
    enumeration_methods: Dict[str, List[str]]
    summary: Dict[str, Any]


# WAF Detection Types
class WAFResponse(TypedDict):
    """WAF response information"""
    waf: str
    payload: str
    status_code: int
    indicators: List[str]


class TestedURL(TypedDict):
    """Tested URL information"""
    url: str
    status_code: int
    response_length: int


class WAFDetectionResults(TypedDict):
    """WAF detection results"""
    domain: str
    timestamp: str
    waf_detected: bool
    waf_type: Optional[str]
    waf_responses: List[WAFResponse]
    tested_urls: List[TestedURL]
    cdn_detected: bool
    cdn_type: Optional[str]
    summary: Dict[str, Any]


# Technology Fingerprinting Types
class TechSignature(TypedDict):
    """Technology signature"""
    signature: str
    type: str
    method: str


class TechnologyInfo(TypedDict):
    """Technology information"""
    category: str
    confidence: float
    detection_methods: List[str]
    signatures: List[TechSignature]


class TechFingerprintResults(TypedDict):
    """Technology fingerprinting results"""
    domain: str
    timestamp: str
    technologies: Dict[str, TechnologyInfo]
    fingerprint_methods: Dict[str, Any]
    summary: Dict[str, Any]


# API Review Types
class EndpointInfo(TypedDict):
    """API endpoint information"""
    endpoint: str
    url: str
    status_code: int
    methods_supported: List[str]
    requires_auth: bool
    response_length: int
    content_type: Optional[str]
    response_time: float


class APIReviewResults(TypedDict):
    """API review results"""
    domain: str
    timestamp: str
    endpoints_tested: int
    endpoints_found: List[EndpointInfo]
    endpoints_by_method: Dict[str, List[str]]
    authentication_required: List[str]
    public_endpoints: List[str]
    error_responses: List[str]
    summary: Dict[str, Any]


# Headers Review Types
class SecurityHeader(TypedDict):
    """Security header information"""
    header: str
    present: bool
    value: Optional[str]
    security_level: str
    recommendation: Optional[str]


class HeadersReviewResults(TypedDict):
    """Headers review results"""
    domain: str
    timestamp: str
    security_headers: Dict[str, SecurityHeader]
    server_info: Dict[str, Any]
    cookie_analysis: Dict[str, Any]
    cache_analysis: Dict[str, Any]
    cors_analysis: Dict[str, Any]
    security_score: Optional[int]
    recommendations: List[str]
    summary: Dict[str, Any]


# TLS Inspection Types
class CertificateInfo(TypedDict):
    """Certificate information"""
    subject: Dict[str, str]
    issuer: Dict[str, str]
    version: Optional[int]
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    public_key_algorithm: str
    key_size: Optional[int]
    san_domains: List[str]
    is_valid: bool
    days_until_expiry: Optional[int]
    certificate_authority: Dict[str, str]
    certificate_transparency: Dict[str, Any]


class TLSConfiguration(TypedDict):
    """TLS configuration"""
    protocol_version: Optional[str]
    cipher_suite: Optional[List[Union[str, int]]]
    compression: Optional[str]
    session_resumption: Optional[str]
    security_level: str


class SupportedProtocol(TypedDict):
    """Supported protocol information"""
    protocol: str
    supported: bool
    version: Optional[str]
    cipher: Optional[str]
    error: Optional[str]


class CipherSuiteInfo(TypedDict):
    """Cipher suite information"""
    name: str
    version: str
    key_length: int
    strength: str


class CertificateChainInfo(TypedDict):
    """Certificate chain information"""
    position: int
    subject: Dict[str, str]
    issuer: Dict[str, str]
    serial_number: str
    not_before: str
    not_after: str
    is_ca: bool


class TLSInspectionResults(TypedDict):
    """TLS inspection results"""
    domain: str
    timestamp: str
    certificate_info: Union[CertificateInfo, Dict[str, str]]  # Dict[str, str] for error case
    tls_configuration: TLSConfiguration
    supported_protocols: List[SupportedProtocol]
    cipher_suites: List[CipherSuiteInfo]
    certificate_chain: List[CertificateChainInfo]
    summary: Dict[str, Any]


# Module Result Types
class _ModuleResultOptional(TypedDict, total=False):
    error: Optional[str]


class ModuleResult(_ModuleResultOptional):
    """Individual module result"""
    status: str
    execution_time: float
    results: Union[
        DNSAnalysisResults,
        SubdomainEnumerationResults,
        WAFDetectionResults,
        TechFingerprintResults,
        APIReviewResults,
        HeadersReviewResults,
        TLSInspectionResults
    ]


class ReconnaissanceResults(TypedDict):
    """Complete reconnaissance results"""
    target_domain: str
    scan_timestamp: str
    modules: Dict[str, ModuleResult]
    total_execution_time: float


# Summary Types
class ModuleSummary(TypedDict):
    """Module summary information"""
    status: str
    execution_time: float
    error: Optional[str]


class ReconnaissanceSummary(TypedDict):
    """Reconnaissance summary"""
    target_domain: str
    total_modules: int
    completed_modules: int
    failed_modules: int
    total_execution_time: float
    module_summary: Dict[str, ModuleSummary]
