"""
TLS/SSL Certificate Inspection Module
Implements SSL/TLS certificate analysis and validation.
Equivalent to openssl s_client functionality.
"""
import datetime
import socket
import ssl
from typing import Any, Dict, List, Optional, Union

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from recon_stack.logging_config import get_module_logger
from recon_stack.utils import extract_domain
from recon_stack.types import TLSInspectionResults, CertificateInfo, TLSConfiguration, SupportedProtocol, CipherSuiteInfo, CertificateChainInfo


class TLSInspector:
    """
    Inspects SSL/TLS certificates and analyzes TLS configuration.
    Implements functionality similar to openssl s_client.
    """
    
    def __init__(self, target_domain: str):
        """
        Initialize TLS inspector.
        
        Args:
            target_domain: Target domain to analyze (can be URL or domain)
        """
        # Parse the domain from URL if needed
        self.target_domain = extract_domain(target_domain)
        self.logger = get_module_logger("tls_inspection")
        
        # TLS versions to test (with compatibility checks)
        self.tls_versions = {
            "TLSv1": ssl.PROTOCOL_TLSv1,
            "TLSv1.1": ssl.PROTOCOL_TLSv1_1,
            "TLSv1.2": ssl.PROTOCOL_TLSv1_2
        }
        
        # Add TLS 1.3 if available (Python 3.7+)
        if hasattr(ssl, 'PROTOCOL_TLSv1_3'):
            self.tls_versions["TLSv1.3"] = ssl.PROTOCOL_TLSv1_3
        elif hasattr(ssl, 'PROTOCOL_TLS'):
            # Use generic TLS protocol for newer versions
            self.tls_versions["TLSv1.3"] = ssl.PROTOCOL_TLS
        
        # Cipher suites strength levels
        self.cipher_strength = {
            "weak": ["RC4", "DES", "MD5", "SHA1"],
            "medium": ["3DES", "AES128"],
            "strong": ["AES256", "ChaCha20", "SHA256", "SHA384", "SHA512"]
        }
    
    def run(self) -> TLSInspectionResults:
        """
        Execute TLS/SSL certificate inspection.
        
        Returns:
            TLSInspectionResults containing TLS inspection results
        """
        self.logger.info(f"Starting TLS/SSL certificate inspection for {self.target_domain}")
        
        results: TLSInspectionResults = {
            "domain": self.target_domain,
            "timestamp": datetime.datetime.now().isoformat(),
            "certificate_info": {},
            "tls_configuration": {},
            "supported_protocols": [],
            "cipher_suites": [],
            "certificate_chain": [],
            "summary": {}
        }
        
        try:
            # Get certificate information
            results["certificate_info"] = self._get_certificate_info()
            
            # Analyze TLS configuration
            results["tls_configuration"] = self._analyze_tls_configuration()
            
            # Test supported protocols
            results["supported_protocols"] = self._test_supported_protocols()
            
            # Get cipher suites
            results["cipher_suites"] = self._get_cipher_suites()
            
            # Analyze certificate chain
            results["certificate_chain"] = self._analyze_certificate_chain()
            
            # Generate summary
            results["summary"] = self._generate_summary(results)
            
            self.logger.info("TLS/SSL certificate inspection completed successfully")
            
        except Exception as e:
            self.logger.error(f"TLS/SSL certificate inspection failed: {str(e)}")
            # Add error to results while maintaining type safety
            results["summary"] = {"error": str(e)}
        
        return results
    
    def _get_certificate_info(self) -> Union[CertificateInfo, Dict[str, str]]:
        """
        Get SSL/TLS certificate information.
        
        Returns:
            CertificateInfo containing certificate information or error dict
        """
        self.logger.info("Retrieving certificate information")
        
        cert_info = {}
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect to the server
            with socket.create_connection((self.target_domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target_domain) as ssock:
                    cert = ssock.getpeercert()
                    cert_der = ssock.getpeercert_binary()
                    
                    # Parse certificate
                    cert_obj = x509.load_der_x509_certificate(cert_der, default_backend())
                    
                    # Extract certificate information
                    cert_info = {
                        "subject": dict(x[0] for x in cert.get("subject", [])),
                        "issuer": dict(x[0] for x in cert.get("issuer", [])),
                        "version": cert.get("version"),
                        "serial_number": str(cert_obj.serial_number),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "signature_algorithm": cert_obj.signature_algorithm_oid._name,
                        "public_key_algorithm": cert_obj.public_key().__class__.__name__,
                        "key_size": self._get_key_size(cert_obj),
                        "san_domains": self._get_san_domains(cert_obj),
                        "is_valid": self._is_certificate_valid(cert),
                        "days_until_expiry": self._days_until_expiry(cert.get("notAfter")),
                        "certificate_authority": self._get_ca_info(cert.get("issuer", [])),
                        "certificate_transparency": self._check_certificate_transparency(cert_obj)
                    }
                    
                    self.logger.debug(f"Retrieved certificate for {self.target_domain}")
        
        except Exception as e:
            self.logger.warning(f"Failed to retrieve certificate: {str(e)}")
            cert_info["error"] = str(e)
        
        return cert_info
    
    def _get_key_size(self, cert_obj) -> Optional[int]:
        """
        Get the public key size from certificate.
        
        Args:
            cert_obj: Certificate object
            
        Returns:
            Key size in bits or None
        """
        try:
            public_key = cert_obj.public_key()
            if hasattr(public_key, 'key_size'):
                return public_key.key_size
        except:
            pass
        return None
    
    def _get_san_domains(self, cert_obj) -> List[str]:
        """
        Get Subject Alternative Names from certificate.
        
        Args:
            cert_obj: Certificate object
            
        Returns:
            List of SAN domains
        """
        san_domains = []
        try:
            for ext in cert_obj.extensions:
                if ext.oid == x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
                    for name in ext.value:
                        if isinstance(name, x509.DNSName):
                            san_domains.append(name.value)
        except:
            pass
        return san_domains
    
    def _is_certificate_valid(self, cert: Dict[str, Any]) -> bool:
        """
        Check if certificate is currently valid.
        
        Args:
            cert: Certificate dictionary
            
        Returns:
            True if certificate is valid
        """
        try:
            now = datetime.datetime.now()
            not_before = datetime.datetime.strptime(cert.get("notBefore", ""), "%b %d %H:%M:%S %Y %Z")
            not_after = datetime.datetime.strptime(cert.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
            
            return not_before <= now <= not_after
        except:
            return False
    
    def _days_until_expiry(self, not_after: str) -> Optional[int]:
        """
        Calculate days until certificate expiry.
        
        Args:
            not_after: Certificate expiry date string
            
        Returns:
            Days until expiry or None
        """
        try:
            expiry_date = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            now = datetime.datetime.now()
            delta = expiry_date - now
            return delta.days
        except:
            return None
    
    def _get_ca_info(self, issuer: List) -> Dict[str, str]:
        """
        Get Certificate Authority information.
        
        Args:
            issuer: Certificate issuer information
            
        Returns:
            Dict containing CA information
        """
        ca_info = {}
        try:
            for item in issuer:
                if len(item) >= 2:
                    ca_info[item[0]] = item[1]
        except:
            pass
        return ca_info
    
    def _check_certificate_transparency(self, cert_obj) -> Dict[str, Any]:
        """
        Check Certificate Transparency information.
        
        Args:
            cert_obj: Certificate object
            
        Returns:
            Dict containing CT information
        """
        ct_info = {
            "sct_present": False,
            "sct_count": 0,
            "sct_details": []
        }
        
        try:
            for ext in cert_obj.extensions:
                if ext.oid == x509.oid.ExtensionOID.SIGNED_CERTIFICATE_TIMESTAMPS:
                    ct_info["sct_present"] = True
                    ct_info["sct_count"] = len(ext.value)
                    ct_info["sct_details"] = [str(sct) for sct in ext.value]
        except:
            pass
        
        return ct_info
    
    def _analyze_tls_configuration(self) -> TLSConfiguration:
        """
        Analyze TLS configuration and security settings.
        
        Returns:
            TLSConfiguration containing TLS configuration analysis
        """
        self.logger.info("Analyzing TLS configuration")
        
        tls_config: TLSConfiguration = {
            "protocol_version": None,
            "cipher_suite": None,
            "compression": None,
            "session_resumption": None,
            "security_level": "Unknown"
        }
        
        try:
            # Use modern SSL context creation for better compatibility
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target_domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target_domain) as ssock:
                    tls_config["protocol_version"] = ssock.version()
                    tls_config["cipher_suite"] = ssock.cipher()
                    
                    # Determine security level
                    tls_config["security_level"] = self._determine_security_level(
                        ssock.version(), ssock.cipher()
                    )
                    
                    self.logger.debug(f"TLS version: {tls_config['protocol_version']}")
                    self.logger.debug(f"Cipher suite: {tls_config['cipher_suite']}")
        
        except Exception as e:
            self.logger.warning(f"TLS configuration analysis failed: {str(e)}")
            tls_config["error"] = str(e)
        
        return tls_config
    
    def _determine_security_level(self, protocol_version: str, cipher_suite: tuple) -> str:
        """
        Determine the security level of TLS configuration.
        
        Args:
            protocol_version: TLS protocol version
            cipher_suite: Cipher suite tuple
            
        Returns:
            Security level string
        """
        if not cipher_suite:
            return "Unknown"
        
        cipher_name = cipher_suite[0].lower()
        
        # Check for weak protocols
        if protocol_version in ["TLSv1", "TLSv1.1"]:
            return "Weak"
        
        # Check for weak ciphers
        weak_ciphers = ["rc4", "des", "md5", "sha1", "3des"]
        if any(weak in cipher_name for weak in weak_ciphers):
            return "Weak"
        
        # Check for strong ciphers
        strong_ciphers = ["aes256", "chacha20", "sha256", "sha384", "sha512"]
        if any(strong in cipher_name for strong in strong_ciphers):
            return "Strong"
        
        return "Medium"
    
    def _test_supported_protocols(self) -> List[SupportedProtocol]:
        """
        Test which TLS protocols are supported.
        
        Returns:
            List of supported protocols
        """
        self.logger.info("Testing supported TLS protocols")
        
        supported_protocols = []
        
        for protocol_name, protocol_constant in self.tls_versions.items():
            try:
                # Use modern SSL context creation for better compatibility
                if protocol_name == "TLSv1.3" and protocol_constant == ssl.PROTOCOL_TLS:
                    # For TLS 1.3, use default context which supports modern protocols
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_REQUIRED
                    # Set minimum and maximum TLS versions if available
                    if hasattr(ssl, 'TLSVersion'):
                        try:
                            context.minimum_version = ssl.TLSVersion.TLSv1_3
                            context.maximum_version = ssl.TLSVersion.TLSv1_3
                        except AttributeError:
                            # TLSVersion.TLSv1_3 not available, use default context
                            pass
                else:
                    # For older protocols, use the specific protocol constant
                    context = ssl.SSLContext(protocol_constant)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_REQUIRED
                
                with socket.create_connection((self.target_domain, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=self.target_domain) as ssock:
                        supported_protocols.append({
                            "protocol": protocol_name,
                            "supported": True,
                            "version": ssock.version(),
                            "cipher": ssock.cipher()[0] if ssock.cipher() else None
                        })
                        self.logger.debug(f"Protocol {protocol_name} is supported")
            
            except Exception as e:
                supported_protocols.append({
                    "protocol": protocol_name,
                    "supported": False,
                    "error": str(e)
                })
                self.logger.debug(f"Protocol {protocol_name} is not supported: {str(e)}")
        
        return supported_protocols
    
    def _get_cipher_suites(self) -> List[CipherSuiteInfo]:
        """
        Get available cipher suites.
        
        Returns:
            List of cipher suites
        """
        self.logger.info("Retrieving cipher suites")
        
        cipher_suites = []
        
        try:
            # Use modern SSL context creation for better compatibility
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target_domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target_domain) as ssock:
                    cipher_info = ssock.cipher()
                    
                    if cipher_info:
                        cipher_suites.append({
                            "name": cipher_info[0],
                            "version": cipher_info[1],
                            "key_length": cipher_info[2],
                            "strength": self._classify_cipher_strength(cipher_info[0])
                        })
        
        except Exception as e:
            self.logger.warning(f"Failed to get cipher suites: {str(e)}")
        
        return cipher_suites
    
    def _classify_cipher_strength(self, cipher_name: str) -> str:
        """
        Classify cipher strength.
        
        Args:
            cipher_name: Name of the cipher
            
        Returns:
            Strength classification
        """
        cipher_lower = cipher_name.lower()
        
        for strength, patterns in self.cipher_strength.items():
            if any(pattern.lower() in cipher_lower for pattern in patterns):
                return strength
        
        return "Unknown"
    
    def _analyze_certificate_chain(self) -> List[CertificateChainInfo]:
        """
        Analyze the certificate chain.
        
        Returns:
            List of certificates in the chain
        """
        self.logger.info("Analyzing certificate chain")
        
        chain_info = []
        
        try:
            # Use modern SSL context creation for better compatibility
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.target_domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target_domain) as ssock:
                    # Get peer certificate chain
                    try:
                        chain = ssock.getpeercert_chain()
                        for i, cert in enumerate(chain):
                            cert_obj = x509.load_der_x509_certificate(cert, default_backend())
                            
                            chain_info.append({
                                "position": i,
                                "subject": dict(x[0] for x in cert_obj.subject),
                                "issuer": dict(x[0] for x in cert_obj.issuer),
                                "serial_number": str(cert_obj.serial_number),
                                "not_before": cert_obj.not_valid_before.isoformat(),
                                "not_after": cert_obj.not_valid_after.isoformat(),
                                "is_ca": cert_obj.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value.ca if cert_obj.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS) else False
                            })
                    except AttributeError:
                        # getpeercert_chain not available in all Python versions
                        self.logger.debug("Certificate chain analysis not available")
        
        except Exception as e:
            self.logger.warning(f"Certificate chain analysis failed: {str(e)}")
        
        return chain_info
    
    def _generate_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate summary of TLS inspection results.
        
        Args:
            results: Complete TLS inspection results
            
        Returns:
            Dict containing summary information
        """
        summary = {
            "certificate_valid": False,
            "days_until_expiry": None,
            "tls_version": None,
            "cipher_strength": "Unknown",
            "protocols_supported": [],
            "security_level": "Unknown",
            "risk_level": "Low",
            "recommendations": []
        }
        
        # Certificate information
        cert_info = results.get("certificate_info", {})
        summary["certificate_valid"] = cert_info.get("is_valid", False)
        summary["days_until_expiry"] = cert_info.get("days_until_expiry")
        
        # TLS configuration
        tls_config = results.get("tls_configuration", {})
        summary["tls_version"] = tls_config.get("protocol_version")
        summary["cipher_strength"] = tls_config.get("security_level", "Unknown")
        
        # Supported protocols
        supported_protocols = results.get("supported_protocols", [])
        summary["protocols_supported"] = [
            proto["protocol"] for proto in supported_protocols 
            if proto.get("supported", False)
        ]
        
        # Determine overall security level
        if summary["tls_version"] in ["TLSv1.3"]:
            summary["security_level"] = "High"
        elif summary["tls_version"] in ["TLSv1.2"]:
            summary["security_level"] = "Medium"
        elif summary["tls_version"] in ["TLSv1.1", "TLSv1"]:
            summary["security_level"] = "Low"
        
        # Determine risk level
        if not summary["certificate_valid"]:
            summary["risk_level"] = "High"
        elif summary["days_until_expiry"] and summary["days_until_expiry"] < 30:
            summary["risk_level"] = "Medium"
        elif summary["security_level"] == "Low":
            summary["risk_level"] = "Medium"
        
        # Generate recommendations
        if not summary["certificate_valid"]:
            summary["recommendations"].append("Certificate is invalid or expired")
        
        if summary["days_until_expiry"] and summary["days_until_expiry"] < 30:
            summary["recommendations"].append("Certificate expires soon - renew immediately")
        
        if summary["security_level"] == "Low":
            summary["recommendations"].append("Upgrade to TLS 1.2 or higher")
        
        if "TLSv1" in summary["protocols_supported"] or "TLSv1.1" in summary["protocols_supported"]:
            summary["recommendations"].append("Disable support for TLS 1.0 and 1.1")
        
        return summary
