"""
Recon Stack - Automated Cybersecurity Reconnaissance Pipeline

A comprehensive reconnaissance tool that implements various cybersecurity
reconnaissance methodologies including DNS analysis, subdomain enumeration,
WAF detection, technology fingerprinting, API review, headers analysis,
and TLS/SSL certificate inspection.
"""

from .logging_config import get_module_logger, setup_logging
from .supervisor import ReconPipelineSupervisor, run_reconnaissance

__version__ = "1.0.0"
__author__ = "Recon Stack Team"
__description__ = "Automated Cybersecurity Reconnaissance Pipeline"

__all__ = [
    "ReconPipelineSupervisor",
    "run_reconnaissance", 
    "setup_logging",
    "get_module_logger"
]
