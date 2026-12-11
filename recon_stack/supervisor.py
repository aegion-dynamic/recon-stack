"""
Main supervisor module for the reconnaissance pipeline.
Orchestrates all reconnaissance methodologies and collects results.
"""
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from .logging_config import get_module_logger, setup_logging
from .modules.api_review import APIReviewer
from .modules.dns_analysis import DNSAnalyzer
from .modules.headers_review import HeadersReviewer
from .modules.subdomain_enum import SubdomainEnumerator
from .modules.tech_fingerprint import TechFingerprinter
from .modules.tls_inspection import TLSInspector
from .modules.waf_detection import WAFDetector
from .types import ReconnaissanceResults, ModuleResult, ReconnaissanceSummary, ModuleSummary


class ReconPipelineSupervisor:
    """
    Main supervisor class that orchestrates the entire reconnaissance pipeline.
    """
    
    def __init__(self, target_domain: str, output_dir: str = "output"):
        """
        Initialize the reconnaissance pipeline supervisor.
        
        Args:
            target_domain: Target domain to analyze
            output_dir: Directory to save outputs
        """
        self.target_domain = target_domain
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Setup logging
        self.logger = setup_logging()
        self.module_logger = get_module_logger("supervisor")
        
        # Results storage
        self.results: ReconnaissanceResults = {
            "target_domain": target_domain,
            "scan_timestamp": datetime.now().isoformat(),
            "modules": {},
            "total_execution_time": 0.0
        }
        
        # Initialize modules
        self.modules = {
            "dns_analysis": DNSAnalyzer(target_domain),
            "subdomain_enum": SubdomainEnumerator(target_domain),
            "waf_detection": WAFDetector(target_domain),
            "tech_fingerprint": TechFingerprinter(target_domain),
            "api_review": APIReviewer(target_domain),
            "headers_review": HeadersReviewer(target_domain),
            "tls_inspection": TLSInspector(target_domain)
        }
        
        self.module_logger.info(f"Pipeline initialized for target: {target_domain}")
    
    def run_full_reconnaissance(self) -> Dict[str, Any]:
        """
        Execute the complete reconnaissance pipeline.
        
        Returns:
            Dict containing all results from all modules
        """
        self.module_logger.info("Starting full reconnaissance pipeline")
        start_time = time.time()
        
        # Define execution order
        execution_order = [
            "dns_analysis",
            "subdomain_enum", 
            "waf_detection",
            "tech_fingerprint",
            "headers_review",
            "tls_inspection",
            "api_review"
        ]
        
        # Execute each module
        for module_name in execution_order:
            try:
                self.module_logger.info(f"Executing module: {module_name}")
                module_start = time.time()
                
                # Run the module
                module_result = self.modules[module_name].run()

                if module_name == "headers_review":
                    summary = module_result.get("summary", {})
                    if summary.get("status") == "failed":
                        self.results["modules"][module_name] = ModuleResult(
                            status="failed",
                            execution_time=time.time() - module_start,
                            results=module_result,
                            error=summary.get("error", "Header assessment failed")
                        )
                        self.module_logger.error("HTTP header assessment failed")
                        continue
                
                # Store results
                self.results["modules"][module_name] = {
                    "status": "completed",
                    "execution_time": time.time() - module_start,
                    "results": module_result
                }
                
                self.module_logger.info(f"Module {module_name} completed in {time.time() - module_start:.2f}s")
                
            except Exception as e:
                self.module_logger.error(f"Module {module_name} failed: {str(e)}")
                self.results["modules"][module_name] = {
                    "status": "failed",
                    "error": str(e),
                    "execution_time": time.time() - module_start
                }
        
        # Calculate total execution time
        total_time = time.time() - start_time
        self.results["total_execution_time"] = total_time
        
        # Save results
        self._save_results()
        
        self.module_logger.info(f"Full reconnaissance completed in {total_time:.2f}s")
        return self.results
    
    def run_specific_module(self, module_name: str) -> Any:
        """
        Run a specific reconnaissance module.
        
        Args:
            module_name: Name of the module to run
            
        Returns:
            Module results (typed based on module)
        """
        if module_name not in self.modules:
            raise ValueError(f"Unknown module: {module_name}")
        
        self.module_logger.info(f"Running specific module: {module_name}")
        
        try:
            start_time = time.time()
            module_result = self.modules[module_name].run()

            if module_name == "headers_review":
                summary = module_result.get("summary", {})
                if summary.get("status") == "failed":
                    self.results["modules"][module_name] = ModuleResult(
                        status="failed",
                        execution_time=time.time() - start_time,
                        results=module_result,
                        error=summary.get("error", "Header assessment failed")
                    )
                    self.module_logger.error("HTTP header assessment failed")
                    self._save_results()
                    return module_result
            execution_time = time.time() - start_time
            
            self.results["modules"][module_name] = ModuleResult(
                status="completed",
                execution_time=execution_time,
                results=module_result
            )
            
            # Save updated results
            self._save_results()
            
            return module_result
            
        except Exception as e:
            self.module_logger.error(f"Module {module_name} failed: {str(e)}")
            self.results["modules"][module_name] = ModuleResult(
                status="failed",
                execution_time=0.0,
                results={"error": str(e)}
            )
            raise
    
    def _save_results(self):
        """Save results to JSON file."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        results_file = self.output_dir / f"recon_results_{timestamp}.json"
        
        with open(results_file, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        
        self.module_logger.info(f"Results saved to: {results_file}")
    
    def get_summary(self) -> ReconnaissanceSummary:
        """
        Get a summary of the reconnaissance results.
        
        Returns:
            ReconnaissanceSummary containing summary information
        """
        summary: ReconnaissanceSummary = {
            "target_domain": self.target_domain,
            "total_modules": len(self.modules),
            "completed_modules": 0,
            "failed_modules": 0,
            "total_execution_time": self.results.get("total_execution_time", 0),
            "module_summary": {}
        }
        
        for module_name, module_data in self.results["modules"].items():
            status = module_data.get("status", "unknown")
            if status == "completed":
                summary["completed_modules"] += 1
            elif status == "failed":
                summary["failed_modules"] += 1
            
            summary["module_summary"][module_name] = ModuleSummary(
                status=status,
                execution_time=module_data.get("execution_time", 0),
                error=module_data.get("error") if status == "failed" else None
            )
        
        return summary


def run_reconnaissance(target_domain: str, output_dir: str = "output") -> ReconnaissanceResults:
    """
    Convenience function to run full reconnaissance on a target domain.
    
    Args:
        target_domain: Target domain to analyze
        output_dir: Directory to save outputs
        
    Returns:
        ReconnaissanceResults containing all reconnaissance results
    """
    supervisor = ReconPipelineSupervisor(target_domain, output_dir)
    return supervisor.run_full_reconnaissance()
