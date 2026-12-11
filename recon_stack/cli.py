"""
Command Line Interface for the Reconnaissance Pipeline
"""
import json
from pathlib import Path

import click
from rich import print as rprint
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from .logging_config import setup_logging
from .supervisor import ReconPipelineSupervisor, run_reconnaissance

console = Console()


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """Reconnaissance Pipeline - Automated Cybersecurity Reconnaissance Tool"""
    pass


@cli.command()
@click.argument('domain')
@click.option('--output-dir', '-o', default='output', help='Output directory for results')
@click.option('--verbose', '-v', is_flag=True, help='Enable verbose logging')
@click.option('--module', '-m', help='Run specific module only')
def scan(domain, output_dir, verbose, module):
    """Run full reconnaissance scan on a domain"""
    
    # Setup logging
    log_level = 'DEBUG' if verbose else 'INFO'
    logger = setup_logging(log_level=log_level)
    
    console.print(f"[bold blue]Starting reconnaissance scan for: {domain}[/bold blue]")
    
    try:
        supervisor = ReconPipelineSupervisor(domain, output_dir)
        
        if module:
            # Run specific module
            console.print(f"[yellow]Running specific module: {module}[/yellow]")
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                task = progress.add_task(f"Running {module}...", total=None)
                result = supervisor.run_specific_module(module)
                status = supervisor.results["modules"][module]["status"]
                color = "green" if status == "completed" else "red"
                progress.update(
                    task,
                    description=f"[{color}]{module}: {status}[/{color}]"
                )
        else:
            # Run full scan
            console.print("[yellow]Running full reconnaissance pipeline...[/yellow]")
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                task = progress.add_task("Running reconnaissance...", total=None)
                result = supervisor.run_full_reconnaissance()
                progress.update(task, description="Reconnaissance execution finished")
        
        # Display summary
        summary = supervisor.get_summary()
        _display_summary(summary)
        
        if summary["failed_modules"] > 0:
            console.print(
                "[yellow]Scan finished with failed assessments.[/yellow]"
            )
        else:
            console.print("[green]✓ Scan completed successfully![/green]")
        console.print(f"[blue]Results saved to: {output_dir}[/blue]")
        
    except Exception as e:
        console.print(f"[red]✗ Scan failed: {str(e)}[/red]")
        raise click.Abort()


@cli.command()
@click.argument('domain')
@click.option('--output-dir', '-o', default='output', help='Output directory for results')
def modules(domain, output_dir):
    """List available reconnaissance modules"""
    
    supervisor = ReconPipelineSupervisor(domain, output_dir)
    
    table = Table(title="Available Reconnaissance Modules")
    table.add_column("Module", style="cyan")
    table.add_column("Description", style="magenta")
    
    module_descriptions = {
        "dns_analysis": "DNS and domain analysis (dig, whois)",
        "subdomain_enum": "Subdomain enumeration (amass, crt.sh)",
        "waf_detection": "WAF and CDN detection (wafw00f)",
        "tech_fingerprint": "Technology stack fingerprinting (whatweb)",
        "api_review": "API exposure review (curl)",
        "headers_review": "HTTP headers and security policy review",
        "tls_inspection": "TLS/SSL certificate inspection (openssl)"
    }
    
    for module_name in supervisor.modules.keys():
        description = module_descriptions.get(module_name, "No description available")
        table.add_row(module_name, description)
    
    console.print(table)


@cli.command()
@click.argument('results_file')
def report(results_file):
    """Generate a human-readable report from scan results"""
    
    try:
        with open(results_file, 'r') as f:
            results = json.load(f)
        
        _display_detailed_report(results)
        
    except FileNotFoundError:
        console.print(f"[red]✗ Results file not found: {results_file}[/red]")
        raise click.Abort()
    except json.JSONDecodeError:
        console.print(f"[red]✗ Invalid JSON file: {results_file}[/red]")
        raise click.Abort()


def _display_summary(summary):
    """Display scan summary"""
    
    # Create summary table
    table = Table(title="Reconnaissance Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Target Domain", summary["target_domain"])
    table.add_row("Total Modules", str(summary["total_modules"]))
    table.add_row("Completed Modules", str(summary["completed_modules"]))
    table.add_row("Failed Modules", str(summary["failed_modules"]))
    table.add_row("Total Execution Time", f"{summary['total_execution_time']:.2f}s")
    
    console.print(table)
    
    # Module status table
    if summary["module_summary"]:
        module_table = Table(title="Module Status")
        module_table.add_column("Module", style="cyan")
        module_table.add_column("Status", style="green")
        module_table.add_column("Execution Time", style="yellow")
        
        for module_name, module_info in summary["module_summary"].items():
            status = module_info["status"]
            exec_time = f"{module_info['execution_time']:.2f}s" if module_info.get("execution_time") else "N/A"
            
            status_color = "green" if status == "completed" else "red"
            module_table.add_row(module_name, f"[{status_color}]{status}[/{status_color}]", exec_time)
        
        console.print(module_table)


def _display_detailed_report(results):
    """Display detailed scan report"""
    
    console.print(Panel.fit(f"[bold blue]Reconnaissance Report for {results['target_domain']}[/bold blue]"))
    
    # Overall summary
    summary_table = Table(title="Overall Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="green")
    
    summary_table.add_row("Target Domain", results["target_domain"])
    summary_table.add_row("Scan Timestamp", results["scan_timestamp"])
    summary_table.add_row("Total Execution Time", f"{results.get('total_execution_time', 0):.2f}s")
    
    console.print(summary_table)
    
    # Module results
    modules = results.get("modules", {})
    for module_name, module_data in modules.items():
        if module_data.get("status") == "completed":
            _display_module_results(module_name, module_data["results"])
        elif module_data.get("status") == "failed":
            console.print(f"[red]Module {module_name} failed: {module_data.get('error', 'Unknown error')}[/red]")


def _display_module_results(module_name, results):
    """Display results for a specific module"""
    
    console.print(f"\n[bold cyan]{module_name.replace('_', ' ').title()} Results[/bold cyan]")
    
    if module_name == "dns_analysis":
        _display_dns_results(results)
    elif module_name == "subdomain_enum":
        _display_subdomain_results(results)
    elif module_name == "waf_detection":
        _display_waf_results(results)
    elif module_name == "tech_fingerprint":
        _display_tech_results(results)
    elif module_name == "api_review":
        _display_api_results(results)
    elif module_name == "headers_review":
        _display_headers_results(results)
    elif module_name == "tls_inspection":
        _display_tls_results(results)


def _display_dns_results(results):
    """Display DNS analysis results"""
    summary = results.get("summary", {})
    
    table = Table(title="DNS Analysis Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Total DNS Records", str(summary.get("total_dns_records", 0)))
    table.add_row("Record Types Found", ", ".join(summary.get("record_types_found", [])))
    table.add_row("IPv6 Support", "Yes" if summary.get("has_ipv6") else "No")
    table.add_row("CDN Detected", "Yes" if summary.get("cdn_detected") else "No")
    table.add_row("Cloud Provider", summary.get("cloud_provider", "Unknown"))
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))
    
    console.print(table)


def _display_subdomain_results(results):
    """Display subdomain enumeration results"""
    summary = results.get("summary", {})
    
    table = Table(title="Subdomain Enumeration Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Total Subdomains", str(summary.get("total_subdomains", 0)))
    table.add_row("Methods Used", ", ".join(summary.get("methods_used", [])))
    table.add_row("Development Subdomains", str(len(summary.get("development_subdomains", []))))
    table.add_row("Production Subdomains", str(len(summary.get("production_subdomains", []))))
    table.add_row("Zone Transfer", "Successful" if summary.get("zone_transfer_successful") else "Failed")
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))
    
    console.print(table)
    
    # Show discovered subdomains
    subdomains = results.get("subdomains", [])
    if subdomains:
        subdomain_table = Table(title="Discovered Subdomains")
        subdomain_table.add_column("Subdomain", style="cyan")
        
        for subdomain in subdomains[:10]:  # Show first 10
            subdomain_table.add_row(subdomain)
        
        if len(subdomains) > 10:
            subdomain_table.add_row(f"... and {len(subdomains) - 10} more")
        
        console.print(subdomain_table)


def _display_waf_results(results):
    """Display WAF detection results"""
    summary = results.get("summary", {})
    
    table = Table(title="WAF/CDN Detection Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("WAF Detected", "Yes" if results.get("waf_detected") else "No")
    table.add_row("WAF Type", results.get("waf_type", "None"))
    table.add_row("CDN Detected", "Yes" if results.get("cdn_detected") else "No")
    table.add_row("CDN Type", results.get("cdn_type", "None"))
    table.add_row("Security Headers Count", str(summary.get("security_headers_count", 0)))
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))
    
    console.print(table)


def _display_tech_results(results):
    """Display technology fingerprinting results"""
    summary = results.get("summary", {})
    
    table = Table(title="Technology Fingerprinting Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Total Technologies", str(summary.get("total_technologies", 0)))
    table.add_row("High Confidence", str(len(summary.get("high_confidence_technologies", []))))
    table.add_row("Frameworks", ", ".join(summary.get("frameworks", [])))
    table.add_row("UI Libraries", ", ".join(summary.get("ui_libraries", [])))
    table.add_row("JavaScript Libraries", ", ".join(summary.get("javascript_libraries", [])))
    table.add_row("Analytics", ", ".join(summary.get("analytics", [])))
    table.add_row("CMS", ", ".join(summary.get("cms", [])))
    
    console.print(table)


def _display_api_results(results):
    """Display API review results"""
    summary = results.get("summary", {})
    
    table = Table(title="API Exposure Review Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Endpoints Tested", str(summary.get("total_endpoints_tested", 0)))
    table.add_row("Endpoints Found", str(summary.get("total_endpoints_found", 0)))
    table.add_row("Public Endpoints", str(summary.get("public_endpoints_count", 0)))
    table.add_row("Auth Required", str(summary.get("auth_required_count", 0)))
    table.add_row("Methods Supported", ", ".join(summary.get("methods_supported", [])))
    table.add_row("API Types", ", ".join(summary.get("api_types_detected", [])))
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))
    
    console.print(table)


def _display_headers_results(results):
    """Display headers review results."""
    summary = results.get("summary", {})

    table = Table(title="HTTP Headers Review Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")

    status = summary.get("status", "unknown")
    table.add_row("Assessment Status", status)

    if status == "failed" or summary.get("error"):
        table.add_row("Error", str(summary.get("error", "Unknown")))
        table.add_row("Header Coverage", "Not assessed")
        table.add_row("Risk Level", "Unknown")
        console.print(table)
        return

    table.add_row("Total Headers", str(summary.get("total_headers", "Unknown")))
    table.add_row("Security Headers Present", str(summary.get("security_headers_present", "Unknown")))
    table.add_row("Baseline Headers Missing", str(summary.get("security_headers_missing", "Unknown")))
    table.add_row("Information Disclosure", str(summary.get("information_disclosure_count", "Unknown")))

    score = summary.get("security_score")
    table.add_row(
        "Header Coverage",
        f"{score}/100" if score is not None else "Not assessed"
    )
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))

    console.print(table)


def _display_tls_results(results):
    """Display TLS inspection results"""
    summary = results.get("summary", {})
    
    table = Table(title="TLS/SSL Certificate Inspection Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    
    table.add_row("Certificate Valid", "Yes" if summary.get("certificate_valid") else "No")
    table.add_row("Days Until Expiry", str(summary.get("days_until_expiry", "Unknown")))
    table.add_row("TLS Version", summary.get("tls_version", "Unknown"))
    table.add_row("Cipher Strength", summary.get("cipher_strength", "Unknown"))
    table.add_row("Protocols Supported", ", ".join(summary.get("protocols_supported", [])))
    table.add_row("Security Level", summary.get("security_level", "Unknown"))
    table.add_row("Risk Level", summary.get("risk_level", "Unknown"))
    
    console.print(table)


if __name__ == "__main__":
    cli()
