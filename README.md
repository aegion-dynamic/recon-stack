# Recon Stack - Automated Cybersecurity Reconnaissance Pipeline

A comprehensive reconnaissance tool that implements various cybersecurity reconnaissance methodologies based on the methodologies described in the GreenFuels security analysis report.

## Features

The pipeline implements the following reconnaissance methodologies:

1. **DNS and Domain Analysis** - Domain registration details and DNS configuration analysis (equivalent to `dig` and `whois`)
2. **Subdomain Enumeration** - Subdomain discovery using multiple techniques (equivalent to `amass`, `crt.sh`, and `subfinder`)
3. **WAF and CDN Detection** - Web Application Firewall and Content Delivery Network detection (equivalent to `wafw00f`)
4. **Technology Stack Fingerprinting** - Technology and framework identification (equivalent to `whatweb` and `Wappalyzer`)
5. **API Exposure Review** - API endpoint discovery and analysis (equivalent to `curl`-based API probing)
6. **HTTP Headers and Security Policy Review** - Security headers analysis (equivalent to `curl -I`)
7. **TLS/SSL Certificate Inspection** - Certificate analysis and TLS configuration review (equivalent to `openssl s_client`)

## Installation

### From Git (recommended)

Install the package and `recon-stack` CLI directly from the repository with pip:

```bash
pip install git+https://github.com/aegion-dynamic/recon-stack.git
```

To pin a branch, tag, or commit:

```bash
pip install git+https://github.com/aegion-dynamic/recon-stack.git@main
```

Requires Python 3.10. After install, the `recon-stack` command is available on your PATH.

### From a local clone (development)

```bash
git clone https://github.com/aegion-dynamic/recon-stack.git
cd recon-stack
pip install -e .
```

## Usage

### Command Line Interface

#### Full Reconnaissance Scan
```bash
recon-stack scan example.com
```

#### Run Specific Module
```bash
recon-stack scan example.com --module dns_analysis
```

#### List Available Modules
```bash
recon-stack modules example.com
```

#### Generate Report
```bash
recon-stack report output/recon_results_20250116_143022.json
```

#### Verbose Output
```bash
recon-stack scan example.com --verbose
```

#### Custom Output Directory
```bash
recon-stack scan example.com --output-dir /path/to/output
```

### Python API

```python
from recon_stack import ReconPipelineSupervisor, run_reconnaissance

# Run full reconnaissance
results = run_reconnaissance("example.com")

# Or use the supervisor for more control
supervisor = ReconPipelineSupervisor("example.com")
results = supervisor.run_full_reconnaissance()

# Run specific module
dns_results = supervisor.run_specific_module("dns_analysis")

# Get summary
summary = supervisor.get_summary()
```

## Available Modules

| Module | Description | Equivalent Tools |
|--------|-------------|------------------|
| `dns_analysis` | DNS and domain analysis | `dig`, `whois` |
| `subdomain_enum` | Subdomain enumeration | `amass`, `crt.sh`, `subfinder` |
| `waf_detection` | WAF and CDN detection | `wafw00f` |
| `tech_fingerprint` | Technology stack fingerprinting | `whatweb`, `Wappalyzer` |
| `api_review` | API exposure review | `curl` |
| `headers_review` | HTTP headers and security policy review | `curl -I` |
| `tls_inspection` | TLS/SSL certificate inspection | `openssl s_client` |

## Output

The pipeline generates:

1. **JSON Results** - Detailed results saved to `output/recon_results_TIMESTAMP.json`
2. **Log Files** - Comprehensive logging saved to `logs/recon_pipeline_TIMESTAMP.log`
3. **Console Output** - Real-time progress and summary information

## Configuration

### Logging
Logging is automatically configured with:
- File logging to `logs/` directory
- Console output with configurable verbosity
- Detailed error tracking and debugging information

### Output Directory
Results are saved to the `output/` directory by default, but can be customized using the `--output-dir` option.

## Security Considerations

This tool is designed for authorized security assessments only. Always ensure you have proper authorization before running reconnaissance against any target domain.

## Dependencies

- `requests` - HTTP requests
- `dnspython` - DNS operations
- `python-whois` - WHOIS lookups
- `cryptography` - SSL/TLS certificate handling
- `beautifulsoup4` - HTML parsing
- `click` - CLI interface
- `rich` - Enhanced console output

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This tool is for educational and authorized security testing purposes only. Users are responsible for ensuring they have proper authorization before conducting reconnaissance activities. The authors are not responsible for any misuse of this tool.
