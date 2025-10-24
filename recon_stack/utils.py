from urllib.parse import urlparse


def extract_domain(target: str) -> str:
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