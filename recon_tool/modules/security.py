import ssl
import socket
import asyncio
from ..utils.logger import logger

class SecurityIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event

    async def run(self, session=None, active=False):
        # We need a session/executor for port scan to be non-blocking
        loop = asyncio.get_event_loop()
        
        # Determine ports to scan
        if active:
            # Active Mode: Scan top 1000 ports
            ports = await self.async_port_scan(range(1, 1025))
        else:
            # Passive Mode: Scan few common ports
            ports = await loop.run_in_executor(None, self.scan_ports)
        headers = await self.get_security_headers()
        
        # Create session if not provided
        local_session = False
        if session is None:
            import aiohttp
            session = aiohttp.ClientSession()
            local_session = True
        
        try:
            return {
                "ssl": await self.get_ssl_info(),
                "headers": headers,
                "server_info": self.parse_server_version(headers.get('Server', 'Unknown')),
                "ports": ports,
                "waf": await self.detect_waf(),
                "cookies": await self.analyze_cookies(session)
            }
        finally:
            if local_session:
                await session.close()

    def parse_server_version(self, server_header):
        """Extract server software and version from Server header"""
        if not server_header or server_header == "Unknown":
            return {"software": "Unknown", "version": "Unknown", "os": "Unknown"}
        
        # Split by space
        parts = server_header.split()
        software_version = parts[0] if parts else "Unknown"
        
        if '/' in software_version:
            software, version = software_version.split('/', 1)
            
            # Extract OS if present (e.g., Apache/2.4.41 (Ubuntu))
            os_info = ""
            if len(parts) > 1:
                import re
                os_match = re.search(r'\((.*?)\)', server_header)
                if os_match:
                    os_info = os_match.group(1)
            
            return {
                "software": software,
                "version": version,
                "os": os_info if os_info else "Unknown",
                "full_banner": server_header
            }
        
        return {
            "software": software_version,
            "version": "Unknown",
            "os": "Unknown",
            "full_banner": server_header
        }

    async def analyze_cookies(self, session):
        """Analyze cookie security flags"""
        try:
            url = f"https://{self.domain}"
            async with session.get(url, timeout=5, ssl=False) as resp:
                cookies = resp.cookies
                
                cookie_analysis = []
                for name, cookie in cookies.items():
                    analysis = {
                        "name": name,
                        "secure": cookie.get('secure', False),
                        "httponly": cookie.get('httponly', False),
                        "samesite": cookie.get('samesite', 'None'),
                        "security_score": 0
                    }
                    
                    # Calculate security score
                    if analysis['secure']: analysis['security_score'] += 3
                    if analysis['httponly']: analysis['security_score'] += 3
                    if str(analysis['samesite']).lower() in ['strict', 'lax']: analysis['security_score'] += 2
                    
                    analysis['risk_level'] = 'Low' if analysis['security_score'] >= 6 else 'Medium' if analysis['security_score'] >= 3 else 'High'
                    cookie_analysis.append(analysis)
                
                return {
                    "cookies_found": len(cookie_analysis),
                    "details": cookie_analysis,
                    "insecure_count": sum(1 for c in cookie_analysis if c['risk_level'] == 'High')
                }
        except Exception as e:
            logger.error(f"Cookie analysis error: {repr(e)}")
            return {"cookies_found": 0, "error": str(e)}


    async def async_port_scan(self, port_range):
        """High-performance async port scanner for active mode."""
        open_ports = []
        semaphore = asyncio.Semaphore(100) # Limit concurrent scans
        
        async def check_port(port):
            try:
                # Optimized connection check
                conn = asyncio.open_connection(self.domain, port)
                _, writer = await asyncio.wait_for(conn, timeout=1.0)
                open_ports.append(port)
                writer.close()
                await writer.wait_closed()
            except:
                pass

        tasks = []
        for port in port_range:
            if self.stop_event and self.stop_event.is_set():
                break
            async def limited_check(p):
                if self.stop_event and self.stop_event.is_set():
                    return
                async with semaphore:
                    await check_port(p)
            tasks.append(limited_check(port))
            
        await asyncio.gather(*tasks)
        return sorted(open_ports)

    def scan_ports(self):
        """Scan common ports using socket (Passive mode)."""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 8080, 8443]
        open_ports = []
        
        # Simple timeout based scan
        for port in common_ports:
            if self.stop_event and self.stop_event.is_set():
                break
            try:
                with socket.create_connection((self.domain, port), timeout=1) as sock:
                    open_ports.append(port)
            except:
                pass
        return open_ports

    async def get_security_headers(self):
        """Check for security headers with advanced analysis (Server, OS, Version)."""
        import aiohttp
        try:
            url = f"https://{self.domain}"
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=5, ssl=False) as resp:
                    headers = resp.headers
                    analysis = {
                        "Strict-Transport-Security": headers.get("Strict-Transport-Security", "Missing"),
                        "Content-Security-Policy": headers.get("Content-Security-Policy", "Missing"),
                        "X-Frame-Options": headers.get("X-Frame-Options", "Missing"),
                        "X-Content-Type-Options": headers.get("X-Content-Type-Options", "Missing"),
                        "Referrer-Policy": headers.get("Referrer-Policy", "Missing"),
                        "Server": headers.get("Server", "Unknown"),
                        "X-Powered-By": headers.get("X-Powered-By", "None"),
                        "Cache-Control": headers.get("Cache-Control", "No Cache Control")
                    }
                    return analysis
        except:
            return {}

    async def detect_waf(self):
        """Advanced WAF detection including signature distribution."""
        headers = await self.get_security_headers()
        waf_signatures = {
            "cloudflare": ["cf-ray", "cf-cache-status", "__cfduid"],
            "aws_waf": ["x-amz-cf-id", "x-amz-request-id"],
            "akamai": ["x-akamai-transformed", "akamai-grn"],
            "imperva": ["x-cdn", "incap_ses", "visid_incap"],
            "sucuri": ["x-sucuri-id", "x-sucuri-cache"],
            "f5_bigip": ["x-f5-server"]
        }
        
        detected = []
        for waf, sigs in waf_signatures.items():
            if any(any(s.lower() in k.lower() for s in sigs) for k in headers.keys()):
                detected.append(waf)
        return detected

    async def get_ssl_info(self):
        """Get SSL details including Cipher suites and TLS version."""
        loop = asyncio.get_event_loop()
        try:
            return await loop.run_in_executor(None, self._get_cert_info)
        except Exception as e:
            logger.error(f"SSL error: {e}")
            return {"error": str(e)}

    def _get_cert_info(self):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    return {
                        "issuer": dict(x[0] for x in cert.get('issuer', [])),
                        "subject": dict(x[0] for x in cert.get('subject', [])),
                        "version": cert.get('version', 'Unknown'),
                        "notBefore": cert.get('notBefore', ''),
                        "notAfter": cert.get('notAfter', ''),
                        "tls_negotiated_version": ssock.version(),
                        "cipher_suite": {
                            "name": cipher[0],
                            "protocol": cipher[1],
                            "bits": cipher[2]
                        }
                    }
        except Exception as e:
            return {"error": str(e)}

