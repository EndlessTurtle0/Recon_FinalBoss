import socket
import asyncio
from ..utils.logger import logger

class IPIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event

    async def run(self, session=None, active=False):
        """Runs IP intelligence tasks."""
        ips = await self.get_ips()
        results = {
            "ips": ips,
            "geo": {},
            "asn": {},
            "reputation": {},
            "reverse_ip": {},
            "bgp": {}
        }
        
        # If we have a session and IP, get details
        if session and ips:
            primary_ip = ips[0]
            
            # Reputation (AbuseIPDB)
            if self.api_manager.abuse_key:
                results["reputation"]["abuseipdb"] = await self.api_manager.check_abuseipdb(session, primary_ip)
            
            # Geo & ASN (ip-api.com)
            geo_data = await self.get_geo_data(session, primary_ip)
            results["geo"] = geo_data.get("geo", {})
            results["asn"] = geo_data.get("asn", {})
            
            # New Intelligence
            results["reverse_ip"] = await self.get_reverse_ip_lookup(session, primary_ip)
            results["bgp"] = await self.get_bgp_info(session, primary_ip)
            
        return results

    async def get_reverse_ip_lookup(self, session, ip):
        """Find other domains hosted on same IP using HackerTarget free API"""
        try:
            url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    if "error" not in text.lower():
                        domains = [d.strip() for d in text.split('\n') if d.strip()]
                        return {
                            "co_hosted_domains": domains[:20],
                            "total_found": len(domains),
                            "api_used": "HackerTarget (Free)"
                        }
        except Exception as e:
            logger.error(f"Reverse IP error: {e}")
        return {"co_hosted_domains": [], "total_found": 0}

    async def get_bgp_info(self, session, ip):
        """Get BGP routing info from BGPView API with fallback support"""
        try:
            url = f"https://api.bgpview.io/ip/{ip}"
            # Also try http if https fails due to SSL/DNS issues in some environments
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    bgp_data = data.get('data', {})
                    return {
                        "prefixes": bgp_data.get('prefixes', [])[:5],
                        "rir_allocation": bgp_data.get('rir_allocation', {}),
                        "related_prefixes": bgp_data.get('related_prefixes', [])[:3],
                        "status": "Success"
                    }
        except Exception as e:
            # Suppress noisy getaddrinfo failed errors as they are common in some network environments
            if "getaddrinfo failed" not in str(e):
                logger.warning(f"BGP primary lookup error: {e}. Attempting fallback...")
            
            try:
                # Fallback to HTTP for environments with strict SSL or resolution issues
                alt_url = f"http://api.bgpview.io/ip/{ip}"
                async with session.get(alt_url, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        bgp_data = data.get('data', {})
                        return {
                            "prefixes": bgp_data.get('prefixes', [])[:5],
                            "rir_allocation": bgp_data.get('rir_allocation', {}),
                            "status": "Success (HTTP Fallback)"
                        }
            except Exception:
                pass 
        return {"status": "Unavailable", "reason": "Connection/Resolution issue"}




    async def get_geo_data(self, session, ip):
        """Get Geolocation and ASN data from centralized APIManager."""
        geo_data = await self.api_manager.get_ip_geo(session, ip)
        if "error" not in geo_data:
            return {
                "geo": {
                    "country": geo_data.get("country"),
                    "region": geo_data.get("region"),
                    "city": geo_data.get("city"),
                    "lat": geo_data.get("lat"),
                    "lon": geo_data.get("lon"),
                    "isp": geo_data.get("isp"),
                    "timezone": geo_data.get("timezone")
                },
                "asn": {
                    "as": geo_data.get("as"),
                    "org": geo_data.get("org")
                }
            }
        return {"geo": {}, "asn": {}}

    async def get_ips(self):
        """Resolve IP addresses for the domain."""
        loop = asyncio.get_event_loop()
        try:
            # getaddrinfo is blocking
            info = await loop.run_in_executor(None, socket.getaddrinfo, self.domain, None)
            # Extract unique IPs
            ips = list(set([x[4][0] for x in info]))
            return ips
        except Exception as e:
            logger.error(f"IP Resolution error: {e}")
            return []
