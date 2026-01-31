import whois
import dns.resolver
import asyncio
import aiohttp
from concurrent.futures import ThreadPoolExecutor
from ..utils.logger import logger
from ..config import Config

class DomainIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event
        self.executor = ThreadPoolExecutor(max_workers=5)

    async def run(self, session=None, active=False):
        """Runs all domain intelligence tasks."""
        local_session = False
        if session is None:
            session = aiohttp.ClientSession()
            local_session = True

        try:
            whois_data = await self.get_whois()
            dns_data = await self.get_dns_records()
            discovery = await self.get_subdomains(session)
            
            results = {
                "whois": whois_data,
                "dns": dns_data,
                "infrastructure_geography": await self.geolocate_infrastructure(dns_data, session),
                "wildcard": await self.check_wildcard(),
                "subdomains_discovery": discovery,
                "vt_intel": await self.get_vt_input(session),
                "subdomains": discovery.get("subdomains_found", []),
                "ct_logs": {"count": discovery.get("count", 0)}
            }
        finally:
            if local_session:
                await session.close()
        
        return results

    async def get_vt_input(self, session):
        if not self.api_manager.vt_key:
             return {"status": "skipped", "reason": "No API Key"}
        return await self.api_manager.check_virustotal_domain(session, self.domain)

    async def get_whois(self):
        """Async wrapper for python-whois (blocking)."""
        loop = asyncio.get_event_loop()
        try:
            w = await loop.run_in_executor(self.executor, whois.whois, self.domain)
            return {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "emails": w.emails,
                "org": w.org,
                "name": w.name,
                "address": w.address,
                "city": w.city,
                "state": w.state,
                "zipcode": w.zipcode,
                "country": w.country
            }
        except Exception as e:
            logger.error(f"Whois error: {e}")
            return {"error": str(e)}

    async def get_dns_records(self):
        """Get DNS records with specialized parsing for security records."""
        records = {}
        for rtype in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'CAA', 'PTR', 'SOA']:
            try:
                res = await self._resolve_dns(rtype)
                records[rtype] = [str(r) for r in res]
            except Exception:
                records[rtype] = []

        # Specialized Security DNS Parsing
        security_dns = {
            "spf": [r for r in records.get("TXT", []) if "v=spf1" in r.lower()],
            "dmarc": await self.get_dmarc(),
            "dkim": await self.get_dkim_selectors()
        }
        records["security_parsing"] = security_dns
        return records

    async def get_dmarc(self):
        """Specifically check _dmarc subdomain."""
        res = await self._resolve_dns('TXT', f"_dmarc.{self.domain}")
        return [str(r) for r in res]

    async def get_dkim_selectors(self):
        """Check common DKIM selectors."""
        dkim_found = []
        common_selectors = ['google', 'mandrill', 'mail', 'default', 'k1']
        for selector in common_selectors:
            res = await self._resolve_dns('TXT', f"{selector}._domainkey.{self.domain}")
            if res:
                dkim_found.append({"selector": selector, "record": [str(r) for r in res]})
        return dkim_found

    async def _resolve_dns(self, record_type, domain=None):
        if domain is None:
            domain = self.domain
        
        loop = asyncio.get_event_loop()
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        try:
            return await loop.run_in_executor(self.executor, resolver.resolve, domain, record_type)
        except Exception:
            return []

    async def check_wildcard(self):
        """Checks for wildcard DNS resolution."""
        import uuid
        random_sub = f"{uuid.uuid4().hex[:8]}.{self.domain}"
        a_records = await self._resolve_dns('A', random_sub)
        return {
            "has_wildcard": len(a_records) > 0,
            "ips": [str(r) for r in a_records]
        }

    async def get_subdomains(self, session):
        """Multi-source subdomain discovery with retries for crt.sh."""
        all_subs = set()
        sources_used = []
        
        # Source 1: crt.sh (Wildcard search) via APIManager
        try:
            data = await self.api_manager.get_subdomains_crtsh(session, self.domain)
            for entry in data:
                name = entry.get('name_value', '')
                if name:
                    all_subs.update(name.split('\n'))
            sources_used.append("crt.sh")
        except Exception as e:
            logger.warning(f"crt.sh discovery failed: {repr(e)}")

        # Source 2: HackerTarget (Free API)
        try:
            ht_url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
            async with session.get(ht_url, timeout=10) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    if "error" not in text.lower():
                        # hacker target returns "host,ip"
                        for line in text.splitlines():
                            if ',' in line:
                                all_subs.add(line.split(',')[0])
                        sources_used.append("HackerTarget")
        except Exception as e:
            logger.debug(f"HackerTarget fallback error: {repr(e)}")
            
        # Cleanup and Filter
        cleaned = {s.replace('*.', '').lower().strip() for s in all_subs if s}
        final_subs = {s for s in cleaned if s.endswith(self.domain)}
        
        return {
            "count": len(final_subs),
            "sources": sources_used,
            "subdomains_found": sorted(list(final_subs))[:100]
        }

    async def geolocate_infrastructure(self, dns_data, session):
        """Geolocate discovered infrastructure nodes (NS, MX)."""
        infra_geo = {"nameservers": [], "mailservers": []}
        
        ns_list = dns_data.get("NS", [])
        for ns in ns_list[:3]:
            try:
                ips = await self._resolve_dns('A', ns)
                if ips:
                    geo_resp = await self.api_manager.get_ip_geo(session, str(ips[0]))
                    infra_geo["nameservers"].append({"host": ns, "ip": str(ips[0]), "geo": geo_resp})
            except:
                continue

        mx_list = dns_data.get("MX", [])
        for mx in mx_list[:2]:
            try:
                host = mx.split()[1] if ' ' in mx else mx
                ips = await self._resolve_dns('A', host)
                if ips:
                    geo_resp = await self.api_manager.get_ip_geo(session, str(ips[0]))
                    infra_geo["mailservers"].append({"host": host, "ip": str(ips[0]), "geo": geo_resp})
            except:
                continue
        
        return infra_geo
