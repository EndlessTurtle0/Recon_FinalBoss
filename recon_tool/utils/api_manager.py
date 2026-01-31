import aiohttp
import asyncio
from ..config import Config
from .logger import logger
import time

class APIManager:
    def __init__(self):
        self.vt_key = Config.VIRUSTOTAL_API_KEY
        self.abuse_key = Config.ABUSEIPDB_API_KEY
        self.headers = {
            "User-Agent": Config.USER_AGENT
        }
        self.last_request_time = {
            "virustotal": 0,
            "abuseipdb": 0,
            "crtsh": 0
        }

    async def _rate_limit(self, service):
        """Enforces rate limits defined in Config."""
        limit_per_min = Config.RATE_LIMITS.get(service, 60)
        interval = 60.0 / limit_per_min
        
        now = time.time()
        elapsed = now - self.last_request_time[service]
        
        if elapsed < interval:
            wait_time = interval - elapsed
            logger.debug(f"Rate limiting {service}: waiting {wait_time:.2f}s")
            await asyncio.sleep(wait_time)
            
        self.last_request_time[service] = time.time()

    async def check_virustotal_domain(self, session, domain):
        """Checks domain reputation on VirusTotal with 3x retries for 5xx errors."""
        if not self.vt_key:
            return {"error": "API key check missing"}
            
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = self.headers.copy()
        headers["x-apikey"] = self.vt_key
        
        retries = 3
        for attempt in range(retries):
            await self._rate_limit("virustotal")
            try:
                async with session.get(url, headers=headers) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status == 404:
                        return {"data": {"attributes": {"last_analysis_stats": "Not Found"}}}
                    elif resp.status in [500, 502, 503, 504]:
                        if attempt < retries - 1:
                            wait = (attempt + 1) * 3
                            logger.warning(f"VirusTotal Service Error ({resp.status}). Retrying in {wait}s... (Attempt {attempt + 1}/{retries})")
                            await asyncio.sleep(wait)
                            continue
                        logger.warning(f"VirusTotal Service unavailable after {retries} attempts (Status {resp.status}). Skipping.")
                        return {"error": "VT Service Unavailable"}
                    else:
                        logger.error(f"VT Error {resp.status}: {await resp.text()}")
                        return {"error": f"Status {resp.status}"}
            except Exception as e:
                if attempt < retries - 1:
                    logger.debug(f"VT Connection Error: {e}. Retrying...")
                    await asyncio.sleep(2)
                    continue
                logger.error(f"VT Exception: {repr(e)}")
                return {"error": str(e)}

    async def check_abuseipdb(self, session, ip):
        """Checks IP reputation on AbuseIPDB with 3x retries for 5xx errors."""
        if not self.abuse_key:
            return {"error": "API key check missing"}
            
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = self.headers.copy()
        headers["Key"] = self.abuse_key
        headers["Accept"] = "application/json"
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        
        retries = 3
        for attempt in range(retries):
            await self._rate_limit("abuseipdb")
            try:
                async with session.get(url, headers=headers, params=params) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status in [500, 502, 503, 504]:
                        if attempt < retries - 1:
                            wait = (attempt + 1) * 3
                            logger.warning(f"AbuseIPDB Service Error ({resp.status}). Retrying in {wait}s... (Attempt {attempt + 1}/{retries})")
                            await asyncio.sleep(wait)
                            continue
                        logger.warning(f"AbuseIPDB Service unavailable after {retries} attempts (Status {resp.status}). Skipping.")
                        return {"error": "AbuseIPDB Service Unavailable"}
                    else:
                        logger.error(f"AbuseIPDB Error {resp.status}: {await resp.text()}")
                        return {"error": f"Status {resp.status}"}
            except Exception as e:
                if attempt < retries - 1:
                    logger.debug(f"AbuseIPDB Connection error: {e}. Retrying...")
                    await asyncio.sleep(2)
                    continue
                logger.debug(f"AbuseIPDB Exception (Final): {repr(e)}")
                return {"error": str(e)}


    async def get_ip_geo(self, session, ip):
        """Get Geolocation and ASN data from ip-api.com."""
        if not session:
            # If no session, wait/limit manually if needed or just return error
            return {"error": "Session required"}
            
        try:
            url = f"http://ip-api.com/json/{ip}"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "country": data.get("country"),
                        "region": data.get("regionName"),
                        "city": data.get("city"),
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                        "isp": data.get("isp"),
                        "timezone": data.get("timezone"),
                        "as": data.get("as"),
                        "org": data.get("org")
                    }
        except Exception as e:
            logger.error(f"GeoIP error for {ip}: {e}")
        return {"error": "GeoIP Lookup Failed"}

    async def get_subdomains_crtsh(self, session, domain):
        """Fetch subdomains from crt.sh with 3x retries."""
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        retries = 3
        for attempt in range(retries):
            try:
                async with session.get(url, timeout=20) as resp:
                    if resp.status == 200:
                        return await resp.json()
                    elif resp.status in [502, 503, 504, 429]:
                        if attempt < retries - 1:
                            wait = (attempt + 1) * 5
                            logger.warning(f"crt.sh Status {resp.status}. Retrying in {wait}s...")
                            await asyncio.sleep(wait)
                            continue
            except Exception as e:
                if attempt < retries - 1:
                    await asyncio.sleep(2)
                    continue
                logger.warning(f"crt.sh unavailable after {retries} attempts: {repr(e)}")
        return []
