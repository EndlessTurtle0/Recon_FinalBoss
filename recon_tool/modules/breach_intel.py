import aiohttp
import asyncio
from ..utils.logger import logger

class BreachIntel:
    def __init__(self, domain, active_mode=False, stop_event=None):
        self.domain = domain
        self.active_mode = active_mode
        self.stop_event = stop_event
        self.base_url = "https://haveibeenpwned.com/api/v3"
        self.headers = {
            "User-Agent": "ReconTool OSINT Research"
        }
    
    async def run(self, session):
    return await self.check_domain_breaches(session)

    async def check_domain_breaches(self, session):
        """Check if domain appears in known breaches"""
        try:
            url = f"{self.base_url}/breaches"
            async with session.get(url, headers=self.headers, timeout=15) as resp:
                if resp.status == 200:
                    all_breaches = await resp.json()
                    
                    # Filter breaches mentioning this domain
                    domain_breaches = [
                        {
                            "name": breach.get('Name'),
                            "title": breach.get('Title'),
                            "breach_date": breach.get('BreachDate'),
                            "added_date": breach.get('AddedDate'),
                            "pwn_count": breach.get('PwnCount'),
                            "data_classes": breach.get('DataClasses', []),
                            "is_verified": breach.get('IsVerified'),
                            "is_sensitive": breach.get('IsSensitive')
                        }
                        for breach in all_breaches
                        if self.domain.lower() in breach.get('Domain', '').lower()
                    ]
                    
                    return {
                        "breaches_found": len(domain_breaches),
                        "total_records_compromised": sum(b['pwn_count'] for b in domain_breaches),
                        "breaches": domain_breaches
                    }
    except Exception as e:
        logger.error(f"HIBP API error: {e}")
        
    return {"breaches_found": 0, "error": "Check failed"}