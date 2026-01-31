import re
import aiohttp
from ..utils.logger import logger

class SocialIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event

    async def run(self, session, active=False):
        """Runs social intelligence tasks."""
        # For now, we need to fetch the page again or pass the HTML content.
        # Ideally, we should fetch once and pass to multiple modules, but for modularity we'll refetch or use a shared state in future.
        try:
            url = f"https://{self.domain}"
            async with session.get(url, timeout=10, ssl=False) as resp:
                html = await resp.text()
                return {
                    "handles": self._extract_handles(html)
                }
        except Exception as e:
            logger.error(f"Social Intel error: {e}")
            return {}

    def _extract_handles(self, html):
        """Extract social media handles from HTML - Enhanced with 8 more platforms"""
        patterns = {
            'twitter': r'twitter\.com/([a-zA-Z0-9_]+)',
            'facebook': r'facebook\.com/([a-zA-Z0-9_\-\.]+)',
            'linkedin': r'linkedin\.com/in/([a-zA-Z0-9_\-\.]+)',
            'instagram': r'instagram\.com/([a-zA-Z0-9_\.]+)',
            'github': r'github\.com/([a-zA-Z0-9_\-]+)',
            'gitlab': r'gitlab\.com/([a-zA-Z0-9_\-]+)',
            'stackoverflow': r'stackoverflow\.com/users/([0-9]+)/([a-zA-Z0-9_\-]+)',
            'youtube': r'youtube\.com/(?:channel/|user/|c/)?([a-zA-Z0-9_\-]+)',
            # NEW PLATFORMS (8 additions):
            'reddit': r'reddit\.com/(?:u|user)/([a-zA-Z0-9_\-]+)',
            'discord': r'discord\.gg/([a-zA-Z0-9]+)',
            'tiktok': r'tiktok\.com/@([a-zA-Z0-9_\.]+)',
            'telegram': r't\.me/([a-zA-Z0-9_]+)',
            'medium': r'medium\.com/@([a-zA-Z0-9_\-]+)',
            'twitch': r'twitch\.tv/([a-zA-Z0-9_]+)',
            'pinterest': r'pinterest\.com/([a-zA-Z0-9_]+)',
            'snapchat': r'snapchat\.com/add/([a-zA-Z0-9_\.]+)'
        }
        
        results = {}
        for platform, pattern in patterns.items():
            matches = re.findall(pattern, html)
            results[platform] = list(set(matches))
        return results

