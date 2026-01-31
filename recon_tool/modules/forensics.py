import aiohttp
import asyncio
from PIL import Image
from io import BytesIO
from ..utils.logger import logger

class ForensicsIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event

    async def run(self, session, active=False):
        """Runs forensics intelligence tasks."""
        return {
            "archive_org": await self.get_archive_history(session),
            "exif_analysis": {}, # Requires downloading images, placeholder logic provided
            "robots_txt": await self.check_robots_txt(session)
        }

    async def get_archive_history(self, session):
        """Check Archive.org for history."""
        try:
            url = f"http://archive.org/wayback/available?url={self.domain}"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    snapshots = data.get("archived_snapshots", {})
                    closest = snapshots.get("closest", {})
                    return {
                        "available": bool(closest),
                        "last_snapshot": closest.get("timestamp"),
                        "url": closest.get("url")
                    }
        except Exception as e:
            logger.error(f"Archive.org error: {e}")
        return {"available": False}

    async def check_robots_txt(self, session):
        """Check robots.txt for hidden paths."""
        try:
            url = f"https://{self.domain}/robots.txt"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    disallowed = [line for line in text.splitlines() if line.startswith("Disallow:")]
                    return disallowed[:10] # Return first 10 entries
        except:
            return []

    # Example of how EXIF extraction would work if we downloaded images
    # We would need to crawl the page, find <img> tags, download them, and pass to this.
    # For now, it's a utility function available for future expansion.
    def extract_exif(self, image_data):
        try:
            img = Image.open(BytesIO(image_data))
            exif = img._getexif()
            if exif:
                return {
                    "format": img.format,
                    "mode": img.mode,
                    "size": img.size,
                    "exif_found": True
                }
        except:
            pass
        return {"exif_found": False}
