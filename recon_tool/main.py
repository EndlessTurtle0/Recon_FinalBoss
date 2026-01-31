import asyncio
import aiohttp
import threading
import argparse
import json
import os
import sys

# Add project root to path for both direct and bundled execution
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from urllib.parse import urlparse
from recon_tool.config import Config
from recon_tool.utils.logger import logger
from recon_tool.utils.api_manager import APIManager
from recon_tool.modules.domain import DomainIntel
from recon_tool.modules.ip import IPIntel
from recon_tool.modules.security import SecurityIntel
from recon_tool.modules.content import ContentIntel
from recon_tool.modules.social import SocialIntel
from recon_tool.modules.forensics import ForensicsIntel
from recon_tool.modules.breach_intel import BreachIntel

class ReconTool:
    def __init__(self, target, api_manager, active_mode=False, stop_event=None):
        self.target = target
        self.domain = self._extract_domain(target)
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event or threading.Event()
        self.results = {}
        
        # Initialize modules
        self.domain_intel = DomainIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.ip_intel = IPIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.security_intel = SecurityIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.content_intel = ContentIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.social_intel = SocialIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.forensics_intel = ForensicsIntel(self.domain, self.api_manager, active_mode=self.active_mode, stop_event=self.stop_event)
        self.breach_intel = BreachIntel(self.domain, active_mode=self.active_mode, stop_event=self.stop_event)

    def _extract_domain(self, url):
        parsed = urlparse(url)
        domain = parsed.netloc if parsed.netloc else parsed.path
        if domain.startswith('www.'):
            domain = domain[4:]
        # Remove trailing slash if it came from path
        domain = domain.rstrip('/')
        return domain


    async def run(self, on_active_start=None):
        logger.info(f"Starting Initial Recon suite for: {self.domain}")
        
        async with aiohttp.ClientSession() as session:
            # 1. INITIAL PASSIVE SCAN (Run all modules)
            results = await self._run_suite(session)
            self.results = results
            
            final_report = {
                "target": self.domain,
                **results,
                "scan_mode": "Standard Passive" if not self.active_mode else "Active Continuous"
            }

            self._save_report(final_report)
            await self._save_evidence(final_report, session)
            self._save_report(final_report)
            
            # 2. CONTINUOUS MONITORING (If active_mode is enabled)
            if self.active_mode and not self.stop_event.is_set():
                if on_active_start:
                    on_active_start()
                logger.info(f"Transitioning to ACTIVE CONTINUOUS MONITORING for {self.domain}...")
                await self._monitoring_loop(session)
            
            return final_report

    async def _run_suite(self, session):
        """Runs the full intelligence suite once."""
        tasks = [
            self.domain_intel.run(session),
            self.ip_intel.run(session),
            self.content_intel.run(session),
            self.security_intel.run(session),
            self.social_intel.run(session),
            self.forensics_intel.run(session),
            self.breach_intel.run(session)
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        return {
            "domain_intel": self._clean_res(results[0]),
            "ip_intel": self._clean_res(results[1]),
            "content_intel": self._clean_res(results[2]),
            "security_intel": self._clean_res(results[3]),
            "social_intel": self._clean_res(results[4]),
            "forensics_intel": self._clean_res(results[5]),
            "breach_intel": self._clean_res(results[6])
        }

    def _clean_res(self, res):
        if isinstance(res, Exception):
            return {"error": repr(res)}
        return res

    async def _monitoring_loop(self, session):
        """Infinite loop for active monitoring with delta detection."""
        iteration = 1
        known_ports = set(self.results.get('security_intel', {}).get('open_ports', []))
        known_fuzz = set(self.results.get('content_intel', {}).get('directory_fuzzing', {}).get('discovered_paths', []))

        while not self.stop_event.is_set():
            logger.info(f"[MONITOR] Cycle {iteration} starting for {self.domain}...")
            
            # Run only active modules
            active_tasks = [
                self.security_intel.run(session, active=True),
                self.content_intel.run(session, active=True)
            ]
            
            results = await asyncio.gather(*active_tasks, return_exceptions=True)
            sec_res = self._clean_res(results[0])
            con_res = self._clean_res(results[1])

            # Delta Detection: Ports
            new_ports = set(sec_res.get('open_ports', [])) - known_ports
            if new_ports:
                logger.warning(f"[MONITOR ALERT] NEW PORTS DISCOVERED: {list(new_ports)}")
                known_ports.update(new_ports)
                self.results['security_intel']['open_ports'] = list(known_ports)

            # Delta Detection: Directory Fuzzing
            new_paths = set(con_res.get('directory_fuzzing', {}).get('discovered_paths', [])) - known_fuzz
            if new_paths:
                logger.warning(f"[MONITOR ALERT] NEW SENSITIVE PATHS FOUND: {list(new_paths)}")
                known_fuzz.update(new_paths)
                if 'directory_fuzzing' not in self.results['content_intel']:
                    self.results['content_intel']['directory_fuzzing'] = {'discovered_paths': []}
                self.results['content_intel']['directory_fuzzing']['discovered_paths'] = list(known_fuzz)

            iteration += 1
            # Periodic Sleep (Wait 60s, checking stop event every 1s)
            for _ in range(60):
                if self.stop_event.is_set():
                    break
                await asyncio.sleep(1)
                
        logger.info(f"Monitoring loop terminated for {self.domain}.")

    async def _save_evidence(self, report, session):
        # Save HTML snapshot
        try:
             url = f"https://{self.domain}"
             async with session.get(url, timeout=10, ssl=False) as resp:
                 if resp.status == 200:
                     html = await resp.read()
                     
                     # Calculate Hash
                     import hashlib
                     sha256 = hashlib.sha256(html).hexdigest()
                     
                     # Save File
                     filename = f"{Config.OUTPUT_DIR}/{self.domain}_snapshot.html"
                     with open(filename, 'wb') as f:
                         f.write(html)
                         
                     # Add to report
                     report["evidence"] = {
                         "html_snapshot": filename,
                         "html_sha256": sha256
                     }
        except Exception as e:
            logger.error(f"Evidence collection error: {repr(e)}")
            report["evidence"] = {"error": str(e)}

    def _save_report(self, report):
        if not os.path.exists(Config.OUTPUT_DIR):
            os.makedirs(Config.OUTPUT_DIR)
            
        filename = f"{Config.OUTPUT_DIR}/{self.domain}_report.json"
        with open(filename, 'w') as f:
            json.dump(report, f, indent=4)
        logger.info(f"Report saved to {filename}")

async def main():
    parser = argparse.ArgumentParser(description="Advanced OSINT Reconnaissance System")
    parser.add_argument("target", nargs="?", help="Target domain or URL")
    parser.add_argument("--active", action="store_true", help="Enable Active Recon (Port Scan + Dir Fuzzing)")
    args = parser.parse_args()
    
    if args.target:
        # CLI Mode
        api_manager = APIManager()
        tool = ReconTool(args.target, api_manager, active_mode=args.active)
        await tool.run()
    else:
        # Launch GUI if no target provided
        import tkinter as tk
        from recon_tool.gui import ReconGUI
        root = tk.Tk()
        app = ReconGUI(root)
        root.mainloop()

if __name__ == "__main__":
    asyncio.run(main())
