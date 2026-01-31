import aiohttp
import asyncio
import re
from bs4 import BeautifulSoup
from ..utils.logger import logger

class ContentIntel:
    def __init__(self, domain, api_manager, active_mode=False, stop_event=None):
        self.domain = domain
        self.api_manager = api_manager
        self.active_mode = active_mode
        self.stop_event = stop_event

    async def run(self, session, active=False):
        """Runs content intelligence tasks with forensic depth."""
        try:
            html = await self._fetch_home_page(session)
            if not html:
                return {}
                
            results = {
                "tech_stack": self._detect_tech_stack(html),
                "cms": self._detect_cms(html),
                "meta_tags": self._extract_meta_tags(html),
                "pii": self._extract_pii(html),
                "ids": self._extract_ids(html),
                "content_analysis": self._analyze_content(html),
                "forensic_links": self._extract_forensic_links(html),
                "external_resources": self.analyze_external_resources(html),
                "structured_data": self.extract_structured_data(html),
                "form_analysis": self.analyze_forms(html)
            }

            if active:
                results["directory_fuzzing"] = await self.fuzz_directories(session)
            
            return results
        except Exception as e:
            logger.error(f"Content Intel error: {e}")
            return {"error": str(e)}

    async def _fetch_home_page(self, session):
        try:
            url = f"https://{self.domain}"
            async with session.get(url, timeout=10, ssl=False) as resp:
                return await resp.text()
        except:
            return None

    def _detect_tech_stack(self, html):
        """Enhanced technology detection with Wappalyzer-style patterns"""
        stack = []
        html_lower = html.lower()
        
        # Expanded technology markers
        markers = {
            # CMS
            'wordpress': ['wp-content', 'wp-includes'],
            'drupal': ['drupal.js', '/sites/default/'],
            'joomla': ['joomla', '/components/com_'],
            'magento': ['magento', 'mage/cookies'],
            'shopify': ['shopify.com', 'cdn.shopify'],
            'wix': ['wix.com', 'static.parastorage'],
            'squarespace': ['squarespace.com'],
            'ghost': ['ghost-sdk', 'ghost.io'],
            
            # JavaScript Frameworks
            'jquery': ['jquery'],
            'react': ['react', '_reactroot'],
            'vue.js': ['vue.js', 'v-app'],
            'angular': ['ng-app', 'angular.js'],
            'next.js': ['_next/static'],
            'nuxt.js': ['__nuxt'],
            
            # CSS Frameworks
            'bootstrap': ['bootstrap'],
            'tailwind': ['tailwind'],
            'bulma': ['bulma'],
            'foundation': ['foundation'],
            
            # Others
            'cloudflare': ['cloudflare'],
            'google_analytics': ['google-analytics', 'gtag'],
            'font_awesome': ['font-awesome', 'fontawesome'],
            'jquery_ui': ['jquery-ui']
        }
        
        for name, marker_list in markers.items():
            if any(marker in html_lower for marker in marker_list):
                stack.append(name)
        
        return list(set(stack))

    def analyze_external_resources(self, html):
        """Analyze third-party scripts, stylesheets, and resources"""
        from urllib.parse import urlparse
        soup = BeautifulSoup(html, 'html.parser')
        
        external_resources = {
            "scripts": [],
            "stylesheets": [],
            "images": [],
            "iframes": []
        }
        
        # External Scripts
        for script in soup.find_all('script', src=True):
            src = script['src']
            if not src.startswith('/') and not src.startswith('data:') and self.domain not in src:
                try:
                    external_resources["scripts"].append({
                        "url": src,
                        "domain": urlparse(src).netloc
                    })
                except: pass
        
        # External Stylesheets
        for link in soup.find_all('link', rel='stylesheet', href=True):
            href = link['href']
            if not href.startswith('/') and self.domain not in href:
                try:
                    external_resources["stylesheets"].append({
                        "url": href,
                        "domain": urlparse(href).netloc
                    })
                except: pass
        
        # External Images (first 10)
        img_count = 0
        for img in soup.find_all('img', src=True):
            if img_count >= 10: break
            src = img['src']
            if not src.startswith('/') and not src.startswith('data:') and self.domain not in src:
                try:
                    external_resources["images"].append({
                        "url": src,
                        "domain": urlparse(src).netloc
                    })
                    img_count += 1
                except: pass
        
        # iframes
        for iframe in soup.find_all('iframe', src=True):
            try:
                external_resources["iframes"].append({
                    "url": iframe['src'],
                    "domain": urlparse(iframe['src']).netloc
                })
            except: pass
        
        # Extract unique domains
        all_domains = set()
        for category in external_resources.values():
            for resource in category:
                all_domains.add(resource.get('domain', ''))
        
        return {
            "total_external_resources": sum(len(v) for v in external_resources.values()),
            "external_domains": list(all_domains),
            "external_domain_count": len(all_domains),
            "by_type": {k: len(v) for k, v in external_resources.items()},
            "details": external_resources
        }

    def extract_structured_data(self, html):
        """Extract JSON-LD, Open Graph, and Twitter Cards structured data"""
        import json
        soup = BeautifulSoup(html, 'html.parser')
        structured_data = {
            "json_ld": [],
            "open_graph": {},
            "twitter_cards": {}
        }
        
        # JSON-LD extraction
        for script in soup.find_all('script', type='application/ld+json'):
            try:
                data = json.loads(script.string)
                structured_data["json_ld"].append(data)
            except: pass
        
        # Open Graph (og:)
        for meta in soup.find_all('meta', property=lambda x: x and x.startswith('og:')):
            prop = meta.get('property', '')
            content = meta.get('content', '')
            structured_data["open_graph"][prop] = content
        
        # Twitter Cards
        for meta in soup.find_all('meta', attrs={'name': lambda x: x and x.startswith('twitter:')}):
            name = meta.get('name', '')
            content = meta.get('content', '')
            structured_data["twitter_cards"][name] = content
        
        return {
            "has_structured_data": bool(structured_data["json_ld"] or structured_data["open_graph"]),
            "json_ld_count": len(structured_data["json_ld"]),
            "open_graph_present": bool(structured_data["open_graph"]),
            "twitter_cards_present": bool(structured_data["twitter_cards"]),
            "details": structured_data
        }

    def analyze_forms(self, html):
        """Analyze forms for data collection and security"""
        soup = BeautifulSoup(html, 'html.parser')
        forms = soup.find_all('form')
        
        form_analysis = []
        for idx, form in enumerate(forms):
            analysis = {
                "form_id": form.get('id', f'form_{idx}'),
                "method": form.get('method', 'GET').upper(),
                "action": form.get('action', ''),
                "input_count": 0,
                "collects_pii": False,
                "security_issues": []
            }
            
            # Analyze inputs
            inputs = form.find_all(['input', 'textarea', 'select'])
            analysis["input_count"] = len(inputs)
            
            for input_tag in inputs:
                input_name = input_tag.get('name', '').lower()
                
                # PII detection
                pii_indicators = ['email', 'phone', 'password', 'ssn', 'credit', 'card', 'address']
                if any(indicator in input_name for indicator in pii_indicators):
                    analysis["collects_pii"] = True
            
            # Security checks
            if analysis["method"] == "GET" and analysis["collects_pii"]:
                analysis["security_issues"].append("PII transmitted via GET (visible in URL)")
            
            if not form.get('action', '').startswith('https://') and analysis["collects_pii"]:
                analysis["security_issues"].append("Form may not use HTTPS")
            
            # CSRF token check
            csrf_found = any(
                input_tag.get('name', '').lower() in ['csrf', 'csrf_token', '_token', 'authenticity_token']
                for input_tag in form.find_all('input', type='hidden')
            )
            analysis["csrf_protection"] = csrf_found
            
            if analysis["collects_pii"] and not csrf_found:
                analysis["security_issues"].append("No CSRF token detected")
            
            form_analysis.append(analysis)
        
        return {
            "total_forms": len(form_analysis),
            "forms_collecting_pii": sum(1 for f in form_analysis if f["collects_pii"]),
            "security_issues_found": sum(len(f["security_issues"]) for f in form_analysis),
            "details": form_analysis
        }


    async def fuzz_directories(self, session):
        """Active directory fuzzing for sensitive paths."""
        paths = [
            '.env', '.git/config', '.htaccess', 'wp-config.php', 
            'admin/', 'administrator/', 'login.php', 'wp-admin/',
            'backup.sql', 'db.sql', 'config.php', 'server-status',
            'api/v1/', '.aws/credentials', '.ssh/id_rsa'
        ]
        
        discovered = []
        base_url = f"https://{self.domain}/"
        
        for path in paths:
            # Check for stop signal
            if self.stop_event and self.stop_event.is_set():
                logger.info(f"Directory fuzzing stopped by user for {self.domain}")
                break

            try:
                url = f"{base_url}{path}"
                async with session.get(url, timeout=3, allow_redirects=False, ssl=False) as resp:
                    if resp.status in [200, 403, 401]:
                        discovered.append({
                            "path": path,
                            "status": resp.status,
                            "type": "Probable" if resp.status == 200 else "Restricted"
                        })
            except:
                continue
        
        return {
            "scanned_count": len(paths),
            "discovered": discovered,
            "vulnerability_hints": [p['path'] for p in discovered if p['status'] == 200]
        }

    def _detect_cms(self, html):
        if "wp-content" in html: return "WordPress"
        if "bitrix" in html.lower(): return "Bitrix"
        if "ghost-sdk" in html.lower(): return "Ghost"
        if "joomla" in html.lower(): return "Joomla"
        return "Unknown"

    def _extract_meta_tags(self, html):
        soup = BeautifulSoup(html, 'html.parser')
        meta = {}
        for tag in soup.find_all('meta'):
            name = tag.get('name') or tag.get('property')
            if name:
                meta[name] = tag.get('content')
        
        # SEO Analysis - Keywords
        keywords = meta.get('keywords', '')
        if keywords:
            meta['keywords_parsed'] = [k.strip() for k in keywords.split(',')]
            
        return meta

    def _extract_pii(self, html):
        # Improved Regex for better coverage
        emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)
        phones = re.findall(r'\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}', html)
        
        # Address Patterns (Heuristic)
        addresses = re.findall(r'\d{1,5}\s+[A-Z][a-z]+\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr)\.?', html)
        
        # Crypto Wallets
        btc = re.findall(r'\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b', html)
        eth = re.findall(r'\b0x[a-fA-F0-9]{40}\b', html)
        
        return {
            "emails": list(set(emails)),
            "phones": list(set(phones)),
            "potential_addresses": list(set(addresses)),
            "crypto": {
                "btc": list(set(btc)),
                "eth": list(set(eth))
            }
        }

    def _extract_ids(self, html):
        ga = re.findall(r'\bUA-\d{4,}-\d{1,}\b', html)
        ga4 = re.findall(r'\bG-[A-Z0-9]{8,}\b', html) # GA4 pattern
        gtm = re.findall(r'\bGTM-[A-Z0-9]{4,10}\b', html)
        fb = re.findall(r'\bfbq\(\'init\', \'(\d+)\'\)', html)
        
        return {
            "analytics_ga": list(set(ga)),
            "analytics_ga4": list(set(ga4)),
            "gtm": list(set(gtm)),
            "facebook_pixel": list(set(fb))
        }

    def _extract_forensic_links(self, html):
        """Extract legal, privacy, and social infrastructure links."""
        soup = BeautifulSoup(html, 'html.parser')
        links = {
            "legal": [],
            "social": [],
            "apps": []
        }
        
        for a in soup.find_all('a', href=True):
            href = a['href'].lower()
            text = a.get_text().lower()
            
            # Legal
            if any(x in text for x in ['privacy', 'terms', 'legal', 'compliance', 'gdpr']):
                links["legal"].append(a['href'])
            
            # Social
            if any(x in href for x in ['twitter.com', 'linkedin.com', 'facebook.com', 'instagram.com']):
                links["social"].append(a['href'])

            # Apps
            if 'play.google.com' in href or 'apps.apple.com' in href:
                links["apps"].append(a['href'])
                
        return {k: list(set(v)) for k, v in links.items()}

    def _analyze_content(self, html):
        analysis = {
            "currency": [],
            "language": "Unknown",
            "legal_mentions": [],
            "dark_web_mentions": []
        }
        
        currencies = {"USD": "$", "EUR": "€", "GBP": "£", "JPY": "¥", "BTC": "₿"}
        found_currencies = [code for code, sym in currencies.items() if sym in html]
        analysis["currency"] = list(set(found_currencies))
        
        soup = BeautifulSoup(html, 'html.parser')
        html_tag = soup.find('html')
        if html_tag and html_tag.get('lang'):
            analysis["language"] = html_tag.get('lang')
            
        legal_terms = ["GDPR", "Privacy Policy", "Terms of Service", "Copyright", "All Rights Reserved", "CCPA"]
        analysis["legal_mentions"] = [term for term in legal_terms if term.lower() in html.lower()]
        
        return analysis


