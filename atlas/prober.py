"""
Light HTTP probing: status, title, server header, basic tech hints.
Keeps it simple and non-aggressive.
"""

from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import re
import requests
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)


class HTTPProber:
    def __init__(self, timeout: int = 6, silent: bool = False):
        self.timeout = timeout
        self.silent = silent
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; Atlas/0.1; +https://github.com/atlas-recon)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        self.session.verify = False  # many assets have bad certs
        self.session.allow_redirects = True
        self.session.max_redirects = 5

    def _log(self, msg: str):
        if not self.silent:
            print(f"  [*] {msg}")

    def _extract_title(self, html: str) -> Optional[str]:
        if not html:
            return None
        match = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        if match:
            title = match.group(1).strip()
            title = re.sub(r'\s+', ' ', title)
            return title[:120] if title else None
        return None

    def probe(self, host: str) -> Dict:
        """Probe a single host over HTTP and HTTPS."""
        result = {
            "host": host,
            "http": None,
            "https": None,
            "final_url": None,
            "status": None,
            "title": None,
            "server": None,
            "alive_http": False,
        }

        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                r = self.session.get(url, timeout=self.timeout)
                result[scheme] = {
                    "status": r.status_code,
                    "server": r.headers.get("Server"),
                    "title": self._extract_title(r.text),
                    "final_url": r.url,
                    "content_length": len(r.content),
                }
                # Prefer HTTPS info if available
                if scheme == "https" or result["status"] is None:
                    result["status"] = r.status_code
                    result["title"] = result[scheme]["title"]
                    result["server"] = result[scheme]["server"]
                    result["final_url"] = r.url
                result["alive_http"] = True
                break  # got a response, stop
            except requests.exceptions.SSLError:
                # try the other scheme
                continue
            except Exception:
                continue

        return result

    def probe_many(self, hosts: List[str], max_workers: int = 20) -> List[Dict]:
        """Probe multiple hosts."""
        self._log(f"Probing {len(hosts)} hosts (HTTP/HTTPS) ...")
        results = []

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.probe, h): h for h in hosts}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    host = futures[future]
                    results.append({
                        "host": host,
                        "http": None,
                        "https": None,
                        "final_url": None,
                        "status": None,
                        "title": None,
                        "server": None,
                        "alive_http": False,
                    })

        alive = sum(1 for r in results if r["alive_http"])
        self._log(f"Probe finished. HTTP alive: {alive}/{len(results)}")
        return results
