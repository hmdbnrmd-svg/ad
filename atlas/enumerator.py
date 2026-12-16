"""
Passive + light active subdomain enumeration.
Sources are chosen for reliability and low noise.
"""

import re
import json
import time
from typing import List, Set
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from bs4 import BeautifulSoup

from .utils import clean_domain, is_subdomain_of, unique_preserve_order


class SubdomainEnumerator:
    def __init__(self, domain: str, timeout: int = 15, silent: bool = False):
        self.domain = clean_domain(domain)
        self.timeout = timeout
        self.silent = silent
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Atlas/0.1 (Authorized Security Research)"
        })
        self.found: Set[str] = set()

    def _log(self, msg: str):
        if not self.silent:
            print(f"  [*] {msg}")

    def _add(self, hosts: List[str]):
        for h in hosts:
            h = h.lower().strip().rstrip('.')
            if h and is_subdomain_of(h, self.domain):
                self.found.add(h)

    # ---------- Sources ----------

    def from_crtsh(self) -> List[str]:
        """Certificate Transparency logs via crt.sh"""
        self._log("Querying crt.sh ...")
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return []
            data = r.json()
            results = []
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.startswith("*."):
                        line = line[2:]
                    if line:
                        results.append(line)
            return results
        except Exception:
            return []

    def from_alienvault(self) -> List[str]:
        """AlienVault OTX passive DNS"""
        self._log("Querying AlienVault OTX ...")
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return []
            data = r.json()
            results = []
            for record in data.get("passive_dns", []):
                hostname = record.get("hostname", "")
                if hostname:
                    results.append(hostname)
            return results
        except Exception:
            return []

    def from_hackertarget(self) -> List[str]:
        """HackerTarget hostsearch"""
        self._log("Querying HackerTarget ...")
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200 or "error" in r.text.lower():
                return []
            results = []
            for line in r.text.strip().splitlines():
                parts = line.split(",")
                if parts:
                    results.append(parts[0].strip())
            return results
        except Exception:
            return []

    def from_urlscan(self) -> List[str]:
        """urlscan.io search"""
        self._log("Querying urlscan.io ...")
        url = f"https://urlscan.io/api/v1/search/?q=domain:{self.domain}&size=100"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return []
            data = r.json()
            results = []
            for item in data.get("results", []):
                page = item.get("page", {})
                domain = page.get("domain") or page.get("apexDomain")
                if domain:
                    results.append(domain)
                # also take from task
                task_domain = item.get("task", {}).get("domain")
                if task_domain:
                    results.append(task_domain)
            return results
        except Exception:
            return []

    def from_rapiddns(self) -> List[str]:
        """RapidDNS"""
        self._log("Querying RapidDNS ...")
        url = f"https://rapiddns.io/subdomain/{self.domain}?full=1"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code != 200:
                return []
            soup = BeautifulSoup(r.text, "lxml")
            results = []
            for row in soup.select("table tbody tr"):
                cols = row.find_all("td")
                if cols:
                    host = cols[0].get_text(strip=True)
                    if host:
                        results.append(host)
            return results
        except Exception:
            return []

    def from_webarchive(self) -> List[str]:
        """Common Crawl / Web Archive CDX (limited)"""
        self._log("Querying Web Archive CDX ...")
        url = f"https://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&fl=original&collapse=urlkey&limit=1000"
        try:
            r = self.session.get(url, timeout=25)
            if r.status_code != 200:
                return []
            data = r.json()
            results = []
            for row in data[1:]:  # skip header
                if not row:
                    continue
                original = row[0]
                # extract hostname
                match = re.search(r'https?://([^/]+)', original)
                if match:
                    host = match.group(1).split(':')[0].lower()
                    results.append(host)
            return results
        except Exception:
            return []

    # ---------- Orchestration ----------

    def run(self, sources: List[str] = None) -> List[str]:
        """
        Run selected sources.
        Default: all available passive sources.
        """
        available = {
            "crtsh": self.from_crtsh,
            "alienvault": self.from_alienvault,
            "hackertarget": self.from_hackertarget,
            "urlscan": self.from_urlscan,
            "rapiddns": self.from_rapiddns,
            "webarchive": self.from_webarchive,
        }

        if sources is None:
            sources = list(available.keys())

        self._log(f"Starting enumeration for: {self.domain}")
        self._log(f"Sources: {', '.join(sources)}")

        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = {
                executor.submit(available[name]): name
                for name in sources if name in available
            }
            for future in as_completed(futures):
                name = futures[future]
                try:
                    results = future.result()
                    before = len(self.found)
                    self._add(results)
                    added = len(self.found) - before
                    self._log(f"{name}: +{added} new (total unique: {len(self.found)})")
                except Exception as e:
                    self._log(f"{name}: failed ({e})")

        # Always include the root domain itself
        self.found.add(self.domain)

        final = unique_preserve_order(sorted(self.found))
        self._log(f"Finished. Total unique subdomains: {len(final)}")
        return final
