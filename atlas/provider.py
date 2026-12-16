"""
IP → ASN / Organization / Provider detection.
Uses multiple free sources with fallbacks.
"""

from typing import Dict, Optional, List
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from ipwhois import IPWhois
from ipwhois.exceptions import IPDefinedError, ASNRegistryError


class ProviderLookup:
    def __init__(self, timeout: int = 8, silent: bool = False):
        self.timeout = timeout
        self.silent = silent
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Atlas/0.1 (Authorized Security Research)"
        })
        self.cache: Dict[str, Dict] = {}

    def _log(self, msg: str):
        if not self.silent:
            print(f"  [*] {msg}")

    def lookup_ipwhois(self, ip: str) -> Dict:
        """Local whois via ipwhois library (RDAP)."""
        try:
            obj = IPWhois(ip)
            data = obj.lookup_rdap(depth=1)
            return {
                "asn": data.get("asn"),
                "asn_description": data.get("asn_description"),
                "network_name": data.get("network", {}).get("name"),
                "org": data.get("network", {}).get("name") or data.get("asn_description"),
                "country": data.get("asn_country_code") or data.get("network", {}).get("country"),
                "source": "rdap",
            }
        except (IPDefinedError, ASNRegistryError, Exception):
            return {}

    def lookup_ipapi(self, ip: str) -> Dict:
        """ip-api.com (free, no key, rate limited)."""
        try:
            r = self.session.get(
                f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,isp,org,as,asname,query",
                timeout=self.timeout
            )
            if r.status_code != 200:
                return {}
            data = r.json()
            if data.get("status") != "success":
                return {}
            return {
                "asn": data.get("as", "").split()[0] if data.get("as") else None,
                "asn_description": data.get("asname") or data.get("as"),
                "org": data.get("org") or data.get("isp"),
                "isp": data.get("isp"),
                "country": data.get("countryCode"),
                "source": "ip-api",
            }
        except Exception:
            return {}

    def lookup(self, ip: str) -> Dict:
        """Lookup single IP with cache + fallbacks."""
        if ip in self.cache:
            return self.cache[ip]

        # Prefer local RDAP first (more reliable, no rate limit issues usually)
        info = self.lookup_ipwhois(ip)
        if not info.get("org") and not info.get("asn"):
            info = self.lookup_ipapi(ip)

        result = {
            "ip": ip,
            "asn": info.get("asn"),
            "org": info.get("org") or info.get("asn_description") or "Unknown",
            "isp": info.get("isp"),
            "country": info.get("country"),
            "source": info.get("source", "none"),
        }
        self.cache[ip] = result
        return result

    def lookup_many(self, ips: List[str], max_workers: int = 10) -> Dict[str, Dict]:
        """Lookup multiple IPs."""
        unique_ips = list(set(ips))
        self._log(f"Looking up provider info for {len(unique_ips)} unique IPs ...")

        results = {}
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.lookup, ip): ip for ip in unique_ips}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    results[ip] = future.result()
                except Exception:
                    results[ip] = {
                        "ip": ip,
                        "asn": None,
                        "org": "Unknown",
                        "isp": None,
                        "country": None,
                        "source": "error",
                    }
        return results
