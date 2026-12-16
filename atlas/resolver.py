"""
DNS resolution and basic record collection.
"""

from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import dns.resolver
import dns.exception


class DNSResolver:
    def __init__(self, timeout: float = 3.0, lifetime: float = 5.0, silent: bool = False):
        self.timeout = timeout
        self.lifetime = lifetime
        self.silent = silent
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = lifetime
        self.resolver.timeout = timeout
        # Use reliable public resolvers
        self.resolver.nameservers = [
            "1.1.1.1",      # Cloudflare
            "8.8.8.8",      # Google
            "9.9.9.9",      # Quad9
        ]

    def _log(self, msg: str):
        if not self.silent:
            print(f"  [*] {msg}")

    def resolve_a(self, hostname: str) -> List[str]:
        """Resolve A records."""
        try:
            answers = self.resolver.resolve(hostname, "A")
            return [rdata.address for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.resolver.NoNameservers, dns.exception.Timeout,
                dns.resolver.LifetimeError):
            return []
        except Exception:
            return []

    def resolve_aaaa(self, hostname: str) -> List[str]:
        """Resolve AAAA records."""
        try:
            answers = self.resolver.resolve(hostname, "AAAA")
            return [rdata.address for rdata in answers]
        except Exception:
            return []

    def resolve_cname(self, hostname: str) -> Optional[str]:
        """Resolve CNAME if exists."""
        try:
            answers = self.resolver.resolve(hostname, "CNAME")
            return str(answers[0].target).rstrip('.')
        except Exception:
            return None

    def resolve_host(self, hostname: str) -> Dict:
        """Full resolution for one host."""
        result = {
            "host": hostname,
            "a": [],
            "aaaa": [],
            "cname": None,
            "alive": False,
        }
        result["a"] = self.resolve_a(hostname)
        result["aaaa"] = self.resolve_aaaa(hostname)
        result["cname"] = self.resolve_cname(hostname)
        result["alive"] = bool(result["a"] or result["aaaa"])
        return result

    def resolve_many(self, hosts: List[str], max_workers: int = 30) -> List[Dict]:
        """Resolve a list of hosts concurrently."""
        self._log(f"Resolving {len(hosts)} hosts ...")
        results = []

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.resolve_host, h): h for h in hosts}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    host = futures[future]
                    results.append({
                        "host": host,
                        "a": [],
                        "aaaa": [],
                        "cname": None,
                        "alive": False,
                    })

        alive = sum(1 for r in results if r["alive"])
        self._log(f"Resolved. Alive: {alive}/{len(results)}")
        return results
