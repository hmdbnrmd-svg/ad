import re
import json
from typing import List, Set, Dict, Any
from urllib.parse import urlparse
import tldextract


def clean_domain(domain: str) -> str:
    """Normalize domain input."""
    domain = domain.strip().lower()
    domain = re.sub(r'^https?://', '', domain)
    domain = domain.split('/')[0]
    domain = domain.split(':')[0]
    return domain


def is_valid_domain(domain: str) -> bool:
    """Basic domain validation."""
    if not domain or len(domain) > 253:
        return False
    pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))


def extract_root_domain(domain: str) -> str:
    """Extract registered domain (e.g. example.com from sub.example.com)."""
    ext = tldextract.extract(domain)
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def is_subdomain_of(sub: str, root: str) -> bool:
    """Check if sub is actually a subdomain of root."""
    sub = sub.lower().rstrip('.')
    root = root.lower().rstrip('.')
    return sub == root or sub.endswith('.' + root)


def save_json(data: Any, path: str) -> None:
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def load_json(path: str) -> Any:
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def unique_preserve_order(items: List[str]) -> List[str]:
    seen: Set[str] = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result
