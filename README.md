# Atlas

**Focused External Asset Discovery**

Atlas is a specialized reconnaissance tool focused on one job:

> Given a domain → find subdomains, resolve IPs, identify providers, and perform light HTTP probing.

It is designed to be clean, modular, and easy to extend.

---

## Legal & Ethical Notice

**Use this tool only on domains you own or have explicit written permission to test.**

Unauthorized scanning of third-party systems may be illegal in your jurisdiction.  
The authors assume no liability for misuse. Responsibility lies entirely with the user.

Recommended legitimate use cases:
- Your own infrastructure
- Bug Bounty programs with clear scope
- Authorized penetration tests / red team engagements
- Attack Surface Management for organizations that hired you

---

## Features (v0.1)

- Passive subdomain enumeration from multiple sources:
  - crt.sh (Certificate Transparency)
  - AlienVault OTX
  - HackerTarget
  - urlscan.io
  - RapidDNS
  - Web Archive CDX
- Concurrent DNS resolution (A / AAAA / CNAME)
- Provider / ASN / Organization lookup
- Light HTTP/HTTPS probing (status, title, server header)
- Clean terminal output + JSON + plain text export
- Modular design for easy extension

---

## Requirements

- Python 3.9+
- Internet connection

```bash
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic scan
python atlas.py example.com

# Save results with custom name
python atlas.py example.com -o myresults

# Skip HTTP probing (faster)
python atlas.py example.com --no-probe

# Use specific sources only
python atlas.py example.com --sources crtsh,alienvault,hackertarget

# Quiet mode
python atlas.py example.com -q
```

### Options

| Flag              | Description                                      |
|-------------------|--------------------------------------------------|
| `-o, --output`    | Output base name / path                          |
| `--sources`       | Comma-separated list of sources                  |
| `--no-resolve`    | Skip DNS resolution                              |
| `--no-probe`      | Skip HTTP probing                                |
| `--no-provider`   | Skip ASN/provider lookup                         |
| `-t, --threads`   | Max concurrent workers (default: 25)             |
| `-q, --quiet`     | Less verbose output                              |

---

## Output

After a run you get:

- `*.json` → Full structured results
- `*.txt`  → Clean list of discovered hosts

---

## Project Structure

```
atlas/
├── atlas/
│   ├── __init__.py
│   ├── cli.py           # Command line interface
│   ├── enumerator.py    # Subdomain enumeration
│   ├── resolver.py      # DNS resolution
│   ├── provider.py      # ASN / Provider lookup
│   ├── prober.py        # HTTP probing
│   └── utils.py
├── atlas.py             # Entry point
├── requirements.txt
└── README.md
```

---

## Roadmap (ideas for next iterations)

- [ ] Historical DNS / passive DNS deeper sources
- [ ] Port scanning module (optional, careful)
- [ ] Technology fingerprinting (Wappalyzer-like)
- [ ] Change detection / continuous monitoring mode
- [ ] Better cloud provider detection (Cloudflare, AWS, GCP, Azure...)
- [ ] Export to CSV / Markdown reports
- [ ] Simple web UI later
- [ ] Plugin system for custom sources

---

## Disclaimer

This tool is provided for educational and authorized security research purposes only.
Always respect rate limits and robots.txt where applicable.
Do not use this tool for any illegal activity.
