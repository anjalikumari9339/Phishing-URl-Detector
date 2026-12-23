# Phishing URL Detector

A lightweight, zero-dependency **Phishing URL Detector** that inspects suspicious links using deterministic lexical and heuristic analysis. It runs **100% locally** in your browser (with zero external API calls or tracking) and also includes a **Node.js CLI** for batch scanning from the terminal.

## Features

- **Single URL Analyzer** — Paste any URL to receive a `0–100` risk score, verdict (`Likely Safe`, `Suspicious`, or `High Risk`), actionable recommendations, and a copyable plain-text report.
- **URL Anatomy Breakdown** — Splits and color-codes protocol, userinfo (`@`), subdomain, **true registrable domain** (supporting multi-part public suffixes like `.co.in` and `.co.uk`), port, path, and query string so spoofing jumps right out.
- **Bulk URL Scanner** — Paste multiple URLs at once, view summary counts, filter by risk level, inspect any row in full detail, and export results as **CSV** or **JSON**.
- **Local Scan History** — Privately saves your last 30 scans in `localStorage` with quick re-analysis and removal controls.
- **Command-Line Tool (`cli.js`)** — Reuse the exact same detection engine in terminal scripts or CI pipelines with optional `--json` output.
- **Zero Dependencies** — Pure HTML, CSS, and JavaScript. No frameworks, build step, or API keys required.

## Detection Heuristics

| Check | What It Detects | Risk Level |
| :--- | :--- | :--- |
| Dangerous schemes | `javascript:`, `data:`, `vbscript:`, `file:` links | Critical |
| `@` authority trick | Userinfo prefixes like `https://google.com@evil.tk` | Critical |
| Brand impersonation | Subdomain spoofing (`paypal.com.verify.xyz`), character substitutions (`paypa1`, `g00gle`), and Damerau-Levenshtein typosquatting | Critical |
| Punycode & homographs | `xn--` IDN labels and mixed Latin/Cyrillic/Greek scripts | High |
| IP-based hostnames | Raw IPv4, IPv6, or hex/octal/integer obfuscated IPs | High |
| Executable downloads | Direct links to `.exe`, `.apk`, `.scr`, `.bat`, `.ps1`, `.vbs`, `.msi`, etc. | High |
| Excessive subdomains | Deep subdomain chaining used to hide the true domain | Medium / High |
| URL shorteners | Services like `bit.ly`, `tinyurl.com`, `rb.gy`, `cutt.ly` | Medium |
| High-risk TLDs | Frequently abused TLDs (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.zip`, `.top`, `.xyz`, etc.) | Medium |
| Non-standard ports | Ports other than `80` or `443` | Medium |
| Open redirects & `//` | External redirect query parameters and double slashes in paths | Medium |
| Phishing keywords | Urgent/credential terms (`login`, `verify`, `kyc`, `otp`, `suspended`, etc.) | Low / Medium / High |
| Length, hyphens, digits | Excessively long URLs, hyphen-heavy hosts, or digit-packed domains | Low / Medium |
| Percent-encoding | Encoded path/authority characters (`%2F`, `%40`, `%5C`) or heavy encoding | Low / Medium |
| High domain entropy | Randomized-looking domain labels (possible DGA hosts) | Medium |

## Project Structure

```text
Phishing-URl-Detector/
├── index.html              # Semantic web interface (Single URL, Bulk Scanner, History)
├── style.css               # Responsive light-mode styling
├── detector.js             # Core heuristic engine (browser + Node.js compatible)
├── script.js               # Interactive UI controller, CSV/JSON export, localStorage
├── cli.js                  # Node.js CLI scanner reusing detector.js
├── samples/
│   └── urls.txt            # Illustrative benign, suspicious, and phishing URLs
├── tests/
│   └── detector.test.js    # Unit tests using Node's built-in test runner
├── .github/workflows/
│   └── ci.yml              # GitHub Actions syntax, test, and CLI checks
├── package.json            # Scripts and metadata (zero dependencies)
├── .gitignore
└── LICENSE                 # MIT License
```

## Getting Started

### 1. Run in the Browser

No installation needed — simply open [index.html](index.html) in any modern browser, or serve it locally:

```bash
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

You can also host it directly via **GitHub Pages** (`Settings → Pages → Deploy from a branch → main / root`).

### 2. Run from the Command Line

Requires Node.js 18+:

```bash
# Analyze a single URL
node cli.js "https://paypal.com.account-verify.xyz/signin"

# Scan the included sample file
npm run scan

# Output structured JSON
node cli.js --file samples/urls.txt --json
```

### 3. Run the Tests

```bash
npm test
```

## Limitations & Disclaimer

This tool performs **offline lexical and heuristic analysis** on URL strings only. It does **not** fetch webpages, verify TLS certificates, inspect DOM content, or query live threat-intelligence blocklists. A low score does not guarantee a site is completely safe, and legitimate URLs may occasionally trigger informational flags. Always verify unexpected links before entering sensitive credentials.

## License

Released under the [MIT License](LICENSE).
