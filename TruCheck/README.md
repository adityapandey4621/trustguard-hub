# TruCheck: Anti-Phishing Defense

A Manifest V3 Chrome Extension that protects users in real time against phishing sites, credential harvesting, and brand impersonation using a unified **URL + DOM-scraping Trust Score engine**.

---

## Features

- **Unified URL + DOM Phishing Engine (`content.js`)**: Analyzes both the URL structure and live page DOM on every `http://` / `https://` tab—no backend required.
- **Transparent 0–100 Trust Score (`popup.html` / `popup.js`)**: Displays the exact formula (`Base 100 − Deductions = Score/100`), all 10 security factors, and each factor's individual point impact.
- **Login & Credit Card Shield**: Intercepts focus on `password` and `cc-number` / `cc-csc` inputs on high-risk pages (`riskScore >= 30` or cross-origin credential forms) with a full-screen warning overlay.
- **Persistent Allowlist & Local Stats**: Clicking *"I understand the risk (Trust this site)"* saves the root domain to `chrome.storage.local` (`trucheck_trusted_domains`), and scan counts are tracked in `trucheck_scan_stats`.
- **Native-Refresh-Rate UI**: Hardware-accelerated animations (`requestAnimationFrame` SVG progress ring + count-up, `translate3d` staggered row cascade, and `prefers-reduced-motion` support).

---

## Trust Score Formula

Every page starts at **100** (`riskScore = 100 - trustScore`). Pages with `trustScore <= 70` (`riskScore >= 30`) trigger the floating risk badge and login shield.

| Factor | What It Checks | Point Impact |
| :--- | :--- | :--- |
| **Transport (HTTPS)** | Checks whether the page uses `https:` | `-35` if HTTP |
| **Domain Age** | WHOIS registration age (with deterministic fallback) | `-25` (`< 30d`), `-10` (`< 365d`) |
| **Typosquatting & Brand Stuffing** | Levenshtein distance on root domain/label vs. top 50 brands + brand names in subdomains/paths | `-45` (1–2 chars off), `-35` (brand stuffing), `-25` (`>85%` similarity) |
| **URL Spoofing** | Punycode (`xn--`), raw IPv4/IPv6 host, `@` credential trick, 5+ subdomain levels | `-30` to `-35` per spoofing signal (`-15` deep subdomains) |
| **TLD Reputation** | High-risk TLDs (`.xyz`, `.tk`, `.zip`, `.top`, `.click`, etc.) vs. standard TLDs | `-15` high-risk, `-5` uncommon |
| **URL Entropy & Patterns** | Shannon entropy on domain label + suspicious URL regex patterns | `-20` high, `-10` moderate |
| **Sensitive Input & Form Action** | Scrapes `<form>` elements with password/CC fields for cross-origin or HTTP `action` targets | `-40` cross-origin form, `-30` HTTP form |
| **Brand Consistency (DOM)** | Compares `document.title`, `og:site_name`, and `<h1>` brand claims against the root domain | `-35` on mismatch |
| **Urgency Cues (DOM + URL)** | Scans visible page text and URL for social-engineering urgency phrases | `-25` (`>=4`), `-15` (`2–3`), `-8` (`1`) |
| **Page Integrity (DOM)** | Detects hotlinked brand logos, >60% dummy `#`/`javascript:` links on login pages, hidden iframes, or disabled right-click | `-10` to `-15` per signal |

---

## Installation (Load Unpacked in Chrome)

1. Clone the repository:
   ```sh
   git clone https://github.com/adityapandey4621/trustguard-hub.git
   ```
2. Open `chrome://extensions` in Google Chrome.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `TruCheck/` folder.
5. Click the **TruCheck** icon in the toolbar on any website to view the Trust Score breakdown, or click **Re-Scan** to re-evaluate the active tab.

---

## Project Structure

```text
TruCheck/
├── manifest.json     # Chrome Extension Manifest V3 configuration
├── icon.png          # 128x128 extension icon & favicon
├── content.js        # Unified URL + DOM phishing engine & login shield
├── popup.html        # Extension popup UI
├── popup.js          # Popup controller, SVG ring & count-up animations
├── style.css         # Glassmorphism & GPU-composited popup styles
├── background.js     # Service worker (hourly breach-check alarm & notifications)
├── dashboard.html/js/css  # Family Shield options/dashboard page
├── pricing.html/js/css    # Plan & authentication page
├── privacy.html      # Privacy Policy
└── terms.html        # Terms of Service
```

> **Note:** Core phishing detection, the Trust Score popup, the login/card shield, and the domain allowlist work **100% standalone** with no server required. Account login, Razorpay checkout, and Family Shield breach monitoring in `dashboard.html`, `pricing.html`, and `background.js` expect an optional local backend API at `http://localhost:3000`.
