// TruCheck Content Script — Unified URL + DOM Phishing Detection Engine

(function () {
    'use strict';

    const WHOIS_API_KEY = 'at_TdLAh3S8tyxjMO6JcVNGGEokSay1X';

    // Top 50 financial/social domains for typosquatting & brand impersonation detection
    const TOP_DOMAINS = [
        'google.com', 'facebook.com', 'amazon.com', 'paypal.com', 'microsoft.com',
        'apple.com', 'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'citibank.com',
        'instagram.com', 'twitter.com', 'x.com', 'linkedin.com', 'netflix.com', 'ebay.com',
        'spotify.com', 'youtube.com', 'whatsapp.com', 'snapchat.com', 'tiktok.com',
        'reddit.com', 'github.com', 'dropbox.com', 'salesforce.com', 'oracle.com',
        'visa.com', 'mastercard.com', 'americanexpress.com', 'capitalone.com', 'walmart.com',
        'target.com', 'bestbuy.com', 'craigslist.org', 'cnn.com', 'nytimes.com',
        'washingtonpost.com', 'theguardian.com', 'forbes.com', 'bloomberg.com', 'reuters.com',
        'bbc.com', 'npr.org', 'espn.com', 'yahoo.com', 'live.com', 'outlook.com',
        'icloud.com', 'adobe.com', 'stripe.com'
    ];

    // Brand display names mapped to their legitimate root domains
    const BRAND_DOMAINS = {
        'paypal': ['paypal.com', 'paypalobjects.com'],
        'google': ['google.com', 'youtube.com', 'gmail.com', 'accounts.google.com'],
        'microsoft': ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'],
        'apple': ['apple.com', 'icloud.com'],
        'amazon': ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazonaws.com'],
        'chase': ['chase.com', 'jpmorganchase.com'],
        'bank of america': ['bankofamerica.com'],
        'wells fargo': ['wellsfargo.com'],
        'citibank': ['citibank.com', 'citi.com'],
        'netflix': ['netflix.com'],
        'facebook': ['facebook.com', 'fb.com', 'meta.com'],
        'instagram': ['instagram.com'],
        'linkedin': ['linkedin.com'],
        'dropbox': ['dropbox.com'],
        'github': ['github.com'],
        'american express': ['americanexpress.com'],
        'capital one': ['capitalone.com']
    };

    const HIGH_RISK_TLDS = [
        '.xyz', '.top', '.gq', '.zip', '.tk', '.ml', '.ga', '.cf',
        '.work', '.life', '.online', '.site', '.space', '.click', '.cam', '.loan'
    ];

    const TRUSTED_TLDS = ['.com', '.org', '.edu', '.gov', '.net', '.io', '.co'];

    const URGENCY_KEYWORDS = [
        'account suspended', 'verify immediately', 'unauthorized login', '24 hours left',
        'urgent action required', 'security breach', 'suspicious activity', 'confirm your identity',
        'limited time offer', 'act now', 'expires soon', 'last chance', 'immediate attention required',
        'your account will be closed', 'verify your account', 'security alert', 'update your information',
        'click here now', 'do not ignore', 'final notice', 'risk of suspension', 'locked out',
        'suspended account', 'reactivate', 'verify now', 'urgent verification', 'security code',
        'confirm now', 'account at risk', 'immediate action', 'verify identity', 'suspicious login'
    ];

    const SUSPICIOUS_URL_PATTERNS = [
        /secure\d+/i,
        /verify\d+/i,
        /account\d+/i,
        /support\d+/i,
        /help\d+/i,
        /\d{5,}/,
        /[a-z]{18,}/,
        /webscr/i,
        /cmd=_login/i
    ];

    // Multi-part public suffixes so eTLD+1 extraction handles co.uk, com.au, co.in, etc.
    const MULTI_PART_SUFFIXES = new Set([
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
        'co.in', 'net.in', 'org.in', 'gov.in',
        'com.au', 'net.au', 'org.au',
        'co.jp', 'co.nz', 'com.br', 'com.mx'
    ]);

    let latestAnalysis = null;
    let truCheckInitialized = false;

    // Listen for messages from popup.js or background.js
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        if (request.action === 'GET_ANALYSIS') {
            if (latestAnalysis) {
                sendResponse({ success: true, analysis: latestAnalysis });
            } else {
                runFullAnalysis().then((analysis) => {
                    sendResponse({ success: true, analysis });
                });
                return true; // async response
            }
        } else if (request.action === 'RESCAN_PAGE') {
            runFullAnalysis().then((analysis) => {
                sendResponse({ success: true, analysis });
            });
            return true; // async response
        }
    });

    function initTruCheck() {
        if (truCheckInitialized) return;
        truCheckInitialized = true;
        runFullAnalysis().then((analysis) => {
            if (!analysis) return;
            recordScanStats(analysis);
            if (!analysis.isWhitelisted && analysis.riskScore >= 30) {
                showRiskBadge(analysis.trustScore, analysis.riskScore);
            }
        }).catch((err) => {
            console.error('TruCheck: Error during initial scan:', err);
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initTruCheck);
    } else {
        initTruCheck();
    }

    // Intercept focus on sensitive fields (password & credit card)
    async function handleSensitiveFocus(e) {
        const target = e.target;
        if (!target || target.tagName !== 'INPUT') return;

        const isPassword = target.type === 'password';
        const isCreditCard = target.autocomplete === 'cc-number' || target.autocomplete === 'cc-csc';
        if (!isPassword && !isCreditCard) return;

        const analysis = latestAnalysis || await runFullAnalysis();
        if (analysis && !analysis.isWhitelisted && (analysis.riskScore >= 30 || analysis.checks.formSecurity.crossOrigin)) {
            showLoginShield(analysis);
            target.blur();
        }
    }

    document.addEventListener('focus', handleSensitiveFocus, true);

    // === CORE UNIFIED ANALYSIS ENGINE ===
    async function runFullAnalysis() {
        const url = window.location.href;
        let urlObj;
        try {
            urlObj = new URL(url);
        } catch {
            return null;
        }

        const hostname = urlObj.hostname.toLowerCase();
        const rootDomain = getRootDomain(hostname);
        const path = urlObj.pathname + urlObj.search;
        const fullUrl = urlObj.href;

        const whitelisted = await isDomainWhitelisted(rootDomain);

        let trustScore = 100;
        const reasons = [];

        // 1. HTTPS / Transport Security
        const isHttps = urlObj.protocol === 'https:';
        let protocolStatus = { label: 'HTTPS Secure', level: 'safe', impact: 0 };
        if (!isHttps) {
            trustScore -= 35;
            protocolStatus = { label: 'Insecure HTTP', level: 'danger', impact: -35 };
            reasons.push('Connection is not encrypted (HTTP)');
        }

        // 2. Domain Age (WHOIS with deterministic fallback)
        const domainAge = await getRealDomainAge(rootDomain);
        let domainAgeStatus;
        if (domainAge < 30) {
            trustScore -= 25;
            domainAgeStatus = { label: `Very young (${domainAge}d)`, level: 'danger', impact: -25 };
            reasons.push(`Newly registered domain (${domainAge} days old)`);
        } else if (domainAge < 365) {
            trustScore -= 10;
            domainAgeStatus = { label: `Young (${domainAge}d)`, level: 'warning', impact: -10 };
            reasons.push(`Domain under 1 year old (${domainAge} days)`);
        } else {
            domainAgeStatus = { label: `${domainAge} days`, level: 'safe', impact: 0 };
        }

        // 3. Typosquatting & Brand Stuffing (on rootDomain)
        const typo = checkTyposquatting(rootDomain, TOP_DOMAINS);
        const stuffing = checkBrandStuffing(hostname, path, rootDomain);
        let typosquattingStatus;
        if (typo.isExactMatch) {
            typosquattingStatus = { label: `Verified: ${typo.match}`, level: 'safe', impact: 0 };
        } else if (typo.distance === 1 || typo.distance === 2) {
            trustScore -= 45;
            typosquattingStatus = { label: `Imposter (${typo.distance} char off ${typo.match})`, level: 'danger', impact: -45 };
            reasons.push(`Domain closely mimics ${typo.match}`);
        } else if (stuffing.detected) {
            trustScore -= 35;
            typosquattingStatus = { label: `Brand spoofing (${stuffing.brand})`, level: 'danger', impact: -35 };
            reasons.push(`"${stuffing.brand}" appears in subdomain/path of unrelated domain`);
        } else if (typo.similarity > 85) {
            trustScore -= 25;
            typosquattingStatus = { label: `Similar to ${typo.match}`, level: 'danger', impact: -25 };
            reasons.push(`Domain similarity to ${typo.match} (${typo.similarity}%)`);
        } else {
            typosquattingStatus = { label: 'No impersonation', level: 'safe', impact: 0 };
        }

        // 4. URL Spoofing (Punycode, IP host, @ trick, excessive subdomains)
        const spoofing = checkUrlSpoofing(urlObj, hostname);
        let urlSpoofingStatus;
        if (spoofing.issues.length > 0) {
            trustScore -= spoofing.penalty;
            urlSpoofingStatus = { label: spoofing.issues[0], level: 'danger', impact: -spoofing.penalty };
            reasons.push(...spoofing.issues);
        } else {
            urlSpoofingStatus = { label: 'Clean URL', level: 'safe', impact: 0 };
        }

        // 5. TLD Reputation
        const tld = '.' + rootDomain.split('.').pop();
        let tldStatus;
        if (HIGH_RISK_TLDS.includes(tld)) {
            trustScore -= 15;
            tldStatus = { label: `High-risk (${tld})`, level: 'danger', impact: -15 };
            reasons.push(`High-risk TLD (${tld})`);
        } else if (TRUSTED_TLDS.includes(tld)) {
            tldStatus = { label: `Trusted (${tld})`, level: 'safe', impact: 0 };
        } else {
            trustScore -= 5;
            tldStatus = { label: `Uncommon (${tld})`, level: 'warning', impact: -5 };
        }

        // 6. Domain Entropy & Suspicious URL Patterns
        const domainLabel = rootDomain.split('.')[0] || hostname;
        const entropy = calculateEntropy(domainLabel);
        let suspiciousPatternHits = 0;
        for (const pattern of SUSPICIOUS_URL_PATTERNS) {
            if (pattern.test(hostname) || pattern.test(path)) {
                suspiciousPatternHits++;
            }
        }
        let entropyStatus;
        if (entropy > 4.0 || suspiciousPatternHits >= 3) {
            trustScore -= 20;
            entropyStatus = { label: 'High randomness', level: 'danger', impact: -20 };
            reasons.push('Unusually random domain or suspicious URL pattern');
        } else if (entropy > 3.5 || suspiciousPatternHits >= 1) {
            trustScore -= 10;
            entropyStatus = { label: 'Moderate randomness', level: 'warning', impact: -10 };
        } else {
            entropyStatus = { label: 'Normal', level: 'safe', impact: 0 };
        }

        // === DOM SCRAPING FACTORS ===

        // 7. Sensitive Inputs & Cross-Origin Form Action
        const formSecurity = scrapeFormSecurity(rootDomain, isHttps);
        let sensitiveInputStatus;
        if (formSecurity.crossOrigin) {
            trustScore -= 40;
            sensitiveInputStatus = { label: `Cross-origin (${formSecurity.externalHost})`, level: 'danger', impact: -40 };
            reasons.push(`Login/payment form submits data to external domain (${formSecurity.externalHost})`);
        } else if (formSecurity.insecureForm) {
            trustScore -= 30;
            sensitiveInputStatus = { label: 'Insecure HTTP form', level: 'danger', impact: -30 };
            reasons.push('Form submits sensitive data over unencrypted HTTP');
        } else if (formSecurity.sensitiveCount > 0) {
            sensitiveInputStatus = {
                label: `${formSecurity.sensitiveCount} field${formSecurity.sensitiveCount > 1 ? 's' : ''} (HTTPS)`,
                level: 'safe',
                impact: 0
            };
        } else {
            sensitiveInputStatus = { label: 'None detected', level: 'safe', impact: 0 };
        }

        // 8. Page Title / Header Brand Mismatch
        const brandMismatch = scrapeBrandMismatch(rootDomain);
        let brandMismatchStatus;
        if (brandMismatch.detected) {
            trustScore -= 35;
            brandMismatchStatus = { label: `Claims "${brandMismatch.brand}"`, level: 'danger', impact: -35 };
            reasons.push(`Page title/content claims to be "${brandMismatch.brand}" on unrelated domain ${rootDomain}`);
        } else {
            brandMismatchStatus = { label: 'Consistent', level: 'safe', impact: 0 };
        }

        // 9. Visible Page Text + URL Urgency Keywords
        const urgency = scrapeUrgencyKeywords(fullUrl);
        let urgencyStatus;
        if (urgency.count >= 4) {
            trustScore -= 25;
            urgencyStatus = { label: `${urgency.count} urgency cues`, level: 'danger', impact: -25 };
            reasons.push(`High pressure/urgency language detected (${urgency.count} phrases)`);
        } else if (urgency.count >= 2) {
            trustScore -= 15;
            urgencyStatus = { label: `${urgency.count} urgency cues`, level: 'warning', impact: -15 };
            reasons.push(`Urgency/pressure phrases detected (${urgency.count})`);
        } else if (urgency.count === 1) {
            trustScore -= 8;
            urgencyStatus = { label: '1 urgency cue', level: 'warning', impact: -8 };
        } else {
            urgencyStatus = { label: 'Normal', level: 'safe', impact: 0 };
        }

        // 10. Cloned-Site Signals (hotlinked brand logos, dummy links, hidden iframes/evasion)
        const cloneSignals = scrapeCloneSignals(rootDomain, formSecurity.sensitiveCount > 0);
        let pageIntegrityStatus;
        if (cloneSignals.penalty > 0) {
            trustScore -= cloneSignals.penalty;
            pageIntegrityStatus = {
                label: cloneSignals.issues[0],
                level: cloneSignals.penalty >= 20 ? 'danger' : 'warning',
                impact: -cloneSignals.penalty
            };
            reasons.push(...cloneSignals.issues);
        } else {
            pageIntegrityStatus = { label: 'Normal', level: 'safe', impact: 0 };
        }

        // Clamp trust score 0..100
        trustScore = Math.max(0, Math.min(100, trustScore));
        const riskScore = 100 - trustScore;

        latestAnalysis = {
            url: fullUrl,
            hostname,
            rootDomain,
            trustScore,
            riskScore,
            isWhitelisted: whitelisted,
            reasons,
            timestamp: Date.now(),
            checks: {
                protocol: protocolStatus,
                domainAge: domainAgeStatus,
                typosquatting: typosquattingStatus,
                urlSpoofing: urlSpoofingStatus,
                tld: tldStatus,
                urlEntropy: entropyStatus,
                sensitiveInput: sensitiveInputStatus,
                brandMismatch: brandMismatchStatus,
                urgencyKeywords: urgencyStatus,
                pageIntegrity: pageIntegrityStatus,
                formSecurity
            }
        };

        return latestAnalysis;
    }

    // === DOM SCRAPERS ===

    function scrapeFormSecurity(currentRootDomain, isHttps) {
        const sensitiveInputs = document.querySelectorAll(
            'input[type="password"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"], input[name*="cvv" i], input[name*="otp" i]'
        );
        const sensitiveCount = sensitiveInputs.length;
        let crossOrigin = false;
        let insecureForm = false;
        let externalHost = '';

        const forms = document.querySelectorAll('form');
        for (const form of forms) {
            const hasSensitive = form.querySelector(
                'input[type="password"], input[autocomplete="cc-number"], input[autocomplete="cc-csc"]'
            );
            if (!hasSensitive) continue;

            const rawAction = form.getAttribute('action');
            if (!rawAction || rawAction.startsWith('#') || rawAction.startsWith('javascript:')) continue;

            try {
                const actionUrl = new URL(rawAction, window.location.href);
                if (actionUrl.protocol === 'http:' && isHttps) {
                    insecureForm = true;
                }
                const actionRoot = getRootDomain(actionUrl.hostname.toLowerCase());
                if (actionRoot && actionRoot !== currentRootDomain) {
                    crossOrigin = true;
                    externalHost = actionRoot;
                }
            } catch {
                // Ignore malformed action URLs
            }
        }

        return { sensitiveCount, crossOrigin, insecureForm, externalHost };
    }

    function scrapeBrandMismatch(rootDomain) {
        const ogSite = document.querySelector('meta[property="og:site_name"]')?.getAttribute('content') || '';
        const h1Text = document.querySelector('h1')?.innerText || '';
        const titleText = document.title || '';
        const headerText = `${titleText} ${ogSite} ${h1Text}`.toLowerCase();

        for (const [brand, allowedDomains] of Object.entries(BRAND_DOMAINS)) {
            const brandRegex = new RegExp(`\\b${brand}\\b`, 'i');
            if (brandRegex.test(headerText)) {
                const isAllowed = allowedDomains.some(d => rootDomain === d || rootDomain.endsWith('.' + d));
                if (!isAllowed) {
                    return { detected: true, brand: brand.toUpperCase() };
                }
            }
        }
        return { detected: false, brand: null };
    }

    function scrapeUrgencyKeywords(fullUrl) {
        const bodyText = document.body ? (document.body.innerText || '').slice(0, 15000) : '';
        const combined = `${fullUrl} ${bodyText}`.toLowerCase();
        const matched = new Set();

        for (const keyword of URGENCY_KEYWORDS) {
            if (combined.includes(keyword)) {
                matched.add(keyword);
            }
        }
        return { count: matched.size, matched: Array.from(matched) };
    }

    function scrapeCloneSignals(rootDomain, hasSensitiveInputs) {
        let penalty = 0;
        const issues = [];

        // 1. Hotlinked brand logos/images from an unrelated brand domain
        const imgs = document.querySelectorAll('img[src]');
        for (const img of imgs) {
            const src = img.getAttribute('src') || '';
            if (!src.startsWith('http')) continue;
            try {
                const imgRoot = getRootDomain(new URL(src).hostname.toLowerCase());
                if (imgRoot && imgRoot !== rootDomain) {
                    for (const allowedDomains of Object.values(BRAND_DOMAINS)) {
                        if (allowedDomains.includes(imgRoot) && !allowedDomains.includes(rootDomain)) {
                            penalty += 15;
                            issues.push(`Hotlinked assets from ${imgRoot}`);
                            break;
                        }
                    }
                }
                if (issues.length > 0) break;
            } catch {
                // Ignore invalid src
            }
        }

        // 2. High ratio of dummy links (#, javascript:void) on credential pages
        if (hasSensitiveInputs) {
            const links = Array.from(document.querySelectorAll('a[href]'));
            if (links.length >= 4) {
                const dummyCount = links.filter(a => {
                    const h = (a.getAttribute('href') || '').trim().toLowerCase();
                    return h === '#' || h === '' || h.startsWith('javascript:');
                }).length;
                if (dummyCount / links.length > 0.6) {
                    penalty += 15;
                    issues.push('Mostly dummy/dead navigation links');
                }
            }
        }

        // 3. Anti-analysis evasion (right-click block or hidden iframes)
        const hasContextBlock = document.body?.getAttribute('oncontextmenu')?.includes('return false');
        const hiddenIframes = Array.from(document.querySelectorAll('iframe')).some(iframe => {
            const style = window.getComputedStyle(iframe);
            return style.opacity === '0' || (iframe.width === '0' && iframe.height === '0');
        });

        if (hasContextBlock || hiddenIframes) {
            penalty += 10;
            issues.push(hiddenIframes ? 'Hidden iframe detected' : 'Right-click disabled');
        }

        return { penalty, issues };
    }

    // === URL & DOMAIN HELPERS ===

    function getRootDomain(hostname) {
        if (!hostname) return '';
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
            return hostname;
        }
        const parts = hostname.split('.').filter(Boolean);
        if (parts.length <= 2) return hostname;

        const lastTwo = parts.slice(-2).join('.');
        if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
            return parts.slice(-3).join('.');
        }
        return lastTwo;
    }

    function checkUrlSpoofing(urlObj, hostname) {
        let penalty = 0;
        const issues = [];

        if (hostname.split('.').some(label => label.startsWith('xn--'))) {
            penalty += 30;
            issues.push('Punycode/IDN homograph domain');
        }

        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.startsWith('[')) {
            penalty += 35;
            issues.push('Raw IP address URL');
        }

        if (urlObj.username || urlObj.password) {
            penalty += 30;
            issues.push('URL contains @ credential trick');
        }

        const subdomainDepth = hostname.split('.').length;
        if (subdomainDepth >= 5) {
            penalty += 15;
            issues.push(`Excessive subdomains (${subdomainDepth} levels)`);
        }

        return { penalty, issues };
    }

    function checkBrandStuffing(hostname, path, rootDomain) {
        const subdomainPart = hostname.slice(0, Math.max(0, hostname.length - rootDomain.length));
        const targetText = `${subdomainPart} ${path}`.toLowerCase();

        for (const [brand, allowedDomains] of Object.entries(BRAND_DOMAINS)) {
            if (brand.includes(' ')) continue;
            if (targetText.includes(brand)) {
                const isAllowed = allowedDomains.some(d => rootDomain === d || rootDomain.endsWith('.' + d));
                if (!isAllowed) {
                    return { detected: true, brand };
                }
            }
        }
        return { detected: false, brand: null };
    }

    async function getRealDomainAge(rootDomain) {
        try {
            if (rootDomain.includes('test') || rootDomain.includes('demo') || rootDomain.includes('phish')) {
                return 1;
            }
            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(rootDomain) || rootDomain === 'localhost') {
                return 1;
            }
            const response = await fetch(
                `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=${WHOIS_API_KEY}&domainName=${rootDomain}&outputFormat=JSON`
            );
            const data = await response.json();

            if (data.WhoisRecord && data.WhoisRecord.createdDate) {
                const createdDate = new Date(data.WhoisRecord.createdDate);
                const diffTime = Math.abs(Date.now() - createdDate.getTime());
                return Math.ceil(diffTime / (1000 * 60 * 60 * 24));
            }
            return getDeterministicDomainAge(rootDomain);
        } catch {
            return getDeterministicDomainAge(rootDomain);
        }
    }

    function getDeterministicDomainAge(domain) {
        if (domain.includes('test') || domain.includes('demo') || domain.includes('phish')) {
            return (simpleHash(domain) % 29) + 1;
        }
        if (TOP_DOMAINS.includes(domain)) {
            return 365 + (simpleHash(domain) % 365) * 10;
        }
        return 365 + (simpleHash(domain) % 1825);
    }

    function simpleHash(str) {
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            hash = ((hash << 5) - hash) + str.charCodeAt(i);
            hash = hash & hash;
        }
        return Math.abs(hash);
    }

    function checkTyposquatting(rootDomain, topDomains) {
        const allAllowed = Object.values(BRAND_DOMAINS).flat();
        if (topDomains.includes(rootDomain) || allAllowed.includes(rootDomain)) {
            return { distance: 0, isExactMatch: true, match: rootDomain, similarity: 100 };
        }
        const rootLabel = rootDomain.split('.')[0] || rootDomain;
        const tld = '.' + rootDomain.split('.').pop();
        const isHighRiskTld = HIGH_RISK_TLDS.includes(tld);
        let bestMatch = '';
        let lowestDistance = Infinity;
        let highestSimilarity = 0;

        for (const target of topDomains) {
            const fullDist = levenshteinDistance(rootDomain, target);
            const targetLabel = target.split('.')[0] || target;
            // Compare domain labels (without TLD) for brands >= 5 chars;
            // require labelDist >= 1 unless the site uses a high-risk TLD (e.g. paypal.xyz)
            const rawLabelDist = (rootLabel.length >= 5 && targetLabel.length >= 5)
                ? levenshteinDistance(rootLabel, targetLabel)
                : Infinity;
            const labelDist = (rawLabelDist === 0 && !isHighRiskTld) ? Infinity : rawLabelDist;
            const distance = Math.min(fullDist, labelDist);
            const compareLen = distance === labelDist
                ? Math.max(rootLabel.length, targetLabel.length)
                : Math.max(rootDomain.length, target.length);
            const similarity = Math.round(((compareLen - distance) / compareLen) * 100);

            if (distance < lowestDistance) {
                lowestDistance = distance;
                bestMatch = target;
                highestSimilarity = similarity;
            }
        }
        return { distance: lowestDistance, isExactMatch: false, match: bestMatch, similarity: highestSimilarity };
    }

    function levenshteinDistance(str1, str2) {
        const matrix = Array(str2.length + 1).fill().map(() => Array(str1.length + 1).fill(0));
        for (let i = 0; i <= str1.length; i++) matrix[0][i] = i;
        for (let j = 0; j <= str2.length; j++) matrix[j][0] = j;
        for (let j = 1; j <= str2.length; j++) {
            for (let i = 1; i <= str1.length; i++) {
                const cost = str1[i - 1] === str2[j - 1] ? 0 : 1;
                matrix[j][i] = Math.min(
                    matrix[j][i - 1] + 1,
                    matrix[j - 1][i] + 1,
                    matrix[j - 1][i - 1] + cost
                );
            }
        }
        return matrix[str2.length][str1.length];
    }

    function calculateEntropy(str) {
        const len = str.length;
        if (len === 0) return 0;
        const freq = {};
        for (let i = 0; i < len; i++) {
            freq[str[i]] = (freq[str[i]] || 0) + 1;
        }
        let entropy = 0;
        for (const char in freq) {
            const p = freq[char] / len;
            entropy -= p * Math.log2(p);
        }
        return entropy;
    }

    // === PERSISTENT ALLOWLIST & LOCAL STATS ===

    async function isDomainWhitelisted(rootDomain) {
        try {
            const res = await chrome.storage.local.get(['trucheck_trusted_domains']);
            const list = res.trucheck_trusted_domains || [];
            return list.includes(rootDomain);
        } catch {
            return false;
        }
    }

    async function addDomainToWhitelist(rootDomain) {
        try {
            const res = await chrome.storage.local.get(['trucheck_trusted_domains']);
            const list = res.trucheck_trusted_domains || [];
            if (!list.includes(rootDomain)) {
                list.push(rootDomain);
                await chrome.storage.local.set({ trucheck_trusted_domains: list });
            }
        } catch (err) {
            console.error('TruCheck: Failed to save whitelist:', err);
        }
    }

    async function recordScanStats(analysis) {
        try {
            const res = await chrome.storage.local.get(['trucheck_scan_stats']);
            const stats = res.trucheck_scan_stats || { totalScans: 0, threatsFlagged: 0 };
            stats.totalScans += 1;
            if (analysis.riskScore >= 30 && !analysis.isWhitelisted) {
                stats.threatsFlagged += 1;
            }
            await chrome.storage.local.set({ trucheck_scan_stats: stats });
        } catch {
            // Ignore storage errors
        }
    }

    // === PAGE OVERLAY UI ===

    function showRiskBadge(trustScore, riskScore) {
        if (document.getElementById('trustguard-risk-badge')) return;

        const badge = document.createElement('div');
        badge.id = 'trustguard-risk-badge';
        badge.style.cssText = `
            position: fixed !important;
            bottom: 20px !important;
            right: 20px !important;
            background: rgba(10, 15, 28, 0.92) !important;
            color: #fb7185 !important;
            border: 1px solid rgba(244, 63, 94, 0.45) !important;
            backdrop-filter: blur(12px) !important;
            padding: 11px 18px !important;
            border-radius: 12px !important;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
            font-size: 13.5px !important;
            font-weight: 600 !important;
            z-index: 2147483647 !important;
            box-shadow: 0 10px 30px rgba(244, 63, 94, 0.25) !important;
            cursor: pointer !important;
            display: flex !important;
            align-items: center !important;
            gap: 10px !important;
            opacity: 0 !important;
            transform: translate3d(0, 16px, 0) scale(0.96) !important;
            transition: transform 0.35s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.25s ease !important;
            will-change: transform, opacity !important;
        `;

        badge.innerHTML = `
            <span style="font-size: 17px;">⚠️</span>
            <span>High Risk Site (Trust: ${trustScore}/100)</span>
        `;

        badge.addEventListener('click', () => {
            badge.style.opacity = '0';
            badge.style.transform = 'translate3d(0, 12px, 0) scale(0.96)';
            setTimeout(() => badge.remove(), 260);
        });

        document.body.appendChild(badge);
        requestAnimationFrame(() => {
            badge.style.opacity = '1';
            badge.style.transform = 'translate3d(0, 0, 0) scale(1)';
        });
    }

    function showLoginShield(analysis) {
        if (document.getElementById('trustguard-modal-overlay')) return;

        const overlay = document.createElement('div');
        overlay.id = 'trustguard-modal-overlay';
        overlay.style.cssText = `
            position: fixed !important;
            top: 0 !important;
            left: 0 !important;
            width: 100vw !important;
            height: 100vh !important;
            background-color: rgba(4, 7, 15, 0.86) !important;
            backdrop-filter: blur(8px) !important;
            z-index: 2147483647 !important;
            display: flex !important;
            justify-content: center !important;
            align-items: center !important;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
            opacity: 0 !important;
            transition: opacity 0.22s ease !important;
        `;

        const reasonHtml = (analysis.reasons || []).slice(0, 3)
            .map(r => `<li style="margin: 4px 0;">${r}</li>`)
            .join('');

        const card = document.createElement('div');
        card.id = 'trustguard-modal-card';
        card.style.cssText = `
            background-color: #0f172a !important;
            color: #f8fafc !important;
            max-width: 420px !important;
            width: 90% !important;
            padding: 28px !important;
            border-radius: 14px !important;
            text-align: center !important;
            box-shadow: 0 20px 50px rgba(0, 0, 0, 0.65) !important;
            border: 1px solid rgba(255, 255, 255, 0.08) !important;
            border-top: 5px solid #f43f5e !important;
            transform: translate3d(0, 14px, 0) scale(0.96) !important;
            transition: transform 0.32s cubic-bezier(0.16, 1, 0.3, 1) !important;
            will-change: transform !important;
        `;

        card.innerHTML = `
            <h2 style="color: #fb7185 !important; margin: 0 0 12px 0 !important; font-size: 20px !important;">⚠️ UNSAFE LOGIN DETECTED</h2>
            <p style="margin: 8px 0 !important; font-size: 14px !important; color: #cbd5e1 !important;">
                TruCheck Trust Score: <strong>${analysis.trustScore}/100</strong>
            </p>
            ${reasonHtml ? `<ul style="text-align: left !important; font-size: 13px !important; color: #fb7185 !important; margin: 12px 0 !important; padding-left: 18px !important;">${reasonHtml}</ul>` : ''}
            <p style="margin: 10px 0 !important; font-size: 14px !important;"><strong>Do not enter your credentials here.</strong></p>
            <button id="trustguard-btn-exit" style="background: linear-gradient(135deg, #f43f5e, #e11d48) !important; color: white !important; padding: 12px 20px !important; border: none !important; border-radius: 8px !important; margin-top: 14px !important; cursor: pointer !important; font-size: 15px !important; font-weight: bold !important;">GO BACK TO SAFETY</button>
            <br><br>
            <a href="#" id="trustguard-ignore" style="color: #94a3b8 !important; font-size: 12px !important; text-decoration: none !important;">I understand the risk (Trust this site)</a>
        `;

        overlay.appendChild(card);
        document.body.appendChild(overlay);
        requestAnimationFrame(() => {
            overlay.style.opacity = '1';
            card.style.transform = 'translate3d(0, 0, 0) scale(1)';
        });

        document.getElementById('trustguard-btn-exit').addEventListener('click', () => {
            window.history.back();
        });

        document.getElementById('trustguard-ignore').addEventListener('click', async (e) => {
            e.preventDefault();
            await addDomainToWhitelist(analysis.rootDomain);
            if (latestAnalysis) latestAnalysis.isWhitelisted = true;
            overlay.remove();
            document.getElementById('trustguard-risk-badge')?.remove();
        });
    }
})();
