(function (root, factory) {
    if (typeof module === "object" && module.exports) {
        module.exports = factory();
    } else {
        root.PhishingDetector = factory();
    }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
    "use strict";

    const MULTI_PART_SUFFIXES = new Set([
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "go.jp",
        "com.br", "org.br", "net.br",
        "co.za", "org.za", "co.nz", "org.nz",
        "com.sg", "com.hk", "com.mx", "co.kr", "com.cn"
    ]);

    const SUSPICIOUS_TLDS = new Set([
        "tk", "ml", "ga", "cf", "gq",
        "zip", "mov", "top", "xyz", "click",
        "loan", "work", "support", "buzz", "rest",
        "icu", "cfd", "cam", "monster", "quest",
        "sbs", "vip", "win", "bid", "kim",
        "country", "stream", "download", "review", "racing"
    ]);

    const URL_SHORTENERS = new Set([
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
        "ow.ly", "buff.ly", "rb.gy", "shorturl.at", "cutt.ly",
        "tiny.cc", "lnkd.in", "bl.ink", "s.id", "rebrand.ly"
    ]);

    const DANGEROUS_EXTENSIONS = new Set([
        ".exe", ".apk", ".scr", ".bat", ".ps1",
        ".vbs", ".msi", ".jar", ".hta", ".iso",
        ".cmd", ".pif", ".cpl", ".dmg"
    ]);

    const PHISHING_KEYWORDS = [
        "login", "signin", "sign-in", "log-in", "verify",
        "verification", "update", "secure", "security", "account",
        "suspended", "suspend", "locked", "unlock", "password",
        "passwd", "credential", "webscr", "confirm", "wallet",
        "kyc", "otp", "billing", "invoice", "refund",
        "urgent", "claim", "prize", "winner", "bonus",
        "airdrop", "recover", "restore", "alert", "banking",
        "payroll", "passcode", "authenticate", "unusual"
    ];

    const REDIRECT_PARAM_KEYS = new Set([
        "url", "redirect", "redirect_uri", "redirect_url", "next",
        "goto", "return", "return_to", "returnurl", "dest",
        "destination", "continue", "target", "redir", "u", "link"
    ]);

    const BRANDS = [
        { name: "paypal", label: "PayPal", domains: ["paypal.com", "paypal.co.uk", "paypal.me"] },
        { name: "google", label: "Google", domains: ["google.com", "google.co.in", "google.co.uk", "googleapis.com", "accounts.google.com", "youtube.com", "gmail.com"] },
        { name: "microsoft", label: "Microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "azure.com", "msn.com"] },
        { name: "apple", label: "Apple", domains: ["apple.com", "icloud.com"] },
        { name: "amazon", label: "Amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com", "amzn.to"] },
        { name: "netflix", label: "Netflix", domains: ["netflix.com"] },
        { name: "facebook", label: "Facebook", domains: ["facebook.com", "fb.com", "meta.com", "messenger.com"] },
        { name: "instagram", label: "Instagram", domains: ["instagram.com"] },
        { name: "linkedin", label: "LinkedIn", domains: ["linkedin.com", "lnkd.in"] },
        { name: "twitter", label: "X / Twitter", domains: ["twitter.com", "x.com"] },
        { name: "github", label: "GitHub", domains: ["github.com", "github.io", "githubusercontent.com"] },
        { name: "dropbox", label: "Dropbox", domains: ["dropbox.com", "dropboxusercontent.com"] },
        { name: "docusign", label: "DocuSign", domains: ["docusign.com", "docusign.net"] },
        { name: "adobe", label: "Adobe", domains: ["adobe.com", "acrobat.com"] },
        { name: "whatsapp", label: "WhatsApp", domains: ["whatsapp.com", "wa.me"] },
        { name: "telegram", label: "Telegram", domains: ["telegram.org", "t.me"] },
        { name: "chase", label: "Chase", domains: ["chase.com"] },
        { name: "wellsfargo", label: "Wells Fargo", domains: ["wellsfargo.com"] },
        { name: "bankofamerica", label: "Bank of America", domains: ["bankofamerica.com", "bofa.com"] },
        { name: "citibank", label: "Citibank", domains: ["citibank.com", "citi.com"] },
        { name: "hdfcbank", label: "HDFC Bank", domains: ["hdfcbank.com"] },
        { name: "icicibank", label: "ICICI Bank", domains: ["icicibank.com"] },
        { name: "onlinesbi", label: "State Bank of India", domains: ["onlinesbi.sbi", "sbi.co.in"] },
        { name: "paytm", label: "Paytm", domains: ["paytm.com"] },
        { name: "phonepe", label: "PhonePe", domains: ["phonepe.com"] },
        { name: "coinbase", label: "Coinbase", domains: ["coinbase.com"] },
        { name: "binance", label: "Binance", domains: ["binance.com"] },
        { name: "steam", label: "Steam", domains: ["steampowered.com", "steamcommunity.com"] },
        { name: "stripe", label: "Stripe", domains: ["stripe.com"] }
    ];

    const TRUSTED_GENERAL_DOMAINS = new Set([
        "wikipedia.org", "mozilla.org", "python.org", "nodejs.org",
        "npmjs.com", "stackoverflow.com", "cloudflare.com", "w3.org",
        "ietf.org", "nih.gov", "who.int", "bbc.com", "bbc.co.uk"
    ]);

    const ALL_TRUSTED_DOMAINS = new Set(TRUSTED_GENERAL_DOMAINS);
    for (const brand of BRANDS) {
        for (const d of brand.domains) {
            ALL_TRUSTED_DOMAINS.add(d);
        }
    }

    const SAMPLE_URLS = [
        { label: "Official Site", category: "safe", url: "https://github.com/login" },
        { label: "Indian Bank (Official)", category: "safe", url: "https://www.sbi.co.in" },
        { label: "URL Shortener", category: "suspicious", url: "https://bit.ly/3xYzAbC" },
        { label: "Subdomain Spoof", category: "phishing", url: "https://paypal.com.account-verify.xyz/signin?session=84920" },
        { label: "Typosquatting", category: "phishing", url: "https://paypa1-security.top/login/verify" },
        { label: "IP Address", category: "phishing", url: "http://192.168.1.45:8080/banking/login.php" },
        { label: "@ Authority Trick", category: "phishing", url: "https://google.com@evil-verify.tk/account" },
        { label: "Punycode Lookalike", category: "phishing", url: "https://xn--pple-43d.com/verify" }
    ];

    function normalizeConfusables(str) {
        return str
            .toLowerCase()
            .replace(/rn/g, "m")
            .replace(/vv/g, "w")
            .replace(/0/g, "o")
            .replace(/1/g, "l")
            .replace(/3/g, "e")
            .replace(/4/g, "a")
            .replace(/5/g, "s")
            .replace(/6/g, "g")
            .replace(/8/g, "b")
            .replace(/\$/g, "s")
            .replace(/@/g, "a");
    }

    function damerauLevenshtein(a, b) {
        const m = a.length;
        const n = b.length;
        if (m === 0) return n;
        if (n === 0) return m;
        const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
        for (let i = 0; i <= m; i++) dp[i][0] = i;
        for (let j = 0; j <= n; j++) dp[0][j] = j;
        for (let i = 1; i <= m; i++) {
            for (let j = 1; j <= n; j++) {
                const cost = a[i - 1] === b[j - 1] ? 0 : 1;
                dp[i][j] = Math.min(
                    dp[i - 1][j] + 1,
                    dp[i][j - 1] + 1,
                    dp[i - 1][j - 1] + cost
                );
                if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
                    dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
                }
            }
        }
        return dp[m][n];
    }

    function shannonEntropy(str) {
        if (!str) return 0;
        const freq = Object.create(null);
        for (const ch of str) {
            freq[ch] = (freq[ch] || 0) + 1;
        }
        let entropy = 0;
        const len = str.length;
        for (const ch in freq) {
            const p = freq[ch] / len;
            entropy -= p * Math.log2(p);
        }
        return entropy;
    }

    function isIPv4(hostname) {
        const parts = hostname.split(".");
        if (parts.length !== 4) return false;
        return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
    }

    function isObfuscatedIP(hostname) {
        if (/^0x[0-9a-f]+$/i.test(hostname)) return true;
        if (/^\d{8,10}$/.test(hostname)) return true;
        const parts = hostname.split(".");
        if (parts.length === 4) {
            const allNumericish = parts.every((p) => /^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p));
            if (allNumericish && !isIPv4(hostname)) return true;
        }
        return false;
    }

    function isIPv6(hostname) {
        return hostname.startsWith("[") && hostname.endsWith("]");
    }

    function splitDomain(hostname) {
        const clean = hostname.replace(/\.+$/, "").toLowerCase();
        if (isIPv4(clean) || isIPv6(clean) || isObfuscatedIP(clean)) {
            return {
                subdomain: "",
                sld: clean,
                tld: "",
                registrable: clean,
                subdomainLabels: [],
                isIP: true
            };
        }
        const labels = clean.split(".").filter(Boolean);
        if (labels.length <= 1) {
            return {
                subdomain: "",
                sld: clean,
                tld: "",
                registrable: clean,
                subdomainLabels: [],
                isIP: false
            };
        }
        let suffixLen = 1;
        if (labels.length >= 3) {
            const lastTwo = labels.slice(-2).join(".");
            if (MULTI_PART_SUFFIXES.has(lastTwo)) {
                suffixLen = 2;
            }
        }
        const tld = labels.slice(-suffixLen).join(".");
        const sld = labels[labels.length - suffixLen - 1] || "";
        const subdomainLabels = labels.slice(0, labels.length - suffixLen - 1);
        const registrable = sld ? `${sld}.${tld}` : tld;
        return {
            subdomain: subdomainLabels.join("."),
            sld,
            tld,
            registrable,
            subdomainLabels,
            isIP: false
        };
    }

    function isTrustedDomain(registrable) {
        if (!registrable) return false;
        return ALL_TRUSTED_DOMAINS.has(registrable.toLowerCase());
    }

    function detectBrandSpoof(parsed, domainParts) {
        const matches = [];
        const trusted = isTrustedDomain(domainParts.registrable);
        if (trusted) {
            return { trusted: true, matchedBrand: BRANDS.find((b) => b.domains.includes(domainParts.registrable)) || null, matches };
        }

        const sldRaw = domainParts.sld.toLowerCase();
        const sldNorm = normalizeConfusables(sldRaw);
        const sldTokens = sldRaw.split(/[^a-z0-9]+/).filter(Boolean);
        const sldNormTokens = sldNorm.split(/[^a-z0-9]+/).filter(Boolean);
        const subLower = domainParts.subdomain.toLowerCase();
        const subNorm = normalizeConfusables(subLower);
        const subTokens = subLower.split(/[^a-z0-9]+/).filter(Boolean);
        const subNormTokens = subNorm.split(/[^a-z0-9]+/).filter(Boolean);

        const seen = new Set();

        for (const brand of BRANDS) {
            const bName = brand.name;
            const officialSlDs = brand.domains.map((d) => splitDomain(d).sld);
            const candidates = Array.from(new Set([bName, ...officialSlDs])).filter((c) => c.length >= 4);

            // 1. Brand present in subdomain of an unrelated registrable domain
            if (candidates.some((c) => subTokens.includes(c) || subNormTokens.includes(c))) {
                if (!seen.has(brand.label)) {
                    seen.add(brand.label);
                    matches.push({
                        brand: brand.label,
                        type: "subdomain",
                        weight: 38,
                        evidence: `Subdomain "${domainParts.subdomain}" references ${brand.label}, but the actual domain is "${domainParts.registrable}".`
                    });
                }
                continue;
            }

            // 2. Brand token embedded inside a hyphenated or compound unrelated SLD (e.g. paypal-security)
            if (candidates.some((c) => sldTokens.includes(c) || sldNormTokens.includes(c))) {
                if (!seen.has(brand.label)) {
                    seen.add(brand.label);
                    const lookalike = sldTokens.every((t) => t !== bName) && sldNormTokens.includes(bName);
                    matches.push({
                        brand: brand.label,
                        type: lookalike ? "homoglyph" : "keyword-domain",
                        weight: lookalike ? 45 : 36,
                        evidence: lookalike
                            ? `Domain "${domainParts.registrable}" uses lookalike characters resembling ${brand.label}.`
                            : `Domain "${domainParts.registrable}" contains the ${brand.label} brand name but is not an official ${brand.label} domain.`
                    });
                }
                continue;
            }

            // 3. Lookalike / substring check when confusable substitution reveals brand (e.g. paypa1, g00gle)
            const sldCompact = sldRaw.replace(/[^a-z0-9]/g, "");
            const sldNormCompact = sldNorm.replace(/[^a-z0-9]/g, "");
            if (
                candidates.some(
                    (c) =>
                        c.length >= 5 &&
                        sldRaw !== c &&
                        (sldNormCompact === c || (sldNormCompact.includes(c) && sldCompact !== sldNormCompact))
                )
            ) {
                if (!seen.has(brand.label)) {
                    seen.add(brand.label);
                    matches.push({
                        brand: brand.label,
                        type: "homoglyph",
                        weight: 45,
                        evidence: `Domain "${domainParts.registrable}" uses character substitutions mimicking ${brand.label}.`
                    });
                }
                continue;
            }

            // 4. Damerau-Levenshtein typosquatting check on SLD (against main label or hyphen parts)
            const typoTargets = [sldCompact, ...sldTokens.filter((t) => t.length >= 4)];
            let typoFound = false;
            for (const c of candidates) {
                if (c.length < 5) continue;
                const maxDist = c.length >= 8 ? 2 : 1;
                for (const target of typoTargets) {
                    if (Math.abs(target.length - c.length) > maxDist) continue;
                    const dist = damerauLevenshtein(target, c);
                    const normDist = damerauLevenshtein(normalizeConfusables(target), c);
                    if ((dist > 0 && dist <= maxDist) || (normDist > 0 && normDist <= maxDist)) {
                        if (!seen.has(brand.label)) {
                            seen.add(brand.label);
                            matches.push({
                                brand: brand.label,
                                type: "typosquat",
                                weight: 40,
                                evidence: `Domain "${domainParts.registrable}" closely resembles ${brand.label} (possible typosquatting).`
                            });
                            typoFound = true;
                        }
                        break;
                    }
                }
                if (typoFound) break;
            }
        }

        return { trusted: false, matchedBrand: null, matches };
    }

    function detectMixedScript(str) {
        const hasLatin = /[a-zA-Z]/.test(str);
        const hasCyrillic = /[\u0400-\u04FF]/.test(str);
        const hasGreek = /[\u0370-\u03FF]/.test(str);
        const hasOtherNonAscii = /[^\x00-\x7F]/.test(str);
        return {
            hasNonAscii: hasOtherNonAscii,
            isMixed: hasLatin && (hasCyrillic || hasGreek),
            hasCyrillic,
            hasGreek
        };
    }

    function buildVerdict(score) {
        if (score >= 50) {
            return {
                level: "high",
                label: "High Risk — Likely Phishing",
                shortLabel: "High Risk",
                summary: "Multiple strong phishing indicators were detected. Do not enter passwords, OTPs, payment details, or download files from this link.",
                advice: [
                    "Avoid opening this link or submitting any personal information.",
                    "Navigate to the service manually by typing its official domain in your browser.",
                    "If you received this via email or SMS, report and delete the message."
                ]
            };
        }
        if (score >= 20) {
            return {
                level: "medium",
                label: "Suspicious — Proceed with Caution",
                shortLabel: "Suspicious",
                summary: "This URL shows unusual traits commonly seen in phishing or obscured links. Verify the true destination before interacting.",
                advice: [
                    "Double-check the exact registrable domain name for subtle misspellings.",
                    "If this is a shortened URL, expand it with a safe preview tool before clicking.",
                    "Confirm the sender independently if this link was unexpected."
                ]
            };
        }
        return {
            level: "low",
            label: "Low Risk — Likely Safe",
            shortLabel: "Likely Safe",
            summary: "No major lexical phishing indicators were found. Still exercise normal caution on unfamiliar websites.",
            advice: [
                "Verify the page displays a valid HTTPS certificate before signing in.",
                "Remember that offline URL analysis cannot inspect live page content or newly compromised hosts."
            ]
        };
    }

    function analyzeURL(rawInput) {
        const input = typeof rawInput === "string" ? rawInput.trim() : "";

        if (!input) {
            return {
                valid: false,
                error: "Please enter a URL to analyze.",
                raw: input
            };
        }

        if (/\s/.test(input)) {
            return {
                valid: false,
                error: "URLs cannot contain spaces. Enter a single valid web address.",
                raw: input
            };
        }

        const checks = [];
        let score = 0;

        function addCheck(id, title, status, severity, weight, description, evidence) {
            checks.push({
                id,
                title,
                status, // "flag" | "pass"
                severity, // "critical" | "high" | "medium" | "low" | "safe"
                weight,
                description,
                evidence: evidence || ""
            });
            if (status === "flag") {
                score += weight;
            }
        }

        // Check for dangerous non-HTTP schemes immediately
        const schemeMatch = input.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
        const rawScheme = schemeMatch ? schemeMatch[1].toLowerCase() : null;

        if (rawScheme && ["javascript", "data", "vbscript", "file"].includes(rawScheme)) {
            addCheck(
                "dangerous-scheme",
                "Dangerous URL scheme",
                "flag",
                "critical",
                100,
                `Uses the "${rawScheme}:" scheme, which can execute code or display spoofed content locally instead of visiting a website.`,
                input.slice(0, 100)
            );
            return {
                valid: true,
                raw: input,
                normalized: input,
                missingScheme: false,
                score: 100,
                verdict: buildVerdict(100),
                anatomy: {
                    protocol: `${rawScheme}:`,
                    userinfo: "",
                    subdomain: "",
                    registrable: "",
                    sld: "",
                    tld: "",
                    port: "",
                    path: input.slice(rawScheme.length + 1),
                    query: "",
                    hash: "",
                    hostname: ""
                },
                checks,
                stats: {
                    flags: 1,
                    passed: 0,
                    critical: 1,
                    high: 0,
                    medium: 0,
                    low: 0
                },
                trustedDomain: false,
                analyzedAt: new Date().toISOString()
            };
        }

        let missingScheme = false;
        let toParse = input;
        if (!rawScheme) {
            missingScheme = true;
            toParse = "http://" + input;
        } else if (rawScheme !== "http" && rawScheme !== "https") {
            return {
                valid: false,
                error: `Unsupported scheme "${rawScheme}:". Enter an http:// or https:// URL.`,
                raw: input
            };
        }

        let parsed;
        try {
            parsed = new URL(toParse);
        } catch (_err) {
            return {
                valid: false,
                error: "This does not look like a valid URL. Try something like https://example.com.",
                raw: input
            };
        }

        const hostname = parsed.hostname.toLowerCase();
        if (!hostname || (!hostname.includes(".") && !isIPv6(hostname) && !isObfuscatedIP(hostname) && hostname !== "localhost")) {
            return {
                valid: false,
                error: "Please include a valid domain name (e.g., example.com).",
                raw: input
            };
        }

        // Preserve raw authority inspection for '@' trick even before URL normalization quirks
        const rawAuthPart = toParse.slice(parsed.protocol.length + 2).split(/[/?#]/)[0];
        const hasRawAt = rawAuthPart.includes("@") || Boolean(parsed.username || parsed.password);
        const domainParts = splitDomain(hostname);

        // 1. Protocol / HTTPS check
        if (missingScheme) {
            addCheck(
                "missing-scheme",
                "Missing protocol prefix",
                "flag",
                "low",
                8,
                "No http:// or https:// prefix was provided; defaulted to HTTP for analysis. Confirm whether the real link uses HTTPS.",
                input
            );
        } else if (parsed.protocol === "http:") {
            addCheck(
                "insecure-http",
                "Unencrypted HTTP connection",
                "flag",
                "medium",
                15,
                "Uses HTTP instead of HTTPS. Data sent to this site is not encrypted and may be intercepted.",
                "http://"
            );
        } else {
            addCheck(
                "uses-https",
                "Uses HTTPS encryption",
                "pass",
                "safe",
                0,
                "Connection uses HTTPS. Note that phishing sites also frequently use free HTTPS certificates, so this alone does not guarantee safety.",
                "https://"
            );
        }

        // 2. '@' userinfo trick
        if (hasRawAt) {
            addCheck(
                "userinfo-at",
                "Contains '@' authority trick",
                "flag",
                "critical",
                48,
                `Browsers ignore everything before "@" as a username and actually connect to "${hostname}". Attackers use this to disguise fake links as trusted sites.`,
                rawAuthPart
            );
        } else {
            addCheck(
                "no-userinfo-at",
                "No '@' symbol spoofing",
                "pass",
                "safe",
                0,
                "The authority section does not contain hidden username/password prefixes."
            );
        }

        // 3. IP Address hostname
        if (isIPv4(hostname) || isIPv6(hostname) || isObfuscatedIP(hostname)) {
            const obf = isObfuscatedIP(hostname);
            addCheck(
                "ip-hostname",
                obf ? "Obfuscated IP address host" : "Raw IP address instead of domain",
                "flag",
                "high",
                obf ? 42 : 34,
                obf
                    ? "Uses an encoded (hex, octal, or integer) IP address to conceal the server location."
                    : "Legitimate consumer websites almost never ask users to sign in using a raw IP address.",
                hostname
            );
        } else {
            addCheck(
                "domain-hostname",
                "Uses a standard domain name",
                "pass",
                "safe",
                0,
                "Host uses a domain name rather than a raw IP address.",
                hostname
            );
        }

        // 4. Punycode / Homograph / Mixed Unicode scripts
        const scriptInfo = detectMixedScript(input.slice(0, input.indexOf("/", 8) === -1 ? input.length : input.indexOf("/", 8)));
        const hasPunycode = hostname.includes("xn--") || input.toLowerCase().includes("xn--");
        if (hasPunycode) {
            addCheck(
                "punycode",
                "Punycode (IDN) domain detected",
                "flag",
                "high",
                36,
                "Internationalized punycode labels (xn--) are often used in homograph attacks to render lookalike letters from other alphabets.",
                hostname
            );
        } else if (scriptInfo.isMixed || scriptInfo.hasNonAscii) {
            addCheck(
                "unicode-homograph",
                scriptInfo.isMixed ? "Mixed-script homograph risk" : "Non-ASCII characters in hostname",
                "flag",
                scriptInfo.isMixed ? "high" : "medium",
                scriptInfo.isMixed ? 38 : 22,
                scriptInfo.isMixed
                    ? "Hostname mixes Latin letters with Cyrillic or Greek characters that can visually mimic trusted brands."
                    : "Hostname contains non-ASCII characters that may disguise its true identity.",
                hostname
            );
        } else {
            addCheck(
                "ascii-hostname",
                "Pure ASCII hostname",
                "pass",
                "safe",
                0,
                "Hostname contains no punycode or mixed-script lookalike characters."
            );
        }

        // 5. Brand impersonation & typosquatting
        const brandAnalysis = detectBrandSpoof(parsed, domainParts);
        if (brandAnalysis.trusted) {
            addCheck(
                "trusted-domain",
                "Recognized official domain",
                "pass",
                "safe",
                0,
                `Matches the known legitimate domain "${domainParts.registrable}"${brandAnalysis.matchedBrand ? ` (${brandAnalysis.matchedBrand.label})` : ""}.`,
                domainParts.registrable
            );
        } else if (brandAnalysis.matches.length > 0) {
            for (const m of brandAnalysis.matches.slice(0, 2)) {
                addCheck(
                    `brand-spoof-${m.brand.toLowerCase().replace(/[^a-z0-9]/g, "")}`,
                    m.type === "typosquat"
                        ? `Possible ${m.brand} typosquatting`
                        : m.type === "homoglyph"
                            ? `Lookalike ${m.brand} spoofing`
                            : `Impersonates ${m.brand} in URL`,
                    "flag",
                    "critical",
                    m.weight,
                    m.evidence,
                    domainParts.registrable
                );
            }
        } else {
            addCheck(
                "no-brand-spoof",
                "No known brand impersonation",
                "pass",
                "safe",
                0,
                "Domain does not mimic or spoof any brand in the built-in watchlist."
            );
        }

        // 6. Suspicious TLD
        const tldLast = domainParts.tld.split(".").pop();
        if (!domainParts.isIP && SUSPICIOUS_TLDS.has(tldLast)) {
            addCheck(
                "suspicious-tld",
                `High-risk TLD (.${tldLast})`,
                "flag",
                "medium",
                18,
                `The ".${tldLast}" top-level domain is inexpensive and frequently abused in phishing campaigns.`,
                `.${tldLast}`
            );
        }

        // 7. URL Shortener
        if (URL_SHORTENERS.has(domainParts.registrable) || URL_SHORTENERS.has(hostname)) {
            addCheck(
                "url-shortener",
                "Shortened URL hides destination",
                "flag",
                "medium",
                26,
                "Link shorteners conceal the actual target website until clicked. Expand the link before trusting it.",
                domainParts.registrable
            );
        }

        // 8. Suspicious non-standard port
        if (parsed.port && parsed.port !== "80" && parsed.port !== "443") {
            addCheck(
                "unusual-port",
                `Non-standard port (:${parsed.port})`,
                "flag",
                "medium",
                18,
                "Most legitimate public websites run on standard ports (80 or 443). Unusual ports can indicate ad-hoc or malicious servers.",
                `:${parsed.port}`
            );
        }

        // 9. Subdomain depth
        const subCount = domainParts.subdomainLabels.filter((l) => l !== "www").length;
        if (!domainParts.isIP && subCount >= 3) {
            addCheck(
                "excessive-subdomains",
                "Excessive subdomain nesting",
                "flag",
                subCount >= 4 ? "high" : "medium",
                subCount >= 4 ? 26 : 16,
                `Contains ${domainParts.subdomainLabels.length} subdomain levels. Attackers chain subdomains to push the real domain out of sight.`,
                domainParts.subdomain
            );
        } else if (!domainParts.isIP) {
            addCheck(
                "clean-subdomains",
                "Normal subdomain depth",
                "pass",
                "safe",
                0,
                "Hostname does not use excessive subdomain nesting."
            );
        }

        // 10. URL length & hostname length
        if (input.length > 120) {
            addCheck(
                "very-long-url",
                `Very long URL (${input.length} chars)`,
                "flag",
                "medium",
                18,
                "Long URLs are often used to obscure the true domain or hide tracking/redirect payloads.",
                `${input.length} characters`
            );
        } else if (input.length > 75) {
            addCheck(
                "long-url",
                `Long URL (${input.length} chars)`,
                "flag",
                "low",
                8,
                "URL is longer than average; inspect query parameters and target domain carefully.",
                `${input.length} characters`
            );
        }

        // 11. Excessive hyphens or digits in hostname
        const hyphenCount = (domainParts.sld.match(/-/g) || []).length + (domainParts.subdomain.match(/-/g) || []).length;
        if (!brandAnalysis.trusted && hyphenCount >= 3) {
            addCheck(
                "excessive-hyphens",
                `Multiple hyphens in domain (${hyphenCount})`,
                "flag",
                "medium",
                14,
                "Phishing domains often combine words with many hyphens (e.g., secure-account-login-verify).",
                hostname
            );
        }

        const digitCount = (domainParts.sld.match(/\d/g) || []).length;
        if (!domainParts.isIP && !brandAnalysis.trusted && domainParts.sld.length >= 6 && digitCount >= 3 && digitCount / domainParts.sld.length >= 0.3) {
            addCheck(
                "digit-heavy-domain",
                "Unusually high digit ratio in domain",
                "flag",
                "low",
                10,
                "Domains packed with numbers often indicate auto-generated infrastructure or character substitution.",
                domainParts.sld
            );
        }

        // 12. Phishing keywords (weighted differently for untrusted domains vs trusted)
        const hostLower = `${domainParts.subdomain}.${domainParts.sld}`.toLowerCase();
        const pathQueryLower = `${parsed.pathname}${parsed.search}`.toLowerCase();
        const hostKeywords = [];
        const pathKeywords = [];

        for (const kw of PHISHING_KEYWORDS) {
            const re = new RegExp(`(^|[^a-z])${kw}([^a-z]|$)`, "i");
            if (re.test(hostLower)) hostKeywords.push(kw);
            else if (re.test(pathQueryLower)) pathKeywords.push(kw);
        }

        if (!brandAnalysis.trusted && hostKeywords.length > 0) {
            const uniqueHostKw = Array.from(new Set(hostKeywords));
            addCheck(
                "host-keywords",
                "Urgent or sensitive keywords in domain",
                "flag",
                uniqueHostKw.length >= 2 ? "high" : "medium",
                Math.min(30, 12 + (uniqueHostKw.length - 1) * 9),
                "Phishing sites frequently embed security, account, or banking terms directly inside their domain name.",
                uniqueHostKw.join(", ")
            );
        }

        if (!brandAnalysis.trusted && pathKeywords.length > 0) {
            const uniquePathKw = Array.from(new Set(pathKeywords));
            const weight = Math.min(18, 4 + (uniquePathKw.length - 1) * 5);
            addCheck(
                "path-keywords",
                "Credential or action terms in path/query",
                "flag",
                uniquePathKw.length >= 3 ? "medium" : "low",
                weight,
                "Path or query string requests sign-in, verification, or sensitive account actions on an unrecognized domain.",
                uniquePathKw.slice(0, 5).join(", ")
            );
        }

        // 13. Path double slash redirect
        if (parsed.pathname.includes("//")) {
            addCheck(
                "double-slash-path",
                "Double slash ('//') in path",
                "flag",
                "medium",
                14,
                "A double slash after the domain is sometimes used to disguise an embedded redirect.",
                parsed.pathname.slice(0, 80)
            );
        }

        // 14. Open redirect parameter
        let redirectTarget = "";
        for (const [k, v] of parsed.searchParams.entries()) {
            if (REDIRECT_PARAM_KEYS.has(k.toLowerCase()) && /^(https?:)?\/\//i.test(v)) {
                redirectTarget = `${k}=${v}`;
                break;
            }
        }
        if (redirectTarget) {
            addCheck(
                "open-redirect",
                "Contains external redirect parameter",
                "flag",
                "medium",
                brandAnalysis.trusted ? 8 : 20,
                "Query string forwards users to another URL. Verify where the redirect ultimately leads.",
                redirectTarget.slice(0, 90)
            );
        }

        // 15. Suspicious downloadable file extension
        const lowerPath = parsed.pathname.toLowerCase();
        const extMatch = Array.from(DANGEROUS_EXTENSIONS).find((ext) => lowerPath.endsWith(ext));
        if (extMatch) {
            addCheck(
                "dangerous-file",
                `Direct download of executable/archive (${extMatch})`,
                "flag",
                "high",
                30,
                `Links ending in "${extMatch}" trigger potentially dangerous file downloads often used to deliver malware.`,
                extMatch
            );
        }

        // 16. Excessive percent-encoding
        const encodedMatches = input.match(/%[0-9a-fA-F]{2}/g) || [];
        const hasRiskyEncoding = /%2f|%40|%5c/i.test(input);
        if (hasRiskyEncoding || encodedMatches.length >= 4) {
            addCheck(
                "percent-encoding",
                "Heavy URL percent-encoding",
                "flag",
                hasRiskyEncoding ? "medium" : "low",
                hasRiskyEncoding ? 18 : 10,
                hasRiskyEncoding
                    ? "Contains encoded path/authority characters (%2F, %40, or %5C), which can obscure the true target."
                    : `Contains ${encodedMatches.length} percent-encoded sequences, which may obfuscate suspicious words or parameters.`,
                encodedMatches.slice(0, 6).join(" ")
            );
        }

        // 17. High entropy domain label (possible DGA / random string)
        const sldAlphaNum = domainParts.sld.replace(/[^a-z0-9]/g, "");
        const entropy = shannonEntropy(sldAlphaNum);
        if (!domainParts.isIP && !brandAnalysis.trusted && sldAlphaNum.length >= 10 && entropy >= 3.6 && /\d/.test(sldAlphaNum)) {
            addCheck(
                "high-entropy-domain",
                "Randomized-looking domain name",
                "flag",
                "medium",
                16,
                "The primary domain label has high randomness (entropy), typical of disposable or algorithmically generated domains.",
                `${domainParts.sld} (entropy ${entropy.toFixed(2)})`
            );
        }

        // Clamp score 0–100 and boost combo attacks
        if (brandAnalysis.matches.length > 0 && (hostKeywords.length > 0 || pathKeywords.length > 0)) {
            score = Math.max(score, 78);
        }
        if (hasRawAt && !brandAnalysis.trusted) {
            score = Math.max(score, 75);
        }
        score = Math.max(0, Math.min(100, Math.round(score)));

        const stats = {
            flags: 0,
            passed: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0
        };
        for (const c of checks) {
            if (c.status === "flag") {
                stats.flags++;
                if (stats[c.severity] !== undefined) stats[c.severity]++;
            } else {
                stats.passed++;
            }
        }

        // Sort flags by severity/weight descending, then passed checks
        const sevRank = { critical: 4, high: 3, medium: 2, low: 1, safe: 0 };
        checks.sort((a, b) => {
            if (a.status !== b.status) return a.status === "flag" ? -1 : 1;
            return sevRank[b.severity] - sevRank[a.severity] || b.weight - a.weight;
        });

        return {
            valid: true,
            raw: input,
            normalized: parsed.href,
            missingScheme,
            score,
            verdict: buildVerdict(score),
            anatomy: {
                protocol: parsed.protocol,
                userinfo: parsed.username ? `${parsed.username}${parsed.password ? ":***" : ""}@` : (hasRawAt ? rawAuthPart.split("@")[0] + "@" : ""),
                subdomain: domainParts.subdomain,
                registrable: domainParts.registrable,
                sld: domainParts.sld,
                tld: domainParts.tld,
                port: parsed.port || "",
                path: parsed.pathname || "/",
                query: parsed.search || "",
                hash: parsed.hash || "",
                hostname
            },
            checks,
            stats,
            trustedDomain: brandAnalysis.trusted,
            analyzedAt: new Date().toISOString()
        };
    }

    function analyzeBatch(urls) {
        return urls
            .map((u) => u.trim())
            .filter((u) => u && !u.startsWith("#"))
            .map((u) => analyzeURL(u));
    }

    function formatTextReport(result) {
        if (!result || !result.valid) {
            return `Invalid URL: ${result ? result.error : "No result"}`;
        }
        const lines = [
            `Phishing URL Detector Report`,
            `============================`,
            `URL:        ${result.raw}`,
            `Risk Score: ${result.score}/100`,
            `Verdict:    ${result.verdict.label}`,
            `Domain:     ${result.anatomy.registrable || result.anatomy.hostname || "N/A"}`,
            `Summary:    ${result.verdict.summary}`,
            ``,
            `Checks (${result.stats.flags} flags, ${result.stats.passed} passed):`
        ];
        for (const c of result.checks) {
            const tag = c.status === "flag" ? `[${c.severity.toUpperCase()} +${c.weight}]` : "[PASS]";
            lines.push(`- ${tag} ${c.title}: ${c.description}`);
            if (c.evidence) {
                lines.push(`  Evidence: ${c.evidence}`);
            }
        }
        return lines.join("\n");
    }

    return {
        analyzeURL,
        analyzeBatch,
        formatTextReport,
        splitDomain,
        shannonEntropy,
        damerauLevenshtein,
        SAMPLE_URLS
    };
});
