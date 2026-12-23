"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const {
    analyzeURL,
    analyzeBatch,
    formatTextReport,
    splitDomain,
    damerauLevenshtein
} = require("../detector.js");

describe("PhishingDetector helpers", () => {
    it("splits multi-part public suffixes correctly", () => {
        const res = splitDomain("www.sbi.co.in");
        assert.equal(res.subdomain, "www");
        assert.equal(res.sld, "sbi");
        assert.equal(res.tld, "co.in");
        assert.equal(res.registrable, "sbi.co.in");
    });

    it("splits spoofed subdomains accurately", () => {
        const res = splitDomain("paypal.com.account-verify.xyz");
        assert.equal(res.subdomain, "paypal.com");
        assert.equal(res.registrable, "account-verify.xyz");
        assert.equal(res.tld, "xyz");
    });

    it("computes Damerau-Levenshtein distance including transpositions", () => {
        assert.equal(damerauLevenshtein("paypal", "payapl"), 1);
        assert.equal(damerauLevenshtein("google", "google"), 0);
        assert.equal(damerauLevenshtein("microsoft", "mircosoft"), 1);
    });
});

describe("Legitimate URLs", () => {
    const safeUrls = [
        "https://github.com/login",
        "https://www.google.com/search?q=security",
        "https://www.paypal.com/signin",
        "https://www.sbi.co.in",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://en.wikipedia.org/wiki/Phishing"
    ];

    for (const url of safeUrls) {
        it(`scores low risk for ${url}`, () => {
            const res = analyzeURL(url);
            assert.equal(res.valid, true);
            assert.equal(res.verdict.level, "low", `Expected low risk for ${url}, got ${res.score}`);
            assert.ok(res.score < 20, `Expected score < 20 for ${url}, got ${res.score}`);
        });
    }
});

describe("Suspicious & Phishing URLs", () => {
    it("flags URL shorteners as suspicious", () => {
        const res = analyzeURL("https://bit.ly/3xYzAbC");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "medium");
        assert.ok(res.checks.some((c) => c.id === "url-shortener"));
    });

    it("flags subdomain brand spoofing as high risk", () => {
        const res = analyzeURL("https://paypal.com.account-verify.xyz/signin?session=84920");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "high");
        assert.ok(res.score >= 75);
        assert.ok(res.checks.some((c) => c.id.startsWith("brand-spoof-")));
    });

    it("flags homoglyph typosquatting as high risk", () => {
        const res = analyzeURL("https://paypa1-security.top/login/verify");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "high");
        assert.ok(res.checks.some((c) => c.id.startsWith("brand-spoof-")));
    });

    it("flags raw IP addresses with unusual ports as high risk", () => {
        const res = analyzeURL("http://192.168.1.45:8080/banking/login.php");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "high");
        assert.ok(res.checks.some((c) => c.id === "ip-hostname"));
        assert.ok(res.checks.some((c) => c.id === "unusual-port"));
    });

    it("flags '@' authority spoofing trick as high risk", () => {
        const res = analyzeURL("https://google.com@evil-verify.tk/account");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "high");
        assert.ok(res.checks.some((c) => c.id === "userinfo-at"));
        assert.equal(res.anatomy.registrable, "evil-verify.tk");
    });

    it("flags punycode domains", () => {
        const res = analyzeURL("https://xn--pple-43d.com/verify");
        assert.equal(res.valid, true);
        assert.equal(res.verdict.level, "high");
        assert.ok(res.checks.some((c) => c.id === "punycode"));
    });

    it("flags dangerous javascript: scheme as 100/100 critical", () => {
        const res = analyzeURL("javascript:alert(document.cookie)");
        assert.equal(res.valid, true);
        assert.equal(res.score, 100);
        assert.equal(res.verdict.level, "high");
    });

    it("flags direct executable downloads", () => {
        const res = analyzeURL("https://updates.example.com/invoice.exe");
        assert.equal(res.valid, true);
        assert.ok(res.checks.some((c) => c.id === "dangerous-file"));
        assert.ok(res.score >= 30);
    });
});

describe("Input validation, batching, and reporting", () => {
    it("rejects empty strings and whitespace URLs", () => {
        assert.equal(analyzeURL("").valid, false);
        assert.equal(analyzeURL("   ").valid, false);
        assert.equal(analyzeURL("https://example.com/not valid").valid, false);
    });

    it("normalizes missing scheme gracefully", () => {
        const res = analyzeURL("example.com/path");
        assert.equal(res.valid, true);
        assert.equal(res.missingScheme, true);
        assert.ok(res.checks.some((c) => c.id === "missing-scheme"));
    });

    it("ignores comments and blank lines in batch mode", () => {
        const out = analyzeBatch(["# comment", "", "https://github.com", "   ", "https://bit.ly/abc"]);
        assert.equal(out.length, 2);
    });

    it("formats a human-readable text report", () => {
        const res = analyzeURL("https://paypal.com.account-verify.xyz/signin");
        const report = formatTextReport(res);
        assert.match(report, /Phishing URL Detector Report/);
        assert.match(report, /Risk Score:/);
        assert.match(report, /account-verify\.xyz/);
    });
});
