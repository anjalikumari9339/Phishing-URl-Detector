#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { analyzeURL, analyzeBatch, formatTextReport } = require("./detector.js");

function printHelp() {
    console.log([
        "Phishing URL Detector CLI",
        "",
        "Usage:",
        "  node cli.js <url>              Analyze a single URL",
        "  node cli.js --file <path>      Analyze URLs from a file (one per line)",
        "  node cli.js --json ...         Output raw JSON instead of formatted text",
        "  node cli.js --help             Show this help message"
    ].join("\n"));
}

function main() {
    const args = process.argv.slice(2);
    if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
        printHelp();
        process.exit(args.length === 0 ? 1 : 0);
    }

    const asJson = args.includes("--json");
    const fileFlagIdx = args.indexOf("--file");

    if (fileFlagIdx !== -1) {
        const filePath = args[fileFlagIdx + 1];
        if (!filePath) {
            console.error("Error: --file requires a path argument.");
            process.exit(1);
        }
        const resolved = path.resolve(filePath);
        if (!fs.existsSync(resolved)) {
            console.error(`Error: File not found: ${resolved}`);
            process.exit(1);
        }
        const lines = fs.readFileSync(resolved, "utf8").split(/\r?\n/);
        const results = analyzeBatch(lines);

        if (asJson) {
            console.log(JSON.stringify(results, null, 2));
            return;
        }

        let high = 0;
        let medium = 0;
        let low = 0;
        for (const r of results) {
            if (!r.valid) {
                console.log(`[INVALID] ${r.raw} — ${r.error}`);
                continue;
            }
            if (r.verdict.level === "high") high++;
            else if (r.verdict.level === "medium") medium++;
            else low++;
            console.log(`[${r.verdict.shortLabel.toUpperCase()} ${String(r.score).padStart(3, " ")}/100] ${r.raw} (${r.stats.flags} flags)`);
        }
        console.log(`\nSummary: ${results.length} scanned — ${high} high risk, ${medium} suspicious, ${low} likely safe.`);
        return;
    }

    const targetUrl = args.find((a) => !a.startsWith("-"));
    if (!targetUrl) {
        printHelp();
        process.exit(1);
    }

    const result = analyzeURL(targetUrl);
    if (asJson) {
        console.log(JSON.stringify(result, null, 2));
    } else {
        console.log(formatTextReport(result));
    }
    if (!result.valid) {
        process.exit(1);
    }
}

main();
