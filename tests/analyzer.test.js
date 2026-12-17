const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { analyze, analyzeUrl, analyzeEmail, levenshtein } = require("../src/analyzer.js");

const ex = (f) => fs.readFileSync(path.join(__dirname, "..", "examples", f), "utf8");
const ids = (r) => r.signals.map((s) => s.id);
let n = 0;
const test = (name, fn) => { fn(); n++; console.log("ok", name); };

test("official domains are clean", () => {
  for (const u of ["https://www.paypal.com/signin", "https://github.com/iamnikhil7", "https://accounts.google.com/"])
    assert.ok(analyzeUrl(u).score < 10, u + " scored " + analyzeUrl(u).score);
});
test("brand in subdomain is flagged", () => assert.ok(ids(analyzeUrl("http://paypal.com.secure-login.example.xyz/webscr")).includes("URL-BRAND")));
test("typosquat is flagged", () => assert.ok(ids(analyzeUrl("https://micros0ft.com/login")).includes("URL-TYPO")));
test("userinfo trick is flagged", () => assert.ok(ids(analyzeUrl("https://www.google.com@login-verify.example.click/account")).includes("URL-AT")));
test("raw IP, port and double extension", () => {
  const r = ids(analyzeUrl("http://198.51.100.23:8080/Invoice_2026.pdf.exe"));
  for (const id of ["URL-IP", "URL-PORT", "URL-DOUBLEEXT"]) assert.ok(r.includes(id), id);
});
test("defanged punycode URL is normalized and flagged", () => assert.ok(ids(analyzeUrl("hxxps://xn--pple-43d.com/verify[.]login")).includes("URL-PUNY")));
test("shortener is flagged", () => assert.ok(ids(analyzeUrl("https://bit.ly/3xYzAbC")).includes("URL-SHORT")));
test("levenshtein", () => assert.strictEqual(levenshtein("micros0ft", "microsoft"), 1));

test("invoice scam email is likely phishing", () => {
  const r = analyzeEmail(ex("invoice-scam.eml"));
  assert.strictEqual(r.level, "high");
  for (const id of ["MAIL-DMARC", "MAIL-SPF", "MAIL-REPLYTO", "MAIL-DISPLAY", "MAIL-URGENCY", "MAIL-LINKMISMATCH", "MAIL-BADLINK"]) assert.ok(ids(r).includes(id), id);
});
test("legitimate newsletter has no red flags", () => {
  const r = analyzeEmail(ex("legit-newsletter.eml"));
  assert.ok(r.score < 10, "scored " + r.score + " " + ids(r));
});
test("auto-detects email vs url list", () => {
  assert.strictEqual(analyze(ex("invoice-scam.eml")).kind, "email");
  const urls = analyze(ex("urls.txt"));
  assert.strictEqual(urls.kind, "url");
  assert.strictEqual(urls.reports.length, 9);
});
test("file names in link text are not treated as domains", () => {
  const r = analyzeEmail('From: a@example.com\n\n<a href="https://example.com/f">Invoice_2026.pdf</a>');
  assert.ok(!ids(r).includes("MAIL-LINKMISMATCH"));
});
console.log(`\n${n} tests passed`);
