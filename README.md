# PhishLens

**Is this link or email phishing? See exactly why.**

PhishLens analyzes suspicious links and raw emails in the browser and explains every red flag in plain language, the way a security analyst would. It's built for two audiences: everyday users who want to know whether to click, and analysts who need a quick, documented triage with indicators and MITRE ATT&CK mapping.

**Live demo:** https://iamnikhil7.github.io/phishlens/ (everything runs locally; nothing is uploaded)

![PhishLens](docs/screenshot.png)

## What it checks

**Links**
- Raw IP addresses, unusual ports, plain http
- Punycode (`xn--`) and look-alike Cyrillic/Greek characters (homoglyphs)
- Typosquats one character away from a real brand (`micros0ft.com`)
- Brand names placed in subdomains or paths of someone else's domain (`paypal.com.secure-login.example.xyz`)
- The `user@host` trick (`https://www.google.com@evil.example`)
- Link shorteners, open-redirect parameters, very long URLs
- Double file extensions (`Invoice.pdf.exe`), `data:` URIs
- Heavily abused top-level domains and credential-lure words
- Defanged indicators (`hxxps://`, `example[.]com`) are normalized automatically

**Emails** (paste the full source with headers)
- SPF, DKIM and DMARC failures from `Authentication-Results`
- `Reply-To` or `Return-Path` pointing to a different domain than `From`
- Brand display names on unrelated domains ("PayPal Billing" &lt;service@paypal-billing.example.xyz&gt;)
- Official-sounding senders on free email accounts
- Urgency, threats, secrecy, gift-card and wire-transfer pressure
- Risky attachments (executables, scripts, disk images, macro documents, HTML)
- Links whose visible text doesn't match the real destination, plus a per-link risk score

Every signal has a weight, an explanation, the evidence it matched and, where relevant, a MITRE ATT&CK technique (T1566 Phishing, T1566.001/.002, T1656 Impersonation, T1583.001 Domains, T1204.002 Malicious File).

## Scoring

Signal weights add up to a 0 to 100 score: **60+ Likely phishing**, **30 to 59 Suspicious**, **10 to 29 Low risk**, under 10 **No red flags found**. The score is a triage aid, not a verdict: a clean result isn't proof of safety.

## Report export

"Download report" produces a Markdown incident note with the verdict, sender details, a findings table with ATT&CK IDs, defanged indicators (`hxxp://198.51.100[.]23`) ready to share safely, and recommended next steps.

## Project structure

```
index.html          single-page app (no build step, no dependencies)
src/analyzer.js     analysis engine, shared by the browser and Node tests
tests/              12 tests on real-world phishing patterns and a legitimate email
examples/           sample scam email, legitimate newsletter and a batch of URLs (all use reserved example domains and documentation IPs)
```

```bash
npm test                    # or: node tests/analyzer.test.js
python -m http.server       # then open http://localhost:8000
```

## Limitations

PhishLens uses explainable heuristics. It doesn't look up live threat-intelligence feeds or domain age, and it can't see what a page does after you click. Attackers who use compromised legitimate domains with passing SPF/DKIM can score low. Use it to triage and explain, and follow your organization's reporting process for anything suspicious. Only analyze messages you received or are authorized to review.

## Roadmap

- Optional lookups against public feeds (for example URLhaus, PhishTank) when the user opts in
- Domain-age and certificate checks through a small server component
- `.eml` file drag-and-drop and Outlook `.msg` parsing

## License

MIT © Nikhil Khanal
