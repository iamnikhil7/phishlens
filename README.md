# PhishLens

Paste a link or a full email (with headers) and it tells you which parts look like phishing and why.

Live: https://iamnikhil7.github.io/phishlens/
Everything runs in your browser, so the email you paste doesn't go anywhere.

![screenshot](docs/screenshot.png)

## Background

People around me, including friends at BGSU and family back home, keep forwarding me messages asking "is this real?" Most phishing checkers just say "safe" or "unsafe" with no reason, so you learn nothing and have to trust them blindly. I wanted something that points at the exact thing that gives a message away, so the person learns to spot it next time.

It's also practice for SOC-style triage, which is the kind of security work I'm aiming for.

## What it looks at

For links:
- IP addresses instead of domains, odd ports, plain http
- punycode and look-alike letters (a Cyrillic "а" in place of an "a")
- domains one letter off from a real brand, like `micros0ft.com`
- a brand name in the subdomain of someone else's domain: `paypal.com.secure-login.example.xyz`
- the `user@host` trick: `https://www.google.com@evil.example`
- shorteners, redirect parameters, double extensions like `Invoice.pdf.exe`
- defanged links (`hxxps://`, `example[.]com`) get cleaned up first, so you can paste straight from a report

For emails:
- SPF / DKIM / DMARC results from the `Authentication-Results` header
- Reply-To or Return-Path on a different domain than From
- a display name that says "PayPal" with an address that isn't PayPal's
- urgency and pressure language (gift cards, wire transfers, "your account will be closed")
- risky attachment types
- links whose text says one thing while the real URL goes somewhere else

Each signal has a weight. They add up to a score:
- 60+ is likely phishing
- 30 to 59 is suspicious
- 10 to 29 is low risk
- under 10 means nothing was found

I also tagged the signals with MITRE ATT&CK technique IDs (mostly T1566) because that's how analysts write these up.

There's a "Download report" button that gives you a Markdown write-up. The links in it are defanged so it's safe to paste into a ticket or a chat.

## Running locally

No build step and no dependencies.

```bash
python -m http.server      # open http://localhost:8000
node tests/analyzer.test.js
```

`src/analyzer.js` holds all the checks and is used by both the page and the tests. The `examples/` folder has a fake invoice scam, a normal newsletter and a list of test URLs. They all use reserved example domains and documentation IPs, so nothing real gets linked.

## Things it gets wrong

It doesn't check domain age or any threat-intel feed, so a brand-new domain that looks clean will look clean here too. It also can't help much when an attacker sends from a real, compromised account that passes SPF and DKIM. One bug I hit early: it flagged link text like "Invoice_2026.pdf" as a mismatched domain because of the dot. That's fixed and there's a test for it now.

Maybe later: drag and drop `.eml` files, and optional lookups to URLhaus or PhishTank.

There are more notes on the bugs and design decisions in [NOTES.md](NOTES.md).

## License

MIT
