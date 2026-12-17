# Notes

Stuff I learned building this.

## Reading email headers is messier than I expected

`Authentication-Results` can show up more than once, and providers format it a little differently. Instead of trying to parse the full format, PhishLens joins every copy of the header and looks for the `spf=`, `dkim=` and `dmarc=` results anywhere in it.

Headers can also wrap onto the next line, where lines that start with a space or tab are continuations. The parser joins those back on, or long `From` and `Authentication-Results` headers get cut in half.

## The "Invoice_2026.pdf" false positive

The email-link check compares a link's visible text with where it really goes. If the text looks like a domain but doesn't match the real host, that's a classic phishing trick. But my "looks like a domain" test was just "has a dot in it", so link text like `Invoice_2026.pdf` counted as a domain and got flagged. Now file names with common extensions are skipped, and there's a test for that case.

## Weights

Every check has a weight and the weights add up to the score. I tuned them on the example emails until:
- the fake invoice scored well above 60
- the real newsletter stayed under 10
- a single weak signal, like plain `http`, couldn't push a clean link to "suspicious" by itself

These numbers are judgment calls, not anything official.

## Defanging

Analysts write links as `hxxp://example[.]com` so nobody clicks them by accident. PhishLens accepts that format as input and writes indicators that way in the downloaded report, so the report is safe to paste into a ticket or a chat.

## What I'd add next

- domain age lookups (brand-new domains are a strong signal, but that needs a server)
- drag and drop for `.eml` files
- an optional check against URLhaus or PhishTank, off by default since it sends the URL out
