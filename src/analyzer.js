// PhishLens analysis engine. Works in the browser and in Node (for tests).
// Every check returns a signal with a weight, an explanation and the evidence it saw,
// so the final verdict can always be traced back to specific reasons.
(function (root) {
  const SUSPICIOUS_TLDS = ["zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "fit", "cam", "icu", "buzz", "monster", "support", "live"];
  const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc"];
  const BRANDS = ["paypal", "apple", "microsoft", "office365", "outlook", "google", "gmail", "amazon", "netflix", "facebook", "instagram", "linkedin", "chase", "wellsfargo", "bankofamerica", "citibank", "dhl", "fedex", "ups", "usps", "irs", "docusign", "dropbox", "coinbase", "binance", "metamask", "steam", "adobe", "zoom", "venmo", "cashapp"];
  const BRAND_DOMAINS = { paypal: "paypal.com", apple: "apple.com", microsoft: "microsoft.com", office365: "office.com", outlook: "outlook.com", google: "google.com", gmail: "gmail.com", amazon: "amazon.com", netflix: "netflix.com", facebook: "facebook.com", instagram: "instagram.com", linkedin: "linkedin.com", chase: "chase.com", wellsfargo: "wellsfargo.com", bankofamerica: "bankofamerica.com", citibank: "citi.com", dhl: "dhl.com", fedex: "fedex.com", ups: "ups.com", usps: "usps.com", irs: "irs.gov", docusign: "docusign.com", dropbox: "dropbox.com", coinbase: "coinbase.com", binance: "binance.com", metamask: "metamask.io", steam: "steampowered.com", adobe: "adobe.com", zoom: "zoom.us", venmo: "venmo.com", cashapp: "cash.app" };
  const LURE_WORDS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "account", "update", "secure", "security", "confirm", "password", "billing", "invoice", "unlock", "suspended", "wallet", "recover", "support", "webscr", "auth"];
  const URGENCY = [/\burgent(ly)?\b/i, /\bimmediate(ly)?\b/i, /within (24|48|72) hours/i, /\b(account|access) (will be )?(suspended|locked|closed|disabled|terminated)\b/i, /\bfinal (notice|warning|reminder)\b/i, /\bunusual (sign-?in|activity)\b/i, /\bverify your (account|identity)\b/i, /\bpayment (failed|declined)\b/i, /\bact now\b/i, /\bgift ?cards?\b/i, /\bwire transfer\b/i, /\bkeep this (confidential|between us)\b/i];
  const RISKY_ATTACH = /\.(exe|scr|js|vbs|bat|cmd|ps1|hta|iso|img|lnk|jar|msi|docm|xlsm|html?)\b/i;
  const CONFUSABLE = /[а-яА-ЯёЁΑ-Ωα-ω]/; // Cyrillic or Greek letters mixed into a Latin domain

  const signal = (id, weight, title, detail, evidence, mitre) => ({ id, weight, title, detail, evidence, mitre });

  function hostParts(host) {
    const labels = host.split(".").filter(Boolean);
    const tld = labels[labels.length - 1] || "";
    const registrable = labels.slice(-2).join(".");
    return { labels, tld, registrable };
  }

  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++)
      for (let j = 1; j <= b.length; j++)
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return dp[a.length][b.length];
  }

  function normalizeUrl(raw) {
    let s = raw.trim().replace(/^[<("']+|[>)"',.]+$/g, "");
    s = s.replace(/^hxxps?/i, (m) => m.replace(/x/gi, "t")).replace(/\[\.\]/g, ".").replace(/\(\.\)/g, "."); // defanged IOCs
    if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = "http://" + s;
    return s;
  }

  function analyzeUrl(raw) {
    const signals = [];
    const normalized = normalizeUrl(raw);
    if (/^data:/i.test(normalized)) {
      signals.push(signal("URL-DATA", 40, "Data URI instead of a web address", "data: links embed a whole page inside the link, a common way to host fake login forms without a server.", normalized.slice(0, 60), "T1566.002"));
      return finish({ input: raw, host: "(data URI)", signals });
    }
    let u;
    try { u = new URL(normalized); } catch { return finish({ input: raw, host: "(invalid)", signals: [signal("URL-INVALID", 10, "Could not parse this link", "The text is not a valid URL. Check it manually.", raw, null)] }); }
    const host = u.hostname.toLowerCase();
    const { labels, tld, registrable } = hostParts(host);
    const full = u.href.toLowerCase();

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("["))
      signals.push(signal("URL-IP", 25, "Uses a raw IP address", "Legitimate services use domain names. A bare IP hides who owns the site.", host, "T1566.002"));
    if (host.startsWith("xn--") || host.includes(".xn--"))
      signals.push(signal("URL-PUNY", 25, "Internationalized (punycode) domain", "Punycode can display look-alike characters, so 'аpple.com' with a Cyrillic 'а' looks like apple.com.", host, "T1583.001"));
    if (CONFUSABLE.test(raw))
      signals.push(signal("URL-HOMOGLYPH", 30, "Look-alike characters in the address", "The link mixes Cyrillic or Greek letters with Latin ones, a homoglyph trick.", raw, "T1583.001"));
    if (u.username || raw.includes("@") && !raw.startsWith("mailto:"))
      if (u.username) signals.push(signal("URL-AT", 25, "Text before '@' in the address", "Browsers ignore everything before '@', so 'paypal.com@evil.example' actually goes to evil.example.", u.username + "@" + host, "T1566.002"));
    if (SUSPICIOUS_TLDS.includes(tld))
      signals.push(signal("URL-TLD", 12, `Top-level domain .${tld} is heavily abused`, "Cheap or newer TLDs are used disproportionately in phishing campaigns.", "." + tld, "T1583.001"));
    if (SHORTENERS.includes(host))
      signals.push(signal("URL-SHORT", 12, "Link shortener hides the destination", "You can't see where a shortened link goes until you click it. Expand it with a preview service first.", host, "T1566.002"));
    if (labels.length >= 5)
      signals.push(signal("URL-SUBDOMAINS", 10, "Unusually deep subdomains", "Long chains of subdomains are used to push the real domain out of view on phones.", host, "T1566.002"));
    if (u.protocol === "http:" && !raw.trim().toLowerCase().startsWith("http://localhost"))
      signals.push(signal("URL-HTTP", 6, "Not encrypted (http)", "Sites asking for logins or payments should always use https.", u.protocol, null));
    if (u.port && !["80", "443"].includes(u.port))
      signals.push(signal("URL-PORT", 10, `Unusual port :${u.port}`, "Phishing kits often run on non-standard ports on compromised servers.", ":" + u.port, null));
    if (u.href.length > 120)
      signals.push(signal("URL-LONG", 6, "Very long URL", "Long, padded URLs hide the real destination and carry tracking or redirect parameters.", `${u.href.length} characters`, null));
    if (/[?&](url|redirect|redir|next|goto|dest|continue|target)=https?/i.test(u.search))
      signals.push(signal("URL-REDIRECT", 15, "Open redirect parameter", "A trusted domain can be abused to bounce visitors to a malicious one.", u.search.slice(0, 80), "T1566.002"));
    if (/\.(exe|scr|zip|rar|iso|apk|js|vbs|msi|html?)$/i.test(u.pathname) && /\.(pdf|docx?|xlsx?|jpg|png)\.[a-z]+$/i.test(u.pathname))
      signals.push(signal("URL-DOUBLEEXT", 25, "Double file extension", "A name like invoice.pdf.exe pretends to be a document but is a program.", u.pathname.split("/").pop(), "T1204.002"));

    // Brand impersonation: brand name appears but the registrable domain isn't the brand's.
    for (const brand of BRANDS) {
      const official = BRAND_DOMAINS[brand];
      const inHost = host.includes(brand);
      if (inHost && registrable !== official && !host.endsWith("." + official)) {
        signals.push(signal("URL-BRAND", 30, `Mentions "${brand}" but isn't ${official}`, `The real domain here is ${registrable}. Attackers put brand names in subdomains or paths to look official.`, host, "T1656"));
        break;
      }
      const name = labels.length >= 2 ? labels[labels.length - 2] : "";
      const officialName = official.split(".")[0];
      if (!inHost && name && name !== officialName && officialName.length >= 5 && levenshtein(name, officialName) === 1) {
        signals.push(signal("URL-TYPO", 30, `Looks like a typo of ${official}`, `"${registrable}" is one character away from ${official}, a typosquatting pattern.`, registrable, "T1583.001"));
        break;
      }
    }
    const lures = LURE_WORDS.filter((w) => full.includes(w));
    if (lures.length >= 2)
      signals.push(signal("URL-LURE", 8, "Credential-lure words in the link", "Words like login, verify and account in an unfamiliar domain are typical of fake sign-in pages.", lures.slice(0, 5).join(", "), "T1566.002"));

    return finish({ input: raw, host, signals });
  }

  function parseHeaders(raw) {
    const text = raw.replace(/\r\n/g, "\n");
    const split = text.search(/\n\s*\n/);
    const head = split === -1 ? text : text.slice(0, split);
    const body = split === -1 ? "" : text.slice(split).trim();
    const headers = {};
    let last = null;
    for (const line of head.split("\n")) {
      if (/^\s/.test(line) && last) { headers[last] += " " + line.trim(); continue; }
      const m = line.match(/^([\w-]+):\s*(.*)$/);
      if (m) { last = m[1].toLowerCase(); headers[last] = headers[last] ? headers[last] + " | " + m[2] : m[2]; }
    }
    return { headers, body };
  }

  const addr = (v) => ((v || "").match(/<([^>]+)>/) || [null, (v || "").trim()])[1].toLowerCase();
  const domainOf = (email) => (email.split("@")[1] || "").replace(/[>\s]/g, "");
  const displayName = (v) => ((v || "").match(/^\s*"?([^"<]*)"?\s*</) || [null, ""])[1].trim();

  function analyzeEmail(raw) {
    const { headers, body } = parseHeaders(raw);
    const signals = [];
    const from = headers["from"] || "";
    const fromAddr = addr(from), fromDomain = domainOf(fromAddr);
    const name = displayName(from);
    const replyTo = addr(headers["reply-to"]);
    const returnPath = addr(headers["return-path"]);
    const auth = (headers["authentication-results"] || "").toLowerCase();

    for (const mech of ["spf", "dkim", "dmarc"]) {
      const m = auth.match(new RegExp(mech + "=(\\w+)"));
      if (m && !["pass", "none", "neutral"].includes(m[1]))
        signals.push(signal("MAIL-" + mech.toUpperCase(), mech === "dmarc" ? 30 : 20, `${mech.toUpperCase()} check ${m[1]}`, `The receiving server reported ${mech.toUpperCase()}=${m[1]}, meaning the message may not really come from ${fromDomain || "the claimed sender"}.`, `${mech}=${m[1]}`, "T1566"));
    }
    if (!auth) signals.push(signal("MAIL-NOAUTH", 5, "No authentication results header", "Without SPF/DKIM/DMARC results, the sender can't be verified from these headers. Paste the full headers if you can.", "(missing)", null));
    if (replyTo && fromDomain && domainOf(replyTo) !== fromDomain)
      signals.push(signal("MAIL-REPLYTO", 20, "Replies go to a different domain", `Replies would go to ${replyTo}, not ${fromAddr}. This is common in invoice and CEO-fraud scams.`, `Reply-To: ${replyTo}`, "T1566"));
    if (returnPath && fromDomain && domainOf(returnPath) !== fromDomain && !domainOf(returnPath).endsWith("." + fromDomain))
      signals.push(signal("MAIL-RETURNPATH", 8, "Envelope sender differs from From", `Bounce address ${returnPath} is on a different domain than ${fromDomain}. Common with mailing services, suspicious with banks.`, `Return-Path: ${returnPath}`, null));
    for (const brand of BRANDS) {
      if (name.toLowerCase().includes(brand) && fromDomain && !fromDomain.endsWith(BRAND_DOMAINS[brand])) {
        signals.push(signal("MAIL-DISPLAY", 30, `Display name says "${name}" but sender is ${fromDomain}`, "Many mail apps show only the display name, so attackers set it to a trusted brand.", from, "T1656")); break;
      }
    }
    if (/^(gmail|yahoo|outlook|hotmail|aol|proton(mail)?|icloud)\./.test(fromDomain) && /(bank|support|security|billing|team|service|admin|it desk|helpdesk|payroll)/i.test(name))
      signals.push(signal("MAIL-FREEMAIL", 15, "Official-sounding sender on a free email account", `"${name}" is writing from ${fromDomain}. Real companies send from their own domains.`, from, "T1656"));

    const subject = headers["subject"] || "";
    const urgencyHits = URGENCY.filter((re) => re.test(subject + " " + body)).map((re) => ((subject + " " + body).match(re) || [""])[0]);
    if (urgencyHits.length)
      signals.push(signal("MAIL-URGENCY", Math.min(20, 7 * urgencyHits.length), "Pressure and urgency language", "Phishing pushes you to act before you think: deadlines, threats of suspension, secrecy.", urgencyHits.slice(0, 4).join(" · "), "T1566"));
    if (RISKY_ATTACH.test(headers["content-type"] || "") || /filename="?[^"\n]+\.(exe|scr|js|vbs|bat|ps1|hta|iso|img|lnk|jar|msi|docm|xlsm|html?)"?/i.test(raw))
      signals.push(signal("MAIL-ATTACH", 25, "Risky attachment type", "Executable, script, disk-image, macro or HTML attachments are the main way malware arrives by email.", (raw.match(/filename="?([^"\n]+)/i) || [null, ""])[1], "T1566.001"));

    // Links in the body: mismatched anchor text and suspicious URLs.
    const links = [];
    for (const m of body.matchAll(/<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) links.push({ href: m[1], text: m[2].replace(/<[^>]+>/g, "").trim() });
    for (const m of body.matchAll(/\bhttps?:\/\/[^\s"'<>)]+/gi)) if (!links.some((l) => l.href === m[0])) links.push({ href: m[0], text: "" });
    for (const l of links) {
      const shown = (l.text.match(/(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}/i) || [""])[0];
      const fileLike = /\.(pdf|docx?|xlsx?|pptx?|txt|csv|jpe?g|png|gif|zip|rar|exe|html?|eml|msg)$/i.test(shown);
      if (shown && !fileLike) {
        try {
          const shownHost = new URL(normalizeUrl(shown)).hostname.replace(/^www\./, "");
          const realHost = new URL(normalizeUrl(l.href)).hostname.replace(/^www\./, "");
          if (hostParts(shownHost).registrable !== hostParts(realHost).registrable)
            signals.push(signal("MAIL-LINKMISMATCH", 30, "Link text doesn't match where it goes", `The link says ${shownHost} but actually opens ${realHost}.`, `${l.text} → ${l.href}`, "T1566.002"));
        } catch { /* ignore unparsable */ }
      }
    }
    const urlReports = links.slice(0, 10).map((l) => analyzeUrl(l.href));
    const worst = urlReports.reduce((m, r) => Math.max(m, r.score), 0);
    if (worst >= 40) signals.push(signal("MAIL-BADLINK", Math.round(worst / 2), "Contains a high-risk link", "At least one link in the message scored as suspicious on its own. See the link details below.", urlReports.find((r) => r.score === worst).input, "T1566.002"));

    const out = finish({ input: subject || "(no subject)", host: fromDomain || "(unknown sender)", signals });
    out.meta = { from, replyTo, returnPath, subject, links: urlReports };
    return out;
  }

  function finish(r) {
    r.signals.sort((a, b) => b.weight - a.weight);
    r.score = Math.min(100, r.signals.reduce((s, x) => s + x.weight, 0));
    r.verdict = r.score >= 60 ? "Likely phishing" : r.score >= 30 ? "Suspicious" : r.score >= 10 ? "Low risk" : "No red flags found";
    r.level = r.score >= 60 ? "high" : r.score >= 30 ? "medium" : r.score >= 10 ? "low" : "clean";
    return r;
  }

  function detectKind(text) {
    return /^(from|received|return-path|subject|to|date|message-id|authentication-results|delivered-to):/im.test(text) ? "email" : "url";
  }

  function analyze(text) {
    if (detectKind(text) === "email") return { kind: "email", reports: [analyzeEmail(text)] };
    const urls = text.split(/\s+/).filter((s) => s.length > 3);
    return { kind: "url", reports: urls.slice(0, 25).map(analyzeUrl) };
  }

  const api = { analyze, analyzeUrl, analyzeEmail, normalizeUrl, levenshtein };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PhishLens = api;
})(typeof window !== "undefined" ? window : globalThis);
