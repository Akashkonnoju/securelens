# SecureLens

**A privacy-first HTTP response header configuration auditor.**

[Open the live demo](https://akashkonnoju.github.io/securelens/)

SecureLens helps developers understand common defensive website configuration controls. The public web app analyzes a single supplied response-header block entirely in the browser, without sending it to an API. An optional local Python collector makes one authenticated-by-TLS HTTPS HEAD request to an authorized origin. It does not crawl, follow redirects, send credentials, read body content, test exploits or perform port scanning.

## Features

- Seven checks covering HSTS, enforced CSP, frame restrictions, MIME sniffing, referrer policy, permissions policy and observed cookie attributes.
- Transparent coverage indicator, per-check explanations, actionable suggestions, filtering and sanitized JSON export.
- Built-in example data; works offline after loading.
- Local collector with certificate verification, TLS version and expiry observation, and cookie-value redaction.
- No backend hosting, API keys, paid dependencies, tracking scripts or account required.

## Start on Windows

Download the repository or clone it:

```powershell
git clone https://github.com/Akashkonnoju/securelens.git
cd securelens
python -m http.server 8080 --bind 127.0.0.1
```

Open **http://127.0.0.1:8080/** in your browser. Load the built-in example or paste a single response header block from a website you own or have permission to review. Select the actual response scheme. Do not paste secrets.

### Collect headers locally (optional)

Install Python 3.10+; there are no external Python dependencies. For your own StudentHub deployment:

```powershell
python tools/collect.py https://studenthub.akashkonnoju545.workers.dev --authorized
```

Only use `--authorized` when you own the site or have explicit authorization. Certificate verification and connection errors are reported in the terminal; the output block is designed to be pasted into SecureLens. HEAD responses can differ from GET responses; inspect the actual page in DevTools when needed. The collector does not follow redirects, and rejects custom ports, paths, userinfo, query strings and IP literals. Do not expose it as a network-facing service.

## Tests

```bash
node --test tests/engine.test.js
python -m unittest discover -s tests -p "test_*.py"
```

JavaScript tests cover the rule engine, invalid inputs, duplicate headers, multiple cookies and absence of cookie fields. Python tests mock the connection to cover origin validation, redaction, one-request behavior, certificate metadata and cleanup. Browser smoke tests are described in TESTING.md.

## Deploy

The root is a static site. A public GitHub repository can publish from its main branch, root folder, using Settings → Pages → Deploy from a branch. No build step. For Cloudflare Pages use the repository root and no build command.

## Scope and privacy

The coverage score is merely the percentage of applicable heuristic checks marked met. It is not a security grade, vulnerability assessment, or compliance certification. Missing headers and flagged configurations may be appropriate in some contexts, and the rules cannot comprehensively interpret complex CSP or application-specific policy. The local checker observes TLS verification, not protocol/cipher strength or certificate revocation. Cookies not observed are excluded; cookie values are never included in the exported findings. The optional website label is included in export, so don't enter confidential data in it. No browser storage is used; clearing input or reloading discards it.

Reference: [OWASP Secure Headers](https://secure-headers-project.owasp.org/response-headers/), [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html), [MDN HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers).

This is an educational, defensive project. Use only on authorized websites.
