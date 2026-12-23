(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SecureLens = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const MAX = 65536;
  const recognized = new Set(['strict-transport-security','content-security-policy','content-security-policy-report-only','x-frame-options','x-content-type-options','referrer-policy','permissions-policy','set-cookie']);
  const demo = {
    mixed: 'HTTP/1.1 200 OK\nContent-Type: text/html\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin\nSet-Cookie: example=REDACTED; Path=/; HttpOnly; SameSite=Lax',
    strong: 'HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nContent-Security-Policy: default-src \'self\'; script-src \'self\'; frame-ancestors \'none\'\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nPermissions-Policy: camera=(), microphone=(), geolocation=()\nSet-Cookie: example=REDACTED; Path=/; Secure; HttpOnly; SameSite=Lax'
  };
  function parseHeaders(raw) {
    if (typeof raw !== 'string' || !raw.trim()) throw new Error('Paste one HTTP response header block first.');
    if (raw.length > MAX) throw new Error('Header input exceeds 64 KB.');
    const headers = new Map();
    let status = null, fields = 0;
    const lines = raw.trim().split(/\r?\n/);
    for (const line of lines) {
      if (!line.trim()) continue;
      if (/^HTTP\/\d(?:\.\d)?\s+\d{3}(?:\s|$)/i.test(line)) {
        if (status !== null || fields) throw new Error('Paste only one response, not redirect chains or multiple header blocks.');
        status = Number(line.match(/^HTTP\/\S+\s+(\d{3})/i)[1]);
        continue;
      }
      const m = line.match(/^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$/);
      if (!m || /[\x00-\x08\x0b-\x1f\x7f]/.test(m[2])) throw new Error('Invalid header line. Copy response headers only, not HTML or request data.');
      fields++;
      const name = m[1].toLowerCase();
      if (recognized.has(name)) {
        const value = m[2].trim();
        if (!headers.has(name)) headers.set(name, []);
        headers.get(name).push(value);
      }
    }
    if (!fields) throw new Error('No HTTP header fields were found.');
    return {headers, status, fields};
  }
  function analyze(raw, scheme = 'unknown') {
    const {headers, status, fields} = parseHeaders(raw);
    const values = name => headers.get(name) || [];
    const first = name => values(name)[0] || '';
    const checks = [];
    const add = (id,title,category,state,detail,action) => checks.push({id,title,category,state,detail,action});
    let hsts = values('strict-transport-security');
    let age = hsts[0]?.match(/(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)/i);
    if (scheme === 'http') add('hsts','Strict Transport Security','Transport','review','HSTS is not effective over an HTTP response.','Enable HTTPS and check HSTS on the HTTPS response.');
    else if (!hsts.length) add('hsts','Strict Transport Security','Transport','missing','No HSTS header observed.','After confirming HTTPS works, consider an appropriate max-age. Plan subdomains before enabling includeSubDomains.');
    else if (hsts.length !== 1 || !age || Number(age[1]) < 15552000) add('hsts','Strict Transport Security','Transport','review','Missing, short or ambiguous max-age; this tool uses a 180-day guideline.','Review HSTS duration and duplicate fields. Avoid preload until its implications are understood.');
    else if (scheme !== 'https') add('hsts','Strict Transport Security','Transport','review','HSTS is present, but the response scheme is unconfirmed.','Select HTTPS only if you captured the response over HTTPS.');
    else add('hsts','Strict Transport Security','Transport','met','HSTS duration meets this tool’s guideline.','Review subdomain requirements separately.');
    const csp = values('content-security-policy');
    const enforced = csp.join('; ');
    const directives = enforced.split(';').map(x=>x.trim().toLowerCase()).filter(Boolean);
    const source = name => directives.filter(x=>x.split(/\s+/)[0]===name);
    const scripts = source('script-src-elem').length ? source('script-src-elem') : source('script-src').length ? source('script-src') : source('default-src');
    let risky = scripts.some(x=>/(?:^|\s)(?:\*|https:|http:|'unsafe-inline'|'unsafe-eval'|data:|blob:)(?:\s|$)/i.test(x));
    if (!csp.length) add('csp','Content Security Policy','Browser','missing',values('content-security-policy-report-only').length?'Report-only policy observed; it is not enforced.':'No enforced CSP observed.','Design a policy for your resources; test using report-only before enforcing.');
    else if (!scripts.length || risky || csp.length!==1 || scripts.some(x=>x.split(/\s+/).length<2)) add('csp','Content Security Policy','Browser','review','Policy present; broad, missing or complex script restrictions need review.','Review script sources, nonces/hashes and third-party dependencies.');
    else add('csp','Content Security Policy','Browser','met','An enforced policy with a script/default source restriction was observed.','Manually validate all directives; this is not a CSP bypass or XSS test.');
    const fa = source('frame-ancestors');
    const xfo = first('x-frame-options').toLowerCase();
    if (fa.length===1 && /^frame-ancestors\s+('none'|'self')$/.test(fa[0])) add('frame','Frame protection','Browser','met','A restrictive CSP frame-ancestors directive was observed.','Check whether embedding is required.');
    else if (fa.length) add('frame','Frame protection','Browser','review','CSP frame-ancestors is present but requires manual review.','Check the allowed origins and any duplicate directives.');
    else if (values('x-frame-options').length===1 && ['deny','sameorigin'].includes(xfo)) add('frame','Frame protection','Browser','met','A recognized X-Frame-Options value was observed.','Consider CSP frame-ancestors for finer control.');
    else add('frame','Frame protection','Browser',xfo?'review':'missing',xfo?'Unrecognized or ambiguous frame header.':'No recognized framing restriction observed.','Use frame-ancestors or X-Frame-Options when embedding is not required.');
    const mime = first('x-content-type-options').toLowerCase();
    add('mime','MIME sniffing protection','Browser',mime==='nosniff'&&values('x-content-type-options').length===1?'met':mime?'review':'missing',mime==='nosniff'?'nosniff observed.':mime?'Unexpected value.':'No header observed.','Use nosniff and return correct Content-Type values.');
    const ref = values('referrer-policy').join(',').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean).at(-1);
    const goodRef = ['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'];
    add('referrer','Referrer policy','Privacy',goodRef.includes(ref)?'met':ref?'review':'missing',goodRef.includes(ref)?'A privacy-conscious policy was observed.':ref?'Policy requires context-specific review.':'No explicit policy observed; browser defaults may apply.','Choose an explicit policy that meets your privacy and application needs.');
    const pp=first('permissions-policy');
    const restrictive = ['camera','microphone','geolocation'].every(feature=>new RegExp('(?:^|,)\\s*'+feature+'\\s*=\\s*\\(\\s*\\)','i').test(pp));
    add('permissions','Permissions policy','Privacy',restrictive?'met':pp?'review':'missing',restrictive?'Camera, microphone and geolocation are explicitly disabled.':pp?'A policy is present; feature permissions need review.':'No Permissions-Policy header observed.','Restrict browser features your application does not use.');
    const cookies=values('set-cookie');
    if (!cookies.length) add('cookies','Cookie attributes','Privacy','not-observed','No Set-Cookie fields in this response.','Check a relevant authenticated response separately; never share real cookie values.');
    else {
      const weak=cookies.filter(c=>{
        const attributes=c.split(';').slice(1).map(x=>x.trim().toLowerCase());
        return !attributes.includes('secure')||!attributes.includes('httponly')||!attributes.some(x=>/^samesite\s*=\s*(strict|lax|none)$/.test(x));
      }).length;
      add('cookies','Cookie attributes','Privacy',weak?'review':'met',weak?weak+' of '+cookies.length+' observed cookie field(s) lack one or more explicit attributes.':cookies.length+' observed cookie field(s) include Secure, HttpOnly and SameSite.','Choose flags based on cookie purpose. Some client-readable cookies legitimately omit HttpOnly.');
    }
    const applicable = checks.filter(x=>x.state!=='not-observed');
    const met = applicable.filter(x=>x.state==='met').length;
    return {status,fields,scheme,checks,met,applicable:applicable.length,coverage:Math.round(met/applicable.length*100),missing:checks.filter(x=>x.state==='missing').length,review:checks.filter(x=>x.state==='review').length};
  }
  return {parseHeaders, analyze, demo, MAX};
});
