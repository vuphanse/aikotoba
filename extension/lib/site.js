// URL helpers shared by the background worker, the content script and the tests.
// Works as a classic script (sets globalThis.aikotobaSite) and as a CommonJS module.
(function (root) {
  'use strict';

  // A small list of two-label public suffixes and shared hosting domains, so that
  // "a.example.co.uk" and "b.example.co.uk" count as one site but "x.github.io" and
  // "y.github.io" do not. This is only used for UI decisions (save prompts, the
  // "never for this site" list); aikotoba itself decides which logins may be filled.
  const MULTI = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
    'co.nz', 'net.nz', 'org.nz', 'co.kr', 'or.kr', 'com.br', 'com.cn', 'net.cn', 'org.cn', 'com.tw',
    'com.hk', 'co.in', 'co.za', 'com.mx', 'com.sg', 'com.tr', 'co.il', 'com.ar', 'co.id', 'com.my',
    'com.vn', 'com.ph', 'co.th', 'com.pl', 'com.ua',
    'github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'web.app',
    'firebaseapp.com', 'appspot.com', 'blogspot.com', 'azurewebsites.net', 'cloudfront.net',
    'workers.dev', 'myshopify.com', 'onrender.com', 'fly.dev', 'glitch.me', 'surge.sh',
    'ngrok.io', 'ngrok-free.app', 'r2.dev', 'amplifyapp.com', 'azurestaticapps.net', 'wixsite.com',
    'readthedocs.io', 'gitbook.io', 'notion.site', 'webflow.io', 'framer.app', 'replit.app',
  ]);

  /** The URL if it is an http or https URL, else null. */
  function parseWebUrl(url) {
    if (typeof url !== 'string' || url.length > 8192) return null;
    let u;
    try {
      u = new URL(url);
    } catch {
      return null;
    }
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  }

  function isIp(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  }

  /** The registrable domain ("site") of a web URL, with ":port" for a non-default port, or null. */
  function siteOf(url) {
    const u = parseWebUrl(url);
    if (!u) return null;
    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (!host) return null;
    // Another port is another server, so another site (u.port is '' for the default port).
    const port = u.port ? ':' + u.port : '';
    if (isIp(host)) return host + port;
    const labels = host.split('.');
    if (labels.length <= 2) return host + port;
    const lastTwo = labels.slice(-2).join('.');
    let take = MULTI.has(lastTwo) ? 3 : 2;
    // Buckets on Amazon S3: name.s3.amazonaws.com and name.s3.<region>.amazonaws.com.
    if (lastTwo === 'amazonaws.com' && labels.includes('s3')) take = labels.length - labels.indexOf('s3') + 1;
    return labels.slice(-Math.min(take, labels.length)).join('.') + port;
  }

  function sameSite(a, b) {
    const sa = siteOf(a);
    return sa !== null && sa === siteOf(b);
  }

  /** Host without a leading "www.", with a non-default port, for display. */
  function displayHost(url) {
    const u = parseWebUrl(url);
    return u ? u.hostname.replace(/^www\./, '') + (u.port ? ':' + u.port : '') : '';
  }

  function isInsecure(url) {
    const u = parseWebUrl(url);
    return !!u && u.protocol === 'http:';
  }

  const api = { parseWebUrl, siteOf, sameSite, displayHost, isInsecure };
  root.aikotobaSite = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
