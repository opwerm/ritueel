// Serves dist/ under /demo/ on a loopback port, the way the site will.
// usage: node scripts/serve.mjs [port] [--headers FILE]
//   port        0 or none = a free port; the URL is printed
//   --headers   a Cloudflare-style _headers file (site/public/_headers): the headers of its
//               /* rule are sent with every response, so the page is tried under the
//               site's own Content-Security-Policy
//   --try       serve dist-try/ under /try/ instead: the app with made-up cards
//   --site DIR  serve the whole built site in DIR (site/dist) under / instead, with the headers of its
//               _headers, the forwards of its _redirects and its not-found page. The live status is
//               not there: /api/ answers 503, and the status page keeps its snapshot
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { forwards, headerRules, headersFor } from '../../site/lib/forwards.mjs';

const args = process.argv.slice(2);
const hi = args.indexOf('--headers');
const headersFile = hi >= 0 ? args.splice(hi, 2)[1] : undefined;
const ti = args.indexOf('--try');
const tryIt = ti >= 0 && args.splice(ti, 1).length > 0;
const si = args.indexOf('--site');
const site = si >= 0 ? resolve(args.splice(si, 2)[1]) : undefined;

// The rules of a _headers file, read the way the checks of the site read it.
function siteHeaders(file) {
  const rules = headerRules(readFileSync(file, 'utf8'));
  if (!headersFor(rules, '/')['Content-Security-Policy']) throw new Error(`${file} has no Content-Security-Policy for /*`);
  return rules;
}
const rules = headersFile || site ? siteHeaders(headersFile ?? join(site, '_headers')) : new Map();
const moved = site ? forwards(readFileSync(join(site, '_redirects'), 'utf8')) : [];

const root = site ?? fileURLToPath(new URL(tryIt ? '../dist-try/' : '../dist/', import.meta.url));
const prefix = site ? '/' : tryIt ? '/try/' : '/demo/';
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2', '.xml': 'application/xml', '.txt': 'text/plain; charset=utf-8', '.wasm': 'application/wasm' };

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  const extra = headersFor(rules, url.pathname);
  if (site) {
    const forward = moved.find((f) => f.from === url.pathname);
    if (forward) {
      res.writeHead(Number(forward.status), { location: forward.to }).end();
      return;
    }
    if (url.pathname.startsWith('/api/')) {
      res.writeHead(503, { 'content-type': 'text/plain; charset=utf-8' }).end('not available here');
      return;
    }
  }
  if (!url.pathname.startsWith(prefix)) {
    res.writeHead(302, { location: prefix }).end();
    return;
  }
  let rel = decodeURIComponent(url.pathname.slice(prefix.length)) || 'index.html';
  const file = normalize(join(root, rel));
  if (!file.startsWith(root.endsWith(sep) ? root : root + sep)) {
    res.writeHead(403).end();
    return;
  }
  // Read the file, and read index.html when the path is a directory: no stat first, so there is
  // no gap between a check and the read.
  let path = file;
  let body;
  try {
    body = await readFile(path);
  } catch (e) {
    if (e?.code === 'EISDIR') {
      // The site has one address for a page, with a slash at its end.
      if (site && !url.pathname.endsWith('/')) {
        res.writeHead(307, { location: `${url.pathname.replace(/^\/+/, '/')}/${url.search}` }).end();
        return;
      }
      path = join(file, 'index.html');
      body = await readFile(path).catch(() => undefined);
    }
  }
  if (body === undefined && site) {
    const notFound = await readFile(join(site, '404.html')).catch(() => 'not found');
    res.writeHead(404, { ...extra, 'content-type': types['.html'], 'cache-control': 'no-store' }).end(notFound);
    return;
  }
  if (body === undefined) {
    res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
    return;
  }
  res.writeHead(200, { 'Cache-Control': 'no-store', ...extra, 'content-type': types[extname(path)] ?? 'application/octet-stream' }).end(body);
});

server.listen(Number(args[0] ?? 0), '127.0.0.1', () => {
  const { port } = server.address();
  console.log(`http://127.0.0.1:${port}${prefix}`);
});
