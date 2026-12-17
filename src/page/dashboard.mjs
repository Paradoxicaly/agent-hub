import { randomBytes, timingSafeEqual } from 'node:crypto';
import { httpError } from './server.mjs';

const localHost = host => ['127.0.0.1', 'localhost', '[::1]'].includes(host);
const lifetime = 60_000;
const probeTimeout = 10_000;
// A busy app (for example a node catching up after a restart) can answer slowly. Keep the last answer per
// dashboard and hub origin so one slow probe does not replace a working frame with the fallback text.
const framing = new Map();

async function canFrame(url, origin, fetch) {
  if (url.protocol !== 'http:' || url.hostname === '[::1]') return false;
  const key = url.origin + ' ' + origin;
  try {
    // Neither the path nor the query of an owner sign-in link belongs in a probe.
    const response = await fetch(new URL('/', url), { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(probeTimeout) });
    await response.body?.cancel();
    const policies = response.headers.get('content-security-policy')?.split(',') ?? [];
    const ancestors = policies.flatMap(policy => policy.split(';').map(value => value.trim().split(/\s+/))
      .filter(parts => parts[0].toLowerCase() === 'frame-ancestors').slice(0, 1));
    const frameable = ancestors.length ? ancestors.every(parts => parts.includes(origin)) : !response.headers.has('x-frame-options');
    framing.set(key, frameable);
    return frameable;
  } catch { return framing.get(key) ?? false; }
}

export function createDashboard({ supervisor, entryFor, fetch }) {
  const links = new Map();

  async function ownerLink(id, origin) {
    let link;
    try { link = await supervisor.dashboard(id); } catch {}
    const url = link && URL.parse(link.url);
    if (!url || !['http:', 'https:'].includes(url.protocol) || !localHost(url.hostname) ||
        (url.port || (url.protocol === 'http:' ? '80' : '443')) === new URL(origin).port) {
      throw httpError(404, 'The app dashboard is unavailable. Start the app and try again.');
    }
    return { url: link.url, frameable: await canFrame(url, origin, fetch) };
  }

  function navigationLink(entry, origin) {
    const now = Date.now();
    for (const [id, link] of links) {
      if (link.expires <= now) links.delete(id);
    }
    const { id, dashboard } = entry.manifest;
    let link = links.get(id);
    const configuration = JSON.stringify([entry.app, entry.data, dashboard, origin]);
    if (link?.configuration !== configuration) {
      link = { ticket: randomBytes(32).toString('base64url'), configuration };
      links.set(id, link);
    }
    link.expires = now + lifetime;
    return `${origin}/dashboard/${id}/${link.ticket}`;
  }

  async function navigate(req, res, path, origin) {
    const match = /^\/dashboard\/([a-z0-9-]+)\/([A-Za-z0-9_-]{43})$/.exec(path);
    const link = match && links.get(match[1]);
    const unavailable = () => httpError(404, 'Open the dashboard from the AgentHub page.');
    if (req.method !== 'GET' || !link || link.expires <= Date.now() ||
        !timingSafeEqual(Buffer.from(match[2]), Buffer.from(link.ticket))) throw unavailable();
    const entry = entryFor(match[1]);
    if (!entry || link.configuration !== JSON.stringify([entry.app, entry.data, entry.manifest.dashboard, origin])) throw unavailable();
    const target = await ownerLink(match[1], origin);
    if (req.headers['sec-fetch-dest'] === 'iframe' && !target.frameable) {
      res.removeHeader('X-Frame-Options');
      res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'self'");
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Use Open in browser to view this dashboard.');
      return;
    }
    res.writeHead(303, { Location: target.url });
    res.end();
  }
  return { ownerLink, navigationLink, navigate };
}
