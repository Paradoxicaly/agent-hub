import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createDashboard } from '../src/page/dashboard.mjs';

test('a slow dashboard probe keeps the last frame answer instead of falling back', async () => {
  const origin = 'http://127.0.0.1:4317';
  let slow = false;
  const fetch = async () => {
    if (slow) throw new DOMException('The operation timed out.', 'TimeoutError');
    return new Response(null, { headers: { 'content-security-policy': `frame-ancestors 'self' ${origin}` } });
  };
  const supervisor = { dashboard: async () => ({ url: 'http://127.0.0.1:7421/auth?t=x' }) };
  const dashboard = createDashboard({ supervisor, entryFor: () => null, fetch });
  assert.equal((await dashboard.ownerLink('slow-app', origin)).frameable, true);
  slow = true;
  assert.equal((await dashboard.ownerLink('slow-app', origin)).frameable, true);
  assert.equal((await dashboard.ownerLink('slow-app', 'http://127.0.0.1:4999')).frameable, false);
});

test('dashboard.allow: only listed browser features reach the frame, and the manifest refuses unknown ones', async () => {
  const { validateManifest } = await import('../src/manifest/validate.mjs');
  const { fixtureManifest } = await import('./helpers/fixtures.mjs');
  const { dashboardAllow } = await import('../src/page/views.mjs');
  const { frameAllow } = await import('../page/lib/embed.js');
  const base = fixtureManifest({ type: 'github', repo: 'test-owner/test-app', tag: 'v1.0.0', sha256: 'a'.repeat(64) });
  const withAllow = allow => ({ ...base, dashboard: { url: 'http://127.0.0.1:4720/', ...base.dashboard, allow } });
  assert.deepEqual(validateManifest(withAllow(['microphone', 'camera'])).errors, []);
  assert.equal(validateManifest(withAllow(['geolocation'])).ok, false);
  assert.equal(validateManifest(withAllow(['camera', 'camera'])).ok, false);
  assert.deepEqual(dashboardAllow(withAllow(['camera', 'microphone'])), ['microphone', 'camera']);
  assert.deepEqual(dashboardAllow(base), []);
  assert.deepEqual(dashboardAllow({ dashboard: { allow: ['microphone', 'usb'] } }), ['microphone']);
  assert.equal(frameAllow(['microphone', 'camera']), 'microphone *; camera *');
  assert.equal(frameAllow([]), undefined);
  assert.equal(frameAllow(['usb']), undefined);
});

test('a dashboard link whose app was uninstalled returns the unavailable 404 instead of a TypeError', async () => {
  const origin = 'http://127.0.0.1:4317';
  const fetch = async () => new Response(null, { headers: { 'content-security-policy': `frame-ancestors 'self' ${origin}` } });
  const supervisor = { dashboard: async () => ({ url: 'http://127.0.0.1:7421/auth?t=x' }) };
  let current = {
    app: 'agent-hub-demo',
    data: { port: 7421 },
    manifest: { id: 'demo', dashboard: { url: 'http://127.0.0.1:7421/' } },
  };
  const dashboard = createDashboard({ supervisor, entryFor: () => current, fetch });
  const link = dashboard.navigationLink(current, origin);
  const path = new URL(link).pathname;
  const req = { method: 'GET', headers: {} };
  let status;
  const res = { writeHead: code => { status = code; }, end: () => {}, removeHeader: () => {}, setHeader: () => {} };
  await dashboard.navigate(req, res, path, origin);
  assert.equal(status, 303);
  current = undefined;
  await assert.rejects(dashboard.navigate(req, res, path, origin),
    err => err.status === 404 && err.message === 'Open the dashboard from the AgentHub page.');
});
