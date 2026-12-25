import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appToken, createAppApi } from '../src/notify/app-api.mjs';
import { createInbox, PENDING_LIMIT } from '../src/page/inbox.mjs';

const apps = {
  'intercom-kempt': { manifest: { id: 'intercom-kempt', name: 'Kempt', toolPrefix: 'kempt', mcp: {} } },
  'intercom-rocket': { manifest: { id: 'intercom-rocket', name: 'Rocket', toolPrefix: 'rocket', mcp: {} } },
};

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'hub-withdraw-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const inbox = createInbox({ inbox: join(dir, 'inbox.json') }, () => {});
  const secret = 'S'.repeat(43);
  const api = createAppApi({ secret, state: { read: () => ({ apps }) }, alerts: {}, machines: {}, inbox, pushInbox: async () => {},
    prefixedName: (m, n) => m.toolPrefix + '_' + n, tasksPerHour: 1000 });
  const call = (appId, path, body) => api.handle({ method: 'POST', headers: { authorization: 'Bearer ' + appToken(secret, appId) } },
    new URL('http://127.0.0.1:4317/app-api/v1' + path), async () => body);
  return { inbox, call };
}

test('an app takes back its own task before an agent picks it up; never another app\'s', async t => {
  const { inbox, call } = setup(t);
  const { id } = await call('intercom-kempt', '/tasks', { title: 'Fix 2 items', tool: 'task', args: { id: 'k1' } });
  assert.equal(inbox.read().length, 1);
  assert.deepEqual(await call('intercom-rocket', '/tasks/withdraw', { id }), { ok: true, withdrawn: false });
  assert.equal(inbox.read().length, 1, 'another app cannot take it back');
  assert.deepEqual(await call('intercom-kempt', '/tasks/withdraw', { id }), { ok: true, withdrawn: true });
  assert.equal(inbox.read().length, 0);
  assert.equal(inbox.read(true).find(item => item.id === id).delivery, 'removed', 'the page shows it as removed');

  const second = await call('intercom-kempt', '/tasks', { title: 'Fix 1 item', tool: 'task', args: { id: 'k2' } });
  inbox.take();
  assert.deepEqual(await call('intercom-kempt', '/tasks/withdraw', { id: second.id }), { ok: true, withdrawn: false, delivery: 'seen' },
    'a task an agent already picked up stays; the app answers its tool call');
  await assert.rejects(call('intercom-kempt', '/tasks/withdraw', { id: '../x' }), e => e.status === 400);
});

test('the inbox refuses new requests at its pending limit and keeps every waiting one', async t => {
  const { inbox, call } = setup(t);
  for (let i = 0; i < PENDING_LIMIT; i++) inbox.enqueue({ text: 'request ' + i, appId: null });
  await assert.rejects(call('intercom-kempt', '/tasks', { title: 'One more', tool: 'task', args: {} }), e => e.status === 429);
  assert.throws(() => inbox.enqueue({ text: 'one more', appId: null }), e => e.status === 429);
  assert.equal(inbox.read().length, PENDING_LIMIT);
  inbox.remove(inbox.read()[0].id);
  await call('intercom-kempt', '/tasks', { title: 'Now it fits', tool: 'task', args: {} });
  assert.equal(inbox.read().length, PENDING_LIMIT);
});

test('the page removing a request an agent already claimed records it as removed, never as agent-handled', async t => {
  const { inbox } = setup(t);
  const queued = inbox.enqueue({ text: 'queued then removed', appId: null });
  inbox.remove(queued.id);
  assert.equal(inbox.read(true).find(item => item.id === queued.id).delivery, 'removed');

  const claimed = inbox.enqueue({ text: 'claimed then removed', appId: null });
  inbox.take();
  inbox.remove(claimed.id);
  const entry = inbox.read(true).find(item => item.id === claimed.id);
  assert.equal(entry.delivery, 'removed');
  assert.ok(entry.removedAt);
  assert.equal(entry.handledAt, undefined);

  const dealt = inbox.enqueue({ text: 'claimed then acknowledged', appId: null });
  inbox.take();
  inbox.acknowledge([dealt.id]);
  assert.equal(inbox.read(true).find(item => item.id === dealt.id).delivery, 'handled', 'an agent acknowledgement is still handled');
});
