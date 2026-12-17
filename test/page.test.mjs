import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { request } from 'node:http';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { readFile, rm, stat, writeFile } from 'node:fs/promises';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { startDaemon } from '../src/daemon/index.mjs';
import { openPage } from '../src/page/open.mjs';
import { app, cli, connectAgent, eventually, temporary } from './support.mjs';
import { activateFixture, api, call, echoId, echoPath, eventReader, location, ok, openFixture, post, stageFixture } from './helpers/page-fixture.mjs';

test('local HTTP auth, static files, next port, private token rotation and open', async t => {
  const taken = await openFixture(t, (_req, res) => res.end());
  const page = await activateFixture(t, { pageOptions: { defaultPort: taken } });
  assert.ok(page.port > taken);
  assert.equal(Buffer.from(page.token, 'base64url').length, 32);
  if (process.platform !== 'win32') {
    assert.equal((await stat(page.paths.pageToken)).mode & 0o777, 0o600);
  }
  const shell = await fetch(page.origin + '/');
  assert.equal(shell.status, 200);
  assert.match(await shell.text(), /<title>AgentHub<\/title>/);
  assert.match(shell.headers.get('content-security-policy'), /script-src 'self'.*frame-ancestors 'none'/);
  assert.equal(shell.headers.get('referrer-policy'), 'no-referrer');
  for (const path of ['/app.js', '/styles.css', '/assets/agenthub-mark.svg', '/assets/agenthub-logo-dark.svg', '/assets/agenthub-logo-light.svg', '/assets/trac-t-logo.svg', '/vendor/preact.mjs']) {
    const asset = await fetch(page.origin + path);
    assert.equal(asset.status, 200, path);
    await asset.body.cancel();
  }
  for (const path of ['/dev/mock-server.mjs', '/%2e%2e/page.token', '/API.md']) {
    assert.equal((await fetch(page.origin + path)).status, 404);
  }
  for (const token of ['', 'bad', 'z'.repeat(43)]) {
    const denied = await fetch(page.origin + '/api/state', { headers: token ? { 'X-Hub-Token': token } : {} });
    assert.equal(denied.status, 401);
    assert.equal(denied.headers.get('cache-control'), 'no-store');
    assert.equal(denied.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(![...denied.headers.keys()].some(name => name.startsWith('access-control-')));
  }
  const query = '?token=' + encodeURIComponent(page.token);
  assert.equal((await fetch(page.origin + '/api/state' + query)).status, 401);
  for (const [host, status] of [[`localhost:${page.port}`, 200], ['foreign.invalid', 421]]) {
    const code = await new Promise((resolve, reject) => {
      request(page.origin + '/api/state', { headers: { Host: host, 'X-Hub-Token': page.token } }, res => {
        res.resume();
        resolve(res.statusCode);
      }).on('error', reject).end();
    });
    assert.equal(code, status);
  }
  const path = '/api/inbox';
  const action = { method: 'POST', data: { text: 'This is a fixture request.' } };
  assert.equal((await api(page, path, { ...action, headers: { Origin: 'http://other.invalid' } })).status, 403);
  assert.equal((await api(page, path, { ...action, headers: { 'X-Hub-Token': '' } })).status, 401);
  assert.equal((await api(page, path, { ...action, headers: { 'Content-Type': 'text/plain' } })).status, 415);
  assert.deepEqual(await ok(page, path), []);

  const denied = await cli(page.paths, 'open', '--print');
  assert.equal(denied.code, 1);
  assert.equal(denied.stdout, '');
  assert.match(denied.stderr, /interactive terminal/);
  const options = { input: { isTTY: true }, output: { isTTY: true, write() {} } };
  await openPage(page.paths, { ...options, print: true, output: {
    isTTY: true, write: text => assert.ok(text === page.origin + '/#t=' + page.token + '\n'),
  } });
  for (const [platform, executable] of [['darwin', 'open'], ['linux', 'xdg-open'], ['win32', 'cmd.exe']]) {
    await openPage(page.paths, { ...options, platform, execute: async argv => {
      assert.equal(argv[0], executable);
      assert.ok(argv.at(-1).includes(page.origin + '/#t=' + page.token));
      return { code: 0 };
    } });
  }
  await page.daemon.close();
  const daemon = await startDaemon({ paths: page.paths, keychain: { get: async () => undefined }, pageOptions: { defaultPort: 0 },
    installFactory: async () => ({ updates: async () => [] }) });
  page.cleanup.push(() => daemon.close());
  const next = await location(page.paths);
  assert.ok(next.token !== page.token, 'A new daemon must rotate the owner token.');
  assert.equal((await api({ ...next, token: page.token }, '/api/state')).status, 401);
});

test('app lifecycle, panels, owner dashboard, logs, settings and activity without an agent', async t => {
  const page = await activateFixture(t);
  const event = await eventReader(page);
  const initial = await event('state');
  assert.deepEqual(initial.agents, []);
  assert.equal(initial.apps[0].phase, 'Stopped');
  assert.deepEqual(await ok(page, '/api/approvals'), []);
  assert.equal((await api(page, '/api/app/missing')).status, 404);

  await writeFile(join(page.echo.data, 'start-delay'), '');
  assert.equal((await post(page, echoPath + '/start')).ok, true);
  await event('state', state => state.apps[0].phase === 'Starting');
  const running = await event('state', state => state.apps[0].running);
  assert.deepEqual(running.apps[0].keyNumber, { label: 'Peers', value: 4 });
  assert.ok((await readFile(join(page.echo.data, 'hub-origin'), 'utf8')) === page.origin);

  const detail = await ok(page, echoPath);
  assert.equal(detail.mcp, 'ok');
  assert.equal(detail.tools, 3);
  assert.equal(detail.publisher, 'Fixture Publisher');
  assert.equal(detail.dataDir, page.echo.data);
  assert.deepEqual(detail.secrets, [{ env: 'ECHO_TOKEN', label: 'Fixture token', set: false }]);
  assert.deepEqual(detail.status.details, { public: true });
  assert.equal(detail.status.dashboard, undefined);
  assert.deepEqual(detail.panels.map(panel => panel.title), ['Peers', 'Echo result', 'Peer data']);
  assert.deepEqual(detail.panels[0].data, { value: 4 });
  assert.equal(detail.panels[1].data.items[0].title, 'Panel arguments arrived.');
  assert.equal(detail.panels[2].data.rows[0].label, 'Fixture peer');
  assert.ok(detail.logsTail.some(line => line.msg.includes('echo app started')));
  const link = new URL(detail.dashboardUrl);
  assert.equal(link.origin, page.origin);
  assert.match(link.pathname, /^\/dashboard\/echo-app\//);
  const fallback = await fetch(link, { headers: { 'Sec-Fetch-Dest': 'iframe' } });
  assert.match(await fallback.text(), /Open in browser/);
  const navigation = await fetch(link, { redirect: 'manual' });
  assert.equal(navigation.status, 303);
  assert.ok(navigation.headers.get('location') === page.dashboardUrl);
  assert.ok((await ok(page, echoPath + '/dashboard')).url === page.dashboardUrl);
  assert.equal((await ok(page, echoPath + '/dashboard')).frameable, false);
  page.allowFrame(page.origin);
  assert.equal((await ok(page, echoPath + '/dashboard')).frameable, true);
  assert.equal(page.probes(), 5);
  assert.equal((await api({ ...page, token: '' }, echoPath + '/dashboard')).status, 401);

  assert.equal((await post(page, echoPath + '/call', { tool: 'echo', args: { text: 'hello' } })).ok, true);
  assert.equal((await api(page, echoPath + '/call', { method: 'POST', data: { tool: 'echo_ping' } })).status, 409);
  const activity = await event('activity', row => row.text.includes('You ran'));
  assert.equal(activity.kind, 'user');
  assert.equal(activity.appId, echoId);
  const filtered = await ok(page, '/api/activity?kind=user,money&appId=' + echoId + '&limit=1');
  assert.deepEqual(filtered, [activity]);

  const updated = await post(page, echoPath + '/settings', { autostart: true, moneyApproval: 'ask', hold: false });
  assert.deepEqual(updated.settings, { autostart: true, moneyApproval: 'ask', hold: false });
  await writeFile(join(page.echo.data, 'blocked'), '');
  const stopPath = echoPath + '/stop';
  const denied = await api(page, stopPath, { method: 'POST', data: {} });
  assert.equal(denied.status, 409);
  assert.equal(denied.data.blocked, true);
  assert.equal(denied.data.canForce, false);
  assert.match(denied.data.guard, /unfinished work/);
  await rm(join(page.echo.data, 'blocked'));
  assert.equal((await post(page, stopPath)).ok, true);
  assert.equal((await ok(page, '/api/state')).apps[0].running, false);
});

test('dashboard navigation obtains a fresh owner ticket for each open', async t => {
  const page = await activateFixture(t, { dashboardTicket: true });
  const command = await post(page, echoPath + '/start');
  assert.equal(command.ok, true);
  const detail = await eventually(async () => {
    const view = await ok(page, echoPath);
    return view.dashboardUrl && view;
  }, 'The fixture dashboard did not appear.');
  const direct = await ok(page, echoPath + '/dashboard');
  const first = await fetch(detail.dashboardUrl, { redirect: 'manual' });
  const next = await fetch(detail.dashboardUrl, { redirect: 'manual' });
  assert.equal(first.status, 303);
  assert.equal(next.status, 303);
  const targets = [direct.url, first.headers.get('location'), next.headers.get('location')];
  const candidates = targets.map(target => new URL(target).searchParams.get('t'));
  assert.ok(candidates.every(Boolean));
  assert.equal(new Set(candidates).size, candidates.length);
  const agent = await connectAgent(page.paths, 'Dashboard fixture');
  page.cleanup.push(() => agent.close());
  const status = JSON.stringify((await call(agent, 'hub_status')).structuredContent);
  assert.ok(candidates.every(ticket => !status.includes(ticket)));
});

test('library sources, update controls, prompts, connector state and inbox use real hub data', async t => {
  const page = await activateFixture(t);
  const event = await eventReader(page);
  await event('state');
  const library = await ok(page, '/api/library');
  assert.deepEqual(library.map(({ id, publisher, installed, trust }) => ({ id, publisher, installed, trust })),
    [{ id: echoId, publisher: 'Fixture Publisher', installed: true, trust: 'verified' }]);
  const [builtIn] = await ok(page, '/api/sources');
  assert.equal(builtIn.builtIn, true);
  assert.equal(builtIn.count, 1);
  assert.equal((await api(page, '/api/sources/trac', { method: 'DELETE' })).status, 400);
  const { source } = await post(page, '/api/sources', { url: 'local:' + app });
  assert.equal(source.trust, 'community');
  assert.equal((await ok(page, '/api/sources')).find(item => item.id === source.id).count, 1);
  await ok(page, '/api/sources/' + source.id, { method: 'DELETE' });
  assert.equal((await ok(page, '/api/sources')).length, 1);
  assert.equal((await api(page, '/api/sources', { method: 'POST', data: { url: 'invalid' } })).status, 400);

  const [update] = await ok(page, '/api/updates');
  assert.deepEqual(update, { id: echoId, name: 'Echo', from: '1.0.0', to: '1.1.0', security: true, breaking: false,
    notes: [{ kind: 'security', text: 'Security fixes for the fixture.' }, { kind: 'new', text: 'Added a fixture check.' }],
    compat: 'Works with the existing test peers.' });
  await post(page, '/api/updates/' + echoId + '/hold');
  await event('update');
  assert.deepEqual(await ok(page, '/api/updates'), []);
  assert.equal((await ok(page, echoPath)).settings.hold, true);
  await post(page, echoPath + '/settings', { hold: false });
  await post(page, '/api/updates/' + echoId + '/skip');
  assert.deepEqual(await ok(page, '/api/updates'), []);
  for (const action of ['install', 'update', 'uninstall']) {
    const { text } = await ok(page, `/api/prompt?action=${action}&id=${echoId}`);
    assert.match(text, /hub_/);
  }
  const connections = await ok(page, '/api/connect');
  const bin = fileURLToPath(new URL('../bin/agent-hub.mjs', import.meta.url));
  const run = process.execPath + ' ' + bin + ' mcp';
  for (const [target, agent, command] of [
    ['claude', 'Claude Code', 'claude mcp add agent-hub -- ' + run],
    ['codex', 'Codex', 'codex mcp add agent-hub -- ' + run],
    ['desktop', 'Claude Desktop', JSON.stringify({ mcpServers: { 'agent-hub': { command: process.execPath, args: [bin, 'mcp'] } } })],
  ]) {
    assert.equal(connections.find(connection => connection.agent === agent)?.command, command);
    const result = await cli(page.paths, 'connect', target);
    assert.equal(result.code, 0);
    assert.equal(result.stdout, command + '\n');
    assert.equal(result.stderr, '');
  }

  const kept = await post(page, '/api/inbox', { appId: echoId, text: 'Read the fixture status.' });
  const deleted = await post(page, '/api/inbox', { text: 'Remove this request.' });
  await ok(page, '/api/inbox/' + deleted.id, { method: 'DELETE' });
  const queued = await ok(page, '/api/inbox');
  assert.equal(queued.length, 1);
  assert.equal(queued[0].id, kept.id);
  const agent = await connectAgent(page.paths, 'Fixture Desktop');
  page.cleanup.push(() => agent.close());
  const connected = await event('state', value => value.agents.length === 1);
  assert.equal(connected.agents[0].name, 'Fixture Desktop');
  assert.equal(connected.agents[0].kind, 'extension');
  assert.ok(connected.agents[0].tools > 3);
  assert.ok(Date.parse(connected.agents[0].connectedAt));
  const { items: seen } = (await call(agent, 'hub_inbox')).structuredContent;
  assert.ok(Date.parse(seen[0].seenAt));
  assert.deepEqual(seen, [{ ...queued[0], delivery: 'seen', seenAt: seen[0].seenAt }]);
  assert.deepEqual((await call(agent, 'hub_inbox')).structuredContent.items, []);
  assert.deepEqual(await ok(page, '/api/inbox'), []);
  await event('state', value => value.agents.length === 1 && value.inbox === 0);
  const status = (await call(agent, 'hub_status')).structuredContent;
  assert.equal(status.apps[0].details.dashboard, undefined);
  await agent.close();
  await event('state', value => value.agents.length === 0);
});

test('connect prints without creating a hub home or running a daemon', async t => {
  const { home } = await temporary(t);
  const paths = { home: join(home, 'unused') };
  assert.equal((await cli(paths, 'connect', 'claude')).code, 0);
  assert.equal((await cli(paths, 'connect', 'invalid')).code, 1);
  await assert.rejects(stat(paths.home), { code: 'ENOENT' });
});

test('money approval is settled once by whichever owner response arrives first', async t => {
  const page = await activateFixture(t);
  const event = await eventReader(page);
  await post(page, echoPath + '/settings', { moneyApproval: 'ask' });
  let elicited;
  let cancellation;
  let answer;
  const agent = await connectAgent(page.paths, 'Approval fixture', { capabilities: { elicitation: {} } }, client => {
    client.setRequestHandler(ElicitRequestSchema, ({ params }, extra) => {
      elicited = params.message;
      extra.signal.addEventListener('abort', () => { cancellation = extra.signal.reason; }, { once: true });
      return answer.promise;
    });
  });
  page.cleanup.push(() => agent.close());

  answer = Promise.withResolvers();
  const viaPage = call(agent, 'echo_ping', { amount: '21', unit: 'TNK' });
  const [first] = await eventually(async () => {
    const items = await ok(page, '/api/approvals');
    return items.length && elicited ? items : undefined;
  }, 'Both approval paths did not open.');
  assert.deepEqual(first.amount, { value: '21', unit: 'TNK' });
  await event('approval', item => item.id === first.id);
  const firstPath = '/api/approvals/' + first.id;
  assert.equal((await post(page, firstPath, { approve: true })).ok, true);
  await eventually(() => cancellation, 'The competing MCP prompt did not close.');
  assert.match(String(cancellation), /already answered/i);
  answer.resolve({ action: 'accept', content: { approve: false } });
  assert.equal((await viaPage).content[0].text, 'pong');
  assert.equal((await api(page, firstPath, { method: 'POST', data: { approve: false } })).status, 409);
  await event('approval', item => item.id === first.id && item.done === true);

  elicited = undefined;
  answer = Promise.withResolvers();
  const viaMcp = call(agent, 'echo_ping');
  const [second] = await eventually(async () => {
    const items = await ok(page, '/api/approvals');
    return items.length && elicited ? items : undefined;
  }, 'The second approval did not open.');
  answer.resolve({ action: 'decline' });
  assert.equal((await viaMcp).isError, true);
  const already = await api(page, '/api/approvals/' + second.id, { method: 'POST', data: { approve: true } });
  assert.equal(already.status, 409);
  assert.match(already.data.message, /already answered/i);
  assert.deepEqual(await ok(page, '/api/approvals'), []);
});

test('generic panel data, tabs and live action confirmations pass through the page API', async t => {
  const tabs = [{ id: 'node', label: 'Node', count: 0, tone: 'bad' }];
  const page = await activateFixture(t, { tabs, panels: [
    { type: 'kv', title: 'Node facts', tab: 'node', source: { status: 'generic.facts' } },
    { type: 'status', title: 'Validator', tab: 'node', wide: true, source: { status: 'generic.validator' } },
    { type: 'checks', title: 'Checks', source: { status: 'generic.checks' } },
    { type: 'form', title: 'Job', source: { status: 'generic.form' } },
    { type: 'list', title: 'Tasks', source: { status: 'generic.list' } },
  ] });
  const spend = {
    label: 'Spend', tool: 'echo_ping', args: { amount: '0.33', unit: 'TNK' },
    money: { value: 0.33, unit: 'TNK', text: 'Spend 0.33 TNK.' },
  };
  const plain = { label: 'Proceed', tool: 'echo', args: { text: 'plain' }, confirm: 'Proceed?' };
  const disabled = { label: 'Blocked', tool: 'echo', args: { text: 'blocked' }, disabled: 'It is still busy.' };
  const fixturePath = join(page.echo.data, 'fixture-status.json');
  const fixture = JSON.parse(await readFile(fixturePath));
  fixture.generic = {
    facts: { items: [{ label: 'Peers', value: 4 }] },
    validator: { state: 'ready', label: 'Ready', action: spend },
    checks: { items: [{ id: 'sync', label: 'Sync', state: 'pass', tab: 'node' }] },
    form: { fields: [], submit: { label: 'Queue', to: 'inbox', template: 'Queue the job.' },
      layout: 'row', meter: { label: 'Budget', value: 10, ratio: 0.5 } },
    list: { items: [{ title: 'Tasks', actions: [plain, disabled] }] },
  };
  const save = () => writeFile(fixturePath, JSON.stringify(fixture));
  await save();
  const summary = (await ok(page, '/api/state')).apps[0];
  assert.deepEqual(summary.tabs, tabs);
  assert.deepEqual(summary.panels.find(panel => panel.title === 'Validator'),
    { type: 'status', title: 'Validator', tab: 'node', wide: true });
  const detail = await ok(page, echoPath);
  assert.deepEqual(detail.tabs, tabs);
  assert.deepEqual(detail.panels.slice(-5), [
    { type: 'kv', title: 'Node facts', tab: 'node', data: fixture.generic.facts },
    { type: 'status', title: 'Validator', tab: 'node', wide: true, data: fixture.generic.validator },
    { type: 'checks', title: 'Checks', data: fixture.generic.checks },
    { type: 'form', title: 'Job', data: fixture.generic.form },
    { type: 'list', title: 'Tasks', data: { items: [{ ...fixture.generic.list.items[0], text: '' }] } },
  ]);

  const callPanel = (action, confirm) => api(page, echoPath + '/call', {
    method: 'POST', data: { tool: action.tool, args: action.args, confirm },
  });
  const consent = { value: '0.33', unit: 'TNK' };
  for (const policy of ['agent', 'ask']) {
    await post(page, echoPath + '/settings', { moneyApproval: policy });
    assert.match((await callPanel(spend)).data.message, /Confirm 0.33 TNK/);
    assert.equal((await callPanel(spend, { ...consent, unit: 'USD' })).status, 409);
    assert.equal((await callPanel(spend, { ...consent, value: ['0.33'] })).status, 409);
    assert.equal((await callPanel({ ...spend, args: { amount: '100', unit: 'TNK' } }, consent)).status, 409);
    assert.deepEqual(await callPanel(spend, consent), { status: 200, data: { ok: true, message: 'pong' } });
    assert.deepEqual(await ok(page, '/api/approvals'), []);
  }
  assert.equal((await callPanel(plain)).status, 409);
  assert.equal((await callPanel(plain, true)).data.ok, true);
  assert.deepEqual(await callPanel(disabled, true),
    { status: 409, data: { ok: false, message: disabled.disabled } });
  fixture.generic.validator.action.money.value = '0.50';
  await save();
  assert.match((await callPanel(spend, consent)).data.message, /Confirm 0.50 TNK/);
  const activity = await ok(page, '/api/activity?kind=money');
  assert.deepEqual(activity.map(({ text, amount }) => ({ text, amount })),
    Array.from({ length: 2 }, () => ({ text: 'You ran echo_ping.', amount: '0.33 TNK' })));

  // A form may submit straight to its declared tool with the field values, but never to a money tool.
  fixture.generic.form.submit = { label: 'Run', to: 'tool', tool: 'echo' };
  await save();
  assert.equal((await callPanel({ tool: 'echo', args: { text: 'from the form' } })).data.ok, true);
  fixture.generic.form.submit = { label: 'Run', to: 'tool', tool: 'echo_ping' };
  await save();
  assert.equal((await callPanel({ tool: 'echo_ping', args: { amount: '5', unit: 'TNK' } }, { value: '5', unit: 'TNK' })).status, 409);
  // With a declared amount field, the owner's confirm must equal the submitted amount.
  fixture.generic.form.submit.money = { field: 'amount', unit: 'TNK', text: 'Spend {amount} TNK.' };
  await save();
  const typed = { tool: 'echo_ping', args: { amount: '5', unit: 'TNK' } };
  assert.match((await callPanel(typed)).data.message, /Confirm 5 TNK/);
  assert.equal((await callPanel(typed, { value: '4', unit: 'TNK' })).status, 409);
  assert.deepEqual(await callPanel(typed, { value: '5', unit: 'TNK' }), { status: 200, data: { ok: true, message: 'pong' } });
});

test('the install sheet accepts owner consent for the exact scanned and reviewed release', async t => {
  const page = await activateFixture(t);
  const { manifest, ref } = await stageFixture(page, undefined, { permissions: { system: ['network'] } });
  const event = await eventReader(page);
  const agent = await connectAgent(page.paths, 'Review fixture');
  page.cleanup.push(() => agent.close());

  const planned = await call(agent, 'hub_install_plan', { ref });
  assert.equal(planned.isError, undefined, planned.content[0].text);
  const { stagingId, systemNotes } = planned.structuredContent;
  assert.match(systemNotes?.[0], /system network helper.*administrator approval/);
  const route = '/api/installs/' + stagingId;
  const confirm = options => api(page, route + '/confirm', { method: 'POST', data: options });
  await event('install', item => item.stagingId === stagingId && item.step === 'scan');
  assert.equal((await confirm({ acceptWarnings: true })).status, 409);
  assert.equal((await ok(page, route)).fetch.status, 'done');
  const report = await call(agent, 'hub_security_scan', { stagingId });
  assert.notEqual(report.structuredContent?.status, 'fail', JSON.stringify(report.structuredContent?.findings));
  assert.equal(report.isError, undefined, report.content[0].text);
  await event('install', item => item.stagingId === stagingId && item.step === 'review');
  const reviewed = await call(agent, 'hub_submit_review', { stagingId, review: {
    verdict: 'warn', summary: 'Review this fixture warning.', checked: ['cli.mjs'], findings: [],
  } });
  assert.equal(reviewed.isError, undefined, reviewed.content[0].text);
  const ready = await ok(page, route);
  assert.equal(ready.ready, true);
  assert.deepEqual(ready.permissions.systemNotes, systemNotes);
  assert.equal(ready.review.agent, 'Review fixture');
  assert.equal((await confirm({ userConfirmed: true })).status, 409);
  const unapproved = await call(agent, 'hub_confirm_install', { stagingId, acceptWarnings: true });
  assert.equal(unapproved.isError, true);
  assert.match(unapproved.content[0].text, /explicitly confirm/i);
  assert.equal((await api(page, '/api/app/' + manifest.id)).status, 404);

  assert.equal((await confirm({ acceptWarnings: true })).status, 200);
  const confirmedViaAgent = await call(agent, 'hub_confirm_install', { stagingId });
  assert.equal(confirmedViaAgent.isError, undefined, confirmedViaAgent.content[0].text);
  assert.equal(confirmedViaAgent.structuredContent.manifest.id, manifest.id);
  for (const step of ['confirm', 'start', 'done']) {
    await event('install', item => item.stagingId === stagingId && item.step === step);
  }
  const installed = await ok(page, '/api/app/' + manifest.id);
  assert.equal(installed.running, true);
  assert.deepEqual(installed.permissions.systemNotes, systemNotes);
  assert.equal((await ok(page, route)).step, 'done');
});

test('page consent can finish through MCP and becomes stale if the review changes', async t => {
  const page = await activateFixture(t, { newPublisher: true });
  const event = await eventReader(page);
  await event('state');
  const agent = await connectAgent(page.paths, 'Publisher fixture');
  page.cleanup.push(() => agent.close());
  const plan = await call(agent, 'hub_update_plan', { id: echoId });
  assert.equal(plan.isError, undefined, plan.content[0].text);
  assert.equal(plan.structuredContent.publisherKeyChanged, true);
  await event('install', item => item.id === echoId && item.step === 'fetch');
  const { stagingId } = plan.structuredContent;
  const scan = await call(agent, 'hub_security_scan', { stagingId });
  assert.equal(scan.structuredContent.status, 'pass');
  const review = async summary => {
    const result = await call(agent, 'hub_submit_review', { stagingId, review: {
      verdict: 'pass', summary, checked: ['cli.mjs', 'server.mjs'], findings: [],
    } });
    assert.equal(result.isError, undefined, result.content[0].text);
  };
  const confirmation = '/api/installs/' + stagingId + '/confirm';
  const agentConfirm = () => call(agent, 'hub_confirm_update', { stagingId, acceptNewPublisherKey: true });
  await review('Checked the first report.');
  assert.match((await agentConfirm()).content[0].text, /explicitly confirm/);
  assert.match((await post(page, confirmation)).message, /approval was saved/);
  assert.equal((await ok(page, echoPath)).version, '1.0.0');
  await review('Changed the review after the owner read it.');
  assert.match((await agentConfirm()).content[0].text, /explicitly confirm/);
  assert.match((await post(page, confirmation)).message, /approval was saved/);
  const installed = await agentConfirm();
  assert.equal(installed.isError, undefined, installed.content[0].text);
  assert.equal(installed.structuredContent.version, '1.1.0');
  assert.equal((await ok(page, echoPath)).version, '1.1.0');
});

test('open --print starts a real daemon when needed and leaves redirected output empty', async t => {
  const { paths, cleanup } = await temporary(t);
  cleanup.push(() => cli(paths, 'stop'));
  const refused = await cli(paths, 'open', '--print');
  assert.equal(refused.stdout, '');
  assert.equal(JSON.parse((await cli(paths, 'status')).stdout).running, false);
  let printed;
  await openPage(paths, { print: true, input: { isTTY: true }, output: { isTTY: true, write: text => { printed = text; } } });
  assert.ok(printed === (await location(paths)).origin + '/#t=' + (await location(paths)).token + '\n');
  assert.equal(JSON.parse((await cli(paths, 'status')).stdout).running, true);
});

test('a required secret that is not set blocks the confirmation before anything is installed', async t => {
  const stored = new Map();
  let unavailable = false;
  const keychain = { get: async (app, env, { required } = {}) => {
    if (required && unavailable) throw new Error('The system keychain is unavailable.');
    return stored.get(app + '/' + env);
  } };
  const page = await activateFixture(t, { keychain });
  const { manifest, ref } = await stageFixture(page, 'Secret fixture', { secrets: [{ env: 'FIXTURE_PASSWORD', label: 'Wallet password', required: true }] });
  const agent = await connectAgent(page.paths, 'Secret fixture agent');
  page.cleanup.push(() => agent.close());
  const planned = await call(agent, 'hub_install_plan', { ref });
  const { stagingId, setup } = planned.structuredContent;
  assert.deepEqual(setup.secrets, [{ env: 'FIXTURE_PASSWORD', label: 'Wallet password', command: `agent-hub secret set ${manifest.id} FIXTURE_PASSWORD` }]);
  await call(agent, 'hub_security_scan', { stagingId });
  const reviewed = await call(agent, 'hub_submit_review', { stagingId, review: { verdict: 'pass', summary: 'Fixture.', checked: ['cli.mjs'], findings: [] } });
  assert.equal(reviewed.isError, undefined, reviewed.content[0].text);
  const route = '/api/installs/' + stagingId;
  assert.deepEqual((await ok(page, route)).missingSecrets, [{ env: 'FIXTURE_PASSWORD', label: 'Wallet password' }]);
  const refused = await api(page, route + '/confirm', { method: 'POST', data: { acceptWarnings: true } });
  assert.equal(refused.status, 409);
  assert.match(JSON.stringify(refused.data), /agent-hub secret set page-install-fixture FIXTURE_PASSWORD/);
  const byAgent = await call(agent, 'hub_confirm_install', { stagingId, userConfirmed: true, acceptWarnings: true });
  assert.equal(byAgent.isError, true);
  assert.match(byAgent.content[0].text, /Wallet password/);
  assert.equal((await api(page, '/api/app/' + manifest.id)).status, 404);

  unavailable = true;
  const noKeychain = await api(page, route + '/confirm', { method: 'POST', data: { acceptWarnings: true } });
  assert.equal(noKeychain.status, 409);
  assert.match(JSON.stringify(noKeychain.data), /keychain is unavailable/);
  const noKeychainByAgent = await call(agent, 'hub_confirm_install', { stagingId, userConfirmed: true, acceptWarnings: true });
  assert.equal(noKeychainByAgent.isError, true);
  assert.match(noKeychainByAgent.content[0].text, /keychain is unavailable/);
  assert.equal((await api(page, '/api/app/' + manifest.id)).status, 404);

  unavailable = false;
  stored.set(manifest.id + '/FIXTURE_PASSWORD', 'set in the terminal');
  assert.deepEqual((await ok(page, route)).missingSecrets, []);
  const done = await call(agent, 'hub_confirm_install', { stagingId, userConfirmed: true, acceptWarnings: true });
  assert.equal(done.isError, undefined, done.content[0].text);
});

// The page's dev mock (page/dev) drives the screenshots and the mock browser flows; keep its library and sources
// routes on the contract in page/API.md.
test('the page mock follows the sources, add-app, trust and icon contract', async t => {
  const mock = fileURLToPath(new URL('../page/dev/mock-server.mjs', import.meta.url));
  const child = spawn(process.execPath, [mock, '--port', '0', '--token', 'tok', '--fast'], { stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => child.kill());
  const [line] = await once(child.stdout, 'data');
  const base = /http:\/\/127\.0\.0\.1:\d+/.exec(String(line))[0];
  const send = async (path, method = 'GET', body) => {
    const res = await fetch(base + path, { method, headers: { 'X-Hub-Token': 'tok', 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return { status: res.status, data: await res.json() };
  };
  const library = (await send('/api/library')).data;
  assert.deepEqual([...new Set(library.map(row => row.trust))].sort(), ['community', 'reviewed', 'verified']);
  for (const row of library) {
    assert.equal(row.iconKey, row.sourceId + '/' + row.id);
    assert.equal(typeof row.revoked, 'boolean');
    if (row.trust === 'reviewed') assert.equal(row.trustLabel, 'Reviewed by Trac');
    if (row.revoked) assert.equal(typeof row.revocation.reason, 'string');
  }
  const icons = (await send('/api/icons')).data;
  assert.match(icons['trac-reviewed/kite-notes'], /^data:image\/svg\+xml;base64,/);

  const sources = (await send('/api/sources')).data;
  for (const source of sources) {
    assert.deepEqual(Object.keys(source).filter(key => key !== 'repo').sort(), ['builtIn', 'count', 'id', 'lastError', 'name', 'trust', 'type', 'url']);
  }
  assert.deepEqual(sources.filter(source => source.builtIn).map(source => source.type), ['trac', 'reviewed']);
  assert.equal((await send('/api/sources/trac-reviewed', 'DELETE')).status, 400);
  assert.equal((await send('/api/sources', 'POST', { url: 'not a link' })).status, 400);
  const { source } = (await send('/api/sources', 'POST', { url: 'https://github.com/owner-x/apps' })).data;
  assert.deepEqual([source.type, source.repo, source.lastError], ['github', 'owner-x/apps', null]);
  assert.equal((await send('/api/sources/' + source.id + '/refresh', 'POST', {})).data.source.id, source.id);
  assert.equal((await send('/api/sources/example/refresh', 'POST', {})).status, 502);
  assert.equal((await send('/api/sources/' + source.id, 'DELETE')).status, 200);

  assert.equal((await send('/api/library/add-app', 'POST', { link: '/a/local/path' })).status, 400);
  assert.match((await send('/api/library/add-app', 'POST', { link: 'relay-works/clip-relay' })).data.message, /revoked/);
  const added = (await send('/api/library/add-app', 'POST', { link: 'https://github.com/kite-labs/kite-notes/releases/tag/v1.4.0' })).data;
  assert.deepEqual([added.ok, added.install.id, added.install.step, added.install.scan, added.install.trustLabel],
    [true, 'kite-notes', 'scan', null, 'Reviewed by Trac']);
  assert.equal((await send('/api/state')).data.installs.at(-1).stagingId, added.stagingId);
  const archive = (await send('/api/library/add-app', 'POST', { link: 'https://downloads.example.invalid/tide-chart-1.0.0.tar.gz' })).data;
  assert.deepEqual([archive.install.id, archive.install.trust], ['tide-chart', 'community']);
});
