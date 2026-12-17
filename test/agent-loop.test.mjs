import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { createAgentLoops } from '../src/agent-loop/index.mjs';
import { agentCommand } from '../src/agent-loop/process.mjs';
import { mcpServerCommand } from '../src/connector/connect.mjs';
import { startDaemon } from '../src/daemon/index.mjs';
import { probeSocket } from '../src/daemon/instance.mjs';
import { InstallService } from '../src/install/service.mjs';
import { instructions } from '../src/instructions.mjs';
import { createRedactor } from '../src/secrets/redact.mjs';
import { StateStore } from '../src/state.mjs';
import { version } from '../src/version.mjs';
import { api, location, ok, post } from './helpers/page-fixture.mjs';
import { cli, connectAgent, entry, eventually, temporary, writeState } from './support.mjs';

const fixture = fileURLToPath(new URL('./fixtures/agent-loop-app.mjs', import.meta.url));
const fakeAgent = new URL('./fixtures/agent-loop-cli.mjs', import.meta.url).href;
const startAt = '2026-12-03T08:00:00.000Z';
const hour = 3600_000;
const posixCli = { skip: process.platform === 'win32' && 'The fake CLI uses a Unix executable script.' };

function appEntry(home, id, { prefix = id, offers = 'yes' } = {}) {
  const value = entry(home, {}, { id, prefix });
  value.manifest.mcp = { argv: ['{node}', fixture, id, offers] };
  return value;
}

async function setup(t, { codex = true, timeoutFor, apps } = {}) {
  const { paths, home, cleanup } = await temporary(t);
  const bin = join(home, 'bin');
  await mkdir(bin);
  for (const name of codex ? ['claude', 'codex'] : ['claude']) {
    await writeFile(join(bin, name), '#!' + process.execPath + '\nprocess.argv.splice(2, 0, ' + JSON.stringify(name) +
      '); import(' + JSON.stringify(fakeAgent) + ').catch(error => { console.error(error.message); process.exitCode = 1; });\n', { mode: 0o700 });
  }
  const installed = apps?.(home) ?? {
    weather: appEntry(home, 'weather'), calendar: appEntry(home, 'calendar'),
    empty: appEntry(home, 'empty', { offers: 'no' }), required: appEntry(home, 'required', { offers: 'required' }),
  };
  await writeState(paths, installed);
  const state = new StateStore(paths);
  const scratch = id => join(paths.data, '.agent-loops', id);
  const options = async (id, value) => {
    await mkdir(scratch(id), { recursive: true });
    await writeFile(join(scratch(id), 'fixture-options.json'), JSON.stringify(value));
  };
  const env = { PATH: bin, HOME: home, USER: 'tester', LANG: 'C.UTF-8', FIXTURE_APP_SECRET: 'example input', OPENAI_API_KEY: 'example input' };
  return { paths, home, cleanup, state, scratch, options, env, timeoutFor };
}

const startPrompt = id => ({ name: id + '_start', text: 'Start ' + id + ' from saved state.' });
const schedule = { agent: 'claude', everyHours: 4 };
const result = (loops, id, count = 1) => eventually(async () => {
  const { runs } = await loops.history(id);
  return runs.length === count && runs[0];
}, 'The agent run did not finish.');

function serviceFor({ paths, state, env, timeoutFor }, now) {
  const gateway = {
    async list(_kind, { appId }) {
      return state.read().apps[appId].manifest.mcp.argv.at(-1) === 'yes' ? [{ name: appId + '_start' }] : [];
    },
    async getPrompt({ name }) {
      return { messages: [{ role: 'user', content: { type: 'text', text: startPrompt(name.slice(0, -6)).text } }] };
    },
  };
  return createAgentLoops({ paths, state, gateway, redactor: createRedactor(), env, timeoutFor, now, interval: 60_000 });
}

test('agent loop schedules validate, keep their time, persist across restarts and disappear with the app', async t => {
  const fixture = await setup(t);
  let clock = Date.parse(startAt);
  const loops = serviceFor(fixture, () => clock);
  fixture.cleanup.push(() => loops.close());
  assert.deepEqual((await loops.list()).map(({ id }) => id), ['calendar', 'weather']);
  for (const bad of [{ agent: 'other' }, { everyHours: 3 }, { everyHours: '4' }, { maxMinutes: 9 }, { maxMinutes: 121 },
    { maxMinutes: 20.5 }, { everyHours: 1, maxMinutes: 51 }, { enabled: null }, { enabled: 'true' }, { nextRun: startAt }]) {
    await assert.rejects(loops.set('weather', { ...schedule, ...bad }), { status: 400 });
  }
  await assert.rejects(loops.set('empty', schedule), { status: 409 });
  await assert.rejects(loops.set('missing', schedule), { status: 404 });
  assert.equal((await loops.set('weather', { enabled: false })).schedule, null);
  const first = (await loops.set('weather', schedule)).schedule;
  assert.deepEqual(first, { enabled: true, ...schedule, maxMinutes: 45, lastRun: null, nextRun: '2026-12-03T12:00:00.000Z' });
  clock += hour;
  assert.equal((await loops.set('weather', { maxMinutes: 40 })).schedule.nextRun, first.nextRun);
  await loops.close();
  const restarted = serviceFor(fixture, () => clock);
  fixture.cleanup.push(() => restarted.close());
  assert.deepEqual((await restarted.get('weather')).schedule, { ...first, maxMinutes: 40 });
  const stopped = await restarted.set('weather', { enabled: false });
  assert.deepEqual(stopped.schedule, { ...first, maxMinutes: 40, enabled: false, nextRun: null });
  assert.equal((await restarted.set('weather', { maxMinutes: 25 })).schedule.enabled, false);
  assert.equal((await restarted.set('weather', { enabled: true })).schedule.nextRun, '2026-12-03T13:00:00.000Z');
  const installer = new InstallService({
    paths: fixture.paths, state: fixture.state, offline: true,
    supervisor: { status: async () => ({ running: false }) },
  });
  await installer.uninstall('weather');
  assert.equal(Object.hasOwn(fixture.state.read().apps, 'weather'), false);
  await assert.rejects(restarted.get('weather'), { status: 404 });
});

test('the daemon runs one due app at a time and skips missed slots without retrying a missing CLI early', posixCli, async t => {
  const fixture = await setup(t, { codex: false });
  let clock = Date.parse(startAt);
  const loops = serviceFor(fixture, () => clock);
  fixture.cleanup.push(() => loops.close());
  await loops.set('weather', { ...schedule, everyHours: 1 });
  await loops.set('calendar', { agent: 'codex', everyHours: 2 });
  await loops.tick();
  assert.equal((await loops.get('weather')).running, null);
  await fixture.options('weather', { wait: true });
  clock += 5.5 * hour;
  await Promise.all([loops.tick(), loops.tick()]);
  assert.equal((await loops.get('weather')).running.agent, 'claude');
  assert.equal((await loops.get('calendar')).running, null);
  await loops.tick();
  assert.equal((await loops.get('calendar')).running, null);
  await assert.rejects(loops.runNow('weather'), /already active/);
  assert.equal((await loops.stop('weather')).stopped, true);
  assert.equal((await result(loops, 'weather')).reason, 'stopped');
  assert.equal((await loops.get('weather')).schedule.nextRun, '2026-12-03T14:00:00.000Z');
  await loops.tick();
  assert.equal((await result(loops, 'calendar')).reason, 'missing-cli');
  assert.match((await loops.history('calendar')).log, /codex was not found on AgentHub’s PATH/);
  assert.equal((await loops.get('calendar')).schedule.nextRun, '2026-12-03T14:00:00.000Z');
  await loops.tick();
  assert.equal((await loops.history('calendar')).runs.length, 1);
});

test('agent loop timeout kills the fake CLI and its child process', posixCli, async t => {
  const fixture = await setup(t, { timeoutFor: () => 600 });
  const loops = serviceFor(fixture, Date.now);
  fixture.cleanup.push(() => loops.close());
  await fixture.options('weather', { tree: true, wait: true });
  await loops.set('weather', { ...schedule, maxMinutes: 10 });
  await loops.runNow('weather');
  await eventually(() => existsSync(join(fixture.scratch('weather'), 'fixture-child-started')), 'The fake child did not start.');
  const run = await result(loops, 'weather');
  assert.equal(run.exitCode, null);
  assert.equal(run.reason, 'timed-out');
  await delay(1100);
  assert.equal(existsSync(join(fixture.scratch('weather'), 'fixture-child-survived')), false);
});

test('an abruptly stopped daemon kills the fake process tree and recovers its pending run', posixCli, async t => {
  const local = await setup(t);
  await local.options('weather', { tree: true, wait: true });
  const daemonModule = new URL('../src/daemon/index.mjs', import.meta.url).href;
  const code = `import { startDaemon } from ${JSON.stringify(daemonModule)};
    await startDaemon({ installFactory: () => undefined, pageOptions: { defaultPort: 0 } });`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', code], {
    env: { ...local.env, AGENT_HUB_HOME: local.paths.home, AGENT_HUB_COUNTER: 'off' },
    stdio: 'ignore',
  });
  const ended = once(child, 'exit');
  local.cleanup.push(async () => { child.kill('SIGKILL'); await ended; });
  await eventually(() => probeSocket(local.paths.socket), 'The isolated daemon did not start.');
  const page = await location(local.paths);
  const route = '/api/app/weather/loop';
  const enabled = await post(page, route, schedule);
  await post(page, route + '/run');
  await eventually(() => existsSync(join(local.scratch('weather'), 'fixture-child-started')), 'The fake child did not start.');
  child.kill('SIGKILL');
  await ended;

  const restarted = await startDaemon({
    paths: local.paths, installFactory: () => undefined, pageOptions: { defaultPort: 0 },
    loopOptions: { env: local.env },
  });
  local.cleanup.push(() => restarted.close());
  const recovered = await location(local.paths);
  assert.equal((await ok(recovered, route)).schedule.nextRun, enabled.schedule.nextRun);
  const { runs } = await ok(recovered, route + '/history');
  assert.equal(runs.length, 1);
  assert.equal(runs[0].reason, 'interrupted');
  const launched = JSON.parse(await readFile(join(local.scratch('weather'), 'fixture-run.json')));
  assert.equal(existsSync(dirname(launched.configFile)), false);
  await delay(1100);
  assert.equal(existsSync(join(local.scratch('weather'), 'fixture-child-survived')), false);
});

test('agent loop keeps the latest 50 runs and caps the combined output', posixCli, async t => {
  const fixture = await setup(t);
  const loops = serviceFor(fixture, Date.now);
  fixture.cleanup.push(() => loops.close());
  await fixture.options('weather', { largeOutput: true });
  await loops.set('weather', schedule);
  const initial = fixture.state.read();
  initial.apps.weather.agentLoop.history = Array.from({ length: 50 }, (_, index) => ({
    startedAt: new Date(index).toISOString(), endedAt: new Date(index).toISOString(),
    agent: 'claude', exitCode: 0, reason: 'completed',
  }));
  fixture.state.write(initial);
  await loops.runNow('weather');
  await eventually(async () => (await loops.get('weather')).running === null, 'The fake agent did not finish.');
  const { runs, log } = await loops.history('weather', 2);
  assert.equal(runs.length, 50);
  assert.equal(runs[0].reason, 'completed');
  assert.equal(runs[0].exitCode, 0);
  assert.equal(runs.at(-1).startedAt, new Date(48).toISOString());
  assert.match(log, /Fake standard output|Fake standard error/);
  const path = join(fixture.paths.logs, '.agent-loops', 'weather.log');
  assert.ok((await stat(path)).size + (await stat(path + '.1')).size <= 1024 * 1024);
});

test('page API, CLI and MCP share agent loop settings and launch with an app-only connection', posixCli, async t => {
  const fixture = await setup(t);
  const daemon = await startDaemon({
    paths: fixture.paths, keychain: { get: async () => undefined }, installFactory: () => undefined,
    counterOptions: { disabled: true }, pageOptions: { defaultPort: 0 },
    loopOptions: { env: fixture.env },
  });
  fixture.cleanup.push(() => daemon.close());
  const page = await location(fixture.paths);
  const base = '/api/app/weather';
  const loop = base + '/loop';
  assert.equal((await api(page, loop, { headers: { 'X-Hub-Token': '' } })).status, 401);
  assert.equal((await api(page, loop, { method: 'POST', data: schedule, headers: { Origin: 'http://localhost:1' } })).status, 403);
  assert.deepEqual(await ok(page, base + '/prompts'), { start: startPrompt('weather') });
  assert.deepEqual(await ok(page, '/api/app/empty/prompts'), { start: null });
  assert.deepEqual(await ok(page, '/api/app/required/prompts'), { start: null });
  assert.equal((await api(page, '/api/app/empty/loop', { method: 'POST', data: schedule })).status, 409);
  assert.equal((await api(page, loop, { method: 'POST', data: { ...schedule, everyHours: 3 } })).status, 400);
  assert.equal((await api(page, loop + '/run', { method: 'POST', data: {} })).status, 409);
  const localCli = async (...args) => {
    const response = await cli(fixture.paths, 'loop', ...args);
    assert.equal(response.code, 0, response.stderr);
    return JSON.parse(response.stdout);
  };
  assert.deepEqual((await localCli()).map(({ id }) => id), ['calendar', 'weather']);
  const enabled = await localCli('weather', '--agent', 'claude', '--every', '4h', '--minutes', '40');
  assert.deepEqual(await localCli('weather'), enabled);
  assert.deepEqual(await ok(page, loop), enabled);
  assert.equal((await api(page, loop + '/history?lines=0')).status, 400);

  const mcp = await connectAgent(fixture.paths, 'fixture interactive agent');
  fixture.cleanup.push(() => mcp.close());
  const tool = input => mcp.callTool({ name: 'hub_agent_loop', arguments: input });
  assert.ok((await mcp.listTools()).tools.some(({ name }) => name === 'hub_agent_loop'));
  assert.deepEqual((await tool({})).structuredContent.items.map(({ id }) => id), ['calendar', 'weather']);
  assert.deepEqual((await tool({ id: 'weather' })).structuredContent, enabled);
  assert.equal((await tool({ id: 'weather', enabled: false })).isError, true);
  assert.equal((await tool({ id: 'weather', userConfirmed: true, everyHours: 3 })).isError, true);
  const changed = await tool({ id: 'weather', userConfirmed: true, maxMinutes: 10 });
  assert.equal(changed.structuredContent.schedule.maxMinutes, 10);
  const every = await tool({ id: 'weather', userConfirmed: true, everyHours: 8 });
  assert.equal(every.isError, undefined, every.content?.[0]?.text);
  assert.equal(every.structuredContent.schedule.everyHours, 8);
  await tool({ id: 'weather', userConfirmed: true, everyHours: 4 });

  await fixture.options('weather', { inspect: true, ownTool: 'weather_work', otherTool: 'calendar_work', wait: true });
  const started = await localCli('weather', 'run');
  assert.equal(started.running.agent, 'claude');
  const scratch = fixture.scratch('weather');
  await eventually(() => existsSync(join(scratch, 'fixture-scoped')), 'The Claude CLI fixture could not use its scoped agent tools.');
  const launched = JSON.parse(await readFile(join(scratch, 'fixture-run.json')));
  assert.equal(launched.hubHome, fixture.paths.home);
  assert.equal(launched.hasLoopToken, true);
  assert.deepEqual(launched.command, mcpServerCommand());
  assert.deepEqual(launched.args, agentCommand('claude', {
    prompt: startPrompt('weather').text, prefix: 'weather', configFile: launched.configFile,
  }).slice(1));
  assert.ok(launched.args.includes('mcp__agent-hub__weather_*'));
  assert.equal(launched.args.at(-1), startPrompt('weather').text);
  assert.ok(!launched.envNames.includes('FIXTURE_APP_SECRET') && !launched.envNames.includes('OPENAI_API_KEY'));
  assert.ok(launched.envNames.includes('USER'), 'Claude Code needs USER to find its saved login');
  assert.equal((await stat(launched.configFile)).mode & 0o777, 0o600);
  assert.equal((await api(page, loop + '/run', { method: 'POST', data: {} })).status, 409);
  assert.equal((await localCli('weather', 'off')).schedule.nextRun, null);
  assert.deepEqual(await post(page, loop + '/stop'), { id: 'weather', stopped: true });
  assert.equal(existsSync(dirname(launched.configFile)), false);
  const { runs, log } = await ok(page, loop + '/history');
  assert.equal(runs[0].reason, 'stopped');
  assert.match(log, /Fake standard output/);
  assert.match(log, /Fake standard error/);

  await fixture.options('weather', { inspect: true, ownTool: 'weather_work', otherTool: 'calendar_work' });
  await post(page, loop, { agent: 'codex', enabled: false, everyHours: 1 });
  assert.equal((await post(page, loop + '/run')).running.agent, 'codex');
  const final = await eventually(async () => {
    const history = await ok(page, loop + '/history');
    return history.runs.length === 2 && history.runs[0];
  }, 'The Codex fixture did not finish.');
  assert.equal(final.reason, 'completed');
  const codex = JSON.parse(await readFile(join(scratch, 'fixture-run.json')));
  assert.equal(codex.agent, 'codex');
  assert.deepEqual(codex.command, mcpServerCommand());
  assert.equal(codex.hubHome, fixture.paths.home);
  assert.equal(codex.hasLoopToken, true);
  assert.deepEqual(codex.args.slice(0, 7), ['-a', 'never', 'exec', '--ignore-user-config', '--ignore-rules', '--sandbox', 'read-only']);
  assert.ok(codex.args.some(value => value.includes('shell_tool = false') && value.includes('apps = false')));
  assert.ok(codex.args.includes('web_search="disabled"'));
  assert.equal(codex.args.at(-1), startPrompt('weather').text);
  assert.ok(!codex.envNames.includes('FIXTURE_APP_SECRET') && !codex.envNames.includes('OPENAI_API_KEY'));
  assert.ok(codex.args.some(arg => arg.includes('default_tools_approval_mode = "approve"')), 'Codex refuses MCP calls under -a never without it');
});

test('AgentHub 0.2.51 tells agents how to start and schedule an agent loop', async () => {
  assert.equal(version, '0.2.51');
  const manifest = JSON.parse(await readFile(new URL('../agenthub.json', import.meta.url)));
  const lock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url)));
  assert.equal(manifest.version, version);
  assert.equal(manifest.source.tag, 'v' + version);
  assert.equal(lock.version, version);
  assert.equal(lock.packages[''].version, version);
  assert.match(instructions, /<prefix>_start prompt \(or its <prefix>_start_prompt tool\).*agent loop.*hub_agent_loop/);
});

test('a feature with an agent run starts and stops the app schedule; a schedule the person set stays', posixCli, async t => {
  const fixture = await setup(t);
  let clock = Date.parse(startAt);
  const loops = serviceFor(fixture, () => clock);
  fixture.cleanup.push(() => loops.close());
  const { setFeature } = await import('../src/manifest/features.mjs');
  const snapshot = fixture.state.read();
  snapshot.apps.weather.manifest.features = [{ id: 'community', title: 'Community intel', description: 'x', agentLoop: { web: true } }];
  snapshot.apps.calendar.manifest.features = [{ id: 'plain', title: 'Plain', description: 'no agent run' }];
  fixture.state.write(snapshot);
  const deps = { state: fixture.state, supervisor: { status: async () => ({ running: false }) }, agentLoops: loops };

  const on = await setFeature(deps, 'weather', 'community', true, { agent: 'codex' });
  assert.equal(on.loop.schedule, 'started');
  const started = (await loops.get('weather')).schedule;
  assert.deepEqual(started, { enabled: true, agent: 'codex', everyHours: 8, maxMinutes: 15, lastRun: null, nextRun: startAt, byFeature: 'community' });
  assert.equal(on.features[0].runs, true);
  // The scheduler starts the first run at once.
  await loops.tick();
  const run = await result(loops, 'weather');
  assert.equal(run.agent, 'codex');
  assert.equal((await loops.get('weather')).schedule.nextRun, '2026-12-03T16:00:00.000Z');

  const off = await setFeature(deps, 'weather', 'community', false);
  assert.equal(off.loop.schedule, 'stopped');
  const stopped = (await loops.get('weather')).schedule;
  assert.equal(stopped.enabled, false);
  assert.equal(stopped.byFeature, undefined);

  // The person's own schedule: kept on, kept when the feature goes off.
  await loops.set('weather', { enabled: true, agent: 'claude', everyHours: 4 });
  assert.equal((await setFeature(deps, 'weather', 'community', true, { agent: 'codex' })).loop.schedule, 'kept');
  assert.equal((await setFeature(deps, 'weather', 'community', false)).loop.schedule, 'kept');
  assert.equal((await loops.get('weather')).schedule.enabled, true);
  assert.equal((await loops.get('weather')).schedule.agent, 'claude');

  // A feature without an agent run never touches the schedule.
  const plain = await setFeature(deps, 'calendar', 'plain', true);
  assert.equal(plain.loop, undefined);
  assert.equal((await loops.get('calendar')).schedule, null);
});
