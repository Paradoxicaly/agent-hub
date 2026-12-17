import { createServer } from 'node:http';
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { generateKeyPairSync, sign } from 'node:crypto';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { startDaemon } from '../../src/daemon/index.mjs';
import { InstallService } from '../../src/install/service.mjs';
import { SourceStore } from '../../src/sources/index.mjs';
import { sha256 } from '../../src/sources/signatures.mjs';
import { StateStore } from '../../src/state.mjs';
import { keeperPaths, readKeeper } from '../../src/supervisor/keeper.mjs';
import { tarFixture } from './fixtures.mjs';
import { app, entry, temporary, writeState, eventually, runFixtureApp } from '../support.mjs';

export const echoId = 'echo-app';
export const echoPath = '/api/app/' + echoId;
export const call = (client, name, args = {}) => client.callTool({ name, arguments: args });

export async function openFixture(t, handle, port = 0) {
  const server = createServer(handle);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  t.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  return server.address().port;
}

export async function activateFixture(t, { pageOptions = {}, newPublisher = false, dashboardTicket = false, tabs, panels = [], keychain } = {}) {
  const { paths, home, cleanup } = await temporary(t);
  const echo = entry(home);
  echo.data = join(paths.data, echoId);
  echo.manifest.publisher = { name: 'Fixture Publisher' };
  echo.manifest.dashboard = dashboardTicket
    ? { ticket: ['{node}', '{app}/cli.mjs', 'ticket', '{data}'] }
    : { fromStatus: 'dashboard' };
  if (tabs) echo.manifest.tabs = tabs;
  echo.manifest.panels = [
    { type: 'number', title: 'Peers', source: { status: 'network.peers' } },
    { type: 'list', title: 'Echo result', source: { tool: 'echo', args: { nested: { items: ['Panel arguments arrived.'] } }, path: 'nested.items' } },
    { type: 'table', title: 'Peer data', source: { http: 'https://fixture.invalid/panel', path: 'peers' } },
    { type: 'number', title: 'Credential', source: { status: 'details.apiKey' } },
    { type: 'list', title: 'Money', source: { tool: 'echo_ping' } },
    ...panels,
  ];
  echo.source = { type: 'url', url: 'https://fixture.invalid/echo.tgz' };
  echo.sourceId = 'trac';
  await mkdir(echo.data);
  await writeState(paths, { [echoId]: echo });

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'pem', type: 'spki' });
  const archive = tarFixture([
    ...await Promise.all(['cli.mjs', 'server.mjs', 'SKILL.md'].map(async path => ({ path, contents: await readFile(join(app, path)) }))),
    { path: 'package-lock.json', contents: emptyLock(echoId, '1.1.0') },
  ]);
  const release = {
    manifest: { ...echo.manifest, source: { ...echo.source, sha256: sha256(archive) }, version: '1.1.0',
      compat: { peers: 'Works with the existing test peers.' } },
    security: true, releaseNotes: '- Security fixes for the fixture.\n- Added a fixture check.',
  };
  if (newPublisher) {
    const der = publicKey.export({ format: 'der', type: 'spki' });
    release.manifest.publisher = { name: 'New Fixture Publisher', key: 'ed25519:' + der.subarray(-32).toString('base64') };
  }
  const index = JSON.stringify({ version: 1, apps: [release] });
  const signature = sign(null, Buffer.from(index), privateKey).toString('base64');
  let framePolicy = "frame-ancestors 'none'";
  let probes = 0;
  const port = await openFixture(t, (req, res) => {
    res.setHeader('Content-Security-Policy', framePolicy);
    if (req.method === 'HEAD') {
      probes++;
      res.writeHead(req.url === '/' ? 204 : 400).end();
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      // "Keep running" (page/lib/kept.js): buttons ask the hub to keep or release the frame; #born proves no reload.
      res.end('<!doctype html><title>Fixture dashboard</title><main>Fixture dashboard</main>' +
        '<p id="born"></p><p id="docked">no</p>' +
        '<button id="keep" onclick="parent.postMessage({type:\'agenthub:keep\',on:true,label:\'In a call\'},\'*\')">Keep</button>' +
        '<button id="release" onclick="parent.postMessage({type:\'agenthub:keep\',on:false},\'*\')">Release</button>' +
        '<script>document.getElementById("born").textContent=String(Math.random());' +
        'addEventListener("message",function(e){if(e.source===parent&&e.data&&e.data.type==="agenthub:docked")' +
        'document.getElementById("docked").textContent=e.data.on?"yes":"no"});</script>');
    }
  });
  const dashboardUrl = new URL('/?t=fixture-link', `http://127.0.0.1:${port}`).href;
  await writeFile(join(echo.data, 'fixture-status.json'), JSON.stringify({
    ...(dashboardTicket ? { dashboardBase: dashboardUrl.split('?')[0] } : { dashboard: dashboardUrl }), network: { peers: 4 }, details: { apiKey: 'fixture-private-field', public: true },
  }));

  const localFetch = async (url, options) => {
    const address = new URL(url);
    if (address.hostname !== 'fixture.invalid') return fetch(url, options);
    switch (address.pathname) {
      case '/index.json': return new Response(index);
      case '/index.json.sig': return new Response(signature);
      case '/reviewed.json': return new Response(null, { status: 404 });
      case '/echo.tgz': return new Response(archive);
      case '/panel': return Response.json({ peers: [{ label: 'Fixture peer', count: 4 }] });
      default: throw new Error('The fixture cannot fetch this URL.');
    }
  };

  const daemon = await startDaemon({
    paths,
    keychain: keychain ?? { get: async () => undefined },
    installFactory(options) {
      const sources = new SourceStore({ paths, fetch: localFetch, registry: 'https://fixture.invalid/index.json', registryKey: key });
      return new InstallService({ ...options, sources, offline: true });
    },
    pageOptions: { defaultPort: 0, eventInterval: 400, fetch: localFetch, ...pageOptions },
  });
  cleanup.push(async () => {
    await daemon.close();
    for (const [id, { data }] of Object.entries(new StateStore(paths).read().apps)) {
      assert.equal((await runFixtureApp('stop', data)).code, 0);
      await eventually(() => !readKeeper(keeperPaths(paths, id)), 'The page fixture keeper did not exit.');
    }
  });
  return {
    ...(await location(paths)), paths, home, cleanup, daemon, echo, dashboardUrl,
    allowFrame(origin) { framePolicy = "frame-ancestors 'self' " + origin; },
    probes: () => probes,
  };
}

function emptyLock(name, version) {
  return JSON.stringify({ name, version, lockfileVersion: 3, packages: { '': { name, version } } });
}

export async function stageFixture(page, name = 'Page fixture', { secrets, permissions } = {}) {
  const directory = join(page.home, 'release');
  await cp(app, directory, { recursive: true });
  const manifestPath = join(directory, 'agenthub.json');
  const manifest = JSON.parse(await readFile(manifestPath));
  manifest.id = 'page-install-fixture';
  manifest.name = name;
  manifest.toolPrefix = 'pagefixture';
  manifest.paths = { data: join(page.paths.data, manifest.id) };
  if (secrets) manifest.secrets = secrets;
  if (permissions) manifest.permissions = { ...manifest.permissions, ...permissions };
  await writeFile(manifestPath, JSON.stringify(manifest));
  await writeFile(join(directory, 'package-lock.json'), emptyLock(manifest.id, manifest.version));
  return { manifest, ref: 'local:' + directory };
}

export async function location(paths) {
  const { port } = JSON.parse(await readFile(paths.page, 'utf8'));
  const token = (await readFile(paths.pageToken, 'utf8')).trim();
  return { origin: `http://127.0.0.1:${port}`, port, token };
}

export async function api(page, path, options = {}) {
  const { method = 'GET', data, headers } = options;
  const response = await fetch(page.origin + path, {
    method, body: data === undefined ? undefined : JSON.stringify(data),
    headers: { 'X-Hub-Token': page.token, ...(method !== 'GET' && { Origin: page.origin }),
      ...(data !== undefined && { 'Content-Type': 'application/json' }), ...headers },
  });
  return { status: response.status, data: await response.json() };
}

export async function ok(page, path, options) {
  const result = await api(page, path, options);
  assert.equal(result.status, 200, path + ' ' + (result.data?.message ?? ''));
  return result.data;
}
export const post = (page, path, data = {}) => ok(page, path, { method: 'POST', data });

export async function eventReader(page) {
  const controller = new AbortController();
  page.cleanup.push(() => controller.abort());
  const url = new URL('/api/events', page.origin);
  url.searchParams.set('token', page.token);
  const response = await fetch(url, { signal: controller.signal });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type'), /^text\/event-stream/);
  const frames = [];
  const decoder = new TextDecoder();
  let buffer = '';
  let failure;
  void (async () => {
    for await (const data of response.body) {
      buffer += decoder.decode(data, { stream: true });
      let end;
      while ((end = buffer.indexOf('\n\n')) >= 0) {
        const record = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        const match = /^event: (\w+)\ndata: (.+)$/.exec(record);
        if (match) frames.push({ type: match[1], data: JSON.parse(match[2]) });
      }
    }
  })().catch(error => { if (!controller.signal.aborted) failure = error; });
  return (type, predicate = () => true) => eventually(() => {
    if (failure) throw failure;
    return frames.find(frame => frame.type === type && predicate(frame.data))?.data;
  }, `The page did not receive the ${type} event.`);
}
