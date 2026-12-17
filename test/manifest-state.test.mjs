import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { validateManifest } from '../src/manifest/validate.mjs';
import { compareVersions, satisfiesVersion, validRange } from '../src/manifest/semver.mjs';
import { StateStore, readState, writeState } from '../src/state.mjs';
import { fixtureManifest, tempHub } from './helpers/fixtures.mjs';

for (const id of ['intercom-gator', 'intercom-dex']) {
  test(id + ' manifest validates only with the registry build flag', () => {
    const manifest = JSON.parse(readFileSync(new URL('../registry/manifests/' + id + '.json', import.meta.url)));
    assert.match(validateManifest(manifest).errors.join(' '), /sha256/);
    assert.deepEqual(validateManifest(manifest, { allowSha256Placeholder: true }), { ok: true, errors: [] });
  });
}

test('validator reports the field for malformed manifest values', () => {
  const fresh = () => fixtureManifest({ type: 'url', url: 'https://fixture.invalid/release.tar.gz', sha256: 'f'.repeat(64) });
  assert.equal(validateManifest(fresh()).ok, true);
  for (const [field, edit] of [
    ['name', m => delete m.name],
    ['id', m => m.id = 'A/b'],
    ['toolPrefix', m => m.toolPrefix = '1'],
    ['version', m => m.version = 'v1.2'],
    ['source.sha256', m => m.source.sha256 = 'short'],
    ['run.start.argv', m => m.run.start.argv = ['node', 42]],
    ['run.start.argv', m => m.run.start.argv = []],
    ['run.start.argv', m => m.run.start.argv = ['{home}']],
    ['run.stop.argv', m => m.run.stop.argv = ['{Unknown}']],
    ['run.status.json', m => m.run.status.json = false],
    ['run.stopGuard.expect', m => m.run.stopGuard = { argv: ['node'], label: 'Idle', expect: 'isReady == nope' }],
    ['mcp.transport', m => m.mcp.transport = 'http'],
    ['install.checks', m => m.install = { checks: [{ label: 'valid', argv: ['{node}'], expect: '!x == true' }] }],
    ['runtime.node', m => m.runtime.node = 'later than 22'],
    ['compat.hub', m => m.compat = { hub: '22.x.3' }],
    ['permissions.installScripts', m => m.permissions = { installScripts: ['--ignore-scripts'] }],
    ['permissions.network[0]', m => m.permissions = { network: ['https://fixture.invalid/a'] }],
    ['permissions.network[0]', m => m.permissions = { network: ['api.*.invalid'] }],
    ['permissions.network[0].fromFile', m => m.permissions = { network: [{ fromFile: 'data/../other.json', jsonPath: '$.endpoints' }] }],
    ['permissions.network[0].jsonPath', m => m.permissions = { network: [{ fromFile: 'data.json', jsonPath: '$..endpoint' }] }],
    ['tabs[0].id', m => m.tabs = [{ id: 'logs', label: 'Logs' }]],
    ['tabs[0].count', m => m.tabs = [{ id: 'node', label: 'Node', count: -1 }]],
    ['tabs[0].count', m => m.tabs = [{ id: 'node', label: 'Node', count: 0.5 }]],
    ['tabs[1].id', m => m.tabs = [{ id: 'node', label: 'Node' }, { id: 'node', label: 'Other node' }]],
    ['panels[0].tab', m => m.panels = [{ type: 'kv', title: 'Panel', tab: 'missing', source: { status: 'detail' } }]],
    ['panels[0].wide', m => m.panels = [{ type: 'kv', title: 'Panel', wide: 'yes', source: { status: 'detail' } }]],
  ]) {
    const manifest = fresh();
    edit(manifest);
    const result = validateManifest(manifest);
    assert.equal(result.ok, false, field);
    assert.ok(result.errors.some(error => error.includes(field)), result.errors.join('\n'));
  }
});

test('system network permission validates strictly and allows ordinary app permissions', () => {
  const permissions = { system: ['network'], network: ['p2p', 'web'], money: true, moneyTools: ['pay'],
    processes: ['helpers/vpn'], installScripts: ['fixture'], files: ['{app}'] };
  const manifest = fixtureManifest({ type: 'url', url: 'https://fixture.invalid/release.tar.gz', sha256: 'f'.repeat(64) }, { permissions });
  assert.deepEqual(validateManifest(manifest), { ok: true, errors: [] });
  for (const system of ['network', null, [], {}, [false], ['Network'], ['other'], ['network', 'network'], ['network', 'other']]) {
    const result = validateManifest({ ...manifest, permissions: { ...permissions, system } });
    assert.equal(result.ok, false, JSON.stringify(system));
    assert.ok(result.errors.some(error => error.includes('manifest.permissions.system')), JSON.stringify(system));
  }
  const result = validateManifest({ ...manifest, permissions: { system: ['network'], inspect: ['startup'] } });
  assert.deepEqual(result.errors, ['manifest.permissions.inspect cannot be combined with permissions.system.']);
});

test('semver orders prereleases and handles compatibility ranges', () => {
  assert.ok(compareVersions('1.2.0-rc.9', '1.2.0-rc.11') < 0);
  assert.ok(compareVersions('1.2.0-rc.11', '1.2.0+build') < 0);
  assert.equal(compareVersions('1.2.0+one', '1.2.0+two'), 0);
  for (const [version, range, expected] of [
    ['0.1.0', '>=0.1 <1', true], ['1.0.0', '>=0.1 <1', false],
    ['22.23.1', '>=22.13', true], ['22.12.9', '>=22.13', false],
    ['0.2.1', '^0.2.0', true], ['0.3.0', '^0.2.0', false],
    ['1.3.1', '~ 1.2 || 2.x', false], ['2.9.0', '~ 1.2 || 2.x', true],
    ['1.2.8', '1.1 - 1.2', true], ['1.3.0', '1.1 - 1.2', false],
    ['2.0.0-beta', '*', false], ['2.0.0-beta', '>=2.0.0-alpha <2.0.0', true],
  ]) assert.equal(satisfiesVersion(version, range), expected, version + ' ' + range);
  assert.equal(validRange('not semver'), false);
});

test('state starts empty, is persisted atomically and rejects unknown formats', async t => {
  const { paths } = await tempHub(t);
  const store = new StateStore(paths);
  assert.deepEqual(store.read(), { version: 1, apps: {} });
  const state = { version: 1, apps: { fixture: { version: '1.0.0', hold: false } } };
  store.write(state);
  assert.deepEqual(readState(paths.state), state);
  if (process.platform !== 'win32') assert.equal(statSync(paths.state).mode & 0o777, 0o600);
  assert.equal(readdirSync(paths.home).some(name => name.endsWith('.tmp')), false);
  writeState(paths, { version: 2, apps: {} });
  assert.throws(() => store.read(), /unsupported format/);
});
