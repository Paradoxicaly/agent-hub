import assert from 'node:assert/strict';
import test from 'node:test';
import { matchesPython } from '../src/manifest/python-range.mjs';
import { validateManifest } from '../src/manifest/validate.mjs';
import { fixtureManifest } from './helpers/fixtures.mjs';

const digest = 'a'.repeat(64);
const source = { type: 'github', repo: 'test-owner/test-app', tag: 'v1.0.0', sha256: digest };

function good(manifest) {
  assert.deepEqual(validateManifest(manifest), { ok: true, errors: [] });
}

function refused(manifest, field) {
  const { ok, errors } = validateManifest(manifest);
  assert.equal(ok, false);
  assert.ok(errors.some(error => error.includes(field)), JSON.stringify(errors));
}

test('spec 1 accepts Node with an implicit or explicit runtime and preserves required commands', () => {
  const manifest = fixtureManifest(source);
  good(manifest);
  manifest.runtime.type = 'node';
  good(manifest);
  delete manifest.runtime;
  good(manifest);
  delete manifest.run.start.mode;
  refused(manifest, 'manifest.run.start.mode');
});

test('binary manifests declare tagged GitHub source and pinned platform files', () => {
  const manifest = fixtureManifest(source, {
    runtime: { type: 'binary', assets: {
      'darwin-arm64': { file: 'app.darwin', sha256: digest },
      'linux-arm64': { file: 'app.tgz', sha256: digest, archive: 'tar.gz', executable: 'bin/app' },
      'win32-x64': { file: 'app.zip', sha256: digest, archive: 'zip', executable: 'bin/app.exe' },
      'win32-arm64': { file: 'app-arm64.zip', sha256: digest, archive: 'zip', executable: 'bin/app.exe' },
    }, attestation: source.repo },
  });
  manifest.run.start.argv = ['{binary}', '{data}'];
  manifest.mcp.argv = ['{binary}', 'mcp'];
  good(manifest);
  for (const [field, mutate] of [
    ['manifest.runtime.assets', item => delete item.runtime.assets],
    ['manifest.runtime.assets', item => item.runtime.assets = {}],
    ['manifest.runtime.assets.openbsd-x64', item => item.runtime.assets['openbsd-x64'] = item.runtime.assets['darwin-arm64']],
    ['manifest.runtime.assets.darwin-arm64.file', item => item.runtime.assets['darwin-arm64'].file = '../app'],
    ['manifest.runtime.assets.darwin-arm64.sha256', item => item.runtime.assets['darwin-arm64'].sha256 = 'short'],
    ['manifest.runtime.assets.linux-arm64', item => item.runtime.assets['linux-arm64'].executable = '../app'],
    ['manifest.runtime.attestation', item => item.runtime.attestation = 'other-owner/test-app'],
    ['manifest.source.type', item => item.source = { type: 'local', path: '/tmp/fixture' }],
  ]) {
    const changed = structuredClone(manifest);
    mutate(changed);
    refused(changed, field);
  }
});

test('Node release assets use the binary format and require a matching tagged GitHub source', () => {
  const manifest = fixtureManifest(source, {
    compatibility: { agentHub: '>=0.2.49' },
    runtime: { node: '>=22.13', install: 'npm-ci', attestation: source.repo, assets: {
      'win32-arm64': { file: 'helper.zip', sha256: digest, archive: 'zip', executable: 'helper.exe' },
    } },
    permissions: { system: ['network'], processes: ['{app}/.agenthub-bin/helper.exe'] },
  });
  good(manifest);
  good({ ...manifest, runtime: { ...manifest.runtime, type: 'node' } });
  for (const [field, mutate] of [
    ['manifest.runtime.assets', item => delete item.runtime.assets],
    ['manifest.runtime.assets', item => item.runtime.assets = []],
    ['manifest.runtime.assets', item => item.runtime.assets = {}],
    ['manifest.runtime.assets.win32-ia32', item => item.runtime.assets['win32-ia32'] = item.runtime.assets['win32-arm64']],
    ['manifest.runtime.assets.win32-arm64.file', item => item.runtime.assets['win32-arm64'].file = 'releases/helper.zip'],
    ['manifest.runtime.assets.win32-arm64.sha256', item => delete item.runtime.assets['win32-arm64'].sha256],
    ['manifest.runtime.assets.win32-arm64', item => delete item.runtime.assets['win32-arm64'].executable],
    ['manifest.runtime.assets.win32-arm64.archive', item => item.runtime.assets['win32-arm64'].archive = 'rar'],
    ['manifest.runtime.attestation', item => item.runtime.attestation = 'other-owner/test-app'],
    ['manifest.source.type', item => item.source = { type: 'local', path: '/tmp/fixture' }],
    ['manifest.source.type', item => item.source = { type: 'url', url: 'https://fixture.invalid/release.tar.gz', sha256: digest }],
    ['unsupported placeholder {binary}', item => item.run.start.argv = ['{binary}']],
  ]) {
    const changed = structuredClone(manifest);
    mutate(changed);
    refused(changed, field);
  }
});

test('Python requires a numeric version range and supports the venv placeholder', () => {
  const manifest = fixtureManifest(source, { runtime: { type: 'python', python: '>=3.11,<3.15' } });
  manifest.run.start.argv = ['{python}', '{app}/server.py'];
  manifest.install = { checks: [{ argv: ['{python}', '--version'], label: 'Python' }] };
  good(manifest);
  for (const range of ['', 'soon', '>=', '3.12,,3.15', '<3.14.*']) {
    refused({ ...manifest, runtime: { type: 'python', python: range } }, 'manifest.runtime.python');
  }
  assert.equal(matchesPython('3.14.2', '>=3.11,<3.15'), true);
  assert.equal(matchesPython('3.15.0', '>=3.11 <3.15'), false);
  assert.equal(matchesPython('3.12.3', '~=3.12.2,!=3.12.3'), false);
  assert.equal(matchesPython('3.13.0', '~=3.12.2'), false);
  assert.equal(matchesPython('3.12.4', '==3.12.*'), true);
  refused({ ...manifest, runtime: { type: 'node' } }, 'unsupported placeholder {python}');
  refused({ ...manifest, runtime: { ...manifest.runtime, lockfile: 'unlocked.txt' } }, 'manifest.runtime.lockfile');
});

test('container manifests pin images and allow only structured data and port settings', () => {
  const manifest = fixtureManifest(source, {
    runtime: {
      type: 'container', image: 'registry.example:5000/team/app@sha256:' + digest,
      dataTarget: '/var/lib/app', ports: [{ host: 8081, container: 80 }, { host: 8081, container: 80, protocol: 'udp' }],
    },
    run: { start: { argv: ['./app', '{data}'] }, health: { http: 'http://127.0.0.1:8081/health' } },
    mcp: { transport: 'stdio', argv: ['./app', 'mcp'] },
  });
  good(manifest);
  good({ ...manifest, run: {} });
  good({ ...manifest, run: { start: { env: { APP_DATA: '{data}' } } } });
  for (const [field, mutate] of [
    ['manifest.runtime.image', item => item.runtime.image = 'app:latest'],
    ['manifest.runtime.image', item => item.runtime.image = 'app:v1@sha256:' + digest],
    ['manifest.runtime.image', item => item.runtime.image = '--privileged@sha256:' + digest],
    ['manifest.runtime.ports[0].host', item => item.runtime.ports[0].host = 65536],
    ['manifest.runtime.ports', item => item.runtime.ports.push(item.runtime.ports[0])],
    ['manifest.runtime.ports[0].address', item => item.runtime.ports[0].address = '0.0.0.0'],
    ['manifest.runtime.privileged', item => item.runtime.privileged = true],
    ['manifest.runtime.network', item => item.runtime.network = 'host'],
    ['manifest.runtime.args', item => item.runtime.args = ['--privileged', '--network=host', '--mount=type=bind,src=/,dst=/host']],
    ['manifest.run.start.privileged', item => item.run.start.privileged = true],
    ['manifest.run.start.mode', item => item.run.start.mode = 'foreground'],
    ['manifest.run.stop', item => item.run.stop = { argv: ['podman', 'stop', 'other'] }],
    ['manifest.run.logs.captured', item => item.run.logs = { captured: true }],
    ['manifest.mcp.startsApp', item => item.mcp.startsApp = true],
  ]) {
    const changed = structuredClone(manifest);
    mutate(changed);
    refused(changed, field);
  }
});
