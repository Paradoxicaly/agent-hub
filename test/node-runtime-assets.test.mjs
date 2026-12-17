import assert from 'node:assert/strict';
import { readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import test from 'node:test';
import { InstallService } from '../src/install/service.mjs';
import { binaryAsset } from '../src/runtime/binary.mjs';
import { sha256 } from '../src/sources/signatures.mjs';
import { emptyLock, externalRelease, tempHub, zipFixture } from './helpers/fixtures.mjs';

const platform = process.platform + '-' + process.arch;
const otherPlatform = platform === 'win32-arm64' ? 'win32-x64' : 'win32-arm64';
const repo = 'fixture-owner/fixture-app';
const executable = 'bin/tracvpn-helper.exe';
const helper = Buffer.from('fixture helper');
const dll = Buffer.from('fixture Wintun library');
const metadata = '{"name":"helper-metadata","scripts":{"postinstall":"node setup.mjs"}}';
const cargoLock = 'version = 4\n[[package]]\nname = "serde"\nversion = "1.0.220"\n' +
  'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
const asset = { file: 'helper.zip', archive: 'zip', executable };
const testBytes = zipFixture([
  { path: executable, contents: helper },
  { path: 'bin/wintun.dll', contents: dll },
  { path: 'metadata/package.json', contents: metadata },
]);
const unavailable = 'The native helper is not available on this platform.';

async function fixture(t, { selected = platform, digest = sha256(testBytes), buildSource, extraFiles,
  install = 'none', execute, toolFinder = () => undefined, archiveLimits, advisory, start, installScripts, hubVersion } = {}) {
  const { paths } = await tempHub(t);
  const external = externalRelease({
    compatibility: { agentHub: '>=0.2.49' },
    runtime: { node: '>=22.13', install, assets: { [selected]: { ...asset, sha256: digest } }, attestation: repo },
    permissions: { system: ['network'], processes: ['{app}/.agenthub-bin/' + executable],
      ...(installScripts && { installScripts }) },
  }, {
    'index.mjs': 'export {};\n',
    'package.json': JSON.stringify({ name: 'fixture-app', version: '1.0.0' }),
    'package-lock.json': JSON.stringify(emptyLock),
    'helper/Cargo.lock': cargoLock,
    ...extraFiles,
  }, { file: asset.file, bytes: testBytes }, buildSource);
  const fetch = async (url, options) => {
    const response = await external.fetch(url, options);
    if (!advisory || url !== 'https://api.osv.dev/v1/querybatch') return response;
    const body = await response.json();
    body.results[0].vulns = [{ id: 'TEST-SERDE', database_specific: { severity: 'HIGH' } }];
    return Response.json(body);
  };
  const supervisor = { start: start ?? (async () => ({ running: true })), health: async () => ({ ok: true }) };
  const service = new InstallService({
    paths, sources: { fetch, resolve: async () => external.release, catalog: async () => [external.release] },
    supervisor, execute, toolFinder, archiveLimits, hubVersion,
  });
  return { ...external, paths, service };
}

async function approve(service, plan, scan) {
  assert.notEqual(scan.status, 'fail', JSON.stringify(scan.groups));
  await service.submitReview(plan.stagingId, {
    verdict: 'pass', summary: 'Reviewed the tagged helper and the Node entry point.', findings: [],
    checked: ['Tagged source', ...scan.groups.filter(group => group.severity === 'warn').map(group => group.rule)],
  });
  return service.confirm(plan.stagingId, { userConfirmed: true, acceptWarnings: true });
}

test('Windows ARM64 selects its own asset for both binary and Node manifests', () => {
  const arm = { file: 'helper-arm64.zip' }, x64 = { file: 'helper-x64.zip' };
  const assets = { 'win32-arm64': arm, 'win32-x64': x64 };
  for (const type of ['node', 'binary']) {
    const manifest = { name: 'Fixture', runtime: { type, assets } };
    assert.equal(binaryAsset(manifest, 'win32', 'arm64'), arm);
    assert.equal(binaryAsset(manifest, 'win32', 'x64'), x64);
    if (type === 'binary') assert.throws(() => binaryAsset(manifest, 'linux', 'arm64'), /no binary release asset for linux-arm64/);
    else assert.equal(binaryAsset(manifest, 'linux', 'arm64'), undefined);
  }
});

test('a Node app stages and installs the verified ZIP, discloses its system helper and scans tagged Cargo dependencies', async t => {
  const { service, calls } = await fixture(t, {
    advisory: true, install: 'npm-ci',
    execute: async argv => {
      assert.ok(argv.includes('--ignore-scripts'));
      assert.ok(argv.includes('ci') || argv.includes('rebuild'));
      return { code: 0 };
    },
    extraFiles: { 'unexpected.dll': 'unexplained native file' },
    buildSource: manifest => {
      delete manifest.runtime.assets[platform].sha256;
      return manifest;
    },
  });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(plan.runtimeNotes, ['GitHub build attestation was skipped because gh is unavailable.']);
  assert.ok(plan.reviewChecklist.some(item => item.includes('npm lockfiles')));
  assert.ok(plan.reviewChecklist.some(item => /GitHub tag.*build workflow.*asset checksum/.test(item)));
  assert.deepEqual(await readFile(join(plan.stagingPath, '.agenthub-bin', executable)), helper);
  assert.deepEqual(await readFile(join(plan.stagingPath, '.agenthub-bin', 'bin', 'wintun.dll')), dll);
  assert.equal(await readFile(join(plan.stagingPath, '.agenthub-bin', 'metadata', 'package.json'), 'utf8'), metadata);
  if (process.platform !== 'win32') assert.ok((await stat(join(plan.stagingPath, '.agenthub-bin', executable))).mode & 0o100);
  assert.equal(calls.asset, 1);

  const scan = await service.scan(plan.stagingId);
  const findings = (await service.scan(plan.stagingId, { page: 1 })).findings;
  const finding = (rule, file) => findings.find(item => item.rule === rule && item.file === file);
  assert.equal(finding('SEC-BINARY-ASSET', 'agenthub.json')?.runtime, 'unknown');
  assert.equal(finding('SEC-ATTESTATION-SKIPPED', 'agenthub.json')?.severity, 'info');
  assert.equal(finding('SEC-SYSTEM-DECLARED', '.agenthub-bin/' + executable)?.severity, 'info');
  assert.equal(finding('SEC-BINARY', 'unexpected.dll')?.severity, 'warn');
  assert.ok(!findings.some(item => item.rule === 'SEC-INSTALL-DEP'));
  assert.ok(!findings.some(item => item.rule === 'SEC-BINARY' && item.file.startsWith('.agenthub-bin/')));
  assert.equal(finding('SEC-OSV-HIGH', 'helper/Cargo.lock')?.severity, 'warn');
  assert.equal(finding('SEC-OSV-HIGH', 'helper/Cargo.lock')?.runtime, 'unknown');
  assert.deepEqual(calls.queries, [{ package: { ecosystem: 'crates.io', name: 'serde' }, version: '1.0.220' }]);

  const release = await approve(service, plan, scan);
  assert.equal(release.manifest.run.start.argv[0], '{node}');
  assert.deepEqual(await readFile(join(release.app, '.agenthub-bin', executable)), helper);
  assert.deepEqual(await readFile(join(release.app, '.agenthub-bin', 'bin', 'wintun.dll')), dll);
  assert.equal(release.nativeFiles['.agenthub-bin/bin/wintun.dll'], sha256(dll));
});

test('a Node app with no matching asset can install and shows the platform note', async t => {
  const { service, calls } = await fixture(t, { selected: otherPlatform });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(plan.runtimeNotes, [unavailable]);
  assert.equal(calls.asset, 0);
  assert.ok(!(await readdir(plan.stagingPath)).includes('.agenthub-bin'));
  const scan = await service.scan(plan.stagingId);
  assert.equal(scan.groups.find(group => group.rule === 'SEC-ASSET-UNAVAILABLE')?.note, unavailable);
  assert.ok(!scan.groups.some(group => ['SEC-BINARY-ASSET', 'SEC-ATTESTATION-SKIPPED'].includes(group.rule)));
  const release = await approve(service, plan, scan);
  assert.ok(!(await readdir(release.app)).includes('.agenthub-bin'));
});

test('a Node asset release can require a hub update before downloading files', async t => {
  const { service, calls } = await fixture(t, { hubVersion: '0.2.48' });
  const [app] = await service.search('fixture-app');
  assert.equal(app.requiresAgentHub.range, '>=0.2.49');
  await assert.rejects(service.plan('fixture-app'), /Update AgentHub first/);
  assert.equal(calls.source, 0);
  assert.equal(calls.asset, 0);
});

test('Node assets reject altered source declarations, bad digests, failed attestations and over-limit archives', async t => {
  for (const [label, opts, error] of [
    ['digest', { digest: '0'.repeat(64) }, /checksum does not match/],
    ['source manifest', { buildSource: manifest => {
      manifest.runtime.assets[platform].sha256 = 'f'.repeat(64);
      return manifest;
    } }, /does not match its detached manifest/],
    ['reserved path', { selected: otherPlatform, extraFiles: { '.agenthub-bin/native.exe': 'fixture' } }, /reserved for staged release assets/],
    ['archive file count', { archiveLimits: { maxFiles: 1 } }, /too many archive entries/],
    ['archive expansion', { archiveLimits: { maxTotalBytes: helper.length + dll.length - 1 } }, /unpacked size limit/],
    ['failed attestation', {
      toolFinder: name => name === 'gh' ? 'fake-gh' : undefined,
      execute: async ([gh, command, verify, file, flag, source]) => {
        assert.deepEqual([gh, command, verify, flag, source], ['fake-gh', 'attestation', 'verify', '--repo', repo]);
        assert.deepEqual(await readFile(file), testBytes);
        return { code: 1 };
      },
    }, /STOP: GitHub build attestation/],
  ]) await t.test(label, async t => {
    const { service, paths } = await fixture(t, opts);
    await assert.rejects(service.plan('fixture-app'), error);
    assert.deepEqual(await readdir(paths.staging), []);
  });
});

test('an approved Node install script cannot replace the verified helper or its DLL', async t => {
  const { service } = await fixture(t, {
    installScripts: ['fixture-app'],
    extraFiles: { 'package.json': JSON.stringify({ name: 'fixture-app', scripts: { postinstall: 'node setup.mjs' } }) },
    start: () => assert.fail('The app must not start with the changed asset.'),
    execute: async (argv, { cwd }) => {
      assert.ok(argv.includes('rebuild') && argv.includes('--ignore-scripts=false') && argv.at(-1) === '.');
      await writeFile(join(cwd, '.agenthub-bin', 'bin', 'wintun.dll'), 'changed');
      return { code: 0 };
    },
  });
  const plan = await service.plan('fixture-app');
  const scan = await service.scan(plan.stagingId);
  await assert.rejects(approve(service, plan, scan), /staged release asset changed during installation/);
  assert.deepEqual(await readFile(join(plan.stagingPath, '.agenthub-bin', 'bin', 'wintun.dll')), dll);
});
