import assert from 'node:assert/strict';
import { chmod, mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { appProxyEnvironment } from '../src/proxy-env.mjs';
import { binaryAsset, binaryExecutable } from '../src/runtime/binary.mjs';
import { containerKeyCommand } from '../src/runtime/container.mjs';
import { venvPython } from '../src/runtime/python.mjs';
import { prepareCommand } from '../src/supervisor/runtime.mjs';
import { createRedactor } from '../src/secrets/redact.mjs';
import { sha256 } from '../src/sources/signatures.mjs';
import { emptyLock, tarFixture, zipFixture } from './helpers/fixtures.mjs';
import {
  assetFile, checkLifecycle, confirmRuntime, externalRelease, lifecycle, platformAsset, result, runtimeFixture,
} from './helpers/runtime-fixtures.mjs';

const hash = 'a'.repeat(64);
const integrity = 'h1:' + 'A'.repeat(43) + '=';
const python = join(process.cwd(), 'fake-python');
const uv = join(process.cwd(), 'fake-uv');
const docker = join(process.cwd(), 'fake-docker');
const podman = join(process.cwd(), 'fake-podman');
const gh = join(process.cwd(), 'fake-gh');
const cargoLock = '# Cargo lock\nversion = 4\n[[package]]\nname = "serde"\nversion = "1.0.220"\n' +
  'source = "registry+https://github.com/rust-lang/crates.io-index"\n[[package]]\nname = "app"\nversion = "0.1.0"\n';
const goSum = 'example.org/widget v1.2.3 ' + integrity + '\nexample.org/widget v1.2.3/go.mod ' + integrity + '\n';
const requirements = '# Pinned packages\nSome_Package==2.0.0 \\\n  --hash=sha256:' + hash + '\n';
const uvLock = 'version = 1\nrevision = 3\nrequires-python = ">=3.11"\n\n' +
  '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n' +
  '[[package]]\nname = "Another_Package"\nversion = "2.3.0"\nsource = { registry = "https://pypi.org/simple" }\n';

function makeExecutableFake(assertExecutable, before = []) {
  let running = false;
  return async ([executable, ...args], { cwd }) => {
    assert.equal(executable, assertExecutable(cwd));
    assert.deepEqual(args.slice(0, before.length), before.map(path => path.replace('{app}', cwd)));
    const [, data] = args.slice(before.length);
    if (args[before.length] === 'start') {
      assert.equal(running, false, 'must attach without starting a second copy');
      assert.ok(data);
      running = true;
    }
    if (args[before.length] === 'stop') running = false;
    if (args[before.length] === 'logs') return result(0, 'fixture is ready\n');
    return result(0, JSON.stringify({ running }));
  };
}

function binaryRelease(bytes, metadata = {}, { attestation, assets, files, buildSource } = {}) {
  const asset = { file: assetFile, sha256: sha256(bytes), ...metadata };
  return externalRelease({
    runtime: { type: 'binary', assets: assets ?? { [platformAsset]: asset }, ...(attestation && { attestation }) },
    run: lifecycle('{binary}'), mcp: { transport: 'stdio', argv: ['{binary}', 'mcp'] },
  }, files ?? { 'core/Cargo.lock': cargoLock, 'tools/go.sum': goSum }, { file: asset.file, bytes }, buildSource);
}

test('legacy spec-1 Node validates, installs and re-attaches with its existing Node command', async t => {
  const external = externalRelease({ run: lifecycle('{node}', 'background', ['{app}/index.mjs']) }, {
    'package-lock.json': JSON.stringify(emptyLock), 'index.mjs': 'export {};\n',
  });
  const execute = makeExecutableFake(() => process.execPath, ['{app}/index.mjs']);
  const { service, supervisor, makeSupervisor } = await runtimeFixture(t, external, { execute });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(plan.manifest.runtime, { install: 'none' });
  const release = await confirmRuntime(service, plan);
  await checkLifecycle(supervisor, makeSupervisor, release.manifest.id);
});

test('binary install verifies the asset, runs the declared executable and scans tagged Cargo and Go dependencies', async t => {
  const external = binaryRelease(Buffer.from('#!/bin/sh\nexit 0\n'), {}, {
    attestation: 'Fixture-Owner/Fixture-App',
    buildSource: manifest => {
      delete manifest.runtime.assets[platformAsset].sha256;
      return manifest;
    },
  });
  const fetch = external.fetch;
  external.fetch = async (url, options) => {
    const response = await fetch(url, options);
    if (url !== 'https://api.osv.dev/v1/querybatch') return response;
    const body = await response.json();
    body.results[0].vulns = [{ id: 'OSV-TEST-1', database_specific: { severity: 'HIGH' } }];
    return Response.json(body);
  };
  const asset = external.release.manifest.runtime.assets[platformAsset];
  const { service, supervisor, makeSupervisor } = await runtimeFixture(t, external, {
    execute: makeExecutableFake(cwd => binaryExecutable(cwd, asset)), toolFinder: () => undefined,
  });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(plan.runtimeNotes, ['GitHub build attestation was skipped because gh is unavailable.']);
  assert.ok(plan.reviewChecklist.some(item => item.includes('read the source at the manifest’s GitHub tag')));
  const scan = await service.scan(plan.stagingId);
  assert.ok(scan.groups.some(item => item.rule === 'SEC-ATTESTATION-SKIPPED'));
  assert.deepEqual(scan.groups.find(item => item.rule === 'SEC-BINARY-ASSET').runtime, { unknown: 1 });
  assert.deepEqual(scan.groups.find(item => item.rule === 'SEC-OSV-HIGH').runtime, { unknown: 1 });
  assert.ok((await service.scan(plan.stagingId, { page: 1 })).findings.every(item => item.runtime === 'unknown'));
  assert.deepEqual(external.calls.queries.map(({ package: pkg, version }) => [pkg.ecosystem, pkg.name, version]), [
    ['crates.io', 'serde', '1.0.220'], ['Go', 'example.org/widget', '1.2.3'],
  ]);
  const release = await confirmRuntime(service, plan);
  if (process.platform !== 'win32') assert.notEqual((await stat(binaryExecutable(release.app, asset))).mode & 0o100, 0);
  await checkLifecycle(supervisor, makeSupervisor, release.manifest.id);
});

test('detached build digests cannot change an embedded binary checksum or other source declarations', async t => {
  for (const attribute of ['sha256', 'file']) await t.test(attribute, async t => {
    const external = binaryRelease(Buffer.from('#!/bin/sh\nexit 0\n'), {}, {
      buildSource: manifest => {
        manifest.runtime.assets[platformAsset][attribute] = attribute === 'sha256' ? hash : 'other-program';
        return manifest;
      },
    });
    const { service, paths } = await runtimeFixture(t, external);
    await assert.rejects(service.plan('fixture-app'), /does not match its detached manifest/);
    assert.deepEqual(await readdir(paths.staging), []);
  });
});

test('missing platform files, bad hashes and failed attestations stop binary planning', async t => {
  const bytes = Buffer.from('#!/bin/sh\nexit 0\n');
  for (const mode of ['missing', 'hash', 'attestation', 'verified']) {
    await t.test(mode, async t => {
      const unsupportedHere = platformAsset === 'linux-x64' ? 'darwin-arm64' : 'linux-x64';
      const external = binaryRelease(bytes, mode === 'hash' ? { sha256: hash } : {}, {
        ...(mode === 'missing' && { assets: { [unsupportedHere]: { file: assetFile, sha256: sha256(bytes) } } }),
        ...(['attestation', 'verified'].includes(mode) && { attestation: 'fixture-owner/fixture-app' }),
      });
      let verifications = 0;
      const { service, paths } = await runtimeFixture(t, external, {
        toolFinder: name => name === 'gh' ? gh : undefined,
        execute: async ([command, ...args]) => {
          assert.equal(command, gh);
          assert.deepEqual(args.slice(0, 2), ['attestation', 'verify']);
          assert.deepEqual(args.slice(3), ['--repo', 'fixture-owner/fixture-app']);
          assert.deepEqual(await readFile(args[2]), bytes);
          verifications++;
          return result(mode === 'verified' ? 0 : 1);
        },
      });
      if (mode === 'verified') {
        const plan = await service.plan('fixture-app');
        assert.equal(plan.runtimeNotes, undefined);
        assert.equal(verifications, 1);
      } else {
        const message = { missing: /no binary release asset/, hash: /checksum does not match/, attestation: /STOP: GitHub build attestation/ };
        await assert.rejects(service.plan('fixture-app'), message[mode]);
        assert.deepEqual(await readdir(paths.staging), []);
        assert.equal(verifications, mode === 'attestation' ? 1 : 0);
      }
      assert.equal(external.calls.asset, mode === 'missing' ? 0 : 1);
    });
  }
  const manifest = binaryRelease(bytes).release.manifest;
  assert.throws(() => binaryAsset(manifest, 'openbsd', 'x64'), /openbsd-x64/);
});

test('binary archive installs use the declared executable and refuse paths and ZIP links outside the contract', async t => {
  const contents = Buffer.from('#!/bin/sh\nexit 0\n');
  for (const [type, bytes, reject] of [
    ['tar.gz', tarFixture([{ path: 'bin/program', contents }])],
    ['zip', zipFixture([{ path: 'bin/program', contents }])],
    ['zip', zipFixture([{ path: '../program', contents }]), /unsafe path/],
    ['zip', zipFixture([{ path: 'bin/program', contents: '/foreign', symlink: true }]), /unsupported feature/],
  ]) await t.test(type + (reject ? ' rejected' : ' extracted'), async t => {
    const external = binaryRelease(bytes, { file: 'fixture.' + type, archive: type, executable: 'bin/program' });
    const { service, paths } = await runtimeFixture(t, external);
    if (reject) {
      await assert.rejects(service.plan('fixture-app'), reject);
      assert.deepEqual(await readdir(paths.staging), []);
    } else {
      const plan = await service.plan('fixture-app');
      const program = join(plan.stagingPath, '.agenthub-bin', 'bin', 'program');
      assert.deepEqual(await readFile(program), contents);
      if (process.platform !== 'win32') assert.notEqual((await stat(program)).mode & 0o100, 0);
    }
  });
});

function pythonRelease(lockfile, contents) {
  return externalRelease({
    runtime: { type: 'python', python: '>=3.11,<3.15', ...(lockfile === 'requirements.txt' && { lockfile }) },
    run: lifecycle('{python}', 'background', ['{app}/server.py']),
    mcp: { transport: 'stdio', argv: ['{python}', '{app}/server.py', 'mcp'] },
    install: { checks: [{ label: 'Check venv', argv: ['{python}', '--version'] }] },
  }, {
    ...(contents !== undefined && { [lockfile]: contents }), 'server.py': 'pass\n',
    ...(lockfile === 'uv.lock' && { 'pyproject.toml': '[project]\nname = "app"\nversion = "0.1.0"\n' }),
  });
}

for (const [lockfile, contents, name, version] of [
  ['requirements.txt', requirements, 'some-package', '2.0.0'],
  ['uv.lock', uvLock, 'another-package', '2.3.0'],
]) test('Python installs ' + lockfile + ' after review and uses its final venv for lifecycle and MCP commands', async t => {
  const external = pythonRelease(lockfile, contents);
  const native = makeExecutableFake(venvPython, ['{app}/server.py']);
  const calls = [];
  const execute = async ([command, ...args], options) => {
    if (command === python && args.includes('--version')) {
      calls.push('version');
      return result(0, 'Python 3.12.9\n');
    }
    if (command === python || command === uv) {
      calls.push(command === python ? 'venv' : 'uv');
      if (command === python) assert.deepEqual(args, ['-I', '-m', 'venv', join(options.cwd, '.agenthub-venv')]);
      else {
        assert.deepEqual(args.slice(0, 2), ['sync', '--frozen']);
        assert.equal(args.at(-1), python);
        assert.equal(options.env.UV_PROJECT_ENVIRONMENT, join(options.cwd, '.agenthub-venv'));
      }
      const interpreter = venvPython(options.cwd);
      await mkdir(dirname(interpreter), { recursive: true });
      await writeFile(interpreter, '');
      await chmod(interpreter, 0o700);
      return result();
    }
    if (args.includes('pip')) {
      calls.push('pip');
      assert.equal(command, venvPython(options.cwd));
      assert.ok(args.includes('--require-hashes'));
      assert.ok(args.includes('--no-deps'));
      assert.equal(args.at(-1), join(options.cwd, lockfile));
      return result();
    }
    if (args.includes('--version')) {
      calls.push('check');
      assert.equal(command, venvPython(options.cwd));
      return result();
    }
    return native([command, ...args], options);
  };
  const { service, supervisor, makeSupervisor } = await runtimeFixture(t, external, {
    execute, availablePython: () => [python], toolFinder: () => uv,
  });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(calls, ['version']);
  const release = await confirmRuntime(service, plan);
  assert.deepEqual(calls, lockfile === 'uv.lock' ? ['version', 'uv', 'check'] : ['version', 'venv', 'pip', 'check']);
  assert.deepEqual(external.calls.queries, [{ package: { ecosystem: 'PyPI', name }, version }]);
  assert.deepEqual((await prepareCommand(release, release.manifest.mcp, {
    keychain: {}, redactor: createRedactor(),
  })).argv, [venvPython(release.app), join(release.app, 'server.py'), 'mcp']);
  await checkLifecycle(supervisor, makeSupervisor, release.manifest.id);
});

test('Python refuses missing or unsafe locks, missing uv and unsupported interpreters', async t => {
  for (const [lock, contents, finder, command, error] of [
    ['requirements.txt', undefined, undefined, python, /needs a requirements.txt lockfile/],
    ['requirements.txt', 'dep==1.0.0\n', undefined, python, /with SHA-256 hashes/],
    ['requirements.txt', '--extra-index-url https://example.test/simple\n' + requirements, undefined, python, /exact PyPI pins/],
    ['uv.lock', uvLock, undefined, python, /requires uv/],
    ['requirements.txt', requirements, undefined, undefined, /needs Python/],
  ]) await t.test(error.source, async t => {
    const { service, paths } = await runtimeFixture(t, pythonRelease(lock, contents), {
      toolFinder: () => finder, availablePython: () => command ? [command] : [],
    });
    await assert.rejects(service.plan('fixture-app'), error);
    assert.deepEqual(await readdir(paths.staging), []);
  });
});

const image = 'registry.example/fixture/app@sha256:' + hash;
function containerRelease(files = {}, checks) {
  return externalRelease({
    runtime: { type: 'container', image, dataTarget: '/var/lib/fixture', ports: [{ host: 7429, container: 8080 }] },
    run: {
      start: { argv: ['{app}/fixture', '{data}', '--network=host'], env: { CONFIG: '{config}' } },
      health: { http: 'http://127.0.0.1:7429/health' },
    },
    mcp: { transport: 'stdio', argv: ['fixture-mcp', '{data}'], env: { MODE: 'mcp' } },
    ...(checks && { install: { checks } }),
    paths: { config: '{data}/app.json' },
    permissions: { processes: ['fixture-mcp'] },
  }, files, undefined, manifest => {
    manifest.runtime.image = manifest.runtime.image.split('@')[0];
    return manifest;
  });
}

function engineFixture({ usePodman = false, imageVolumes = null, misbind = false } = {}) {
  let state, pulled = false;
  const calls = [];
  const execute = async ([engine, op, sub, ...args], options) => {
    if (op === 'info') return result(engine === docker && usePodman ? 1 : 0);
    assert.equal(engine, usePodman ? podman : docker);
    calls.push(op + ' ' + sub);
    if (op === 'pull') {
      assert.equal(sub, image);
      pulled = true;
      return result();
    }
    if (op === 'image' && sub === 'inspect') {
      return pulled ? result(0, JSON.stringify(imageVolumes)) : result(1, '', 'no such image');
    }
    if (sub === 'inspect') {
      return state ? result(0, JSON.stringify(state)) : usePodman ? result(125, '', 'no container found') : result(1, '', 'no such container');
    }
    if (sub === 'exists' && usePodman) return result(state ? 0 : 1);
    if (sub === 'create') {
      const arg = flag => args[args.indexOf(flag) + 1];
      assert.deepEqual(args.slice(-3), [image, '/var/lib/fixture', '--network=host']);
      assert.ok(args.includes('--entrypoint=./fixture'));
      assert.equal(arg('--network'), 'bridge');
      assert.equal(args.includes('--privileged'), false);
      assert.equal(args.filter(arg => arg === '--mount').length, 1);
      assert.equal(arg('--publish'), '127.0.0.1:7429:8080/tcp');
      const [, source, target] = arg('--mount').match(/^type=bind,src=(.+),dst=(.+)$/);
      const env = await readFile(arg('--env-file'), 'utf8');
      const definitions = { ...appProxyEnvironment(), CONFIG: '/var/lib/fixture/app.json' };
      assert.ok(env === Object.entries(definitions).map(([key, value]) => key + '=' + value + '\n').join(''),
        'The container start did not receive the expected environment file.');
      assert.equal('CONFIG' in options.env, false);
      state = {
        id: 'b'.repeat(64), identity: arg('--label').split('=')[1], running: false,
        mounts: [{ Type: 'bind', Source: source, Destination: target }],
        privileged: false, network: 'bridge', ports: { '8080/tcp': [{ HostIp: misbind ? '0.0.0.0' : '127.0.0.1', HostPort: '7429' }] },
      };
      return result(0, state.id + '\n');
    }
    if (sub === 'exec') {
      for (const [key, value] of Object.entries(appProxyEnvironment())) {
        assert.ok(args.some((arg, index) => arg === '--env' && args[index + 1] === key));
        assert.ok(options.env[key] === value, 'The container command did not receive a proxy setting.');
      }
      return result();
    }
    if (sub === 'start' || sub === 'stop') {
      assert.equal(args[0], state.id);
      state.running = sub === 'start';
      return result();
    }
    if (sub === 'logs') return result(0, 'fixture is ready\n');
    if (sub === 'rm') {
      state = undefined;
      return result();
    }
    throw new Error('Unexpected fake container command ' + args.join(' '));
  };
  return { execute, calls, toolFinder: name => ({ docker, podman })[name] };
}

test('container install uses a running Podman fallback, isolates the engine options and re-attaches', async t => {
  const proxy = 'http://fixture-container-user:fixture-container-password@proxy.invalid:8080';
  const previous = { HTTP_PROXY: process.env.HTTP_PROXY, NODE_USE_ENV_PROXY: process.env.NODE_USE_ENV_PROXY };
  Object.assign(process.env, { HTTP_PROXY: proxy, NODE_USE_ENV_PROXY: '1' });
  t.after(() => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  const external = containerRelease({
    'core/Cargo.lock': cargoLock, 'go.sum': goSum, 'requirements.txt': requirements, 'app/uv.lock': uvLock,
    'dashboard/package-lock.json': JSON.stringify({ ...emptyLock, packages: { ...emptyLock.packages, 'node_modules/fixture': { version: '1.0.0' } } }),
  }, [{ label: 'Container proxy', argv: ['fixture-check'] }]);
  const fake = engineFixture({ usePodman: true, imageVolumes: { '/var/lib/fixture': {} } });
  const { service, supervisor, makeSupervisor, paths } = await runtimeFixture(t, external, {
    ...fake, healthFetch: async url => {
      assert.equal(url, 'http://127.0.0.1:7429/health');
      return new Response();
    },
  });
  const plan = await service.plan('fixture-app');
  assert.deepEqual(fake.calls, []);
  const release = await confirmRuntime(service, plan);
  assert.equal(release.containerEngine.name, 'podman');
  assert.deepEqual(external.calls.queries.map(item => item.package.ecosystem).sort(), ['Go', 'PyPI', 'PyPI', 'crates.io', 'npm']);
  const command = await prepareCommand(release, release.manifest.mcp,
    { keychain: {}, redactor: createRedactor(), interactive: true });
  assert.deepEqual(command.argv.slice(0, 4), [podman, 'container', 'exec', '--interactive']);
  assert.deepEqual(command.argv.slice(-2), ['fixture-mcp', '/var/lib/fixture']);
  assert.ok(command.argv.includes('MODE=mcp'));
  assert.ok(!command.argv.some(arg => arg.includes(proxy)), 'The container MCP arguments exposed proxy credentials.');
  await fake.execute(command.argv, command);
  assert.equal('MODE' in command.env, false);
  const key = await containerKeyCommand(release, paths, release.data, ['fixture-keys'], {}, fake.execute);
  assert.ok(key.argv.includes('HTTP_PROXY') && !key.argv.some(arg => arg.includes(proxy)));
  assert.ok(key.env.HTTP_PROXY === proxy && key.env.NODE_USE_ENV_PROXY === '1');
  await checkLifecycle(supervisor, makeSupervisor, release.manifest.id);
  assert.equal(fake.calls.filter(call => call === 'container start').length, 2);
  await service.uninstall(release.manifest.id);
  assert.equal(fake.calls.at(-1), 'container rm');
});

test('container install reports absent source locks and rejects extra image volumes and non-loopback bindings', async t => {
  for (const [fakeOpts, message] of [
    [{ imageVolumes: { '/other': {} } }, /additional volume/],
    [{ misbind: true }, /did not bind app ports to loopback/],
  ]) await t.test(message.source, async t => {
    const fake = engineFixture(fakeOpts);
    const { service, paths, state } = await runtimeFixture(t, containerRelease(), fake);
    const plan = await service.plan('fixture-app');
    const scan = await service.scan(plan.stagingId);
    assert.ok(scan.groups.some(item => item.rule === 'SEC-SOURCE-LOCKS-ABSENT' && item.severity === 'info'));
    await assert.rejects(confirmRuntime(service, plan), message);
    assert.deepEqual(state.read().apps, {});
    assert.equal(fake.calls.includes('container start'), false);
    assert.deepEqual(await readdir(paths.apps), []);
    assert.deepEqual(await readdir(paths.staging), [plan.stagingId]);
    await service.discardStaging(plan.stagingId);
    assert.deepEqual(await readdir(paths.staging), []);
  });
});

test('container planning stops when neither installed engine is running', async t => {
  const { service, paths } = await runtimeFixture(t, containerRelease(), {
    toolFinder: name => ({ docker, podman })[name], execute: async () => result(125),
  });
  await assert.rejects(service.plan('fixture-app'), /needs a running Docker or Podman engine/);
  assert.deepEqual(await readdir(paths.staging), []);
});
