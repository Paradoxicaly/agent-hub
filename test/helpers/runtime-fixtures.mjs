import assert from 'node:assert/strict';
import { StateStore } from '../../src/state.mjs';
import { InstallService } from '../../src/install/service.mjs';
import { Supervisor } from '../../src/supervisor/index.mjs';
import { createRedactor } from '../../src/secrets/redact.mjs';
import { tempHub } from './fixtures.mjs';

export { externalRelease } from './fixtures.mjs';

export const platformAsset = process.platform + '-' + process.arch;
export const assetFile = 'fixture-program';

export function lifecycle(executable, mode = 'background', before = []) {
  const argv = command => [executable, ...before, command, '{data}'];
  return {
    start: { argv: argv('start'), mode },
    stop: { argv: argv('stop') },
    status: { argv: argv('status'), json: true, running: 'running' },
    health: { argv: argv('health'), expect: 'running' },
    logs: { argv: argv('logs') },
  };
}

export async function runtimeFixture(t, external, options = {}) {
  const { directory, paths } = await tempHub(t);
  const state = new StateStore(paths);
  const makeSupervisor = () => new Supervisor({
    paths, getEntry: id => state.read().apps[id], keychain: options.keychain ?? {},
    redactor: createRedactor(), execute: options.execute, fetch: options.healthFetch,
    pollInterval: 40, startTimeout: 10_000, stopTimeout: 8000,
  });
  const supervisor = makeSupervisor();
  const service = new InstallService({
    paths, state, supervisor, sources: { resolve: async () => external.release, fetch: external.fetch },
    execute: options.execute, toolFinder: options.toolFinder, availablePython: options.availablePython,
  });
  t.after(() => supervisor.close());
  return { service, supervisor, makeSupervisor, paths, state, directory };
}

export async function confirmRuntime(service, plan, options = {}) {
  const scan = await service.scan(plan.stagingId);
  assert.notEqual(scan.status, 'fail', JSON.stringify(scan.groups));
  await service.submitReview(plan.stagingId, {
    verdict: 'pass', summary: 'Reviewed the fixture source and runtime configuration.', findings: [],
    checked: ['Tagged source', ...scan.groups.filter(item => item.severity === 'warn').map(item => item.rule)],
  });
  return service.confirm(plan.stagingId, { userConfirmed: true, acceptWarnings: true, ...options });
}

export async function checkLifecycle(supervisor, makeSupervisor, id, hasLogs = true) {
  assert.equal((await supervisor.status(id)).running, true);
  assert.deepEqual(await supervisor.health(id), { ok: true });
  if (hasLogs) assert.match(await supervisor.logs(id), /fixture is ready/);
  const attached = makeSupervisor();
  try {
    assert.equal((await attached.start(id)).attached, true);
    assert.deepEqual(await attached.stop(id), { running: false });
    assert.equal((await attached.status(id)).running, false);
    await attached.start(id);
    assert.equal((await attached.status(id)).running, true);
    await attached.stop(id);
  } finally {
    await attached.close();
  }
}

export const result = (code = 0, stdout = '', stderr = '') => ({ code, stdout, stderr });
