import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { InstallService } from '../src/install/service.mjs';
import { systemPermissionView } from '../src/manifest/system.mjs';
import { StateStore } from '../src/state.mjs';
import { emptyLock, fixtureManifest, json, tempHub } from './helpers/fixtures.mjs';

test('a system network helper has a plain-language note for the agent and page', async t => {
  const { directory, paths } = await tempHub(t);
  const state = new StateStore(paths);
  const service = new InstallService({ paths, state, offline: true, fetch: () => assert.fail('Unexpected network request') });
  const app = join(directory, 'app');
  await mkdir(app);
  await writeFile(join(app, 'index.mjs'), 'export const fixture = true;');
  await json(join(app, 'package.json'), { name: 'fixture-app', version: '1.0.0' });
  await json(join(app, 'package-lock.json'), emptyLock);
  const manifest = fixtureManifest({ type: 'local', path: app });
  await json(join(app, 'agenthub.json'), manifest);
  const ref = 'local:' + app;
  const ordinaryPlan = await service.plan(ref);
  assert.equal(ordinaryPlan.systemNotes, undefined);
  assert.deepEqual(systemPermissionView(ordinaryPlan.permissions), {});

  await json(join(app, 'agenthub.json'), { ...manifest, permissions: { system: ['network'] } });
  const plan = await service.plan(ref);
  const expected = 'Can install a system network helper (asks for administrator approval) to send all of this computer’s traffic through the app.';
  assert.deepEqual(plan.systemNotes, [expected]);
  assert.ok(plan.reviewChecklist.some(item => item.includes('operating-system approval')));
  assert.deepEqual(systemPermissionView(plan.permissions), { system: ['network'], systemNotes: [expected] });
  const scan = await service.scan(plan.stagingId);
  assert.equal(scan.status, 'pass');
  const declared = scan.groups.find(group => group.rule === 'SEC-SYSTEM-DECLARED');
  assert.equal(declared.severity, 'info');
  assert.equal(declared.examples[0].file, 'agenthub.json');
});
