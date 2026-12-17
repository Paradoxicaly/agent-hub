import { createHash, randomUUID } from 'node:crypto';
import { readdirSync, realpathSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { systemPermissionView } from '../manifest/system.mjs';
import { readJson, writeJsonAtomic } from '../state.mjs';
import { inside } from '../install/tree.mjs';
import { npmPackages, readLockfile } from '../security/lockfile.mjs';
import { readReview, requireGate } from '../security/review.mjs';
import { trustLabel } from '../sources/reviewed.mjs';
import { dashboardAllow } from './views.mjs';
import { HUB_ID, publisherChanged } from '../updates/index.mjs';
import { requireHubApproval } from '../updates/hub.mjs';
import { missingSecretsMessage } from '../secrets/keychain.mjs';
import { httpError } from './server.mjs';

const stageId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const idPattern = /^[a-z0-9-]{2,40}$/;
const versionPattern = /^[\w.+-]+$/;
const recent = 60_000;
const summary = ['id', 'name', 'version', 'description'];

function finding({ severity, rule, title, note, finding, description, file, line, evidence, runtime }) {
  return { severity: severity ?? 'info', rule, title: title ?? note ?? finding ?? description ?? evidence ?? rule,
    file, line, evidence, ...(runtime === 'unknown' && { runtime }) };
}

function gate(stage, options = {}) {
  if (stage.manifest.kind === 'hub') return requireHubApproval(stage.pending, options);
  return requireGate({ ...stage.pending, treeHash: stage.pending.plannedTreeHash, scan: stage.scan, review: stage.review, ...options });
}

function approvalHash(stage) {
  return createHash('sha256').update(JSON.stringify([
    stage.pending.plannedTreeHash, stage.scan, stage.review,
  ])).digest('hex');
}

export function createPageInstalls({ paths, state, emit, mutate, redact, log, missingSecrets }) {
  const active = new Map();
  const finished = new Map();
  const processing = new Map();
  const fetching = new Map();
  const packageCounts = new Map();
  const reviewer = new Map();

  function load(stagingId) {
    if (!stageId.test(stagingId)) return;
    const root = join(paths.staging, stagingId);
    const file = join(root, 'pending.json');
    const pending = readJson(file, null);
    const manifest = pending?.manifest;
    if (pending?.stagingId !== stagingId || typeof manifest?.id !== 'string' || !idPattern.test(manifest.id) ||
        typeof manifest.version !== 'string' || !versionPattern.test(manifest.version)) return;
    const scan = readJson(join(root, 'scan.json'), null);
    const review = readReview(paths, manifest, stagingId);
    return {
      root, pending, manifest, scan: scan?.stagingId === stagingId ? scan : null,
      review: review?.stagingId === stagingId ? review : null, startedAt: statSync(file).mtime.toISOString(),
    };
  }

  function packages(stage) {
    const { scan, root, pending } = stage;
    if (typeof scan.packages === 'number') return scan.packages;
    if (Array.isArray(scan.packages)) return scan.packages.length;
    if (!packageCounts.has(pending.stagingId)) {
      let count = 0;
      try {
        const release = realpathSync(join(root, 'release'));
        const directory = realpathSync(resolve(root, pending.directory));
        if (inside(release, directory)) count = npmPackages(readLockfile(directory) ?? {}).length;
      } catch {}
      packageCounts.set(pending.stagingId, count);
    }
    return packageCounts.get(pending.stagingId);
  }

  function view(stage, step) {
    const { stagingId, activeVersion: from, trust } = stage.pending;
    const { manifest, scan, review, startedAt } = stage;
    const scanning = processing.get(stagingId) === 'scan';
    const warnings = scan?.status === 'warn' || review?.verdict === 'warn';
    let ready = false;
    try { gate(stage, { userConfirmed: true, acceptWarnings: true }); ready = !processing.has(stagingId); } catch {}
    const failed = scan?.status === 'fail' || review?.verdict === 'fail' || (scan && review && !ready && !processing.has(stagingId));
    const reviewFindings = review?.findings?.map(finding) ?? [];
    if (review?.verdict === 'warn' && !reviewFindings.some(item => item.severity === 'warn')) {
      reviewFindings.push({ severity: 'warn', title: review.summary });
    }
    const permissions = manifest.permissions ?? {};
    return {
      stagingId, id: manifest.id, name: manifest.name, kind: from ? 'update' : 'install', version: manifest.version,
      ...(manifest.kind === 'hub' && { hubRelease: true }),
      from: from ?? undefined, trust, ...trustLabel(trust), sourceId: stage.pending.sourceId, startedAt, ready: ready && step === undefined,
      step: step ?? (scanning ? 'scan' : failed ? 'failed' : ready ? 'confirm' : scan ? 'review' : 'scan'),
      manifest: { ...Object.fromEntries(summary.map(key => [key, manifest[key]])), publisher: manifest.publisher?.name },
      fetch: { status: 'done', summary: trust === 'verified' ? 'Signature and checksum verified.' : 'Release files staged for review.' },
      ...(stage.pending.runtimeNotes?.length && { runtimeNotes: stage.pending.runtimeNotes }),
      permissions: {
        network: permissions.network ?? [], secrets: (manifest.secrets ?? []).map(({ label }) => label),
        money: permissions.money ?? false, moneyTools: permissions.moneyTools ?? [], files: permissions.files ?? [],
        installScripts: permissions.installScripts ?? [], inspect: Array.isArray(permissions.inspect) ? permissions.inspect : [],
        ...systemPermissionView(permissions),
        devices: dashboardAllow(manifest).filter(feature => ['microphone', 'camera', 'display-capture'].includes(feature)),
      },
      requiredSecrets: (manifest.secrets ?? []).filter(item => item.required).map(({ env, label }) => ({ env, label: label ?? env })),
      scan: scanning ? { status: 'running', findings: [] }
        : scan ? { status: scan.status, packages: packages(stage), nativeFiles: scan.nativeFiles ?? {}, findings: (scan.findings ?? []).map(finding) } : undefined,
      review: review ? { verdict: review.verdict, agent: reviewer.get(stagingId) ?? 'Agent', summary: review.summary,
        findings: reviewFindings } : undefined,
      ...(failed && { message: warnings && trust === 'verified'
        ? 'A verified release must pass without warnings.' : 'This release did not pass the security review.' }),
    };
  }

  function list() {
    const now = Date.now();
    for (const [id, item] of finished) {
      if (now - item.at > recent) finished.delete(id);
    }
    const ids = new Set([...fetching.keys(), ...active.keys(), ...finished.keys(), ...readdirSync(paths.staging, { withFileTypes: true })
      .filter(dirent => dirent.isDirectory() && stageId.test(dirent.name)).map(dirent => dirent.name)]);
    return [...ids].flatMap(id => {
      const item = get(id);
      return item ? [item] : [];
    }).sort((a, b) => a.startedAt.localeCompare(b.startedAt));
  }

  function get(id) {
    const current = active.get(id)?.view ?? fetching.get(id);
    if (current) return current;
    const past = finished.get(id);
    const recentResult = past && Date.now() - past.at <= recent ? past : undefined;
    if (recentResult && !recentResult.stagingKept) return recentResult.view;
    const stage = load(id);
    return stage && { ...view(stage), ...(recentResult && { message: recentResult.view.message }) };
  }

  function emitStage(stagingId) {
    const current = get(stagingId);
    if (current) emit('install', current);
  }

  async function plan(run, { ref, id } = {}) {
    const [named, version] = typeof ref === 'string' ? ref.split('@') : [];
    const appId = id ?? named;
    if (typeof appId !== 'string' || !idPattern.test(appId)) {
      const result = await run();
      if (result?.stagingId) emitStage(result.stagingId);
      return result;
    }
    const { apps } = state.read();
    const installed = Object.hasOwn(apps, appId) ? apps[appId] : undefined;
    const stagingId = randomUUID();
    const progress = {
      stagingId, id: appId, name: appId === HUB_ID ? 'AgentHub' : installed?.manifest.name ?? appId, version, step: 'fetch',
      kind: id || installed ? 'update' : 'install', from: installed?.version, trust: installed?.trust,
      startedAt: new Date().toISOString(), ready: false,
      fetch: { status: 'running', summary: 'Fetching and verifying the release.' },
    };
    fetching.set(stagingId, progress);
    emit('install', progress);
    try {
      const result = await run();
      fetching.delete(stagingId);
      if (result?.stagingId) emitStage(result.stagingId);
      return result;
    } catch (error) {
      fetching.delete(stagingId);
      const view = { ...progress, step: 'failed', message: redact(error.message),
        ...(error.requirement && { requiresAgentHub: error.requirement, hubUpdate: error.hubUpdate }),
      };
      finished.set(stagingId, { view, at: Date.now() });
      emit('install', view);
      throw error;
    }
  }

  async function track(step, run, { stagingId, agent } = {}) {
    if (step === 'scan') packageCounts.delete(stagingId);
    if (stagingId) {
      if (processing.has(stagingId) || active.has(stagingId)) throw new Error('This staged release is already being processed.');
      processing.set(stagingId, step);
      emitStage(stagingId);
    }
    try {
      const result = await run();
      if (step === 'review' && agent) reviewer.set(stagingId, agent);
      return result;
    } finally {
      if (stagingId) {
        processing.delete(stagingId);
        emitStage(stagingId);
      }
    }
  }

  function confirm(service, stagingId, options) {
    if (processing.has(stagingId)) return Promise.reject(new Error('Wait for the scan and agent review to finish.'));
    const existing = active.get(stagingId);
    if (existing) return existing.promise.catch(() => confirm(service, stagingId, options));
    const stage = load(stagingId);
    if (!stage) {
      const completed = finished.get(stagingId)?.release;
      if (completed) return Promise.resolve(completed);
      return mutate(() => service.confirm(stagingId, options));
    }
    const grant = readJson(join(stage.root, 'page-approval.json'), null);
    const approvedByPage = grant?.hash === approvalHash(stage);
    const consent = approvedByPage && options.userConfirmed !== true
      ? { ...options, userConfirmed: true, acceptWarnings: grant.acceptWarnings === true }
      : options;
    // Preserve the service's gate checks and refuse before publishing startup for an unapproved call.
    try { gate(stage, consent); }
    catch (error) { return Promise.reject(error); }
    // Keep the page in review while a required secret is unavailable.
    if (missingSecrets && stage.manifest.kind !== 'hub' && !options.secretsChecked) {
      return missingSecrets(stage.manifest).then(missing => {
        if (missing.length) throw new Error(missingSecretsMessage(stage.manifest, missing));
        return confirm(service, stagingId, { ...options, secretsChecked: true });
      });
    }

    const current = { view: view(stage, 'start') };
    const operation = mutate(() => service.confirm(stagingId, consent));
    current.promise = operation.then(release => {
      finish(stage.manifest.kind === 'hub' ? release.status : 'done', release.message, release);
      return release;
    }, error => {
      finish('failed', redact(error.message), undefined, error.stagingKept === true);
      throw error;
    });
    active.set(stagingId, current);
    emit('install', current.view);
    function finish(step, message, release, stagingKept = false) {
      active.delete(stagingId);
      const final = { ...current.view, step, ready: false, ...(message && { message }) };
      finished.set(stagingId, { view: final, release, stagingKept, at: Date.now() });
      if (!load(stagingId)) {
        reviewer.delete(stagingId);
        packageCounts.delete(stagingId);
      }
      emit('install', get(stagingId) ?? final);
      emit('update', {});
    }
    return current.promise;
  }

  function confirmFromPage(service, stagingId, { acceptWarnings }) {
    if (active.has(stagingId)) throw httpError(409, 'The release is already being installed.');
    if (processing.has(stagingId) || fetching.has(stagingId)) throw httpError(409, 'Wait for the scan and agent review to finish.');
    const stage = load(stagingId);
    if (!stage) throw httpError(404, 'That staged release could not be found.');
    const consent = { userConfirmed: true, acceptWarnings: acceptWarnings === true };
    try { gate(stage, consent); }
    catch (error) { throw httpError(409, error.message); }
    writeJsonAtomic(join(stage.root, 'page-approval.json'), { hash: approvalHash(stage), acceptWarnings: consent.acceptWarnings });
    const { apps } = state.read();
    const installed = Object.hasOwn(apps, stage.manifest.id) ? apps[stage.manifest.id] : undefined;
    if (stage.manifest.kind !== 'hub' && publisherChanged(installed, stage.manifest)) {
      return 'Your approval was saved. Ask your agent to review and confirm the changed publisher key.';
    }
    void confirm(service, stagingId, {}).catch(error => log('The release could not be installed. ' + error.message));
    return stage.pending.activeVersion ? 'Updating…' : 'Installing…';
  }

  return { get, list, plan, track, confirm, confirmFromPage };
}
