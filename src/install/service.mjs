import { PUBLIC_WEB, PUBLIC_WEB_NOTE } from '../manifest/network.mjs';
import { INSPECT_NOTE } from '../manifest/inspect.mjs';
import { hasSystemNetwork, SYSTEM_NETWORK_NOTE } from '../manifest/system.mjs';
import { randomUUID } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readdir, realpath, rename, rm, rmdir } from 'node:fs/promises';
import { dirname, join, relative, resolve } from 'node:path';
import { readFileSync } from 'node:fs';
import { run } from '../exec.mjs';
import { requireManifest } from '../manifest/validate.mjs';
import { checkCompatibility, HubCompatibilityError, unmetHubRequirement } from '../manifest/compatibility.mjs';
import { satisfiesNodeRange } from '../manifest/node-range.mjs';
import { compareVersions } from '../manifest/semver.mjs';
import { ASSET_UNAVAILABLE_NOTE, BINARY_DIR, binaryAsset, stageBinary } from '../runtime/binary.mjs';
import { installContainer, removeContainer, selectContainerEngine } from '../runtime/container.mjs';
import { selectNode } from '../runtime/node.mjs';
import { installPython, planPython } from '../runtime/python.mjs';
import { findTool, pythonCandidates } from '../runtime/tools.mjs';
import { nativeAssetReview, runtimeReview } from '../instructions.mjs';
import { ensureHome } from '../paths.mjs';
import { createKeychain, missingSecrets, missingSecretsMessage } from '../secrets/keychain.mjs';
import { OFFICIAL_ID_MESSAGE, revokedMessage, SourceStore } from '../sources/index.mjs';
import { releaseRef, trustLabel } from '../sources/reviewed.mjs';
import { readJson, StateStore, writeJsonAtomic } from '../state.mjs';
import { pageScan, summarizeScan } from '../security/report.mjs';
import { readReview, requireGate, saveReview, stagedReviewFile } from '../security/review.mjs';
import { maskEvidence } from '../security/rules.mjs';
import { scan as scanRelease } from '../security/scan.mjs';
import { applyKnownFindings } from '../security/known.mjs';
import { HUB_ID, hubUpdateView, publisherChanged, scheduleUpdates, selectHubUpdate, trustedHubRelease,
  UpdateTracker, updateView } from '../updates/index.mjs';
import { requireHubApproval } from '../updates/hub.mjs';
import { stageRelease } from './archive.mjs';
import { releaseVars, runInstallChecks } from './checks.mjs';
import { archiveEntries, canonicalPath, createArchive } from './data-archive.mjs';
import { installDependencies, packageInventory, runApprovedScripts } from './npm.mjs';
import { collectNativeFiles, requireReviewedNativeFiles } from './native-files.mjs';
import { renameInstallPath } from './rename.mjs';
import { copyReviewedTree, inside, moveReleaseTree, treeSnapshot } from './tree.mjs';

const VERSION = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url))).version;
const STAGING_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
// A staged release nobody reviewed and confirmed within a day is dropped; planning again fetches it fresh.
export const STAGING_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const APP_ID = /^[a-z0-9-]{2,40}$/;
const get = (entries, id) => Object.hasOwn(entries, id) ? entries[id] : undefined;
const refused = result => result === false || result?.ok === false || result?.success === false;
const wasRunning = result => result === true || result?.running === true || result?.starting === true ||
  result?.status === 'running' || result?.status === 'attached';
const overlaps = (first, second) => inside(first, second) || inside(second, first);
const settingsFrom = (release, current) => release && current ? {
  ...release, hold: current.hold ?? false, skip: current.skip ?? [], settings: current.settings ?? release.settings,
  agentLoop: current.agentLoop,
} : release;

const CHECKLIST = [
  'Read the scan findings and the install scripts named in the staged packages.',
  'Check which files the code reads or writes and where it sends network requests.',
  'Check startup commands, executable files, and access to wallets or credentials.',
  'Name every warning rule in checked, include file and line references, then ask the user to confirm.',
];

// What the user or agent must do before the first start: the app's setup guide and its required secrets.
function setupView(manifest) {
  const guide = typeof manifest.install?.agentGuide === 'string' ? manifest.install.agentGuide : undefined;
  const secrets = (manifest.secrets ?? []).filter(item => item.required)
    .map(({ env, label }) => ({ env, label: label ?? env, command: `agent-hub secret set ${manifest.id} ${env}` }));
  return guide || secrets.length ? { setup: { ...(guide && { guide }), ...(secrets.length && { secrets }) } } : {};
}

async function exists(path) {
  try { return await lstat(path); } catch (error) { if (error.code !== 'ENOENT') throw error; }
}

async function assetTreeHash(app) {
  const directory = join(app, BINARY_DIR);
  if (await exists(directory)) return (await treeSnapshot(directory)).treeHash;
}

function manifestDiff(before, after) {
  const compare = key => JSON.stringify(before[key]) !== JSON.stringify(after[key]);
  const sections = [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter(key => !['version', 'description', 'source'].includes(key) && compare(key)).sort();
  return { sections, permissionsChanged: sections.includes('permissions'), checksChanged: sections.includes('install') };
}

export class InstallService {
  #tail = Promise.resolve();
  #checkedUpdates = false;
  #checkingUpdates;
  #reconcilingRevocations;

  constructor({
    paths, state, sources, activity, supervisor, keychain, now = Date.now, fetch = globalThis.fetch,
    offline = false, execute = run, hubVersion = VERSION, hubUpdater, node = process.execPath,
    nodeVersion = process.versions.node, archiveLimits, slowStopMs = 5 * 60_000,
    toolFinder = findTool, availablePython = pythonCandidates, renamePath = renameInstallPath,
  } = {}) {
    this.paths = ensureHome(paths);
    this.state = state ?? new StateStore(this.paths);
    this.sources = sources ?? new SourceStore({ paths: this.paths, fetch, activity });
    this.activity = activity;
    this.supervisor = supervisor;
    this.keychain = keychain ?? createKeychain({ paths: this.paths });
    this.now = now;
    this.slowStopMs = slowStopMs;
    this.fetch = this.sources.fetch ?? fetch;
    this.offline = offline;
    this.execute = execute;
    this.hubVersion = hubVersion;
    this.hubUpdater = hubUpdater;
    this.node = node;
    this.nodeVersion = nodeVersion;
    this.archiveLimits = archiveLimits;
    this.toolFinder = toolFinder;
    this.availablePython = availablePython;
    this.renamePath = renamePath;
    this.updateTracker = new UpdateTracker({ state: this.state, sources: this.sources, hubVersion });
  }

  #serial(work) {
    const next = this.#tail.then(work);
    this.#tail = next.catch(() => {});
    return next;
  }

  // Keys takes a stable view of the installed release and data paths while it works.
  withInstalledApps(work) { return this.#serial(work); }

  async #log(kind, appId, text) {
    try {
      const entry = { kind, appId, text };
      if (typeof this.activity === 'function') await this.activity(entry);
      else await this.activity?.logActivity(entry);
    } catch {}
  }

  async #active(id) {
    if (!APP_ID.test(id)) throw new Error('Enter a valid app ID.');
    const state = await this.state.read();
    return { state, active: get(state.apps, id) };
  }

  // An app's data folder must not be, contain or sit inside another installed app's data folder: its key files and
  // commands would reach that app's wallet (issue #12). Compared as written and after resolving symlinks.
  async #refuseSharedData(id, data, state) {
    const canonical = await canonicalPath(data);
    for (const [other, entry] of Object.entries(state.apps)) {
      if (other === id || !entry?.data) continue;
      if (overlaps(resolve(data), resolve(entry.data)) || overlaps(canonical, await canonicalPath(entry.data))) {
        throw new Error(`This app's data folder (${data}) overlaps the data folder of the installed app ${other}. ` +
          'An app may not use another app\'s data folder.');
      }
    }
  }

  async #protectData(directory, extraData = []) {
    const target = await canonicalPath(directory);
    const entries = Object.values((await this.state.read()).apps);
    for (const data of [this.paths.data, this.paths.dataArchive, ...extraData, ...entries.map(entry => entry.data)]) {
      if (data && (overlaps(directory, data) || overlaps(target, await canonicalPath(data)))) {
        throw new Error('Application files overlap a data folder and cannot be removed safely.');
      }
    }
  }

  async #removeFiles(directory, extraData) {
    await this.#protectData(directory, extraData);
    await rm(directory, { recursive: true, force: true, maxRetries: process.platform === 'win32' ? 4 : 0 });
  }

  async #writeEntry(id, replace) {
    let entry;
    const change = state => {
      const apps = { ...state.apps };
      entry = replace(get(apps, id));
      if (entry) apps[id] = entry;
      else delete apps[id];
      return { ...state, apps };
    };
    if (typeof this.state.update === 'function') await this.state.update(change);
    else await this.state.write(change(await this.state.read()));
    return entry;
  }

  #staging(stagingId) {
    if (typeof stagingId !== 'string' || !STAGING_ID.test(stagingId)) throw new Error('The staged release ID is invalid.');
    return join(this.paths.staging, stagingId);
  }

  // Staged releases that were never confirmed would otherwise show as "installing" forever. Drop those that are older
  // than a day or were planned against a version that is no longer active (confirming them would fail anyway).
  async #pruneStaged() {
    const entries = await readdir(this.paths.staging, { withFileTypes: true }).catch(() => []);
    const stages = [];
    for (const entry of entries) {
      if (!entry.isDirectory() || !STAGING_ID.test(entry.name)) continue;
      const root = join(this.paths.staging, entry.name);
      const file = join(root, 'pending.json');
      const pending = readJson(file, null);
      if (pending?.stagingId !== entry.name || typeof pending.manifest?.id !== 'string') continue;
      const at = await lstat(file).then(info => info.mtimeMs, () => 0);
      stages.push({ root, pending, at });
    }
    const { apps } = await this.state.read();
    const removed = [];
    for (const stage of stages) {
      const { manifest, activeVersion, stagingId } = stage.pending;
      const hub = manifest.kind === 'hub' || manifest.id === HUB_ID;
      const current = hub ? this.hubVersion : (APP_ID.test(manifest.id) && get(apps, manifest.id)?.version) || null;
      if (this.now() - stage.at > STAGING_MAX_AGE_MS || (activeVersion ?? null) !== current) {
        try {
          await this.#removeFiles(stage.root);
          removed.push(stagingId);
        } catch {
          await this.#log('cleanup', manifest.id, 'A staged release could not be removed.');
        }
      }
    }
    return removed;
  }

  pruneStaging() { return this.#serial(() => this.#pruneStaged()); }

  /** Removes the files and review for a staged install or update. */
  discardStaging(stagingId) {
    return this.#serial(async () => {
      const stage = await this.#pending(stagingId);
      await this.#removeFiles(stage.root);
      return { stagingId, id: stage.manifest.id, discarded: true };
    });
  }

  async #pending(stagingId) {
    const root = this.#staging(stagingId);
    const pending = readJson(join(root, 'pending.json'), null);
    if (!pending || pending.stagingId !== stagingId || typeof pending.directory !== 'string') throw new Error('The staged release could not be found.');
    const dir = resolve(root, pending.directory);
    if (!inside(join(root, 'release'), dir) || !inside(await realpath(root), await realpath(dir))) {
      throw new Error('The staged release folder is invalid.');
    }
    requireManifest(pending.manifest);
    return { ...pending, root, dir };
  }

  async search(query = '', { catalog, includeRevoked = false } = {}) {
    const text = String(query).trim().toLowerCase();
    catalog ??= await this.sources.catalog({ includeBlocked: includeRevoked });
    const hubCandidate = selectHubUpdate(catalog.filter(release => !release.blocked), this.hubVersion);
    const matches = new Map();
    for (const release of catalog) {
      const { id, name, description, version, kind } = release.manifest;
      if (release.blocked && (!includeRevoked || !release.revocation || release.blocked === OFFICIAL_ID_MESSAGE)) continue;
      if (kind === 'hub' && !trustedHubRelease(release)) continue;
      if (![id, name, description ?? ''].some(value => value.toLowerCase().includes(text))) continue;
      const key = release.sourceId + '/' + id;
      const revoked = Boolean(release.revocation);
      const existing = matches.get(key);
      if (existing && ((!existing.revoked && revoked) ||
          (existing.revoked === revoked && compareVersions(existing.version, version) >= 0))) continue;
      const range = unmetHubRequirement(release.manifest, this.hubVersion);
      const requiresAgentHub = range && new HubCompatibilityError(release.manifest, range, this.hubVersion).requirement;
      const hubUpdate = requiresAgentHub && hubCandidate && !unmetHubRequirement(release.manifest, hubCandidate.manifest.version)
        ? hubUpdateView(this.hubVersion, hubCandidate) : undefined;
      matches.set(key, { id, name, description: description ?? '', version, sourceId: release.sourceId, release, revoked,
        ...(revoked && { revocation: release.revocation }),
        ...(kind === 'hub' && { kind, updateAvailable: Boolean(hubCandidate) }),
        ...(requiresAgentHub && { requiresAgentHub, hubUpdate }),
      });
    }
    const rows = [...matches.values()].map(({ release, ...row }) => {
      const trust = this.sources.catalogTrust?.(release) ?? release.trust;
      return { ...row, trust, ...trustLabel(trust) };
    });
    return rows.sort((a, b) => Number(b.trust === 'verified') - Number(a.trust === 'verified') ||
      a.id.localeCompare(b.id, 'en') || a.sourceId.localeCompare(b.sourceId, 'en'));
  }

  plan(ref) {
    return this.#serial(async () => this.#plan(await this.sources.resolve(ref, /^agent-hub(?:@|$)/.test(ref) ? 'trac' : undefined)));
  }

  async #checkCompatibility(manifest) {
    try { checkCompatibility(manifest, this.hubVersion); }
    catch (error) {
      if (!(error instanceof HubCompatibilityError)) throw error;
      await this.updates().catch(() => {});
      const candidate = await this.updateTracker.candidate(HUB_ID);
      if (candidate && !unmetHubRequirement(manifest, candidate.manifest.version)) {
        error.hubUpdate = hubUpdateView(this.hubVersion, candidate);
      }
      throw error;
    }
  }

  async #plan(release) {
    const manifest = requireManifest(release.manifest);
    const hub = manifest.kind === 'hub';
    if (release.blocked) throw new Error(release.blocked);
    if (!['community', 'verified'].includes(release.trust)) throw new Error('The release has no source trust information.');
    if (hub && !trustedHubRelease(release)) throw new Error('AgentHub updates require a verified release from the signed Trac app list.');
    if (hub && compareVersions(manifest.version, this.hubVersion) <= 0) throw new Error('AgentHub is already on this version or newer.');
    await this.#checkCompatibility(manifest);
    if (hub && manifest.runtime?.node && !satisfiesNodeRange(this.nodeVersion, manifest.runtime.node)) {
      throw new Error('Update the Node.js used to launch AgentHub to ' + manifest.runtime.node + ' first.');
    }
    const type = manifest.runtime?.type ?? 'node';
    const nodeAssets = type === 'node' && Boolean(manifest.runtime?.assets);
    const asset = binaryAsset(manifest);
    const node = selectNode(manifest, { path: this.node, version: this.nodeVersion });
    const { active, state: installedState } = hub ? {} : await this.#active(manifest.id);
    const retry = active?.failedInstall && manifest.version === active.version;
    if (active && !retry && compareVersions(manifest.version, active.version) <= 0) {
      throw new Error('This release is already installed or older than the active version. Use rollback to switch back.');
    }
    if (!hub && !retry && await exists(join(this.paths.apps, manifest.id, manifest.version)) &&
        (active || !(await this.#setAsideUnfinished(manifest.id, manifest.version)))) {
      throw new Error('This release is already on disk. Use rollback to switch to the previous version.');
    }
    const stagingId = randomUUID();
    const root = this.#staging(stagingId);
    await mkdir(root, { mode: 0o700 });
    try {
      const staged = await stageRelease(release, join(root, 'release'), { fetch: this.fetch, archiveLimits: this.archiveLimits });
      const reviewed = release.reviewed && staged.archiveSha256 === release.reviewed.archiveSha256 ? release.reviewed : undefined;
      const trust = reviewed ? 'reviewed' : release.trust;
      // Check paths while the release is still data. No commands from the manifest run during planning.
      const plannedVars = hub ? null : releaseVars(manifest, { app: staged.dir, paths: this.paths, node, data: active?.data });
      if (!hub) await this.#refuseSharedData(manifest.id, plannedVars.data, installedState);
      const npmCache = join(root, 'npm-cache');
      const gitDependencies = [];
      const runtimeTools = { execute: this.execute, findTool: this.toolFinder, pythonCandidates: this.availablePython };
      const runtime = {};
      let installed;
      let runtimeNotes = [];
      if (type === 'node') {
        installed = await installDependencies(staged.dir, manifest, {
          execute: this.execute, node, npmCache, fetch: this.fetch, gitDependencies,
        });
      } else if (type === 'python') {
        runtime.pythonSetup = await planPython(staged.dir, manifest, runtimeTools);
      } else if (type === 'container') {
        runtime.containerEngine = await selectContainerEngine(this.execute, this.toolFinder);
      }
      if (nodeAssets && await exists(join(staged.dir, BINARY_DIR))) {
        throw new Error(`The ${BINARY_DIR} directory is reserved for staged release assets.`);
      }
      if (asset) {
        runtimeNotes = await stageBinary(manifest, asset, staged.dir, {
          ...runtimeTools, root, fetch: this.fetch, archiveLimits: this.archiveLimits,
        });
      } else if (nodeAssets) {
        runtimeNotes = [ASSET_UNAVAILABLE_NOTE];
      }
      const { treeHash, files } = await treeSnapshot(staged.dir);
      const nativeFiles = hub ? undefined : await collectNativeFiles(staged.dir);
      if (reviewed) requireReviewedNativeFiles(nativeFiles, reviewed.nativeFiles);
      const packages = type === 'node' ? await packageInventory(staged.dir, manifest) : [];
      const record = {
        stagingId, directory: relative(root, staged.dir), manifest, trust, sourceId: release.sourceId,
        ...(reviewed && { reviewed }), ...(nativeFiles && { nativeFiles }),
        verified: staged.verified, publisherVerified: staged.publisherVerified, installed,
        plannedTreeHash: treeHash, treeHashVersion: 2, activeVersion: hub ? this.hubVersion : active?.version ?? null,
        gitDependencies, ...runtime,
        ...(runtimeNotes.length && { runtimeNotes }),
        knownFindings: release.trust === 'verified' ? release.knownFindings ?? [] : [],
      };
      writeJsonAtomic(join(root, 'pending.json'), record);
      const publisherKeyChanged = publisherChanged(active, manifest);
      const systemNetwork = hasSystemNetwork(manifest.permissions);
      return {
        stagingId, manifest, trust, ...trustLabel(trust), sourceId: release.sourceId, stagingPath: staged.dir,
        files: files.filter(file => !file.includes('node_modules/')),
        installScripts: packages.filter(pkg => pkg.events.length).map(({ pkg, file, events }) => ({ name: pkg.name, file, events })),
        ...(hub ? { kind: 'hub', verified: true, message: 'Verified the signed AgentHub release. Ask the user to confirm the update.' }
          : { reviewChecklist: [CHECKLIST[0], ...runtimeReview[type],
            ...(nodeAssets ? ['For the Node release asset, ' + nativeAssetReview] : []), ...CHECKLIST.slice(1, -1),
            ...(systemNetwork ? ['Check that the helper only administers networking and that elevation requires the user’s operating-system approval.'] : []),
            CHECKLIST.at(-1)] }),
        permissions: manifest.permissions ?? {}, publisherKeyChanged, gitDependencies,
        ...(manifest.permissions?.network?.includes(PUBLIC_WEB) && { networkNotes: [PUBLIC_WEB_NOTE] }),
        ...(manifest.permissions?.inspect?.length && { inspectNotes: [INSPECT_NOTE(manifest.permissions.inspect)] }),
        ...(systemNetwork && { systemNotes: [SYSTEM_NETWORK_NOTE] }),
        ...(plannedVars && { dataFolder: plannedVars.data }),
        ...(runtimeNotes.length && { runtimeNotes }),
        ...setupView(manifest),
      };
    } catch (error) {
      await this.#removeFiles(root);
      throw error;
    }
  }

  async #unchanged(stage) {
    const snapshot = await treeSnapshot(stage.dir, { legacyLinks: stage.treeHashVersion === undefined });
    if (snapshot.treeHash !== stage.plannedTreeHash) throw new Error('The staged files changed. Create a new plan and review it again.');
    return snapshot.treeHash;
  }

  scan(stagingId, options) {
    return this.#serial(async () => {
      const stage = await this.#pending(stagingId);
      if (stage.manifest.kind === 'hub') throw new Error('AgentHub releases are verified through the signed app list and run their own self-check.');
      const treeHash = await this.#unchanged(stage);
      const scanPath = join(stage.root, 'scan.json');
      if (options?.rule !== undefined || options?.page !== undefined) {
        const report = readJson(scanPath, null);
        if (report?.stagingId !== stagingId || report.treeHash !== treeHash) {
          throw new Error('Run the security scan before opening a page of findings.');
        }
        return pageScan(report, options);
      }
      const { active, state } = await this.#active(stage.manifest.id);
      const otherData = Object.entries(state.apps).filter(([id]) => id !== stage.manifest.id).map(([, entry]) => entry.data);
      const nativeFiles = stage.nativeFiles ?? await collectNativeFiles(stage.dir);
      const result = applyKnownFindings(await scanRelease(stage.dir, stage.manifest, {
        fetch: this.fetch, now: this.now, offline: this.offline, previousDir: active?.app, otherData,
        gitDependencies: stage.gitDependencies,
        selectedLock: stage.pythonSetup?.lockfile, runtimeNotes: stage.runtimeNotes, nativeFiles,
      }), stage.knownFindings);
      await this.#unchanged(stage);
      const report = { stagingId, treeHash, ...result, trust: stage.trust, nativeFiles };
      writeJsonAtomic(scanPath, report);
      return summarizeScan(report);
    });
  }

  submitReview(stagingId, review) {
    return this.#serial(async () => {
      const stage = await this.#pending(stagingId);
      if (stage.manifest.kind === 'hub') throw new Error('AgentHub releases are verified through the signed app list and run their own self-check.');
      const treeHash = await this.#unchanged(stage);
      const scan = readJson(join(stage.root, 'scan.json'), null);
      if (scan?.stagingId !== stagingId || scan.treeHash !== treeHash) {
        throw new Error('Run the security scan before submitting a review.');
      }
      return saveReview(this.paths, stage.manifest, stagingId, treeHash, review, this.now, scan);
    });
  }

  confirm(stagingId, options = {}) {
    return this.#serial(async () => {
      const stage = await this.#pending(stagingId);
      await this.sources.requireAllowed?.(stage);
      const treeHash = await this.#unchanged(stage);
      await this.#checkCompatibility(stage.manifest);
      if (stage.manifest.kind === 'hub') {
        requireHubApproval(stage, options);
        if (!this.hubUpdater) throw new Error('Start AgentHub to install this update.');
        if (stage.activeVersion !== this.hubVersion || compareVersions(stage.manifest.version, this.hubVersion) <= 0) {
          throw new Error('The AgentHub version changed. Check for updates again.');
        }
        return this.#confirmStaged(stage, copy => this.hubUpdater.activate(copy));
      }
      const scan = readJson(join(stage.root, 'scan.json'), null);
      const reviewPath = stagedReviewFile(this.paths, stagingId);
      const stagedReview = readJson(reviewPath, null);
      const review = stagedReview ?? readReview(this.paths, stage.manifest);
      requireGate({ ...stage, treeHash, scan, review, userConfirmed: options.userConfirmed, acceptWarnings: options.acceptWarnings });
      const { active } = await this.#active(stage.manifest.id);
      if ((active?.version ?? null) !== stage.activeVersion) throw new Error('The installed version changed. Create a new plan.');
      const changedPublisher = publisherChanged(active, stage.manifest);
      if (changedPublisher && options.acceptNewPublisherKey !== true) {
        throw new Error('The publisher key changed. The user must explicitly accept the new key before updating.');
      }
      if ((active?.publisherKey ?? active?.manifest.publisher?.key) && !stage.publisherVerified) {
        throw new Error('The update must prove its publisher key with a release or Trac registry signature.');
      }
      const missing = await missingSecrets(stage.manifest, this.keychain, { requireKeychain: true });
      if (missing.length) throw new Error(missingSecretsMessage(stage.manifest, missing));
      if (!stagedReview) writeJsonAtomic(reviewPath, review);
      const previous = active?.failedInstall ? await this.#recoverFailedInstall(active) : active;
      return this.#confirmStaged(stage, copy => this.#activate(copy, previous, options));
    });
  }

  async #confirmStaged(stage, activate) {
    const { id } = stage.manifest;
    let attempt, result;
    try {
      // Approved scripts and setup commands can change the release. Keep the reviewed files available for a retry.
      attempt = await mkdtemp(join(stage.root, 'install-'));
      const dir = join(attempt, relative(stage.root, stage.dir));
      await mkdir(dirname(dir), { recursive: true, mode: 0o700 });
      await copyReviewedTree(stage.dir, dir);
      const copy = { ...stage, dir };
      await this.#unchanged(copy);
      result = await activate(copy);
    } catch (error) {
      if (error.installRollbackFailed) throw error;
      await this.#unchanged(stage);
      const kept = stage.manifest.kind === 'hub' ? 'The staged release was kept.' : 'The review was kept.';
      throw Object.assign(new Error(maskEvidence(error.message, 4096) + ' ' + kept + ' You can confirm again.'),
        { stagingKept: true });
    } finally {
      if (attempt) {
        try { await this.#removeFiles(attempt); }
        catch { await this.#log('cleanup', id, 'The install attempt files could not be removed.'); }
      }
    }
    try { await this.#removeFiles(stage.root, [result?.data]); }
    catch { await this.#log('cleanup', id, 'The staged files could not be removed.'); }
    return result;
  }

  // A failed confirm in AgentHub 0.2.25 and earlier could leave a release folder with no state entry, which blocked every
  // later plan for that version. Such a folder belongs to no installed app: move it (never delete) to orphans/ when no
  // kept process of the app is alive, and plan again.
  async #setAsideUnfinished(id, version) {
    try {
      const pid = Number(readFileSync(join(this.paths.keepers, id + '.pid'), 'utf8').trim());
      if (Number.isSafeInteger(pid) && pid > 0) { try { process.kill(pid, 0); return false; } catch (error) { if (error.code === 'EPERM') return false; } }
    } catch {}
    const target = join(this.paths.home, 'orphans', id + '-' + version + '-' + new Date(this.now()).toISOString().replace(/[:.]/g, '-'));
    await mkdir(target, { recursive: true, mode: 0o700 });
    await this.renamePath(join(this.paths.apps, id, version), join(target, 'app'));
    await this.renamePath(this.#releaseFile(id, version), join(target, 'release.json')).catch(error => {
      if (error.code !== 'ENOENT') throw error;
    });
    await this.#log('cleanup', id, 'Moved an unfinished earlier install of ' + version + ' to ' + target + '.');
    return true;
  }

  #releaseFile(id, version) {
    return join(this.paths.apps, id, '.releases', version + '.json');
  }

  async #start(id) {
    const result = await this.supervisor.start(id);
    if (refused(result) || result?.running === false || result?.status === 'stopped') throw new Error('The app did not start.');
    return result;
  }

  async #health(id) {
    const result = await this.supervisor.health(id);
    if (result == null || refused(result) || result?.healthy === false || result?.running === false ||
        ['stopped', 'unhealthy', 'failing', 'error'].includes(result?.status)) {
      throw new Error('The app failed its health check.');
    }
  }

  async #stop(id) {
    let result;
    try { result = await this.supervisor.stop(id, {}); }
    catch (error) {
      // A large app can need longer than the supervisor's stop wait. Its stop is already under way, so keep
      // waiting (bounded) instead of failing an update or uninstall halfway with the app left stopped.
      if (!/is still stopping\.$/.test(error.message)) throw error;
      const deadline = this.now() + this.slowStopMs;
      while (wasRunning(await this.supervisor.status(id))) {
        if (this.now() >= deadline) throw error;
        await new Promise(done => setTimeout(done, 500));
      }
      return;
    }
    if (refused(result) || result?.running === true || result?.status === 'running') {
      throw new Error(maskEvidence(result?.message ?? 'The app refused to stop.'));
    }
  }

  async #stopFailedStart(id) {
    try { await this.#stop(id); }
    catch (error) {
      const stopped = await Promise.resolve().then(() => this.supervisor.status(id))
        .then(status => !wasRunning(status) && !this.supervisor.alive?.(id), () => false);
      if (!stopped) throw error;
    }
  }

  async #recoverFailedInstall(release) {
    const { manifest: { id }, version, previous, data, containerEngine, failedInstall } = release;
    const app = join(this.paths.apps, id, version);
    let prior;
    if (previous) {
      compareVersions(previous, previous);
      prior = readJson(this.#releaseFile(id, previous));
    }
    if (await exists(app)) {
      await this.#stopFailedStart(id);
      if (containerEngine) await removeContainer(release, this.execute);
      await this.#removeFiles(app, [data]);
    }
    await rm(this.#releaseFile(id, version), { force: true });
    const restored = await this.#writeEntry(id, current => settingsFrom(prior, current));
    if (restored && failedInstall.restartPrevious) await this.#start(id);
    return restored;
  }

  async #activate(stage, active, options) {
    const manifest = stage.manifest;
    const type = manifest.runtime?.type ?? 'node';
    const nodeAssets = type === 'node' && Boolean(manifest.runtime?.assets);
    const reviewedAssetHash = nodeAssets ? await assetTreeHash(stage.dir) : undefined;
    const verifyAssetTree = async directory => {
      if (nodeAssets && await assetTreeHash(directory) !== reviewedAssetHash) {
        throw new Error('The staged release asset changed during installation.');
      }
    };
    const { id, version } = manifest;
    const appRoot = join(this.paths.apps, id);
    const app = join(appRoot, version);
    const node = selectNode(manifest, { path: this.node, version: this.nodeVersion });
    const vars = releaseVars(manifest, { app, paths: this.paths, node, data: options.data ?? active?.data });
    const home = await realpath(this.paths.home);
    const data = await canonicalPath(vars.data);
    if (data !== join(home, 'data', id) && overlaps(home, data)) {
      throw new Error('Choose a data folder outside the hub’s private files.');
    }
    await this.#refuseSharedData(id, vars.data, await this.state.read());
    const archives = !active ? await archiveEntries(this.paths).catch(() => []) : [];
    const archivedData = archives.filter(entry => entry.appId === id && !entry.keyArchive).map(entry => entry.path);
    let release = {
      manifest, version, previous: active?.version ?? null, app, data: vars.data, source: manifest.source,
      sourceId: stage.sourceId, trust: stage.trust, publisherKey: manifest.publisher?.key ?? null,
      installedAt: new Date(this.now()).toISOString(), hold: active?.hold ?? false, skip: active?.skip ?? [],
      settings: active?.settings ?? { autostart: true, moneyApproval: 'agent' },
      ...(active?.stopped && { stopped: true }),
      ...(stage.containerEngine && { containerEngine: stage.containerEngine }),
    };
    if (await exists(app)) throw new Error('An application folder already exists for this version.');
    let createdAppRoot = false, stopped = false, moved = false, selected = false, attemptedStart = false;
    const move = () => moveReleaseTree(stage.dir, app, () => { moved = true; }, this.renamePath);
    try {
      const npmCache = join(stage.root, 'npm-cache');
      if (type === 'node') {
        await runApprovedScripts(stage.dir, manifest, { execute: this.execute, installed: stage.installed, node, npmCache });
        await verifyAssetTree(stage.dir);
      } else if (type === 'container') {
        await installContainer(release, this.execute);
      }
      createdAppRoot = Boolean(await mkdir(appRoot, { recursive: true, mode: 0o700 }));
      // Venv launchers embed absolute paths. Create them in the final version folder.
      if (type === 'python') {
        await move();
        await installPython(app, stage.pythonSetup, this.execute);
      }
      if (!moved && stage.trust === 'reviewed') requireReviewedNativeFiles(await collectNativeFiles(stage.dir), stage.reviewed?.nativeFiles);
      if (active) {
        // A busy app can miss its status reply; a live app process still counts as running and is stopped first.
        const running = Boolean(this.supervisor.alive?.(id)) ||
          wasRunning(await (this.supervisor.patientStatus?.(id) ?? this.supervisor.status(id)));
        if (running || active.manifest.update?.whenIdle || manifest.update?.whenIdle) {
          // Set before stopping: if the stop fails partway, recovery still starts the app again.
          stopped = running;
          await this.#stop(id);
        }
      }
      if (active) writeJsonAtomic(this.#releaseFile(id, active.version), active);
      if (!moved) await move();
      await runInstallChecks(release, vars, { execute: this.execute });
      await verifyAssetTree(app);
      release.nativeFiles = await collectNativeFiles(app);
      if (stage.trust === 'reviewed') requireReviewedNativeFiles(release.nativeFiles, stage.reviewed?.nativeFiles);
      selected = true;
      release = await this.#writeEntry(id, current => {
        const next = settingsFrom(release, current);
        writeJsonAtomic(this.#releaseFile(id, version), next);
        return next;
      });
      attemptedStart = true;
      await this.#start(id);
      await runInstallChecks(release, vars, { execute: this.execute, afterStart: true });
      await this.#health(id);
      await verifyAssetTree(app);
      const finalNativeFiles = await collectNativeFiles(app);
      if (stage.trust === 'reviewed') requireReviewedNativeFiles(finalNativeFiles, stage.reviewed?.nativeFiles);
      if (JSON.stringify(release.nativeFiles) !== JSON.stringify(finalNativeFiles)) {
        release = await this.#writeEntry(id, current => {
          const next = { ...current, nativeFiles: finalNativeFiles };
          writeJsonAtomic(this.#releaseFile(id, version), next);
          return next;
        });
      }
    } catch (error) {
      if (error.appLaunchAttempted === false) attemptedStart = false;
      const recoveryErrors = [];
      const recover = async action => { try { await action(); } catch (failure) { recoveryErrors.push(failure); } };
      if (attemptedStart) await recover(() => this.#stopFailedStart(id));
      if (attemptedStart && type === 'container' && !recoveryErrors.length) {
        await recover(() => removeContainer(release, this.execute));
      }
      if (moved && !recoveryErrors.length) await recover(async () => {
        await this.#removeFiles(app, [vars.data]);
        await rm(this.#releaseFile(id, version), { force: true });
      });
      if (selected) {
        const keepForRetry = recoveryErrors.length > 0;
        // Keep tracking the release if it may still be running or we could not remove its files.
        await recover(() => this.#writeEntry(id, current => current?.version !== version ? current : keepForRetry
          ? { ...current, failedInstall: { restartPrevious: stopped } } : settingsFrom(active, current)));
      }
      if (createdAppRoot && !active && !recoveryErrors.length) await recover(async () => {
        for (const dir of [join(appRoot, '.releases'), appRoot]) {
          await rmdir(dir).catch(error => { if (!['ENOENT', 'ENOTEMPTY'].includes(error.code)) throw error; });
        }
      });
      if (stopped && !recoveryErrors.length) await recover(() => this.#start(id));
      await this.#log(active && (moved || stopped) ? 'rollback' : 'install-failed', id, maskEvidence(error.message));
      if (recoveryErrors.length) {
        throw Object.assign(new Error(maskEvidence(error.message) + ' The hub could not fully restore the previous installation.'),
          { installRollbackFailed: true });
      }
      throw error;
    }

    try { await this.#prune(id, [version, active?.version]); }
    catch { await this.#log('cleanup', id, 'Older application versions could not be removed.'); }
    this.updateTracker.forget(id);
    this.#checkedUpdates = false;
    await this.#log(active ? 'update' : 'install', id, manifest.name + ' ' + version + ' is running.');
    return { ...release, ...trustLabel(release.trust), ...(archivedData.length && { archivedData,
      message: 'Previous app data is available in the hub archive at ' + archivedData.join(', ') + '.' }) };
  }

  async #prune(id, versions) {
    const directory = join(this.paths.apps, id);
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.releases' || versions.includes(entry.name)) continue;
      try { compareVersions(entry.name, entry.name); } catch { continue; }
      const obsolete = readJson(this.#releaseFile(id, entry.name), null);
      if (obsolete?.containerEngine) await removeContainer(obsolete, this.execute);
      await this.#removeFiles(join(directory, entry.name), [obsolete?.data]);
      await rm(this.#releaseFile(id, entry.name), { force: true });
    }
  }

  async updates() {
    return this.#checkedUpdates ? this.updateTracker.pending() : this.checkUpdates();
  }

  checkUpdates() {
    this.#checkingUpdates ??= Promise.all([this.updateTracker.check(), this.refreshRevocations()]).then(([updates]) => {
      this.#checkedUpdates = true;
      return updates;
    }).finally(() => { this.#checkingUpdates = undefined; });
    return this.#checkingUpdates;
  }

  refreshRevocations(policy) {
    this.#reconcilingRevocations ??= this.#refreshRevocations(policy).finally(() => { this.#reconcilingRevocations = undefined; });
    return this.#reconcilingRevocations;
  }

  async #refreshRevocations(incoming) {
    const policy = await (incoming ?? this.sources.policy?.());
    if (!policy) return;
    const { apps } = await this.state.read();
    for (const [id, entry] of Object.entries(apps)) {
      const version = entry.version ?? entry.manifest.version;
      const ref = releaseRef({ id, version });
      const revocation = policy.revoked.get(ref);
      if (JSON.stringify(entry.revocation) === JSON.stringify(revocation)) continue;
      if (revocation) {
        const row = { kind: 'security', appId: id, eventId: 'revoked:' + ref, text: revokedMessage(revocation) };
        if (typeof this.activity === 'function') await this.activity(row);
        else await this.activity?.logActivity?.(row);
      }
      await this.#writeEntry(id, current => {
        if (!current || (current.version ?? current.manifest.version) !== version) return current;
        const { revocation: _, ...rest } = current;
        return revocation ? { ...rest, revocation } : rest;
      });
    }
  }

  scheduleUpdates(options) { return scheduleUpdates(this, options); }

  updatePlan(id) {
    return this.#serial(async () => {
      if (id === HUB_ID) {
        // An explicit request checks the list now: the hourly result can predate a release published minutes ago.
        await this.checkUpdates();
        const candidate = await this.updateTracker.candidate(id);
        if (!candidate) throw new Error(this.updateTracker.refusal(id) ?? 'AgentHub is up to date.');
        const plan = await this.#plan(candidate);
        return { ...hubUpdateView(this.hubVersion, candidate), ...plan };
      }
      const { active } = await this.#active(id);
      if (!active) throw new Error('This app is not installed.');
      if (active.hold) throw new Error('Updates are on hold for this app.');
      await this.checkUpdates();
      const candidate = await this.updateTracker.candidate(id);
      if (!candidate) throw new Error(this.updateTracker.refusal(id) ?? 'No compatible update is available for this app.');
      const plan = await this.#plan(candidate);
      return { ...updateView(active, candidate), ...plan, diff: manifestDiff(active.manifest, candidate.manifest) };
    });
  }

  rollback(id) {
    return this.#serial(async () => {
      const { active } = await this.#active(id);
      if (!active?.previous) throw new Error('There is no previous version to restore.');
      compareVersions(active.previous, active.previous);
      const previous = readJson(this.#releaseFile(id, active.previous), null);
      if (!previous || previous.version !== active.previous || previous.manifest?.id !== id ||
          previous.app !== join(this.paths.apps, id, active.previous) || !(await exists(previous.app))?.isDirectory()) {
        throw new Error('The previous version’s files are missing.');
      }
      requireManifest(previous.manifest);
      await this.sources.requireAllowed?.(previous);
      await this.#checkCompatibility(previous.manifest);
      selectNode(previous.manifest, { path: this.node, version: this.nodeVersion });
      const running = wasRunning(await this.supervisor.status(id));
      let restored = { ...previous, previous: active.version };
      if (running) await this.#stop(id);
      let switched = false, attemptedStart = false;
      try {
        writeJsonAtomic(this.#releaseFile(id, active.version), active);
        switched = true;
        restored = await this.#writeEntry(id, current => settingsFrom(restored, current));
        attemptedStart = true;
        await this.#start(id);
        await this.#health(id);
      } catch (error) {
        let recoveryFailed = false;
        if (attemptedStart) {
          try { await this.#stop(id); } catch { recoveryFailed = true; }
        }
        if (switched) {
          try {
            await this.#writeEntry(id, current => current?.version === restored.version ? settingsFrom(active, current) : current);
          } catch { recoveryFailed = true; }
        }
        if (running && !recoveryFailed) {
          try { await this.#start(id); } catch { recoveryFailed = true; }
        }
        await this.#log('rollback-failed', id, maskEvidence(error.message));
        if (recoveryFailed) throw new Error('The rollback failed and the hub could not restart the original version.');
        throw error;
      }
      this.updateTracker.forget(id);
      this.#checkedUpdates = false;
      await this.#log('rollback', id, 'Restored version ' + restored.version + ' at the user’s request.');
      return restored;
    });
  }

  uninstall(id, { keepData = true } = {}) {
    return this.#serial(async () => {
      const { state, active } = await this.#active(id);
      if (!active) throw new Error('This app is not installed.');
      const managedData = join(this.paths.data, id);
      let dataInfo;
      if (!keepData) {
        const canonicalData = await canonicalPath(managedData);
        dataInfo = await exists(managedData);
        const shared = await Promise.all(Object.entries(state.apps).filter(([other]) => other !== id)
          .map(async ([, entry]) => overlaps(managedData, entry.data) || overlaps(canonicalData, await canonicalPath(entry.data))));
        if (resolve(active.data) !== resolve(managedData) || (dataInfo && !dataInfo.isDirectory()) ||
            canonicalData !== join(await realpath(this.paths.home), 'data', id) || shared.includes(true)) {
          throw new Error('This data folder is shared, symlinked, or outside the hub. Uninstall with keepData enabled.');
        }
      }
      const app = join(this.paths.apps, id);
      const retired = join(this.paths.staging, randomUUID());
      await this.#protectData(app);
      await this.#protectData(retired);
      const running = wasRunning(await this.supervisor.status(id));
      if (running) await this.#stop(id);
      let archivedData, movedApp = false;
      try {
        if (dataInfo) {
          try { archivedData = await createArchive(this.paths, id, this.now(), target => rename(managedData, target)); }
          catch (error) {
            throw new Error('Could not move the app data to the archive.', { cause: error });
          }
        }
        if (active.containerEngine) await removeContainer(active, this.execute);
        const previous = active.previous && readJson(this.#releaseFile(id, active.previous), null);
        if (previous?.containerEngine) await removeContainer(previous, this.execute);
        if (await exists(app)) {
          await rename(app, retired);
          movedApp = true;
        }
        await this.#writeEntry(id, () => undefined);
      } catch (error) {
        try {
          if (movedApp) await rename(retired, app);
          if (archivedData) await rename(archivedData, managedData);
          if (!(await this.#active(id)).active) await this.#writeEntry(id, () => active);
          if (running) await this.#start(id);
        } catch {
          throw new Error('Uninstall failed and AgentHub could not fully restore the app. Inspect the hub data and archive folders.');
        }
        throw error;
      }
      if (movedApp) {
        try { await this.#removeFiles(retired, [active.data]); }
        catch { await this.#log('cleanup', id, 'The retired application files could not be removed.'); }
      }
      this.updateTracker.forget(id);
      this.#checkedUpdates = false;
      await this.#log('uninstall', id, 'Removed ' + active.manifest.name + '.' +
        (archivedData ? ' App data moved to ' + archivedData + '.' : keepData ? ' App data kept at ' + active.data + '.' : ' No app data folder was present.'));
      return { id, keptData: keepData, ...(archivedData && { archivedData }),
        ...(active.manifest.keys?.length && { keys: true, message: 'Open the AgentHub page → Keys to manage this app’s keys.' }) };
    });
  }

  hold(id, value) {
    if (typeof value !== 'boolean') throw new Error('Choose whether updates are on hold.');
    return this.#settings(id, active => ({ ...active, hold: value }));
  }

  skip(id, version) {
    compareVersions(version, version);
    return this.#settings(id, active => ({ ...active, skip: [...new Set([...(active.skip ?? []), version])] }));
  }

  #settings(id, update) {
    return this.#serial(async () => {
      if (typeof id !== 'string' || !APP_ID.test(id)) throw new Error('Enter a valid app ID.');
      const next = await this.#writeEntry(id, active => {
        if (!active) throw new Error('This app is not installed.');
        return update(active);
      });
      this.#checkedUpdates = false;
      return next;
    });
  }
}
