import { isDeepStrictEqual } from 'node:util';
import { version } from '../version.mjs';
import { hubToolNames } from '../tools/hub-tools.mjs';
import { isMoneyTool, prefixedName } from '../gateway/index.mjs';
import { reviewPrompt } from '../instructions.mjs';
import { markUserStopped } from '../state.mjs';
import { hideCredentials } from '../secrets/public-data.mjs';
import { missingSecrets, missingSecretsMessage } from '../secrets/keychain.mjs';
import { connectionInstructions } from '../connector/connect.mjs';
import { appLinkRef, REVIEWED_SOURCE_ID, sourceView } from '../sources/index.mjs';
import { BundledRegistryError } from '../sources/registry.mjs';
import { HUB_ID } from '../updates/index.mjs';
import { createDashboard } from './dashboard.mjs';
import { createKeysApi } from './keys.mjs';
import { createIcons } from './icons.mjs';
import { releaseNetworkHosts } from '../security/network.mjs';
import { body, httpError, json, object } from './server.mjs';
import { featureViews, setFeature } from '../manifest/features.mjs';
import { systemPermissionView } from '../manifest/system.mjs';
import { activityView, appSummary, logsView, panelActions, panelViews, settingsView, toolData, updateView, dashboardAllow, homeNumberPanel,
  toolNumber } from './views.mjs';

const appIdPattern = /^[a-z0-9-]{2,40}$/;
const params = /^[\w-]+$/;
const decimal = value => (typeof value === 'string' || typeof value === 'number') && /^\d+(?:\.\d+)?$/.test(String(value));


function needBool(value, name) {
  if (value !== undefined && typeof value !== 'boolean') throw httpError(400, `Choose whether to ${name}.`);
}

export function createPageApi({
  state, supervisor, gateway, keychain, activity, install, installs, inbox, pushInbox, approvals, events, agents, synchronize,
  redact, log, hubUpdateStatus = () => undefined, runAppWork = (_entry, run) => run(), fetch = globalThis.fetch,
  keys, keyRequests, runMutation = run => run(), counter, agentLoops, alerts, machines,
}) {
  function entryFor(id) {
    const { apps } = state.read();
    if (!Object.hasOwn(apps, id)) throw httpError(404, 'This app is not installed.');
    return apps[id];
  }
  const dashboard = createDashboard({ supervisor, entryFor, fetch });
  const appIcons = createIcons({ fetch });
  const missingFor = (stage, requireKeychain = false) => stage.hubRelease || !stage.requiredSecrets?.length ? []
    : missingSecrets({ id: stage.id, secrets: stage.requiredSecrets.map(item => ({ ...item, required: true })) }, keychain,
      { requireKeychain });
  const keysRoute = createKeysApi(keys, keyRequests, runMutation, () => events.emit('keys', {}));

  function service() {
    if (!install) throw httpError(503, 'Installs and updates are unavailable in this build.');
    return install;
  }

  async function updates() {
    const rows = await install?.updates() ?? [];
    const status = hubUpdateStatus();
    return rows.map(row => updateView(row.kind === 'hub' && status?.version === row.version ? { ...row, ...status } : row));
  }

  let lastUpdates;
  let currentUpdates;
  async function stateUpdates() {
    if (!currentUpdates) currentUpdates = updates().then(rows => {
      const fingerprint = JSON.stringify(rows);
      if (lastUpdates !== undefined && lastUpdates !== fingerprint) events.emit('update', {});
      lastUpdates = fingerprint;
      return rows;
    }).catch(() => []).finally(() => { currentUpdates = undefined; });
    return currentUpdates;
  }

  async function processFor(entry) {
    // Busy, not stopped: the page must not offer Start for an app whose process still runs.
    try { return await (supervisor.observedStatus ? supervisor.observedStatus(entry) : supervisor.status(entry)); }
    catch {
      try { if (supervisor.alive?.(entry)) return { running: true, unresponsive: true }; } catch {}
      return {};
    }
  }

  // Tool-sourced Home numbers (for example Gib Job's peer count from its panel tool): asked in the background at
  // most once a minute per running app with a ready MCP connection; the Home card shows the last answer.
  const homeNumbers = new Map();
  const HOME_NUMBER_MS = 60_000;
  function homeNumber(entry, running, mcp) {
    const id = entry.manifest.id;
    const panel = homeNumberPanel(entry.manifest);
    if (!panel?.source.tool) return undefined;
    const cached = homeNumbers.get(id);
    const now = Date.now();
    if (running && mcp === 'ready' && !cached?.loading && !(cached && now - cached.at < HOME_NUMBER_MS)) {
      const next = { ...cached, loading: true };
      homeNumbers.set(id, next);
      toolNumber(entry, panel, { gateway }).then(data => {
        const changed = JSON.stringify(data) !== JSON.stringify(cached?.data);
        homeNumbers.set(id, { at: Date.now(), data });
        if (changed) events.emit('update', {});
      }).catch(() => homeNumbers.set(id, { at: Date.now(), data: cached?.data }));
    }
    return running ? cached?.data : undefined;
  }

  function summary(entry, process, update) {
    const id = entry.manifest.id;
    const attention = approvals.list().filter(item => item.appId === id)
      .map(item => ({ kind: 'money', text: item.summary, action: 'review' }));
    const mcp = gateway.status(id).mcp;
    const view = appSummary(entry, process, mcp, update, attention, supervisor.isStarting(id),
      homeNumber(entry, process.running === true, mcp));
    const features = featureViews(entry, state.read().apps);
    return features.length ? { ...view, features } : view;
  }

  async function readState() {
    const entries = Object.values(state.read().apps);
    const sessions = agents();
    const [available, processes, toolCount] = await Promise.all([
      stateUpdates(), Promise.all(entries.map(processFor)), sessions.length ? gateway.toolCount() : 0,
    ]);
    const connected = sessions.map(({ name, kind, connectedAt, canReceiveInboxPush }) => ({
      name, kind, tools: toolCount + hubToolNames.length, connectedAt, canReceiveInboxPush,
    }));
    const current = state.read().apps;
    const apps = entries.map((entry, index) => {
      const refreshed = current[entry.manifest.id];
      return summary(refreshed?.manifest.version === entry.manifest.version ? refreshed : entry, processes[index],
        available.find(item => item.id === entry.manifest.id));
    });
    // One entry per app: the newest plan. Older plans for the same app stay reviewable by ID until they are pruned.
    const newest = new Map(installs.list().map(stage => [stage.id, stage]));
    const stages = [...newest.values()].map(({ stagingId, id, name, kind, step, requiresAgentHub, hubUpdate }) => ({
      stagingId, id, name, kind, step, ...(requiresAgentHub && { requiresAgentHub, hubUpdate }),
    }));
    const update = available.find(item => item.kind === 'hub') ??
      (hubUpdateStatus() && updateView({ kind: 'hub', name: 'AgentHub', ...hubUpdateStatus(), currentVersion: version }));
    const installTotal = counter?.count();
    const { pending, items } = inbox.snapshot();
    return { hub: { version, ...(update && { update }), ...(installTotal && { installs: installTotal }),
      ...(counter?.available() && { counter: counter.enabled() }) },
      apps, agents: connected, inbox: pending, inboxItems: items, installs: stages };
  }
  events.setStateReader(readState);

  // Network permissions as the page shows them: named hosts, plus the hosts an app lists in its own data files
  // (declared as { fromFile, jsonPath }), resolved from the installed release once per installed version.
  const networkViews = new Map();
  function networkView(entry) {
    const declared = entry.manifest.permissions?.network ?? [];
    const key = entry.app + '\0' + JSON.stringify(declared);
    if (!networkViews.has(key)) {
      const named = declared.filter(item => typeof item === 'string');
      const fromFiles = declared.filter(item => item && typeof item === 'object');
      let listed = [];
      try { listed = fromFiles.length ? releaseNetworkHosts(entry.app, fromFiles, () => {}).filter(host => !named.includes(host)) : []; }
      catch { listed = []; }
      const files = [...new Set(fromFiles.map(item => String(item.fromFile).split('/').pop()))];
      networkViews.set(key, { named, listed: listed.sort(), files });
    }
    return networkViews.get(key);
  }

  async function detail(entry, origin) {
    const { manifest, data } = entry;
    const { id, description, publisher, permissions } = manifest;
    const process = await processFor(entry);
    const status = hideCredentials(process.details ?? {});
    const [available, tools, panels, logs, secrets] = await Promise.all([
      stateUpdates(), gateway.toolCount(id), panelViews(entry, status, { gateway, fetch }),
      supervisor.logs(id).catch(() => ''),
      Promise.all((manifest.secrets ?? []).map(async ({ env, label }) => {
        const set = await keychain.get(id, env).then(value => value !== undefined).catch(() => false);
        return { env, label, set };
      })),
    ]);
    const current = state.read().apps[id];
    return { ...summary(current?.manifest.version === entry.manifest.version ? current : entry, process, available.find(item => item.id === id)), description: description ?? '',
      publisher: publisher?.name ?? '', toolPrefix: manifest.toolPrefix ?? id.replaceAll('-', ''), tools, dataDir: data,
      settings: settingsView(entry), secrets, permissions: {
        network: networkView(entry), money: permissions?.money ?? false, inspect: Array.isArray(permissions?.inspect) ? permissions.inspect : [],
        ...systemPermissionView(permissions),
      },
      status, panels, dashboardUrl: process.running && manifest.dashboard ? dashboard.navigationLink(entry, origin) : undefined,
      dashboardAllow: dashboardAllow(manifest), logsTail: logsView(logs), approvals: approvals.list().filter(item => item.appId === id) };
  }

  async function settings(id, patch) {
    needBool(patch.autostart, 'start the app automatically');
    needBool(patch.hold, 'hold app updates');
    if (patch.moneyApproval !== undefined && !['ask', 'agent'].includes(patch.moneyApproval)) {
      throw httpError(400, 'Choose who approves money tools.');
    }
    if (patch.hold !== undefined) await service().hold(id, patch.hold);
    if (patch.autostart !== undefined || patch.moneyApproval !== undefined) {
      const snapshot = state.read();
      const entry = snapshot.apps[id];
      if (!entry) throw httpError(404, 'This app is not installed.');
      const current = entry.settings ?? {};
      snapshot.apps[id] = { ...entry, settings: { ...current, autostart: patch.autostart ?? current.autostart, moneyApproval: patch.moneyApproval ?? current.moneyApproval } };
      state.write(snapshot);
      await synchronize();
    }
    if (patch.hold !== undefined) events.emit('update', {});
    events.changed();
    return { ok: true, settings: settingsView(entryFor(id)) };
  }

  async function callPanelTool(entry, input, res) {
    const { manifest } = entry;
    const args = input.args ?? {};
    if (typeof input.tool !== 'string' || !params.test(input.tool) || (input.args !== undefined && !object(input.args))) {
      throw httpError(400, 'Enter an app tool and its arguments.');
    }
    const name = prefixedName(manifest, input.tool);
    const controller = new AbortController();
    const cancel = () => controller.abort();
    res.once('close', cancel);
    try {
      const { details } = await processFor(entry);
      const panels = await panelViews(entry, hideCredentials(details ?? {}), { gateway, fetch, actionsOnly: true });
      const declared = panelActions(panels).filter(action => prefixedName(manifest, action.tool) === name);
      const money = isMoneyTool(manifest, name);
      // A form reaches a money tool only when it names the field that carries the amount; the owner confirms that amount.
      const matches = declared.filter(action => action.form ? !money || typeof action.money?.field === 'string'
        : isDeepStrictEqual(action.args ?? {}, args))
        .map(action => action.form && action.money
          ? { ...action, money: { value: String(args[action.money.field] ?? ''), unit: action.money.unit } } : action);
      if (!matches.length && (money || declared.length || input.confirm !== undefined)) {
        throw httpError(409, 'This panel action is no longer available.');
      }
      const disabled = matches.find(action => typeof action.disabled === 'string' && action.disabled);
      if (disabled) throw httpError(409, disabled.disabled);
      let amount;
      if (money || matches.some(action => action.money)) {
        const quote = matches[0].money;
        if (!object(quote) || !decimal(quote.value) ||
            typeof quote.unit !== 'string' || !quote.unit.trim() ||
            !matches.every(action => decimal(action.money?.value) &&
              String(action.money.value) === String(quote.value) && action.money.unit === quote.unit)) {
          throw httpError(409, 'This panel has no matching amount to confirm.');
        }
        amount = String(quote.value) + ' ' + quote.unit;
        if (!object(input.confirm) || !decimal(input.confirm.value) ||
            String(input.confirm.value) !== String(quote.value) || input.confirm.unit !== quote.unit) {
          throw httpError(409, 'Confirm ' + amount + ' first.');
        }
      } else if (matches.some(action => action.confirm) && input.confirm !== true) {
        throw httpError(409, 'Confirm this action first.');
      }
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(60_000)]);
      let result;
      try {
        result = await gateway.callTool({ name, arguments: args }, {
          appId: manifest.id, page: { entry, amount }, signal,
        });
      } catch (error) { throw httpError(400, error.message); }
      const text = toolData(result);
      const message = hideCredentials(typeof text === 'string' ? text : typeof text?.message === 'string' ? text.message : undefined);
      return { ok: !result.isError, message: message ?? (result.isError ? 'The app could not run this tool.' : 'The app ran the tool.') };
    } finally { res.removeListener('close', cancel); }
  }

  async function appRoute(req, res, id, action, origin) {
    const entry = entryFor(id);
    const { manifest } = entry;
    if (req.method === 'GET') {
      if (!action) return detail(entry, origin);
      if (action === 'dashboard') return dashboard.ownerLink(id, origin);
    }
    if (req.method === 'POST' && ['start', 'stop', 'settings', 'call'].includes(action)) {
      const input = await body(req);
      if (action === 'start') {
        if (!supervisor.isStarting(id)) {
          let start;
          try { start = runAppWork(entry, () => {
            markUserStopped(state, id, false);
            return supervisor.start(id);
          }); }
          catch (error) { throw httpError(409, error.message); }
          events.changed();
          void start.then(() => activity.logActivity({ kind: 'user', appId: id, text: `You started ${manifest.name}.` }),
            error => activity.logActivity({ kind: error.nativeIntegrity ? 'security' : 'app', appId: id, text: error.message })).catch(error => log(error.message))
            .finally(synchronize);
        }
        return { ok: true, message: `Starting ${manifest.name}…` };
      }
      if (action === 'stop') {
        needBool(input.force, 'force the app to stop');
        try { await runAppWork(entry, async () => {
          await supervisor.stop(id, { force: input.force });
          markUserStopped(state, id, true);
        }); }
        catch (error) { throw httpError(409, error.message, error.blocked ? { blocked: true, guard: error.guard, canForce: error.canForce } : undefined); }
        await activity.logActivity({ kind: 'user', appId: id, text: `You stopped ${manifest.name}.` });
        return { ok: true, message: `${manifest.name} stopped.` };
      }
      if (action === 'settings') return settings(id, input);
      return runAppWork(entry, () => callPanelTool(entry, input, res));
    }
    throw httpError(404, 'Page not found.');
  }

  let catalogWork;
  function catalogSnapshot() {
    if (catalogWork) return catalogWork;
    const instance = service();
    const policy = instance.sources.catalogPolicy?.() ?? instance.sources.policy?.();
    const sources = instance.sources.catalogSources?.(policy) ?? instance.sources.list();
    const request = Promise.all([sources, instance.sources.catalog?.({ includeBlocked: true, policy }),
      instance.refreshRevocations?.(policy)]).then(([sources, upstream]) => ({
      instance, sources, upstream: upstream ?? [],
    })).catch(error => {
      if (error instanceof BundledRegistryError) throw httpError(503, error.message);
      throw error;
    }).finally(() => { if (catalogWork === request) catalogWork = undefined; });
    catalogWork = request;
    return request;
  }

  async function library() {
    const { instance, sources, upstream } = await catalogSnapshot();
    const rows = await instance.search('', { catalog: upstream, includeRevoked: true });
    const { apps } = state.read();
    const releases = [];
    const items = rows.map(row => {
      const release = upstream.find(({ manifest, sourceId }) => manifest.id === row.id && manifest.version === row.version && sourceId === row.sourceId);
      if (release) releases.push(release);
      const origin = release?.manifest.source;
      const link = origin?.type === 'github' ? 'github:' + origin.repo + '@' + origin.tag : origin?.url;
      return { ...row, ...(link && { link }), revoked: row.revoked ?? false, iconKey: row.sourceId + '/' + row.id,
        publisher: release?.manifest.publisher?.name ?? row.publisher
          ?? (Object.hasOwn(apps, row.id) ? apps[row.id].manifest.publisher?.name : undefined)
          ?? sources.find(source => source.id === row.sourceId)?.repo?.split('/')[0] ?? '',
        installed: row.kind === 'hub' || Object.hasOwn(apps, row.id) };
    });
    return { items, releases };
  }

  async function route(req, res, url, origin) {
    const path = url.pathname;
    const method = req.method;
    const get = method === 'GET';
    const post = method === 'POST';
    const remove = method === 'DELETE';
    const query = url.searchParams;
    if (get && path === '/api/events') return events.connect(res);
    if (get && path === '/api/state') return readState();
    if (path === '/api/keys' || path.startsWith('/api/keys/')) return keysRoute(req, res, path);
    const loopMatch = /^\/api\/app\/([a-z0-9-]+)\/(prompts|loop(?:\/(?:run|stop|history))?)$/.exec(path);
    if (loopMatch) {
      const [, id, action] = loopMatch;
      if (get && action === 'prompts') return agentLoops.prompt(id);
      if (get && action === 'loop') return agentLoops.get(id);
      if (get && action === 'loop/history') return agentLoops.history(id, query.has('lines') ? Number(query.get('lines')) : undefined);
      if (post && action === 'loop') return agentLoops.set(id, await body(req));
      if (post && action === 'loop/run') return agentLoops.runNow(id);
      if (post && action === 'loop/stop') return agentLoops.stop(id);
    }
    const appMatch = /^\/api\/app\/([a-z0-9-]+)(?:\/([a-z]+))?$/.exec(path);
    if (appMatch) return appRoute(req, res, appMatch[1], appMatch[2], origin);
    if (get && path === '/api/activity') {
      const raw = query.get('limit');
      const limit = raw === null ? 200 : Number(raw);
      if (!Number.isSafeInteger(limit) || limit < 0 || limit > 1000) throw httpError(400, 'Enter an activity limit from 0 to 1000.');
      const kinds = query.get('kind')?.split(',');
      const appId = query.get('appId');
      const filter = row => (!appId || row.appId === appId) && (!kinds || kinds.includes(activityView(row).kind));
      return (await activity.readActivity({ limit, filter })).map(activityView);
    }
    if (get && path === '/api/library') return (await library()).items;
    if (get && path === '/api/icons') {
      const listed = await library().then(result => result.releases, () => []);
      return appIcons(Object.values(state.read().apps), listed);
    }
    if (get && path === '/api/sources') {
      const { instance, sources, upstream } = await catalogSnapshot();
      return sources.map(source => sourceView(source, instance.sources.sourceStatus?.get(source.id) ??
        { count: new Set(upstream.filter(item => item.sourceId === source.id).map(item => item.manifest.id)).size }));
    }
    if (post && path === '/api/sources') {
      const { url } = await body(req);
      if (typeof url !== 'string' || !url.trim()) throw httpError(400, 'Enter a source URL.');
      let input = url.trim();
      if (/^github\.com\//i.test(input)) input = 'https://' + input;
      let source;
      try { source = sourceView(await service().sources.add(input)); }
      catch (error) { throw httpError(400, error.message); }
      catalogWork = undefined;
      await activity.logActivity({ kind: 'security', text: `You added the source ${source.name}.` });
      return { ok: true, source };
    }
    const source = /^\/api\/sources\/([\w-]+)(\/refresh)?$/.exec(path);
    if (post && source?.[2]) {
      const instance = service();
      const id = source[1];
      const policy = instance.sources.policy?.();
      const listed = await (instance.sources.catalogSources?.(policy) ?? instance.sources.list());
      const selected = listed.find(item => item.id === id);
      if (!selected) throw httpError(404, 'That source could not be found.');
      try {
        if (id === 'trac' || id === REVIEWED_SOURCE_ID) {
          await Promise.all([instance.sources.refresh(id, { policy }), instance.refreshRevocations?.(policy)]);
        } else await instance.sources.refresh(id, { policy });
      } catch (error) { throw httpError(502, error.message); }
      catalogWork = undefined;
      return { ok: true, source: sourceView(selected, instance.sources.sourceStatus?.get(id)) };
    }
    if (remove && source && !source[2]) {
      try { await service().sources.remove(source[1]); }
      catch (error) { throw httpError(400, error.message); }
      catalogWork = undefined;
      return { ok: true };
    }
    if (post && path === '/api/library/add-app') {
      const { link } = await body(req);
      if (typeof link !== 'string' || !link.trim()) throw httpError(400, 'Enter a GitHub app or an HTTPS archive URL.');
      try {
        const ref = appLinkRef(link);
        const { stagingId } = await installs.plan(() => service().plan(ref), { ref });
        return { ok: true, stagingId, install: installs.get(stagingId) };
      } catch (error) { throw httpError(400, error.message); }
    }
    const staged = /^\/api\/installs\/([\w-]+)(\/confirm)?$/.exec(path);
    if (staged && get && !staged[2]) {
      const stage = installs.get(staged[1]);
      if (!stage) throw httpError(404, 'That staged release could not be found.');
      return { ...stage, missingSecrets: await missingFor(stage) };
    }
    if (staged && remove && !staged[2]) {
      try { await service().discardStaging(staged[1]); }
      catch (error) { throw httpError(404, error.message); }
      events.emit('install', { stagingId: staged[1], step: 'cancelled' });
      return { ok: true };
    }
    if (staged && post && staged[2]) {
      const input = await body(req);
      needBool(input.acceptWarnings, 'accept the warnings');
      const stage = installs.get(staged[1]);
      let missing;
      try { missing = stage ? await missingFor(stage, true) : []; }
      catch (error) { throw httpError(409, error.message); }
      if (missing.length) throw httpError(409, missingSecretsMessage({ id: stage.id, name: stage.name }, missing));
      return { ok: true, message: installs.confirmFromPage(service(), staged[1], input) };
    }
    if (get && path === '/api/updates') return updates();
    if (post && path === '/api/updates/agent-hub/plan') {
      try {
        const plan = await installs.plan(() => service().updatePlan(HUB_ID), { id: HUB_ID });
        return { stagingId: plan.stagingId };
      } catch (error) { throw httpError(409, error.message); }
    }
    const update = /^\/api\/updates\/([a-z0-9-]+)\/(hold|skip)$/.exec(path);
    if (post && update) {
      const [, id, action] = update;
      const available = (await updates()).find(item => item.id === id);
      if (!available || available.kind === 'hub') throw httpError(404, 'This app has no update available.');
      if (action === 'hold') await service().hold(id, true);
      else await service().skip(id, available.to);
      await activity.logActivity({ kind: 'update', appId: id, text: action === 'hold' ? `You put ${available.name} updates on hold.` : `You skipped ${available.name} ${available.to}.` });
      events.emit('update', {});
      return { ok: true };
    }
    if (get && path === '/api/inbox') return inbox.read(query.get('includeHistory') === '1');
    if (post && path === '/api/inbox') {
      const { text, appId } = await body(req);
      if (typeof text !== 'string' || !text.trim() || text.length > 16_000 || (appId != null && (typeof appId !== 'string' || !appIdPattern.test(appId)))) {
        throw httpError(400, 'Enter a request for your agent.');
      }
      if (inbox.full()) throw httpError(429, 'The inbox already holds 200 requests no agent has picked up. Remove some first.');
      const item = inbox.enqueue({ text: redact(text.trim()), appId });
      await pushInbox(item);
      return { ok: true, id: item.id };
    }
    const queued = /^\/api\/inbox\/([\w-]+)$/.exec(path);
    if (remove && queued) {
      inbox.remove(queued[1]);
      return { ok: true };
    }
    if (get && path === '/api/prompt') {
      const action = query.get('action');
      const id = query.get('id');
      if (!['install', 'update', 'uninstall'].includes(action) || typeof id !== 'string' || !appIdPattern.test(id)) {
        throw httpError(400, 'Choose an app and what your agent should do.');
      }
      return { text: action === 'uninstall' ? `Uninstall ${id} with hub_uninstall. Keep its data folder.` : reviewPrompt(action, id) };
    }
    if (get && path === '/api/connect') return connectionInstructions();
    if (post && path === '/api/counter') {
      const { enabled } = await body(req);
      if (typeof enabled !== 'boolean' || !counter?.available()) throw httpError(400, 'Choose whether to count this install.');
      counter.setEnabled(enabled);
      events.changed();
      return { ok: true };
    }
    // Alerts from apps, Telegram delivery, paired computers and optional app features (AgentHub 0.2.43).
    const wrap = async work => {
      try { return await work(); }
      catch (error) { if (error.status) throw httpError(error.status, error.message, error.fields); throw error; }
    };
    if (alerts && get && path === '/api/alerts') return { alerts: alerts.list({ open: query.get('all') !== '1' }) };
    const alertAction = /^\/api\/alerts\/([0-9a-f]{16})\/dismiss$/.exec(path);
    if (alerts && post && alertAction) return wrap(() => alerts.dismiss(alertAction[1]));
    if (alerts && get && path === '/api/telegram') return alerts.telegram.view();
    if (alerts && post && path === '/api/telegram') { const input = await body(req); return wrap(() => alerts.telegram.set(input)); }
    if (alerts && post && path === '/api/telegram/pair') return wrap(() => alerts.telegram.pair());
    if (alerts && post && path === '/api/telegram/unpair') return wrap(() => alerts.telegram.unpair());
    if (alerts && post && path === '/api/telegram/test') return wrap(() => alerts.telegram.test());
    if (alerts && get && path === '/api/system-notify') return alerts.system.view();
    if (alerts && post && path === '/api/system-notify') { const input = await body(req); return wrap(() => alerts.system.set(input)); }
    if (alerts && post && path === '/api/system-notify/test') return wrap(() => alerts.system.test());
    if (machines && get && path === '/api/machines') return machines.view();
    if (machines && post && path === '/api/machines/invite') return wrap(() => machines.invite());
    if (machines && post && path === '/api/machines/join') { const input = await body(req); return wrap(() => machines.join(input.code, input.name)); }
    if (machines && post && path === '/api/machines/leave') return wrap(() => machines.leave());
    if (machines && post && path === '/api/machines/rename') { const input = await body(req); return wrap(() => machines.rename(input.name)); }
    const featureRoute = /^\/api\/app\/([a-z0-9-]{2,40})\/features\/([a-z0-9-]{2,30})$/.exec(path);
    if (post && featureRoute) {
      const { enabled, agent } = await body(req);
      const result = await wrap(() => setFeature({ state, supervisor, runAppWork, activity, agentLoops }, featureRoute[1], featureRoute[2], enabled, { agent }));
      events.changed();
      return result;
    }
    if (get && path === '/api/approvals') return approvals.list();
    const approval = /^\/api\/approvals\/([\w-]+)$/.exec(path);
    if (post && approval) {
      const { approve } = await body(req);
      if (typeof approve !== 'boolean') throw httpError(400, 'Choose Approve or Decline.');
      const entry = approvals.answer(approval[1], approve);
      await activity.logActivity({ kind: 'money', appId: entry.appId, text: `You ${approve ? 'approved' : 'declined'} ${entry.tool}.`,
        amount: [entry.amount.value, entry.amount.unit].filter(Boolean).join(' ') || undefined });
      return { ok: true, message: approve ? 'Approved.' : 'Declined.' };
    }
    throw httpError(404, 'Page not found.');
  }

  return {
    async api(req, res, url, origin) {
      try {
        const result = await route(req, res, url, origin);
        if (!res.headersSent && !res.destroyed) json(res, redact(result));
      } catch (error) {
        if (error.status) error.message = hideCredentials(redact(error.message));
        throw error;
      }
    },
    navigate: dashboard.navigate,
  };
}
