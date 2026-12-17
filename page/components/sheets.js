// Install and update sheets. The page never installs by itself: the agent does the work, the hub checks it,
// and the user gives the final OK.
import { html, useEffect, useState, useRef } from '../lib/html.js';
import { useStore, toast } from '../lib/store.js';
import { api } from '../lib/api.js';
import { hrefFor, go } from '../lib/router.js';
import { askAgent, getPrompt, closeOverlay, openUpdate, refreshUpdates, refreshState } from '../lib/actions.js';
import { Icon, Glyph, Trust, Tip, Copy, Chip, Revoked } from './ui.js';
import { plural } from '../lib/format.js';
import { NextStep, useRequest } from './handoff.js';
import { stateText } from '../lib/handoff.js';

const countSev = (list, sev) => (list || []).filter((f) => f.severity === sev).length;
function scanLine(scan) {
  const fails = countSev(scan.findings, 'fail');
  const warns = countSev(scan.findings, 'warn');
  if (!fails && !warns) return 'No problems found.';
  return [fails && plural(fails, 'failure'), warns && plural(warns, 'warning')].filter(Boolean).join(', ') + '.';
}

function useStaging(id, kind) {
  const hub = useStore((s) => s.hub);
  const live = useStore((s) => s.installLive);
  const ref = (hub?.installs || []).filter((i) => i.id === id && i.kind === kind).pop();
  const [detail, setDetail] = useState(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!ref) { setDetail(null); return; }
    api.get(`/api/installs/${ref.stagingId}`).then(setDetail).catch(() => setDetail(null));
  }, [ref?.stagingId, ref?.step, tick]);
  // A secret is set in the terminal, so nothing tells the page: look again every few seconds while one is missing.
  const waitingForSecret = detail?.missingSecrets?.length > 0;
  useEffect(() => {
    if (!waitingForSecret) return;
    const timer = setInterval(() => setTick((n) => n + 1), 3000);
    return () => clearInterval(timer);
  }, [waitingForSecret]);
  const fromEvent = ref && live?.[ref.stagingId];
  return fromEvent && (!detail || fromEvent.step !== detail.step) ? fromEvent : detail;
}

export function Sheet({ label, onClose, children, cls = '' }) {
  const el = useRef(null);
  useEffect(() => {
    const prev = document.activeElement;
    const first = el.current?.querySelector('[data-autofocus]') || el.current?.querySelector('.sheet-h .x');
    (first || el.current)?.focus();
    return () => prev && prev.focus && prev.focus();
  }, []);
  const trap = (e) => {
    if (e.key !== 'Tab') return;
    const f = [...el.current.querySelectorAll('button:not([disabled]),a[href],input,select,[tabindex="0"]')];
    if (!f.length) return;
    if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f[f.length - 1].focus(); }
    else if (!e.shiftKey && document.activeElement === f[f.length - 1]) { e.preventDefault(); f[0].focus(); }
  };
  return html`<div class=${'scrim' + (cls ? ' ' + cls : '')} onClick=${onClose}></div>
    <aside class=${'sheet' + (cls ? ' ' + cls : '')} role="dialog" aria-modal="true" aria-label=${label} ref=${el} tabindex="-1" onKeyDown=${trap}>${children}</aside>`;
}

function Step({ n, state, title, end, children }) {
  const mark = state === 'done' ? html`<${Icon} name="check" cls="ic-sm" />` : state === 'warn' ? '!' : state === 'fail' ? html`<${Icon} name="x" cls="ic-sm" />` : state === 'now' ? '' : n;
  return html`<li class=${'step ' + state} aria-current=${state === 'act' || state === 'now' ? 'step' : undefined}>
    <span class="s" aria-hidden="true">${mark}</span>
    <div><div class="st">${title}${end && html`<span class="end">${end}</span>`}</div>${children}</div>
  </li>`;
}

// Findings in plain words; file:line and the evidence only on demand. Notes (info) fold away.
function Findings({ items }) {
  const [open, setOpen] = useState(-1);
  const [notes, setNotes] = useState(false);
  if (!items?.length) return null;
  const main = items.filter((f) => f.severity !== 'info');
  const info = items.filter((f) => f.severity === 'info');
  const shown = notes ? items : main;
  return html`<div class="sx">
    ${shown.length > 0 && html`<div class="findings">${shown.map((f) => {
      const i = items.indexOf(f);
      return html`<div class=${'fnd ' + f.severity}>
      <div class="fl"><${Icon} name=${f.severity === 'info' ? 'info' : 'alert'} cls="ic-sm" /><span>${f.title}</span>
        ${f.file && html`<button class="link" style="font-size:12px" aria-expanded=${String(open === i)} onClick=${() => setOpen(open === i ? -1 : i)}>${open === i ? 'Hide' : 'Where'}</button>`}</div>
      ${open === i && html`<div class="where"><div class="mono faint" style="font-size:12px;margin-bottom:6px">${f.file}:${f.line}</div>${f.evidence && html`<pre class="code">${f.evidence}</pre>`}</div>`}
    </div>`;
    })}</div>`}
    ${info.length > 0 && html`<div><button class="link" style="font-size:12.5px;color:var(--muted)" onClick=${() => setNotes(!notes)}>${notes ? 'Hide notes' : `Show ${plural(info.length, 'note')}`}</button></div>`}
  </div>`;
}

// Native binaries in the release (path + SHA-256), so the user sees what will run outside JavaScript.
function NativeFiles({ files }) {
  const list = Object.entries(files || {});
  const [open, setOpen] = useState(list.length <= 4);
  if (!list.length) return null;
  return html`<div class="native" aria-label="Native files">
    <div class="native-h"><${Icon} name="file" cls="ic-sm" /><span>${plural(list.length, 'native file')}, pinned by hash</span>
      ${list.length > 4 && html`<button class="link" style="font-size:12px;margin-left:auto" aria-expanded=${String(open)} onClick=${() => setOpen(!open)}>${open ? 'Hide' : 'Show'}</button>`}</div>
    ${open && html`<ul>${list.map(([file, hash]) => html`<li><span class="mono p" title=${file}>${file}</span><span class="mono h" title=${'SHA-256 ' + hash}>${String(hash).slice(0, 12)}</span></li>`)}</ul>`}
  </div>`;
}

const HOST = { p2p: 'Trac peers', localhost: 'this computer', web: 'public websites it is given (for example link previews)' };
const INSPECT = { ssh: 'your SSH key folder', browsers: 'browser extensions', wallets: 'wallet folders', 'env-files': '.env files in your projects', startup: 'startup items' };
const INSPECT_LIST = (list) => { const w = list.map((a) => INSPECT[a] || a); return w.length > 1 ? w.slice(0, -1).join(', ') + ' and ' + w.at(-1) : w[0]; };
const DEVICE = { microphone: 'microphone', camera: 'camera', 'display-capture': 'screen' };
const DEVICE_WORDS = (list) => { const w = list.map((d) => DEVICE[d] || d); return w.length > 1 ? w.slice(0, -1).join(', ') + ' and ' + w.at(-1) : w[0]; };
function Permissions({ p }) {
  if (!p) return null;
  return html`<div class="perm">
    <div><${Icon} name="globe" cls="ic-sm" /><span>Talks to ${p.network.filter((n) => typeof n === 'string').map((n) => HOST[n] || n).join(', ')}${p.network.some((n) => n && typeof n === 'object')
      ? `${p.network.some((n) => typeof n === 'string') ? ', and ' : ''}the endpoints listed in ${[...new Set(p.network.filter((n) => n && typeof n === 'object').map((n) => String(n.fromFile).split('/').pop()))].join(', ')}` : ''}</span></div>
    ${p.secrets?.length > 0 && html`<div><${Icon} name="key" cls="ic-sm" /><span>Uses ${p.secrets.join(', ')} from your keychain</span></div>`}
    <div><${Icon} name="coin" cls=${'ic-sm' + (p.money ? ' money' : '')} /><span class=${p.money ? 'money' : ''}>${p.money ? 'Can move funds. You approve each time.' : 'Cannot move funds'}</span></div>
    ${p.devices?.length > 0 && html`<div><${Icon} name="globe" cls="ic-sm" /><span>Its page can ask to use your ${DEVICE_WORDS(p.devices)}</span></div>`}
    ${p.inspect?.length > 0 && html`<div><${Icon} name="file" cls="ic-sm" /><span>Looks at ${INSPECT_LIST(p.inspect)}. It reads there only to check your computer.</span></div>`}
    ${p.systemNotes?.map(note => html`<div key=${note}><${Icon} name="globe" cls="ic-sm" /><span>${note}</span></div>`)}
    ${p.installScripts?.length > 0 && html`<div><${Icon} name="file" cls="ic-sm" /><span>Runs an install script for ${p.installScripts.join(', ')}</span></div>`}
    ${(!p.systemNotes?.length || p.files?.length > 0) && html`<div><${Icon} name="folder" cls="ic-sm" /><span>${p.files?.length ? 'Writes to ' + p.files.join(', ') : 'Writes only to its own data folder'}</span></div>`}
  </div>`;
}

function HubRequirement({ requirement, offer }) {
  return html`<div class="sheet-b">
    <p role="status">${requirement.message}</p>
    ${offer && html`<button class="btn pri" onClick=${() => openUpdate('agent-hub')}>Update AgentHub</button>`}
  </div>`;
}

// Shared flow for installs and updates: steps in the body, the one main action in the footer.
function Flow({ kind, item, staging, onDone, intro, footLeft }) {
  const noAgent = useStore((s) => !s.hub?.agents?.length);
  const [sent, setSent] = useState(false);
  const [prompt, setPrompt] = useState('');
  const [accept, setAccept] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { getPrompt(kind, item.id).then(setPrompt); }, [item.id]);
  const s = staging;
  const step = s?.step || 'none';
  // 'failed' has no place in the sequence: a failed check stops at the review, a failed install or start at step 5.
  const checksFailed = s?.scan?.status === 'fail' || s?.review?.verdict === 'fail';
  const at = step === 'failed' ? (checksFailed ? 3 : 5) : ['none', 'fetch', 'scan', 'review', 'confirm', 'start', 'done'].indexOf(step);
  // A release staged from a link (or by an agent that stopped) sits at "scan" with no scan yet: nothing is running.
  const scanIdle = step === 'scan' && !s?.scan;
  const scanState = !s?.scan ? (step === 'scan' && !scanIdle ? 'now' : 'todo') : s.scan.status === 'running' ? 'now' : s.scan.status === 'fail' ? 'fail' : s.scan.status === 'warn' ? 'warn' : 'done';
  const revState = s?.review ? (s.review.verdict === 'fail' ? 'fail' : s.review.verdict === 'warn' ? 'warn' : 'done') : step === 'review' ? 'now' : 'todo';
  // One count everywhere: warnings from the scan plus warnings from the review (info notes are not warnings).
  const scanWarn = countSev(s?.scan?.findings, 'warn');
  const revWarn = countSev(s?.review?.findings, 'warn');
  const nWarn = scanWarn + revWarn;
  const failed = s?.scan?.status === 'fail' || s?.review?.verdict === 'fail';
  // The checks passed but installing or the first start did not: the hub put everything back.
  const startFailed = !failed && step === 'failed';
  const missing = s?.missingSecrets || [];
  const ready = !!(s?.scan && s.scan.status !== 'running' && s.review && !failed && step === 'confirm');
  const canOk = ready && (!nWarn || accept) && !missing.length;
  const verb = kind === 'update' ? 'Update' : 'Install';

  // The request this sheet queued (also after a reload): its next step replaces the prompt until the agent starts.
  const { entry, p, now } = useRequest(null, (e) => e.kind === kind && e.target === item.id);
  const closed = entry && p.phase === 'done' && !p.staging; // the agent closed it without starting: offer to send again
  const queued = !!entry && !closed;
  const send = async () => {
    if (await askAgent(prompt, undefined, `Use AgentHub to ${kind} ${item.id}`, { inline: true, kind, target: item.id, name: item.name })) setSent(true);
  };
  // Staged and scanned, but no review yet (the agent stopped after the scan, or the plan came from elsewhere):
  // the sheet would otherwise wait at step 3 with nothing to press. Ask the agent to finish this staging.
  const [asked, setAsked] = useState('');
  // Added from a link: staged, but no agent has scanned it yet. The same request covers the scan and the review.
  const needsReview = !failed && !s?.review && ((at === 3 && !!s?.scan && s.scan.status !== 'running') || (scanIdle && (!queued || asked === s?.stagingId)));
  const reviewText = s?.stagingId ? `Finish the AgentHub review of the staged ${kind} of ${item.id} (stagingId ${s.stagingId}): call hub_security_scan with that stagingId, read the flagged files, then hub_submit_review with file and line evidence. Do not stage it again.` : '';
  const askReview = async () => {
    if (await askAgent(reviewText, item.id, `Use AgentHub to review ${item.id}`, { inline: true, kind, target: item.id, name: item.name })) setAsked(s.stagingId);
  };
  const reviewAsked = asked === s?.stagingId;
  const askBox = !reviewAsked && reviewText && html`<div class="sx"><${Copy} text=${reviewText} prompt label="Copy" onCopied=${() => setAsked(s.stagingId)} />
    <p class="note"><${Icon} name="info" cls="ic-sm" /><span>${scanIdle ? 'The release is staged. Your agent runs the hub scan and reviews the code.' : 'The scan is in, but no review yet.'} Send this to your agent, or paste it into its chat.</span></p></div>`;
  const confirm = async () => {
    setBusy(true);
    try { await api.post(`/api/installs/${s.stagingId}/confirm`, { acceptWarnings: nWarn > 0 && accept }); }
    catch (e) { toast(e.message, { error: true }); }
    setBusy(false);
  };

  // The staged release can be discarded while it waits for review or confirmation.
  const cancel = async () => {
    setBusy(true);
    try { await api.del(`/api/installs/${s.stagingId}`); setSent(false); await refreshState(); }
    catch (e) { toast(e.message, { error: true }); }
    setBusy(false);
  };
  const cancellable = !!s?.stagingId && !s.hubRelease && at >= 2 && at <= 4 && s.scan?.status !== 'running';
  const cancelBtn = cancellable && html`<button class="btn ghost" onClick=${cancel} disabled=${busy}>Cancel ${kind}</button>`;

  let action;
  if (at === 0) {
    action = html`<button class="btn pri" data-autofocus onClick=${send} disabled=${!prompt || (queued || (sent && !closed))}><${Icon} name=${queued ? 'check' : 'send'} cls="ic-sm" />${queued ? 'Sent' : 'Send to agent'}</button>`;
  } else if (step === 'done') {
    action = html`<button class="btn pri" data-autofocus onClick=${onDone}>Open ${item.name}</button>`;
  } else if (needsReview && !reviewAsked) {
    action = html`<button class="btn pri" data-autofocus onClick=${askReview} disabled=${!reviewText}><${Icon} name="send" cls="ic-sm" />Ask agent to review</button>`;
  } else if (failed || startFailed) {
    action = html`<button class="btn" onClick=${closeOverlay}>Close</button>`;
  } else {
    action = html`<button class="btn pri" disabled=${!canOk || busy || at >= 5} onClick=${confirm} aria-describedby="ok-why">${at >= 5 ? (kind === 'update' ? 'Updating…' : 'Installing…') : `${verb} ${item.name}`}</button>`;
  }
  const why = failed || startFailed ? '' : at === 0 ? (queued ? stateText(p, kind) : closed ? 'Your agent closed the request' : sent ? (noAgent ? 'Waiting for an agent to connect…' : 'Waiting for your agent…') : '')
    : needsReview ? (reviewAsked ? (noAgent ? 'Waiting for an agent to connect…' : 'Waiting for your agent\u2019s review…') : scanIdle ? 'Your agent has not scanned it yet' : 'Your agent has not reviewed it yet')
    : at < 4 ? 'Waits for the scan and the review'
    : startFailed ? ''
    : ready && missing.length ? `Set the ${missing.map((m) => m.label.toLowerCase()).join(' and ')} first`
    : ready && nWarn && !accept ? 'Accept the warnings first' : '';

  return html`<div class="sheet-b">
    ${intro}
    ${entry && p.staging && at > 0 && html`<div class=${'nx-on' + (step === 'done' ? ' done' : '')} role="status"><span class=${'dot ' + (step === 'done' ? 'run' : at === 4 ? 'wait' : 'busy')}></span>
      ${step === 'done' ? `Done. Your agent and the hub finished the ${kind}.` : at === 4 ? `Your agent reviewed ${item.name}. The next step is yours.` : stateText(p, kind) + '.'}</div>`}
    <ol class="steps" aria-label=${verb + ' steps'} style="list-style:none;margin:0;padding:0">
      <${Step} n="1" state=${at >= 2 ? 'done' : at === 1 ? 'now' : 'act'} title="Fetch" end=${at >= 2 ? (kind === 'update' ? `${s.from} → ${s.version}` : s.version) : ''}>
        ${at === 0 && queued && html`<div class="sx"><${NextStep} entry=${entry} p=${p} now=${now} /></div>`}
        ${at === 0 && !queued && html`<div class="sd">Your agent does the ${kind}. The hub checks every step.</div>
          <div class="sx"><${Copy} text=${prompt || '…'} prompt label="Copy" onCopied=${() => setSent(true)} />
            <p class="note"><${Icon} name="info" cls="ic-sm" /><span>Paste it to your agent yourself, or send it to the hub's inbox. Your agent reads the inbox when you tell it to, or by itself if it supports AgentHub notifications.</span></p></div>`}
        ${at === 1 && html`<div class="sd">Downloading the pinned release and checking its signature…</div>`}
        ${at >= 2 && html`<div class="sd">${s.fetch?.summary}</div>`}
        ${s?.runtimeNotes?.map(note => html`<div class="sd" key=${note}>${note}</div>`)}
      <//>
      <${Step} n="2" state=${scanState} title="Hub scan" end=${s?.scan?.packages ? plural(s.scan.packages, 'package') : ''}>
        ${scanState === 'now' && html`<div class="sd">Checking packages, install scripts, hosts and file access. Nothing runs yet.</div>`}
        ${scanIdle && html`<div class="sd">Waits for your agent to run the hub scan. Nothing runs yet.</div>`}
        ${needsReview && at === 2 && askBox}
        ${s?.scan && s.scan.status !== 'running' && html`<div class="sd">${scanLine(s.scan)}</div>
          <${Findings} items=${s.scan.findings} /><${NativeFiles} files=${s.scan.nativeFiles} />`}
      <//>
      <${Step} n="3" state=${revState} title="Agent review" end=${s?.review?.agent || ''}>
        ${revState === 'now' && html`<div class="sd">Your agent reads the code and reports back with file and line.</div>`}
        ${needsReview && at === 3 && askBox}
        ${s?.review && html`<div class="sd">${revWarn > 0 && html`<b class="wcount">${plural(revWarn, 'warning')}.</b> `}${s.review.summary}</div><${Findings} items=${s.review.findings} />`}
      <//>
      <${Step} n="4" state=${at >= 5 ? 'done' : failed ? 'fail' : at === 4 ? 'act' : 'todo'} title="Your OK">
        ${failed ? html`<div class="sd" style="color:var(--bad)">Blocked. The ${s.scan.status === 'fail' ? 'scan' : 'review'} failed, so nothing from ${item.name} ran.</div>`
          : at === 4 && html`<div class="sx"><${Permissions} p=${s.permissions} /></div>
            ${missing.length > 0 && html`<div class="sx"><p class="note"><${Icon} name="key" cls="ic-sm" /><span>${item.name} needs ${missing.map((m) => m.label).join(' and ')} before it can start. Run this in your terminal; it goes to your keychain, never to the page or the agent.</span></p>
              ${missing.map((m) => html`<${Copy} text=${`agent-hub secret set ${item.id} ${m.env}`} />`)}</div>`}`}
        ${at > 0 && at < 4 && html`<div class="sd">Your click, once the scan and the review are in.</div>`}
      <//>
      <${Step} n="5" state=${step === 'done' ? 'done' : step === 'start' ? 'now' : startFailed ? 'fail' : 'todo'} title=${kind === 'update' ? 'Switch over' : 'Start'}>
        ${step === 'start' && html`<div class="sd">Running install checks and the first start…</div>`}
        ${(startFailed || (step === 'confirm' && s.message)) && html`<div class="sd" role="status" style="color:var(--bad)">${s.message || `${item.name} could not start.`}</div>`}
        ${step === 'done' && html`<div class="sd" style="color:var(--ok)">${kind === 'update' ? `${item.name} is on ${s.version}. Checks passed.` : `${item.name} is running. Checks passed.`}</div>`}
      <//>
    </ol>
  </div>
  <div class=${'sheet-f' + (ready && nWarn ? ' col' : '')}>
    ${ready && nWarn > 0 && html`<label class="check"><input type="checkbox" checked=${accept} onChange=${(e) => setAccept(e.target.checked)} />
      <span>I read the ${plural(nWarn, 'warning')} (${[scanWarn && `${scanWarn} from the scan`, revWarn && `${revWarn} from the review`].filter(Boolean).join(', ')}) and want to ${kind} anyway.</span></label>`}
    <div class="row" style="width:100%">
      ${footLeft}
      <span class="end">${why && html`<span class="why" id="ok-why">${why}</span>`}${cancelBtn}${action}</span>
    </div>
  </div>`;
}

// What the sheet says about where the release comes from, before the steps.
function TrustIntro({ trust, trustLabel }) {
  if (trust === 'reviewed') return html`<div class="note" style="color:var(--info)"><${Icon} name="shieldCheck" cls="ic-sm" /><span>${trustLabel || 'Reviewed by Trac'}. Trac checked this exact release. It still gets the hub scan and your agent's review, and you can accept warnings, never failures.</span></div>`;
  if (trust === 'community') return html`<div class="note"><${Icon} name="globe" cls="ic-sm" /><span>Community app, not reviewed by Trac. It gets the full security review. You can accept warnings, never failures.</span></div>`;
  return null;
}

export function InstallSheet({ id }) {
  const lib = useStore((s) => s.library);
  const staging = useStaging(id, 'install');
  const staged = useStore((s) => (s.hub?.installs || []).some((i) => i.id === id && i.kind === 'install'));
  // An app added from a link is staged before (or without) a library row: the staged release describes it.
  const listed = lib?.find((l) => l.id === id);
  const item = listed || (staging && {
    id, name: staging.name || staging.manifest?.name || id, version: staging.version, trust: staging.trust || 'community',
    trustLabel: staging.trustLabel, publisher: staging.manifest?.publisher || '', description: staging.manifest?.description || '',
  });
  if (!lib && !staged) return null;
  if (!item) {
    return html`<${Sheet} label="Install" onClose=${closeOverlay}><div class="sheet-b">${staged ? html`<div class="skel" style="height:120px"></div>` : html`<p>Unknown app “${id}”.</p>`}</div><//>`;
  }
  if (item.kind === 'hub') return html`<${HubUpdateSheet} />`;
  // The staged release's trust wins: it is the exact release the user approves.
  const trust = staging?.trust || item.trust;
  const trustLabel = staging?.trustLabel || item.trustLabel;
  const requirement = staging?.requiresAgentHub ?? item.requiresAgentHub;
  const revoked = listed?.revoked && !staging?.stagingId;
  return html`<${Sheet} label=${'Install ' + item.name} onClose=${closeOverlay}>
    <div class="sheet-h"><${Glyph} id=${item.id} iconKey=${listed?.iconKey} name=${item.name} size="lg" />
      <div><h2>Install ${item.name}</h2><div class="sub"><span class="mono">${staging?.version || item.version}</span><span>·</span><${Trust} trust=${trust} trustLabel=${trustLabel} />${item.publisher && html`<span>·</span><span>${item.publisher}</span>`}</div></div>
      <button class="btn ghost icon x" aria-label="Close" onClick=${closeOverlay}><${Icon} name="x" /></button></div>
    ${revoked ? html`<div class="sheet-b"><${Revoked} revocation=${listed.revocation} /><p class="faint" style="font-size:13px">Trac withdrew ${item.name} ${item.version}, so it cannot be installed. A newer release shows up here once it is available.</p></div>`
      : requirement ? html`<${HubRequirement} requirement=${requirement} offer=${staging?.hubUpdate ?? item.hubUpdate} />` : html`<${Flow} kind="install" item=${item} staging=${staging} onDone=${() => { closeOverlay(); go(hrefFor.app(item.id).slice(1)); }}
      intro=${html`<${TrustIntro} trust=${trust} trustLabel=${trustLabel} />`}
      footLeft=${html`<${Tip} text="You can close this sheet. The install keeps going and shows up here again." pos="start" />`} />`}
  <//>`;
}

const NOTE = { security: ['Security', 'bad'], new: ['New', 'ok'], fix: ['Fix', ''], compat: ['Compat', ''], breaking: ['Breaking', 'warn'] };

export function UpdateSheet({ id }) {
  return id === 'agent-hub' ? html`<${HubUpdateSheet} />` : html`<${AppUpdateSheet} id=${id} />`;
}

function HubUpdateSheet() {
  const hub = useStore((s) => s.hub?.hub);
  const staging = useStaging('agent-hub', 'update');
  const [busy, setBusy] = useState(false);
  const update = hub?.update;
  const queued = update?.status || ['start', 'waiting', 'switching'].includes(staging?.step);
  const ready = staging?.step === 'confirm' && staging.ready && update?.to === staging.version;
  let status = 'AgentHub is up to date.';
  if (update) {
    if (update.status) status = update.message;
    else if (staging?.step === 'failed') status = staging.message;
    else if (queued) status = staging?.message || 'Running the AgentHub self-check…';
    else if (ready) status = staging.message || 'Signed release verified. Confirm to switch versions.';
    else status = 'AgentHub will download and verify the signed release. Running apps and your agent session stay connected.';
  }
  const action = async () => {
    setBusy(true);
    try {
      if (ready) await api.post(`/api/installs/${staging.stagingId}/confirm`, {});
      else await api.post('/api/updates/agent-hub/plan', {});
      await refreshState();
    } catch (error) { toast(error.message, { error: true }); }
    finally { setBusy(false); }
  };
  return html`<${Sheet} label="Update AgentHub" onClose=${closeOverlay}>
    <div class="sheet-h"><${Glyph} id="agent-hub" name="AgentHub" size="lg" />
      <div><h2>Update AgentHub</h2><div class="sub">${hub?.version}${update?.to && ` → ${update.to}`}</div></div>
      <button class="btn ghost icon x" aria-label="Close" onClick=${closeOverlay}><${Icon} name="x" /></button>
    </div>
    <div class="sheet-b">
      ${update?.notes.map(note => html`<p>${note.text}</p>`)}
      <p role="status">${status}</p>
    </div>
    ${update && !queued && html`<div class="sheet-f"><button class="btn pri" data-autofocus disabled=${busy || staging?.step === 'fetch'} onClick=${action}>
      ${ready ? 'Update AgentHub' : 'Verify release'}</button></div>`}
  <//>`;
}

function AppUpdateSheet({ id }) {
  const hub = useStore((s) => s.hub);
  const updates = useStore((s) => s.updates);
  const u = updates.find((x) => x.id === id);
  const h = hub?.apps.find((x) => x.id === id);
  const staging = useStaging(id, 'update');
  useEffect(() => { refreshUpdates(); }, []);
  if (!h) return null;
  const act = async (what) => {
    try {
      await api.post(`/api/updates/${id}/${what}`);
      toast(what === 'skip' ? `Skipped ${u.to}` : `Holding ${h.name} on ${u.from}`);
      refreshUpdates(); refreshState(); closeOverlay();
    } catch (e) { toast(e.message, { error: true }); }
  };
  const notes = u ? [...u.notes].sort((a, b) => (a.kind === 'security' ? -1 : b.kind === 'security' ? 1 : 0)) : [];
  const header = html`<div class="sheet-h"><${Glyph} id=${h.id} name=${h.name} size="lg" />
      <div><h2>Update ${h.name}</h2><div class="sub"><span class="ver"><span class="from">${u?.from || staging?.from || h.version}</span>→<span>${u?.to || staging?.version || ''}</span></span>${u?.security && html`<${Chip} tone="bad" icon="shield">Security fix<//>`}</div></div>
      <button class="btn ghost icon x" aria-label="Close" onClick=${closeOverlay}><${Icon} name="x" /></button></div>`;
  if (!u && !staging) {
    return html`<${Sheet} label=${'Update ' + h.name} onClose=${closeOverlay}>${header}<div class="sheet-b"><p class="faint">${h.name} is up to date.</p></div><//>`;
  }
  const requirement = staging?.requiresAgentHub ?? u?.requiresAgentHub;
  if (requirement) return html`<${Sheet} label=${'Update ' + h.name} onClose=${closeOverlay}>
    ${header}<${HubRequirement} requirement=${requirement} offer=${staging?.hubUpdate ?? u?.hubUpdate} /><//>`;
  const intro = u && !staging ? html`<section aria-label="What changes" class="stack-sm">
      <div class="sec-title">What changes</div>
      <div class="notes">${notes.map((n) => html`<div><${Chip} tone=${NOTE[n.kind]?.[1]}>${NOTE[n.kind]?.[0] || n.kind}<//><span>${n.text}</span></div>`)}
        <div><${Chip} tone=${u.breaking ? 'warn' : ''}>${u.breaking ? 'Breaking' : 'Compat'}<//><span>${u.breaking ? u.breaking : u.compat || 'Nothing breaks.'}</span></div></div>
      <p class="note"><${Icon} name="info" cls="ic-sm" /><span>${u.from} stays on disk. If the checks fail, the hub switches back by itself.</span></p>
      <div class="sec-title" style="margin-top:8px">Steps</div>
    </section>` : null;
  return html`<${Sheet} label=${'Update ' + h.name} onClose=${closeOverlay}>
    ${header}
    <${Flow} kind="update" item=${h} staging=${staging} intro=${intro} onDone=${() => { closeOverlay(); go(hrefFor.app(h.id).slice(1)); }}
      footLeft=${u && !staging && html`<button class="btn ghost sm" onClick=${() => act('hold')}>Hold</button><button class="btn ghost sm" onClick=${() => act('skip')}>Skip ${u.to}</button>`} />
  <//>`;
}
