import { FeaturesCard } from './notify.js';
import { html, useEffect, useLayoutEffect, useState, useMemo, useRef } from '../lib/html.js';
import { useStore, toast } from '../lib/store.js';
import { api } from '../lib/api.js';
import { hrefFor, go } from '../lib/router.js';
import { startApp, stopApp, answerApproval, openUpdate, openPalette, getPrompt } from '../lib/actions.js';
import { Icon, Glyph, Trust, Tip, Toggle, Seg, Copy, Chip, Skeleton, copyText, Revoked } from './ui.js';
import { RequestButton } from './handoff.js';
import { Panels } from './panels.js';
import { fmtNum } from '../lib/format.js';
import { acceptHeight, acceptNavigate, frameAllow } from '../lib/embed.js';
import { frameFor, attach, detach } from '../lib/kept.js';
import { KeysHint } from './keys.js';
import { LoopCard } from './loop.js';

// An app with its own dashboard opens on it. Then the overview, the app's own tabs (declared in its manifest) and the
// hub's tabs.
const HUB_TABS = ['overview', 'dashboard', 'logs', 'settings'];
function tabsFor(h, d) {
  const own = (d?.tabs || h.tabs || []).filter((t) => !HUB_TABS.includes(t.id));
  return [
    ...(h.dashboard || d?.dashboardUrl ? [{ id: 'dashboard', label: 'Dashboard' }] : []),
    { id: 'overview', label: 'Overview' },
    ...own,
    { id: 'logs', label: 'Logs' },
    { id: 'settings', label: 'Settings' },
  ];
}

export function AppView({ id, tab }) {
  const hub = useStore((s) => s.hub);
  const approvalsAll = useStore((s) => s.approvals);
  const h = hub?.apps.find((x) => x.id === id);
  const [got, setD] = useState(null);
  // Right after a switch the view renders once more with the app it left; its details never count for this one.
  const d = got && got.id === id ? got : null;
  const [err, setErr] = useState(null);
  const last = useRef(0);
  // The view stays mounted when the person opens another app. An answer for the app they left must not land here:
  // it would draw that app's dashboard under this app's name (a slow app's answers came back after every switch).
  // One request per app at a time; a change while it runs loads once more when it is back.
  const shown = useRef(id);
  shown.current = id;
  const asking = useRef(null);
  const load = () => {
    const want = id;
    if (asking.current?.id === want) { asking.current.again = true; return; }
    const ask = { id: want, again: false };
    asking.current = ask;
    api.get(`/api/app/${want}`)
      .then((x) => { if (shown.current === want) { setD(x); setErr(null); } })
      .catch((e) => { if (shown.current === want) setErr(e); })
      .finally(() => {
        if (asking.current !== ask) return;
        asking.current = null;
        if (ask.again && shown.current === want) load();
      });
  };
  useEffect(() => { setD(null); load(); }, [id]);
  // Follow live state at most every 2.5 s; a change inside the window loads once at its end, so the last state lands.
  const trail = useRef(null);
  useEffect(() => {
    if (!h) return;
    const wait = 2500 - (Date.now() - last.current);
    if (wait <= 0) { last.current = Date.now(); load(); return; }
    if (!trail.current) trail.current = setTimeout(() => { trail.current = null; last.current = Date.now(); load(); }, wait);
  }, [hub]);
  useEffect(() => () => { clearTimeout(trail.current); trail.current = null; }, [id]);
  const detailTick = useStore((s) => s.detailTick);
  useEffect(() => { if (detailTick) { last.current = Date.now(); load(); } }, [detailTick]);

  if (!hub) return null;
  if (!h) {
    return html`<section class="view"><div class="empty"><h2>Not installed</h2><p>There is no app called “${id}” here.</p>
      <div class="acts"><a class="btn" href="#/library">Open the library</a></div></div></section>`;
  }
  const tabs = tabsFor(h, d);
  const cur = tabs.find((t) => t.id === tab) ? tab : tabs[0].id;
  const approvals = approvalsAll.filter((a) => a.appId === id);

  const onTabKey = (e) => {
    const i = tabs.findIndex((t) => t.id === cur);
    const j = e.key === 'ArrowRight' ? (i + 1) % tabs.length : e.key === 'ArrowLeft' ? (i - 1 + tabs.length) % tabs.length : -1;
    if (j < 0) return;
    e.preventDefault();
    go(hrefFor.app(id, tabs[j].id).slice(1));
    setTimeout(() => document.getElementById('tab-' + tabs[j].id)?.focus(), 0);
  };

  const starting = h.phase === 'Starting';
  return html`<section class=${'view app' + (cur === 'dashboard' ? ' fill' : '')} aria-labelledby="h-title">
    <header class="hhead">
      <${Glyph} id=${h.id} name=${h.name} size="lg" />
      <div>
        <h1 id="h-title">${h.name}<span class="v">${h.version}</span></h1>
        <div class="sub">
          <${StatusLine} h=${h} />
          <span class="faint">·</span><${Trust} trust=${h.trust} trustLabel=${h.trustLabel} />
        </div>
      </div>
      <div class="acts">
        ${h.update && html`<${RequestButton} kind="update" target=${h.id} cls="btn" onClick=${() => openUpdate(h.id)}><${Icon} name=${h.update.security ? 'shield' : 'update'} cls="ic-sm" />${h.update.requiresAgentHub ? 'Update AgentHub first' : `Update to ${h.update.version}`}<//>`}
        <button class="btn" onClick=${() => openPalette('')} title="Ask your agent about this app"><${Icon} name="sparkle" cls="ic-sm" />Ask agent</button>
        ${h.running
          ? html`<${StopButton} h=${h} />`
          : html`<button class="btn pri" disabled=${starting} onClick=${() => startApp(h)}><${Icon} name="play" cls="ic-sm" />${starting ? 'Starting…' : 'Start'}</button>`}
      </div>
    </header>

    ${h.revoked && html`<div class="strip bad revoked-strip" role="note">
      <span class="si"><${Icon} name="alert" /></span>
      <div class="txt"><b>Revoked by Trac${h.revocation?.reason ? ': ' + h.revocation.reason : ''}</b>
        <span>Trac withdrew ${h.name} ${h.revocation?.version || h.version}. It keeps its files and keeps running until you stop it.${h.update ? ' An update is available.' : ''}</span></div>
    </div>`}
    <div class="tabs" role="tablist" aria-label=${h.name + ' sections'} onKeyDown=${onTabKey}>
      ${tabs.map((t) => html`<a class="tab" role="tab" id=${'tab-' + t.id} href=${hrefFor.app(id, t.id)} aria-selected=${String(cur === t.id)} tabindex=${cur === t.id ? 0 : -1}>
        ${t.label}${t.id === 'overview' && approvals.length > 0 && html`<span class="count money">${approvals.length}</span>`}${t.count > 0 && html`<span class=${'count' + (t.tone ? ' ' + t.tone : '')}>${t.count}</span>`}</a>`)}
    </div>

    <div class="tabpanel" role="tabpanel" aria-labelledby=${'tab-' + cur}>
      ${err ? html`<p class="faint">Could not load this app (${err.message}).</p>`
        : cur === 'dashboard' ? html`<${Dashboard} h=${h} d=${d} />`
        : !d ? html`<div class="tiles">${[1, 2, 3, 4].map(() => html`<${Skeleton} h=${110} />`)}</div><${Skeleton} h=${260} />`
        : cur === 'overview' ? html`<${Overview} h=${h} d=${d} approvals=${approvals} />`
        : cur === 'logs' ? html`<${Logs} h=${h} d=${d} />`
        : cur === 'settings' ? html`<${Settings} h=${h} d=${d} onSaved=${load} />`
        : html`<${OwnTab} h=${h} d=${d} tab=${cur} />`}
    </div>
  </section>`;
}

function StatusLine({ h }) {
  if (h.phase === 'Starting') return html`<span class="dot busy"></span><span>Starting…</span>`;
  if (h.phase === 'Not answering') return html`<span class="dot busy"></span><span>Running, not answering right now (busy)</span>`;
  if (!h.running) return html`<span class="dot off"></span><span>Stopped</span>`;
  const bits = [h.phase && h.phase !== 'Running' ? h.phase : 'Running'];
  return html`<span class=${'dot ' + (h.mcp === 'failing' ? 'bad' : 'run')}></span><span>${bits.join(' · ')}</span>
    ${h.mcp === 'failing' && html`<${Chip} tone="bad">Agent tools failing<//>`}`;
}

function StopButton({ h }) {
  const [blocked, setBlocked] = useState(null);
  const stop = async () => {
    const r = await stopApp(h);
    if (r && r.blocked) setBlocked(r);
  };
  return html`<span class="tip-wrap">
    <button class="btn" onClick=${stop}><${Icon} name="stop" cls="ic-sm" />Stop</button>
    ${blocked && html`<span class="tip below end" style="opacity:1;pointer-events:auto" role="status">
      ${blocked.message}<br /><button class="link" style="margin-top:6px;color:inherit" onClick=${() => setBlocked(null)}>OK</button></span>`}
  </span>`;
}

function Overview({ h, d, approvals }) {
  if (!h.running) {
    return html`<div class="card"><div class="stopped">
      <div class="ring"><${Icon} name="pause" /></div>
      <h2 style="font-size:17px">${h.name} is stopped</h2>
      <p>${h.phase === 'Starting' ? 'Starting…' : 'Start it to see live numbers. Your agent can use its tools while it runs.'}</p>
      ${d.secrets?.some((s) => !s.set) && html`<p class="faint" style="font-size:12.5px">${d.secrets.filter((s) => !s.set).map((s) => s.label).join(', ')} not set. <a class="link" href=${hrefFor.app(h.id, 'settings')}>Settings</a></p>`}
    </div></div>
    <${LoopCard} h=${h} />
    <${KeysHint} appId=${h.id} />`;
  }
  const strips = (h.attention || []).filter((a) => a.kind !== 'money' && a.tab);
  return html`
    ${strips.map((a) => html`<div class=${'strip ' + (a.kind === 'finding' ? 'bad' : '')}>
      <span class="si"><${Icon} name=${a.kind === 'finding' ? 'bug' : 'alert'} /></span>
      <div class="txt"><b>${a.text}</b></div>
      <a class="btn pri sm" href=${hrefFor.app(h.id, a.tab)}>Review</a>
    </div>`)}
    ${approvals.map((a) => html`<div class="approval" role="group" aria-label="Money action waiting for you">
      <span class="si" style="color:var(--money)"><${Icon} name="coin" /></span>
      <div class="txt"><b>${a.summary}</b><span class="mono">${a.tool}</span> <span>· your agent asked for this</span></div>
      <span class="amt num">${a.amount.value} ${a.amount.unit}</span>
      <button class="btn ghost" onClick=${() => answerApproval(a, false)}>Decline</button>
      <button class="btn money" onClick=${() => answerApproval(a, true)}>Approve</button>
    </div>`)}
    ${d.panels?.some(onOverview) ? html`<${Panels} panels=${d.panels.filter(onOverview)} appSummary=${h} />`
      : html`<div class="card"><div class="stopped"><p>${h.name} has no panels yet. Its own dashboard and logs are in the tabs above.</p></div></div>`}
    <${LoopCard} h=${h} />
    <${KeysHint} appId=${h.id} />`;
}

const onOverview = (p) => !p.tab || p.tab === 'overview';

function OwnTab({ h, d, tab }) {
  const panels = (d.panels || []).filter((p) => p.tab === tab);
  if (!h.running) return html`<${Overview} h=${h} d=${d} approvals=${[]} />`;
  return panels.length ? html`<${Panels} panels=${panels} appSummary=${h} />`
    : html`<div class="card"><div class="stopped"><p>Nothing here yet.</p></div></div>`;
}

// The app's own page, full width. An app that posts `agenthub:height` is sized to its content so the hub page
// scrolls as one; any other app fills the space below the hub header and scrolls inside. A spinner covers the frame
// until the page has loaded or reported its height; a stopped or silent app gets a message instead of a blank frame.
function Dashboard({ h, d }) {
  const starting = h.phase === 'Starting';
  if (!h.running || starting) {
    return html`<div class="dash"><div class="card dash-msg"><div class="stopped">
      <div class="ring"><${Icon} name=${starting ? 'play' : 'pause'} /></div>
      <h2 style="font-size:17px">${starting ? `${h.name} is starting…` : `${h.name} is stopped`}</h2>
      <p>${starting ? 'Its dashboard opens here as soon as it answers.' : 'Start it to open its dashboard.'}</p>
      ${!starting && html`<div class="acts"><button class="btn pri" onClick=${() => startApp(h)}><${Icon} name="play" cls="ic-sm" />Start ${h.name}</button></div>`}
    </div></div></div>`;
  }
  if (!d) return html`<div class="dash"><div class="dash-frame"><${Loading} name=${h.name} /></div></div>`;
  if (!d.dashboardUrl) {
    return html`<div class="dash"><div class="card dash-msg"><div class="stopped">
      <div class="ring"><${Icon} name="alert" /></div>
      <h2 style="font-size:17px">${h.name}'s dashboard is not answering</h2>
      <p>The app runs, but its dashboard did not open. The hub keeps trying; the logs may say why.</p>
      <div class="acts"><a class="btn" href=${hrefFor.app(h.id, 'logs')}><${Icon} name="file" cls="ic-sm" />Open logs</a></div>
    </div></div></div>`;
  }
  return html`<${DashboardFrame} h=${h} url=${d.dashboardUrl} allow=${d.dashboardAllow} />`;
}

function Loading({ name, slow = false, logs }) {
  return html`<div class="dash-load" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span><span>Loading ${name}…</span>
    ${slow && html`<span class="faint">This takes longer than usual. ${logs && html`<a class="link" href=${logs}>Open logs</a>`}</span>`}</div>`;
}

function DashboardFrame({ h, url, allow }) {
  const slot = useRef(null);
  const entry = useRef(null);
  const [height, setHeight] = useState(null);
  const [drawn, setDrawn] = useState(false);
  const [slow, setSlow] = useState(false);
  // The frame element lives in page/lib/kept.js, not in this tree: an app that is in the middle of something live
  // (Rocket in a Relay) keeps it running in the hub's dock while the person opens other pages.
  useLayoutEffect(() => {
    const e = frameFor(h.id, url, () => {
      const f = document.createElement('iframe');
      f.src = url;
      f.title = h.name + ' dashboard';
      const features = frameAllow(allow);
      if (features) f.allow = features;
      f.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox');
      f.referrerPolicy = 'no-referrer';
      return f;
    });
    entry.current = e;
    const loaded = () => setDrawn(true);
    e.frame.addEventListener('load', loaded);
    const back = e.docked; // moved back from the dock: already drawn, same height
    attach(h.id, slot.current);
    setHeight(back ? e.height : null);
    setDrawn(back);
    return () => {
      e.frame.removeEventListener('load', loaded);
      detach(h.id, { name: h.name, href: hrefFor.app(h.id, 'dashboard') });
    };
  }, [url]);
  useEffect(() => {
    if (entry.current?.frame) entry.current.frame.style.height = height ? `${height}px` : '';
  }, [height]);
  useEffect(() => {
    setSlow(false);
    const late = setTimeout(() => setSlow(true), 20_000);
    const onMessage = (e) => {
      const current = entry.current;
      if (!current) return;
      const px = acceptHeight(e, current.frame.contentWindow, location.origin, current.pin);
      if (px !== null) { current.height = px; setHeight(px); setDrawn(true); }
      const route = acceptNavigate(e, current.frame.contentWindow, location.origin, h.id, current.pin);
      if (route) location.hash = route;
    };
    addEventListener('message', onMessage);
    return () => { clearTimeout(late); removeEventListener('message', onMessage); };
  }, [url]);
  return html`<div class=${'dash' + (height ? ' sized' : '')}>
    <div class="bar-top"><${Icon} name="globe" cls="ic-sm" /><span>${h.name}'s own dashboard</span><span class="mono">${url}</span>
      <a class="btn sm" style="margin-left:auto" href=${url} target="_blank" rel="noopener"><${Icon} name="external" cls="ic-sm" />Open in browser</a></div>
    <div class=${'dash-frame' + (drawn ? ' drawn' : '')}>
      ${!drawn && html`<${Loading} name=${h.name} slow=${slow} logs=${hrefFor.app(h.id, 'logs')} />`}
      <div class="dash-slot" ref=${slot}></div>
    </div>
  </div>`;
}

function Logs({ h, d }) {
  const [q, setQ] = useState('');
  const [lv, setLv] = useState('all');
  const lines = useMemo(() => (d.logsTail || []).filter((l) =>
    (lv === 'all' || (lv === 'warn' ? l.level !== 'info' : l.level === 'error')) &&
    (!q || l.msg.toLowerCase().includes(q.toLowerCase()))), [d, q, lv]);
  const view = useRef(null);
  useEffect(() => { if (view.current) view.current.scrollTop = view.current.scrollHeight; }, [lines.length]);
  return html`<div class="logs">
    <div class="logbar">
      <div class="searchbox"><${Icon} name="search" cls="ic-sm" /><input class="input" style="padding-left:30px" placeholder="Filter lines" aria-label="Filter log lines" value=${q} onInput=${(e) => setQ(e.target.value)} /></div>
      <${Seg} label="Level" value=${lv} onChange=${setLv} options=${[{ value: 'all', label: 'All' }, { value: 'warn', label: 'Warnings' }, { value: 'error', label: 'Errors' }]} />
      <span style="margin-left:auto" class="live">${h.running ? html`<span class="dot run pulse"></span>Live` : html`<span class="dot off"></span>Stopped`}</span>
      <button class="btn sm" onClick=${() => copyText((d.logsTail || []).map((l) => `${l.t} ${l.level} ${l.msg}`).join('\n'), 'Logs copied')}><${Icon} name="copy" cls="ic-sm" />Copy</button>
    </div>
    <div class="card"><div class="logview" ref=${view} role="log" aria-label=${h.name + ' logs'}>
      ${lines.length ? lines.map((l) => html`<div class=${'logline ' + l.level}><span class="t">${l.t}</span><span class="lv">${l.level}</span><span class="msg">${l.msg}</span></div>`)
        : html`<p class="faint" style="padding:8px 16px">No lines match.</p>`}
    </div></div>
  </div>`;
}

// Named hosts first; hosts the app lists in its own data files (RPC endpoints, exchanges) collapse into one line.
function NetworkRow({ net }) {
  const [open, setOpen] = useState(false);
  const named = Array.isArray(net) ? net.filter((n) => typeof n === 'string') : net?.named || [];
  const listed = Array.isArray(net) ? [] : net?.listed || [];
  const files = Array.isArray(net) ? [] : net?.files || [];
  return html`<div class="set-row"><div><div class="l">Network</div>
    <div class="d net">${named.map((n) => (n === 'web' ? 'public websites (link previews)' : n)).join(' · ')}${listed.length > 0 && html`${named.length ? ' · ' : ''}<button class="link" onClick=${() => setOpen(!open)} aria-expanded=${open}>
      plus ${listed.length} ${listed.length === 1 ? 'host' : 'hosts'} listed in ${files.join(', ')}</button>`}</div>
    ${open && html`<div class="d mono net-all">${listed.join(' · ')}</div>`}</div><div class="ctl"></div></div>`;
}

function Settings({ h, d, onSaved }) {
  const [s, setS] = useState(d.settings || {});
  const keyApp = useStore((st) => st.keys)?.apps?.find((a) => a.id === h.id);
  const keyCount = (keyApp?.keys || []).filter((k) => k.available).length;
  const save = async (patch) => {
    const next = { ...s, ...patch };
    setS(next);
    try { await api.post(`/api/app/${h.id}/settings`, patch); toast('Saved'); onSaved(); } catch (e) { toast(e.message, { error: true }); }
  };
  const uninstall = async () => {
    const text = await getPrompt('uninstall', h.id);
    if (text) copyText(text, 'Prompt copied. Paste it to your agent to uninstall.');
  };
  return html`
  <div class="card set" aria-label="Settings">
    <div class="set-row"><div><div class="l">Start with the hub</div><div class="d">Starts when AgentHub starts.</div></div>
      <div class="ctl"><${Toggle} label="Start with the hub" checked=${s.autostart} onChange=${(v) => save({ autostart: v })} /></div></div>
    ${d.permissions?.money && html`<div class="set-row"><div><div class="l">Money actions <${Tip} text="Any tool that moves funds. “Ask me” shows each one here for your click. “Agent decides” lets your agent go ahead; every one is still logged." /></div>
        <div class="d">Who says yes when funds move.</div></div>
      <div class="ctl"><${Seg} label="Money actions" value=${s.moneyApproval} onChange=${(v) => save({ moneyApproval: v })}
        options=${[{ value: 'ask', label: 'Ask me' }, { value: 'agent', label: 'Agent decides' }]} /></div></div>`}
    <div class="set-row"><div><div class="l">Hold updates</div><div class="d">Stay on ${h.version}. Security fixes still show.</div></div>
      <div class="ctl"><${Toggle} label="Hold updates" checked=${s.hold} onChange=${(v) => save({ hold: v })} /></div></div>
  </div>

  <${FeaturesCard} h=${h} onChanged=${onSaved} />

  ${d.secrets?.length > 0 && html`<div class="card">
    <div class="card-h"><h2>Secrets</h2><${Tip} text="Stored in your OS keychain and given only to this app's process. Never to the agent, never shown here." /></div>
    <div class="set">${d.secrets.map((x) => html`<div class="set-row">
      <div><div class="l"><${Icon} name="key" cls="ic-sm" />${x.label}</div><div class="d">${x.set ? 'Stored in your keychain.' : 'Not set. Run this in your terminal:'}</div></div>
      <div class="ctl">${x.set ? html`<${Chip} tone="ok" icon="check">Set<//>` : html`<div style="width:min(420px,50vw)"><${Copy} text=${`agent-hub secret set ${h.id} ${x.env}`} /></div>`}</div>
    </div>`)}</div>
  </div>`}

  <div class="card set">
    <div class="set-row"><div><div class="l">Data folder</div><div class="d mono">${d.dataDir}</div></div>
      <div class="ctl"><button class="btn sm" onClick=${() => copyText(d.dataDir)}><${Icon} name="copy" cls="ic-sm" />Copy path</button></div></div>
    ${keyApp && html`<div class="set-row"><div><div class="l"><${Icon} name="key" cls="ic-sm" />Keys</div><div class="d">${!keyApp.declared ? 'Not declared by this app. Any keys it has are in the data folder.'
        : keyCount ? `${keyCount === 1 ? '1 wallet or identity' : keyCount + ' wallets and identities'}. Back them up, restore or reveal them on the Keys page.` : 'No key files yet.'}</div></div>
      <div class="ctl"><a class="btn sm" href=${hrefFor.keys()}><${Icon} name="key" cls="ic-sm" />Open Keys</a></div></div>`}
    <div class="set-row"><div><div class="l">Agent tools</div><div class="d"><span class="mono">${d.toolPrefix}_*</span> · ${d.tools} tools · ${d.publisher}</div></div>
      <div class="ctl"><${Chip} tone=${h.mcp === 'ok' ? 'ok' : h.mcp === 'failing' ? 'bad' : ''}>${h.mcp === 'ok' ? 'Working' : h.mcp === 'failing' ? 'Failing' : 'Off'}<//></div></div>
    <${NetworkRow} net=${d.permissions?.network} />
    ${d.permissions?.systemNotes?.map(note => html`<div class="set-row" key=${note}><div><div class="l">System network helper</div><div class="d">${note}</div></div><div class="ctl"></div></div>`)}
    ${d.permissions?.inspect?.length > 0 && html`<div class="set-row"><div><div class="l">Looks at</div><div class="d">${d.permissions.inspect.map((a) => ({ ssh: 'SSH key folder', browsers: 'browser extensions', wallets: 'wallet folders', 'env-files': '.env files', startup: 'startup items' })[a] || a).join(' · ')}</div></div><div class="ctl"></div></div>`}
    <div class="set-row"><div><div class="l">Remove ${h.name}</div><div class="d">Your agent uninstalls it. The data folder and its keys stay.</div></div>
      <div class="ctl"><button class="btn sm danger" onClick=${uninstall}><${Icon} name="copy" cls="ic-sm" />Copy prompt</button></div></div>
  </div>`;
}
