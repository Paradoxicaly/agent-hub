import { randomUUID } from 'node:crypto';
import { writeJsonAtomic } from '../state.mjs';
import { readInboxState } from '../daemon/services.mjs';

const HISTORY_LIMIT = 100;
// Requests no agent has picked up yet. New ones are refused at the limit; nothing waiting is ever dropped.
export const PENDING_LIMIT = 200;
const timestamp = () => new Date().toISOString();
const deliveryView = ({ remindedAt, ...item }) => ({ delivery: 'queued', ...item });
// The inbox file keeps the (already redacted) request text in history, so a removed or lost request can be recovered
// locally. Page and event views stay text-free (`view`).
const receipt = ({ id, at, appId, source, text, delivery, pushedTo, pushedAt, seenAt, handledAt, removedAt }) => ({
  id, at, appId, source, text, delivery, pushedTo, pushedAt, seenAt, handledAt, removedAt,
});
const view = ({ text, ...item }) => item;

export function createInbox(paths, changed) {
  const load = () => readInboxState(paths);
  function write(state, publish = true) {
    writeJsonAtomic(paths.inbox, state);
    if (publish) changed();
  }

  // removePending: the page removed a request before any agent claimed it. That is recorded as `removed`, never as
  // `handled`, so the page and the agent can tell a dismissed request from one an agent dealt with.
  function complete(ids, removePending) {
    const state = load();
    const selected = new Set(ids);
    const handledAt = timestamp();
    let updated = false;
    state.history = state.history.map(item => {
      if (!selected.has(item.id) || item.delivery !== 'seen') return item;
      updated = true;
      // An owner removal of a request an agent already claimed is a cancellation, not the agent's handling of it.
      return removePending ? { ...item, delivery: 'removed', removedAt: handledAt } : { ...item, delivery: 'handled', handledAt };
    });
    if (removePending) {
      state.items = state.items.filter(item => {
        if (!selected.has(item.id)) return true;
        updated = true;
        state.history.push(receipt({ ...item, delivery: 'removed', removedAt: handledAt }));
        return false;
      });
      state.history = state.history.slice(-HISTORY_LIMIT);
    }
    if (updated) write(state);
  }

  return {
    read(includeHistory = false) {
      const { items, history } = load();
      const pending = items.map(deliveryView);
      return includeHistory ? [...pending, ...history.map(view)] : pending;
    },
    snapshot() {
      const { items, history } = load();
      return { pending: items.length, items: [...items.map(item => view(receipt(deliveryView(item)))), ...history.map(view)] };
    },
    full: () => load().items.length >= PENDING_LIMIT,
    enqueue({ text, appId, source }) {
      const state = load();
      if (state.items.length >= PENDING_LIMIT) {
        throw Object.assign(new Error(`The AgentHub inbox already holds ${PENDING_LIMIT} requests no agent has picked up yet.`), { status: 429 });
      }
      const item = { id: randomUUID(), at: timestamp(), appId: appId ?? null, ...(source === 'app' ? { source } : {}), text, delivery: 'queued' };
      state.items.push(item);
      write(state);
      return item;
    },
    pushed(id, pushedTo, pushedAt) {
      const state = load();
      const item = state.items.find(item => item.id === id) ?? state.history.find(item => item.id === id);
      if (!item || item.pushedAt) return;
      Object.assign(item, { pushedTo, pushedAt });
      if (item.delivery === 'queued') item.delivery = 'pushed';
      write(state);
    },
    remove: id => complete([id], true),
    /**
     * The app that created a request takes it back (the person cancelled the task in the app). Only while no agent
     * has picked it up; then it reads as removed on the page. A picked-up request stays: the app answers its tool call.
     */
    withdraw(id, appId) {
      const state = load();
      const item = state.items.find(entry => entry.id === id);
      if (item) {
        if (item.appId !== appId) return { withdrawn: false };
        complete([id], true);
        return { withdrawn: true };
      }
      const old = state.history.find(entry => entry.id === id && entry.appId === appId);
      return { withdrawn: false, ...(old && { delivery: old.delivery }) };
    },
    acknowledge: ids => complete(ids, false),
    take() {
      const state = load();
      if (!state.items.length) return [];
      const seenAt = timestamp();
      const items = state.items.map(item => ({ ...deliveryView(item), delivery: 'seen', seenAt }));
      const receipts = items.filter(item => typeof item.id === 'string').map(receipt);
      write({ items: [], history: [...state.history, ...receipts].slice(-HISTORY_LIMIT) });
      return items;
    },
    reminder() {
      const state = load();
      const waiting = state.items.filter(item => !item.remindedAt);
      if (!waiting.length) return undefined;
      const remindedAt = timestamp();
      for (const item of waiting) item.remindedAt = remindedAt;
      write(state, false);
      const label = waiting.length === 1 ? 'request is' : 'requests are';
      return { type: 'text', text: `${waiting.length} AgentHub page ${label} waiting: call hub_inbox.` };
    },
  };
}
