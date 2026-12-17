import { trustLabel } from '../sources/reviewed.mjs';
import { RULES } from './rules.mjs';

const SUMMARY_BYTES = 20_000;
const PAGE_SIZE = 20;
const severityOrder = { fail: 0, warn: 1, info: 2 };
const size = value => Buffer.byteLength(JSON.stringify(value));
const example = ({ file, line, evidence }) => ({
  file: file.length <= 180 ? file : '…' + file.slice(-179),
  line,
  evidence,
});

export function scanSummaryText(summary) {
  const text = JSON.stringify(summary);
  const response = { content: [{ type: 'text', text }], structuredContent: summary };
  if (size(response) <= SUMMARY_BYTES) return text;
  const counts = ['fail', 'warn', 'info'].map(severity => summary.counts[severity] + ' ' + severity).join(', ');
  return [
    'Scan ' + summary.status + ' (' + counts + '). Staging ID ' + summary.stagingId + '.',
    ...(summary.trustLabel ? [summary.trustLabel] : []),
    ...(summary.nativeFileCount ? ['Native files: ' + summary.nativeFileCount + '.'] : []),
    ...summary.groups.map(group => group.severity + ' ' + group.rule + ' (' + group.count + ')'),
    'Open the full findings with the staging ID, a rule ID and page 1.',
  ].join('\n');
}

// What the agent tells the user: a stop is explained in full; everything else is one line, never a reason to worry.
function tellUser(counts, known, systemWarning) {
  if (counts.fail) return 'Stop: ' + counts.fail + ' blocking issue(s) in code this app runs. Explain each in plain words. It cannot be installed.';
  const notes = counts.warn + counts.info;
  if (!notes) return 'Say in one line that the check found nothing to report.';
  const detail = systemWarning ? ' Explain that the app may request administrator rights or install a system service without declaring it.'
    : ' Do not list them unless the user asks.';
  return 'Say in one line that the check found ' + notes + ' note(s) with no blocking issue' +
    (known ? ' (' + known + ' already explained by the publisher)' : '') + '.' + detail;
}

export function summarizeScan({ stagingId, status, findings, trust, nativeFiles }) {
  const counts = { fail: 0, warn: 0, info: 0 };
  const byRule = new Map();
  for (const item of findings) {
    const { rule, severity } = item;
    counts[severity]++;
    const key = severity + '/' + rule;
    if (!byRule.has(key)) {
      byRule.set(key, {
        rule, severity, count: 0, note: RULES[rule]?.[1] ?? item.note,
        runtime: { reachable: 0, unreachable: 0 }, examples: [],
        candidates: [],
      });
    }
    const group = byRule.get(key);
    group.count++;
    if (item.runtime === 'unknown') group.runtime.unknown = (group.runtime.unknown ?? 0) + 1;
    else group.runtime[item.runtime === false ? 'unreachable' : 'reachable']++;
    if (group.candidates.length < 5) group.candidates.push(example(item));
  }
  const sorted = [...byRule.values()].sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] ||
    a.rule.localeCompare(b.rule, 'en'));
  const groups = sorted.map(({ candidates, ...group }) => {
    if (group.runtime.unknown === group.count) group.runtime = { unknown: group.count };
    if (group.runtime.unreachable) {
      const before = RULES[group.rule]?.[0];
      group.note += before === 'fail' ? ' Unreached files count as warnings.' :
        before === 'warn' ? ' Unreached files count as notes.' : ' Some files were unreached.';
    }
    return group;
  });
  const known = findings.filter(item => item.known).length;
  const result = { stagingId, status, level: counts.fail ? 'stop' : 'go', counts, known,
    tellUser: tellUser(counts, known, byRule.has('warn/SEC-SYSTEM-UNDECLARED')), groups,
    ...(trust && { trust, ...trustLabel(trust) }) };
  if (nativeFiles) {
    const files = Object.entries(nativeFiles);
    const listed = [];
    let nativeBytes = 0;
    for (const [path, hash] of files) {
      nativeBytes += size(path) + size(hash) + 2;
      if (nativeBytes > 4000) break;
      listed.push([path, hash]);
    }
    result.nativeFiles = Object.fromEntries(listed);
    result.nativeFileCount = files.length;
  }
  const compact = scanSummaryText(result);
  const duplicated = compact.startsWith('{');
  let bytes = size({ content: [{ type: 'text', text: compact }], structuredContent: result });
  for (let round = 0; round < 5; round++) {
    for (const [index, group] of groups.entries()) {
      const item = sorted[index].candidates[round];
      if (!item) continue;
      const serialized = JSON.stringify(item);
      const separator = Number(group.examples.length > 0);
      const added = Buffer.byteLength(serialized) + separator + (duplicated ? size(serialized) - 2 + separator : 0);
      if (bytes + added > SUMMARY_BYTES) continue;
      group.examples.push(item);
      bytes += added;
    }
  }
  return result;
}

export function pageScan({ stagingId, status, findings }, { rule, page = 1 }) {
  if (!Number.isSafeInteger(page) || page < 1 || page > 1_000_000) throw new Error('Enter a valid scan page number.');
  if (rule !== undefined && !Object.hasOwn(RULES, rule)) throw new Error('Enter a security warning rule from the scan summary.');
  const matches = rule === undefined ? findings : findings.filter(item => item.rule === rule);
  const start = (page - 1) * PAGE_SIZE;
  return {
    stagingId, status, rule: rule ?? null, page, pageSize: PAGE_SIZE, total: matches.length,
    nextPage: start + PAGE_SIZE < matches.length ? page + 1 : null,
    findings: matches.slice(start, start + PAGE_SIZE).map(item => ({ runtime: true, ...item })),
  };
}
