import { isBuiltin } from 'node:module';
import { readFile } from 'node:fs/promises';
import { basename, posix, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { workspacePatterns } from '../install/npm.mjs';
import { inside } from '../install/tree.mjs';
import { moduleEdges } from './module-edges.mjs';

// The time budget is a safety stop, not a speed requirement: a trace that runs out of time keeps every dependency
// finding at full severity, so a busy or slow machine turned unreachable test and CLI files into install stops
// (DEX 0.1.80 traces in ~1.5 s; a user hit the old 12 s limit). File and depth caps bound the work.
export const TRAVERSAL_LIMITS = Object.freeze({ maxDepth: 64, maxFiles: 10_000, timeoutMs: 120_000 });
const SCRIPT_EXT = /\.(?:[cm]?[jt]sx?|sh|bash|zsh|fish|py|rb|pl)$/i;
const PROBE_EXTENSIONS = ['', '.js', '.mjs', '.cjs', '.json', '.node', '.ts',
  '/index.js', '/index.mjs', '/index.cjs', '/index.json', '/index.node', '/index.html'];

function strings(value) {
  if (typeof value === 'string') return [value];
  return value && typeof value === 'object' ? Object.values(value).flatMap(strings) : [];
}

// Export and import conditions that never apply to a Node or Bare process. Following them traced browser and
// React Native bundles: trac-crypto-api 0.1.8 points those conditions at bundles over the inspection limit, the trace
// became incomplete, and every dependency test and build script counted as runnable (DEX 0.1.82 could not update).
const FOREIGN_CONDITIONS = new Set(['browser', 'react-native']);

function targets(value) {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(targets);
  if (!value || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, target]) => FOREIGN_CONDITIONS.has(key) ? [] : targets(target));
}

function entries(pkg) {
  return [
    ...strings(pkg.main ?? './index.js'),
    ...strings(pkg.bin),
    ...targets(pkg.exports),
  ];
}

export function manifestCommands(manifest) {
  return [
    ...Object.entries(manifest.run ?? {}).flatMap(([name, cmd]) =>
      [['run.' + name, cmd?.argv], ['run.' + name + '.forceArgv', cmd?.forceArgv]]),
    ['mcp', manifest.mcp?.argv],
    ['dashboard.ticket', manifest.dashboard?.ticket],
    ...(manifest.install?.checks ?? []).map((cmd, i) => ['install.checks[' + i + ']', cmd.argv]),
    ...(manifest.keys ?? []).flatMap((key, i) => ['public', 'check', 'reveal']
      .map(name => ['keys[' + i + '].' + name, key[name]?.argv])),
  ];
}

export function nodeInline(argv) {
  if (!argv?.length || !/^(?:\{node\}|node(?:\.exe)?)$/i.test(basename(argv[0]))) return [];
  for (const [index, arg] of argv.slice(1).entries()) {
    if (['-e', '-p', '--eval', '--print'].includes(arg)) return [argv[index + 2]].filter(value => value !== undefined);
    const inline = arg.match(/^(?:--(?:eval|print)=|-[ep]=?)(.+)$/s)?.[1];
    if (inline !== undefined) return [inline];
    if (!arg.startsWith('-') && !/^(-r|--(?:require|import|loader))$/.test(argv[index])) break;
  }
  return [];
}

function localPath(base, input) {
  if (typeof input !== 'string' || input.includes('\0') || input.includes('\\') || input.startsWith('/')) return null;
  const target = posix.normalize(posix.join(base, input)).replace(/\/$/, '');
  return target === '..' || target.startsWith('../') ? null : target;
}

function makeResolver(directory, files, aliases, inventory, expired) {
  const packages = new Map(inventory.map(({ dir, pkg }) => [dir.split('\\').join('/') || '.', pkg]));
  const workspace = workspacePatterns(packages.get('.') ?? {});
  const available = new Map([...packages].filter(([dir, pkg]) => typeof pkg.name === 'string' &&
    (dir === '.' || workspace.some(pattern => posix.matchesGlob(dir, pattern))))
    .map(([dir, pkg]) => [pkg.name, dir]));

  function canonical(path) {
    if (path === null) return null;
    for (let dir = path; dir !== '.'; dir = posix.dirname(dir)) {
      if (aliases.has(dir)) return localPath(aliases.get(dir), posix.relative(dir, path));
    }
    return path;
  }

  function fileAt(path) {
    if (path === null) return [];
    const pkg = packages.get(path);
    const candidates = [path];
    if (typeof pkg?.main === 'string') {
      const main = localPath(path, pkg.main);
      if (main) candidates.push(main);
    }
    const matches = new Set();
    for (const target of candidates) {
      for (const extension of PROBE_EXTENSIONS) {
        const actual = canonical(localPath('.', target + extension));
        if (files.has(actual)) matches.add(actual);
      }
    }
    return [...matches];
  }

  function declared(base, targets) {
    const matches = new Set();
    for (const target of targets) {
      if (expired()) break;
      const path = localPath(base, target);
      if (path === null) continue;
      if (!target.includes('*')) {
        for (const file of fileAt(path)) matches.add(file);
        continue;
      }
      const pieces = path.split('*');
      const prefix = pieces.shift();
      const suffix = pieces.pop();
      for (const file of files.keys()) {
        if (expired()) break;
        if (!file.startsWith(prefix) || !file.endsWith(suffix) || file.length < prefix.length + suffix.length) continue;
        let index = prefix.length;
        for (const part of pieces) {
          const found = file.indexOf(part, index);
          index = found < 0 ? Infinity : found + part.length;
          if (index > file.length - suffix.length) break;
        }
        if (index <= file.length - suffix.length) matches.add(file);
      }
    }
    return [...matches];
  }

  function mapping(map, key) {
    if (!map || typeof map !== 'object') return [];
    if (Object.hasOwn(map, key)) return targets(map[key]);
    const matches = [];
    for (const [pattern, target] of Object.entries(map)) {
      const star = pattern.indexOf('*');
      if (star === -1) continue;
      const [prefix, suffix] = [pattern.slice(0, star), pattern.slice(star + 1)];
      if (key.startsWith(prefix) && key.endsWith(suffix) && key.length >= prefix.length + suffix.length) {
        const fill = key.slice(prefix.length, key.length - suffix.length);
        matches.push(...targets(target).map(value => value.replaceAll('*', fill)));
      }
    }
    return matches;
  }

  function edge(file, { specifier, base }, redirects = 0) {
    if (!specifier || isBuiltin(specifier) || redirects > 8) return [];
    const from = posix.dirname(file);
    if (base === 'release') return fileAt(localPath('.', specifier));
    if (specifier.startsWith('file:') || base === 'file' || specifier.startsWith('./') || specifier.startsWith('../')) {
      try {
        const url = new URL(specifier, pathToFileURL(join(directory, file)));
        const target = fileURLToPath(url);
        return inside(directory, target) ? fileAt(posix.relative(directory.split('\\').join('/'), target.split('\\').join('/')) || '.') : [];
      } catch { return []; }
    }
    if (specifier.startsWith('#')) {
      for (let dir = from; ; dir = posix.dirname(dir)) {
        const pkg = packages.get(dir);
        if (pkg) return mapping(pkg.imports, specifier).flatMap(target => edge(
          dir === '.' ? 'package.json' : dir + '/package.json', { specifier: target }, redirects + 1));
        if (dir === '.') return [];
      }
    }
    const parts = specifier.split('/');
    const name = parts.splice(0, parts[0].startsWith('@') ? 2 : 1).join('/');
    const rest = parts.join('/');
    const workDir = available.get(name);
    let baseDir;
    for (let dir = from; ; dir = posix.dirname(dir)) {
      if (packages.get(dir)?.name === name) { baseDir = dir; break; }
      const nodeDir = canonical(localPath(dir, 'node_modules/' + name));
      if (packages.has(nodeDir)) { baseDir = nodeDir; break; }
      if (dir === '.') break;
    }
    baseDir ??= workDir;
    if (baseDir === undefined) return [];
    const pkg = packages.get(baseDir);
    const subpath = rest ? './' + rest : '.';
    const hasSubpaths = Object.keys(pkg.exports ?? {}).some(key => key.startsWith('.'));
    const found = hasSubpaths ? mapping(pkg.exports, subpath) : rest ? [] : targets(pkg.exports);
    return [...new Set([
      ...declared(baseDir, found),
      ...fileAt(rest ? localPath(baseDir, rest) : baseDir),
    ])];
  }

  return { workspace, fileAt, declared, edge };
}

function scriptTargets(script) {
  const targets = [];
  for (const [, single, double, bare] of script.matchAll(/(?:^|[\s=|;&(])(?:'([^']+)'|"([^"]+)"|([^\s|;&)]+))/g)) {
    const value = single ?? double ?? bare;
    if (value.startsWith('./') || value.startsWith('../') || SCRIPT_EXT.test(value)) targets.push(value);
  }
  return targets;
}

export function lifecycleCommands(pkg, events) {
  const visited = new Set();
  const commands = [];
  function add(event) {
    if (visited.has(event) || visited.size >= 100) return;
    visited.add(event);
    const script = pkg.scripts?.[event];
    if (typeof script !== 'string') return;
    commands.push({ event, script });
    for (const [, name] of script.matchAll(/\bnpm\s+run(?:-script)?\s+(?:--\s+)?["']?([\w:-]+)/g)) {
      for (const stage of ['pre' + name, name, 'post' + name]) add(stage);
    }
  }
  for (const event of events) add(event);
  return commands;
}

function htmlEdges(text) {
  return [...text.matchAll(/<script\b[^>]*>/gi)].flatMap(([tag]) => {
    const match = tag.match(/\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i);
    if (!match) return [];
    const specifier = match[1] ?? match[2] ?? match[3];
    if (/^(?:[a-z][\w+.-]*:|\/\/)/i.test(specifier)) return [];
    return [{ specifier: './' + specifier.replace(/^\//, ''), base: 'file' }];
  });
}

export async function traceRuntime(directory, manifest, files, aliases, inventory, {
  sourceLimit, limits = TRAVERSAL_LIMITS,
} = {}) {
  const start = performance.now();
  const expired = () => performance.now() - start > limits.timeoutMs;
  const runtime = new Set();
  const dynamic = [];
  const queue = [];
  const opaque = new Set();
  let limited = false;
  const add = (matches, depth) => {
    for (const file of matches) {
      if (runtime.has(file)) continue;
      if (runtime.size >= limits.maxFiles || depth > limits.maxDepth || expired()) {
        limited = true;
        break;
      }
      runtime.add(file);
      queue.push({ file, depth });
    }
  };
  const resolver = makeResolver(directory, files, aliases, inventory, expired);
  for (const [, argv] of manifestCommands(manifest)) {
    for (const arg of argv ?? []) {
      const path = arg.replace(/^--(?:require|import|loader)=/, '').replace(/^\{app\}\//, '');
      add(resolver.fileAt(localPath('.', path)), 0);
    }
    for (const inline of nodeInline(argv)) {
      const { edges, dynamic: unresolved } = moduleEdges(inline);
      for (const { kind } of unresolved) dynamic.push({ file: 'agenthub.json', line: 1, kind });
      for (const item of edges) add(resolver.edge('agenthub.json', item), 0);
    }
  }
  for (const { pkg, dir, top, link, events } of inventory) {
    if (limited || expired()) break;
    const base = dir.split('\\').join('/') || '.';
    if (top || !link && resolver.workspace.some(pattern => posix.matchesGlob(base, pattern))) {
      add(resolver.declared(base, entries(pkg)), 0);
    }
    const targets = lifecycleCommands(pkg, events).flatMap(({ script }) => scriptTargets(script));
    add(resolver.declared(base, targets), 0);
  }
  for (let index = 0; index < queue.length; index++) {
    const { file, depth } = queue[index];
    if (limited || expired()) {
      return { runtime, dynamic, opaque, limited: true };
    }
    const stat = files.get(file);
    const script = SCRIPT_EXT.test(file) || !posix.extname(file);
    const html = /\.html?$/i.test(file);
    if (!script && !html) continue;
    if (stat.size > sourceLimit) {
      opaque.add(file);
      continue;
    }
    try {
      const text = await readFile(join(directory, file), 'utf8');
      const shell = /\.(?:sh|bash|zsh|fish)$/i.test(file) || /^#![^\n]*\b(?:ba|z|da|fi)?sh\b/.test(text);
      const { edges, dynamic: unresolved } = html ? { edges: htmlEdges(text), dynamic: [] } : shell
        ? { edges: scriptTargets(text).map(specifier => ({ specifier, base: 'file' })), dynamic: [] }
        : moduleEdges(text);
      for (const { line, kind } of unresolved) dynamic.push({ file, line, kind });
      for (const item of edges) add(resolver.edge(file, item), depth + 1);
    } catch {
      opaque.add(file);
    }
  }
  return { runtime, dynamic, opaque, limited: limited || expired() };
}
