import { existsSync } from 'node:fs';
import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { delimiter, dirname, isAbsolute, join, posix, relative, resolve, win32 } from 'node:path';
import { homedir, tmpdir } from 'node:os';
import { stripVTControlCharacters } from 'node:util';
import { run } from '../exec.mjs';
import { appProxyEnvironment, proxyCredentials, proxyEnvironment } from '../proxy-env.mjs';
import { createRedactor } from '../secrets/redact.mjs';
import { BINARY_DIR } from '../runtime/binary.mjs';
import { gitPin, stageGitDependencies } from './git-dependencies.mjs';
import { inside, readReleaseJson, safeLink, walkTree } from './tree.mjs';

export const INSTALL_EVENTS = ['preinstall', 'install', 'postinstall'];
const ROOT_EVENTS = ['prepublish', 'preprepare', 'prepare', 'postprepare'];
const GITHUB_COMMIT_ARCHIVE = /^https:\/\/codeload\.github\.com\/[a-z0-9-]+\/[a-z0-9_.-]+\/tar\.gz\/[a-f0-9]{40}$/i;
export const NPM_NAME = /^(?:@[a-z0-9][a-z0-9_.-]*\/)?[a-z0-9][a-z0-9_.-]*$/;

export function npmProjectPaths(manifest) {
  return ['', ...(manifest.runtime?.npmProjects ?? [])];
}

export function npmEnvironment(node, { app = false } = {}) {
  const env = app ? appProxyEnvironment() : proxyEnvironment();
  for (const key of ['HOME', 'USERPROFILE', 'SYSTEMROOT', 'TMP', 'TEMP', 'TMPDIR', 'LANG']) {
    if (process.env[key]) env[key] = process.env[key];
  }
  const path = (process.env.PATH ?? '').split(delimiter).filter(isAbsolute);
  if (node) path.unshift(dirname(node));
  env.PATH = [...new Set(path)].join(delimiter);
  return env;
}

// Windows installs npm as npm.cmd, which spawn() cannot start without a shell. Run npm's own CLI script with Node
// instead: first the copy next to the Node that runs the app, then the copy next to an npm.cmd on PATH.
export function npmCommand(node, { platform = process.platform, exists = existsSync, env = process.env } = {}) {
  if (platform !== 'win32') return ['npm'];
  const runtime = node ?? process.execPath;
  const cli = dir => win32.join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js');
  const candidates = [cli(win32.dirname(runtime))];
  for (const dir of (env.PATH ?? env.Path ?? '').split(';').filter(dir => win32.isAbsolute(dir))) {
    if (exists(win32.join(dir, 'npm.cmd'))) candidates.push(cli(dir));
  }
  const script = candidates.find(path => exists(path));
  if (!script) throw new Error('The hub could not find npm next to Node. Reinstall Node.js with npm included.');
  return [runtime, script];
}

function unsafeSpec(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\x00-\x1f]/.test(value)) return true;
  if (value.startsWith('file:')) return false;
  if (value.startsWith('https://')) {
    try {
      const url = new URL(value);
      return Boolean(url.username || url.password ||
        !(url.pathname.endsWith('.tgz') || GITHUB_COMMIT_ARCHIVE.test(value)));
    } catch { return true; }
  }
  if (value.startsWith('npm:')) return !/^npm:(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+(?:@[\w.+*^~<>=| -]+)?$/i.test(value);
  return /[\\/:#]/.test(value) || /^\./.test(value);
}

async function containedPath(directory, base, spec) {
  const path = resolve(base, spec);
  if (isAbsolute(spec) || !inside(directory, path) || !inside(directory, await realpath(path))) {
    throw new Error('An npm dependency refers to a file outside the release.');
  }
  return path;
}

export function workspacePatterns(pkg) {
  const workspaces = Array.isArray(pkg.workspaces) ? pkg.workspaces : pkg.workspaces?.packages ?? [];
  if (!Array.isArray(workspaces) || workspaces.some(path => typeof path !== 'string' ||
      !/^!?[a-z0-9@_.*?/-]+$/i.test(path) || isAbsolute(path.replace(/^!/, '')) ||
      path.replace(/^!/, '').split('/').includes('..'))) {
    throw new Error('The release has an unsupported npm workspace pattern.');
  }
  return workspaces.filter(path => !path.startsWith('!')).map(path => path.replace(/^\.\//, '').replace(/\/$/, ''));
}

async function inspectSpecs(directory, base, pkg, { allowGit = false, pins, packed = false } = {}) {
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    for (const spec of Object.values(pkg[field] ?? {})) {
      const pin = allowGit && gitPin(spec);
      if (pin) {
        if (pins && !pins.has(pin.id)) throw new Error('A Git dependency is missing its exact commit in the npm lockfile.');
        continue;
      }
      if (unsafeSpec(spec)) throw new Error('The release uses an unsafe npm dependency source.');
      if (spec.startsWith('file:')) {
        if (packed) throw new Error('A GitHub dependency refers to an unpackaged local dependency.');
        const archive = await containedPath(directory, base, decodeURIComponent(spec.slice(5)));
        if (!archive.endsWith('.tgz') || !(await lstat(archive)).isFile()) {
          throw new Error('Local npm dependencies must be pinned tarballs or use npm workspaces.');
        }
      }
    }
  }
  const overrides = [pkg.overrides ?? {}];
  while (overrides.length) {
    for (const value of Object.values(overrides.pop())) {
      if (value && typeof value === 'object') overrides.push(value);
      else if (unsafeSpec(value) || value.startsWith('file:') || value.startsWith('https:')) {
        throw new Error('The release uses an unsafe npm dependency override.');
      }
    }
  }
}

async function pathExists(path) {
  try { return await lstat(path); } catch (error) { if (error.code !== 'ENOENT') throw error; }
}

async function inspectCiInputs(directory, lock, { allowGit = false, otherProjects = [] } = {}) {
  if (![2, 3].includes(lock.lockfileVersion) || !lock.packages?.['']) {
    throw new Error('The release needs an npm lockfile in version 2 or 3 format.');
  }
  for (const entry of ['.npmrc', 'npm-shrinkwrap.json']) {
    if (await pathExists(join(directory, entry))) throw new Error('The release contains an unsupported npm configuration file.');
  }
  const rootPackage = readReleaseJson(directory, join(directory, 'package.json'));
  const manifests = new Map([['', rootPackage]]);
  const workspaces = workspacePatterns(rootPackage);
  await inspectSpecs(directory, directory, rootPackage, { allowGit });
  const separate = new Set(otherProjects);
  for (const project of separate) {
    if (workspaces.some(pattern => posix.matchesGlob(project, pattern)) || lock.packages[project]) {
      throw new Error('An npm project cannot also be a workspace of another project.');
    }
  }
  for await (const entry of walkTree(directory, { skip: file => separate.has(file) })) {
    if (entry.file.split('/').at(-1) === 'node_modules') throw new Error('The release already contains a node_modules folder.');
    if (entry.stat.isSymbolicLink()) await safeLink(directory, entry.path);
    if ((entry.stat.isDirectory() || entry.stat.isSymbolicLink()) && workspaces.some(pattern => posix.matchesGlob(entry.file, pattern))) {
      const pkg = readReleaseJson(directory, join(entry.path, 'package.json'), null);
      if (pkg) {
        await inspectSpecs(directory, entry.path, pkg, { allowGit });
        manifests.set(entry.file, pkg);
      }
    }
  }
  for (const [path, pkg] of Object.entries(lock.packages)) {
    if (/[\\:\x00-\x1f]/.test(path) || isAbsolute(path) || path.split('/').includes('..')) {
      throw new Error('The npm lockfile contains a path outside the release.');
    }
    const base = resolve(directory, path);
    await inspectSpecs(directory, base, pkg, { allowGit });
    const resolved = pkg.resolved;
    if (resolved === undefined && (!path.split('/').includes('node_modules') || pkg.inBundle) && !pkg.link) continue;
    if (typeof resolved !== 'string' || !resolved) throw new Error('The npm lockfile is missing a dependency download location.');
    if (pkg.link || resolved.startsWith('file:')) {
      const local = await containedPath(directory, directory, decodeURIComponent(resolved.replace(/^file:/, '')));
      const stat = await lstat(local);
      if (pkg.link ? !stat.isDirectory() : !stat.isFile() || !local.endsWith('.tgz') || !strongIntegrity(pkg.integrity)) {
        throw new Error('The npm lockfile has an invalid local dependency.');
      }
      if (pkg.link) {
        const linked = readReleaseJson(directory, join(local, 'package.json'));
        await inspectSpecs(directory, local, linked, { allowGit });
        const key = relative(directory, local).split('\\').join('/');
        if (!manifests.has(key)) manifests.set(key, linked);
      }
    } else if (allowGit && gitPin(resolved)) {
      continue;
    } else if (!resolved.startsWith('https://') || unsafeSpec(resolved) ||
        !strongIntegrity(pkg.integrity)) {
      throw new Error('The npm lockfile must pin dependency archives with HTTPS and a strong integrity digest.');
    }
  }
  return manifests;
}

const strongIntegrity = value => /^sha(?:256|384|512)-[A-Za-z0-9+/=]+(?:\s|$)/.test(value ?? '');

function npmErrorTail(result, env) {
  const redactor = createRedactor();
  redactor.add(proxyCredentials(env));
  let output = stripVTControlCharacters([result.stdout, result.stderr].filter(Boolean).join('\n'))
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s"'<>/]*@/gi, '$1')
    .replace(/([?&][\w.%~-]+=)[^&#\s"'<>]*/g, '$1[redacted]')
    .replace(/(\b(?:proxy-)?authorization\s*[:=]\s*)[^\r\n]+/gi, '$1[redacted]')
    .replace(/(\b(?:bearer|basic)\s+)[a-z0-9._~+\/=-]+/gi, '$1[redacted]')
    .replace(/((?:\b|_)(?:auth(?:[-_ ]?token)?|token|api[-_ ]?key|password|passwd|passphrase|secret)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1[redacted]')
    .replace(/\b(?:npm_[a-z0-9]+|gh[pousr]_[a-z0-9]+|github_pat_[a-z0-9_]+)\b/gi, '[redacted]');
  for (const home of new Set([homedir(), env.HOME, env.USERPROFILE].filter(Boolean))) {
    if (home.length > 3) output = output.replaceAll(home, '~').replaceAll(home.replaceAll('\\', '/'), '~');
  }
  output = output.replace(/(?:[a-z]:)?[\\/]+Users[\\/]+[^\s\\/"'<>]+|\/(?:home|Users)\/[^\s/"'<>]+/gi, '~');
  return redactor.text(output).split(/\r?\n/).map(line => line.replace(/[\x00-\x1f\x7f]/g, ' ').trim())
    .filter(line => line && !/complete log of this run/i.test(line)).slice(-5)
    .map(line => line.length > 200 ? line.slice(0, 199) + '…' : line).join('\n');
}

async function npm(argv, directory, execute, node, npmCache, message) {
  const cache = npmCache ?? await mkdtemp(join(tmpdir(), 'agent-hub-npm-'));
  const config = ['--userconfig=' + join(cache, 'user.npmrc'), '--globalconfig=' + join(cache, 'global.npmrc')];
  try {
    const env = npmEnvironment(node, { app: argv[0] === 'rebuild' || argv[0] === 'run-script' });
    const result = await execute([...npmCommand(node), ...config, '--cache=' + cache, '--prefix=' + directory, '--no-update-notifier', ...argv], {
      cwd: directory, env, timeoutMs: 180_000,
    });
    if (result.code !== 0 || result.timedOut) {
      const tail = argv[0] === 'ci' ? npmErrorTail(result, env) : '';
      throw new Error(tail ? message + '\n' + tail : message);
    }
    return result;
  } finally {
    if (!npmCache) await rm(cache, { recursive: true, force: true });
  }
}

export async function installDependencies(directory, manifest, {
  execute = run, node, npmCache, fetch = globalThis.fetch, gitDependencies = [],
} = {}) {
  if (manifest.runtime?.install === 'none') return false;
  const projects = npmProjectPaths(manifest);
  const base = await realpath(directory);
  const planned = [];
  for (const path of projects) {
    const project = join(directory, path);
    if (!inside(directory, project) || await realpath(project) !== join(base, path)) {
      throw new Error('An npm project folder points outside the release or through a link.');
    }
    const lock = readReleaseJson(project, join(project, 'package-lock.json'), null);
    if (!lock && !path && manifest.runtime?.install !== 'npm-ci' && projects.length === 1) return false;
    if (!lock || !(await pathExists(join(project, 'package.json')))?.isFile() ||
        !(await pathExists(join(project, 'package-lock.json')))?.isFile()) {
      throw new Error('Each npm project needs regular package.json and package-lock.json files.');
    }
    const otherProjects = projects.map(item => posix.relative(path, item))
      .filter(item => item && item !== '..' && !item.startsWith('../'));
    const manifests = await inspectCiInputs(project, lock, { allowGit: true, otherProjects });
    planned.push({ path, project, lock, manifests, otherProjects });
  }
  for (const { path, project, lock, manifests, otherProjects } of planned) {
    const rewritten = await stageGitDependencies(project, lock, manifests, {
      fetch,
      pack: (source, destination, scratch) => npm(['pack', '--ignore-scripts', '--offline', '--pack-destination', destination, source],
        scratch, execute, node, npmCache, 'The hub could not package a pinned GitHub dependency.'),
      toolVersions: async scratch => {
        try {
          const { stdout } = await npm(['version', '--json', '--ignore-scripts', '--offline'], scratch, execute, node, npmCache,
            'The hub could not check the packaging tool versions.');
          const versions = JSON.parse(stdout);
          return Object.fromEntries(['node', 'npm', 'zlib'].filter(tool => /^\d+\.\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?$/.test(versions[tool]))
            .map(tool => [tool, versions[tool]]));
        } catch { return {}; }
      },
      inspectPackage: (pkg, pins) => inspectSpecs(project, project, pkg, { allowGit: true, pins, packed: true }),
    });
    if (rewritten.length) await inspectCiInputs(project, lock, { otherProjects });
    for (const pin of rewritten) {
      gitDependencies.push({ ...pin, path: posix.join(path, pin.path), archive: posix.join(path, pin.archive),
        rewrittenFiles: pin.rewrittenFiles.map(file => posix.join(path, file)) });
    }
  }
  for (const { project } of planned) {
    // npm receives local archives and a disabled git command, never a Git checkout request.
    await npm(['ci', '--ignore-scripts', '--no-audit', '--no-fund', '--no-bin-links', '--install-links=false', '--strict-ssl=true',
      '--git=' + join(project, 'package.json', 'git')],
    project, execute, node, npmCache, 'The hub could not install dependencies from the lockfile.');
  }
  return true;
}

export async function packageInventory(directory, manifest = {}) {
  const roots = new Set(npmProjectPaths(manifest).map(path => posix.join(path, 'package.json')));
  const entries = [];
  for await (const { file, path, stat } of walkTree(directory, {
    skip: (file, name) => name === '.git' || (manifest.runtime?.assets && file === BINARY_DIR),
  })) {
    const top = roots.has(file);
    const link = stat.isSymbolicLink() && /(?:^|\/)node_modules\/(?:@[^/]+\/)?[^./][^/]*$/.test(file);
    if (!link && (file.split('/').at(-1) !== 'package.json' || stat.isDirectory() ||
        (file.includes('node_modules/') && !/(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/.test(file)))) continue;
    const pkgFile = link ? file + '/package.json' : file;
    const actual = link ? join(path, 'package.json') : path;
    if (stat.isSymbolicLink()) await safeLink(directory, path);
    const pkg = readReleaseJson(directory, actual, null);
    if (!pkg) continue;
    const packageDir = link ? path : resolve(path, '..');
    const hasBinding = !pkg.scripts?.install && !pkg.scripts?.preinstall && pkg.gypfile !== false &&
      (await pathExists(join(packageDir, 'binding.gyp')))?.isFile();
    const events = [...INSTALL_EVENTS, ...(top ? ROOT_EVENTS : [])]
      .filter(event => typeof pkg.scripts?.[event] === 'string' && pkg.scripts[event]);
    if (hasBinding) events.push('install');
    if (link && typeof pkg.scripts?.prepare === 'string' && pkg.scripts.prepare) events.push('prepare');
    entries.push({ file: pkgFile, dir: relative(directory, packageDir), pkg, top, link, events });
  }
  return entries;
}

export async function runApprovedScripts(directory, manifest, { execute = run, installed, node, npmCache } = {}) {
  const allowed = new Set(manifest.permissions?.installScripts ?? []);
  const projects = installed ? npmProjectPaths(manifest) : [''];
  const innermostFirst = projects.toSorted((a, b) => b.length - a.length);
  const inventory = await packageInventory(directory, manifest);
  const groups = Map.groupBy(inventory.filter(({ top, dir, link }) => top || link || dir.split(/[\\/]/).includes('node_modules')),
    ({ dir }) => {
      const path = dir.split('\\').join('/');
      return innermostFirst.find(project => !project || path === project || path.startsWith(project + '/'));
    });
  for (const project of projects) {
    const cwd = join(directory, project);
    const packages = groups.get(project) ?? [];
    const selected = packages.filter(({ pkg, events }) => events.length && NPM_NAME.test(pkg.name ?? '') && allowed.has(pkg.name));
    if (!installed && selected.length && await pathExists(join(cwd, '.npmrc'))) {
      throw new Error('The release contains an unsupported npm configuration file.');
    }
    if (installed) {
      // npm 10 rebuild can run linked prepare hooks even with --ignore-scripts.
      const linked = new Map();
      try {
        for (const { link, events, file, pkg } of packages) {
          if (!link || !events.includes('prepare')) continue;
          const path = await realpath(join(directory, file));
          if (linked.has(path)) continue;
          linked.set(path, await readFile(path));
          const { prepare, ...scripts } = pkg.scripts;
          await writeFile(path, JSON.stringify({ ...pkg, scripts }));
        }
        await npm(['rebuild', '--ignore-scripts', '--rebuild-bundle=false', '--no-audit', '--no-fund'], cwd, execute, node, npmCache,
          'The hub could not finish linking dependency commands.');
      } finally {
        for (const [path, bytes] of linked) await writeFile(path, bytes);
      }
    }
    const rebuild = selectors => npm(['rebuild', '--ignore-scripts=false', '--rebuild-bundle=false', '--foreground-scripts',
      '--no-audit', '--no-fund', '--', ...selectors], cwd, execute, node, npmCache, 'An approved install script failed.');
    // Exact installed paths avoid matching an unrelated package under an npm alias.
    const dependencies = selected.filter(pkg => !pkg.top)
      .map(({ dir }) => './' + relative(cwd, join(directory, dir)).split('\\').join('/'));
    if (dependencies.length) await rebuild(dependencies);
    const root = selected.find(pkg => pkg.top);
    if (root?.events.some(event => INSTALL_EVENTS.includes(event))) await rebuild(['.']);
    for (const event of ROOT_EVENTS.filter(event => root?.events.includes(event))) {
      await npm(['run-script', '--ignore-scripts', event], cwd, execute, node, npmCache, 'An approved install script failed.');
    }
  }
}
