import { readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { BINARY_DIR } from '../runtime/binary.mjs';
import { inside } from '../install/tree.mjs';
import { npmPackages } from './lockfile.mjs';

export function readLockText(root, file) {
  const path = realpathSync(join(root, file));
  if (!inside(realpathSync(root), path)) throw new Error('The lockfile points outside the release.');
  const stat = statSync(path);
  if (!stat.isFile() || stat.size > 8 * 1024 * 1024) throw new Error('The lockfile must be a regular file within the size limit.');
  return new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(path));
}

const PYPI_NAME = /^[a-z0-9](?:[a-z0-9_.-]*[a-z0-9])?$/i;
const PYPI_VERSION = /^[a-z0-9][a-z0-9_.!+-]*$/i;
const CRATE_NAME = /^[a-z0-9_-]+$/i;
const GO_NAME = /^[a-z0-9._~-]+(?:\/[a-z0-9._~-]+)+$/i;
const GO_VERSION = /^v\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;
const PIN = /^([a-z0-9][a-z0-9_.-]*)(?:\[[a-z0-9_,. -]+\])?\s*==\s*([a-z0-9][a-z0-9_.!+-]*)(?:\s*;\s*\S.*)?$/i;
const HASH = /(?:^|\s)--hash(?:=|\s+)sha256:[a-f0-9]{64}(?=\s|$)/gi;

const pypiName = name => name.toLowerCase().replace(/[-_.]+/g, '-');
const packageAt = (ecosystem, name, version, lockfile) => ({ ecosystem, name, version, lockfile });

export function requirementsPackages(text, file, { requireHashes = false } = {}) {
  const packages = [];
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  let joined = '';
  for (const [i, line] of lines.entries()) {
    const content = line.trim();
    if (content.startsWith('#')) continue;
    joined += content.replace(/\\$/, ' ');
    if (content.endsWith('\\')) {
      if (i === lines.length - 1) throw new Error('The requirements lockfile ends in an incomplete line.');
      continue;
    }
    const requirement = joined.split(/\s+#/)[0].trim();
    joined = '';
    if (!requirement) continue;
    const firstHash = requirement.search(HASH);
    const pin = firstHash < 0 ? requirement : requirement.slice(0, firstHash);
    const tail = firstHash < 0 ? '' : requirement.slice(firstHash);
    const match = PIN.exec(pin.trim());
    if (!match || !PYPI_NAME.test(match[1]) || /\s--|[\x00-\x1f]/.test(pin) ||
        tail.replace(HASH, '').trim() || (requireHashes && firstHash < 0)) {
      throw new Error('The requirements lockfile must contain exact PyPI pins' + (requireHashes ? ' with SHA-256 hashes.' : '.'));
    }
    packages.push(packageAt('PyPI', pypiName(match[1]), match[2], file));
  }
  return packages;
}

function tomlString(value) {
  const match = /^(?:"((?:[^"\\]|\\.)*)"|'([^']*)')\s*(?:#.*)?$/.exec(value);
  if (!match) throw new Error('The lockfile has invalid package metadata.');
  return match[2] ?? JSON.parse('"' + match[1] + '"');
}

function* packageTables(text) {
  let fields;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) {
      if (fields) yield fields;
      fields = /^\s*\[\[\s*package\s*\]\]\s*(?:#.*)?$/.test(line) ? Object.create(null) : undefined;
    } else if (fields) {
      const field = /^\s*["']?(name|version|source)["']?\s*=\s*(.+)$/.exec(line);
      if (!field) continue;
      if (Object.hasOwn(fields, field[1])) throw new Error('The lockfile repeats package metadata.');
      fields[field[1]] = field[2];
    }
  }
  if (fields) yield fields;
}

export function uvPackages(text, file, { installing = false, skipped = () => {} } = {}) {
  if (!/^\s*version\s*=\s*1\s*(?:#.*)?$/m.test(text)) throw new Error('Unsupported uv.lock version.');
  const packages = [];
  for (const pkg of packageTables(text)) {
    if (!pkg.name || !pkg.source) throw new Error('The uv lockfile is missing package metadata.');
    const name = tomlString(pkg.name);
    const localProject = /^\{\s*(?:editable|virtual|directory)\s*=\s*["']\.["']\s*\}\s*(?:#.*)?$/.test(pkg.source);
    if (localProject) continue;
    const index = /^\{\s*registry\s*=\s*["']https:\/\/pypi\.org\/simple\/?["']\s*\}\s*(?:#.*)?$/.test(pkg.source);
    if (!index) {
      if (installing) throw new Error('uv.lock must use PyPI dependencies and may describe the local root project.');
      skipped();
      continue;
    }
    const version = tomlString(pkg.version ?? '');
    if (!PYPI_NAME.test(name) || !PYPI_VERSION.test(version)) throw new Error('The uv lockfile has an invalid PyPI package.');
    packages.push(packageAt('PyPI', pypiName(name), version, file));
  }
  return packages;
}

function cargoPackages(text, file, skipped) {
  if (!/^\s*version\s*=\s*\d+\s*(?:#.*)?$|^\s*\[\[\s*package\s*\]\]/m.test(text)) {
    throw new Error('The Cargo lockfile has no version or package table.');
  }
  const packages = [];
  for (const pkg of packageTables(text)) {
    const name = tomlString(pkg.name ?? '');
    const version = tomlString(pkg.version ?? '');
    if (!CRATE_NAME.test(name) || !/^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/.test(version)) {
      throw new Error('The Cargo lockfile has invalid crate metadata.');
    }
    if (!pkg.source) continue; // Workspace or path package.
    const source = tomlString(pkg.source);
    if (/^(?:registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|sparse\+https:\/\/index\.crates\.io\/)\/?$/.test(source)) {
      packages.push(packageAt('crates.io', name, version, file));
    } else skipped();
  }
  return packages;
}

function goPackages(text, file) {
  return text.split(/\r?\n/).filter(line => line.trim()).map(line => {
    const [name, rawVersion, hash, extra] = line.trim().split(/\s+/);
    const version = rawVersion?.replace(/\/go\.mod$/, '');
    if (extra || !GO_NAME.test(name) || !version || !GO_VERSION.test(version) || !/^h1:[a-z0-9+/]{43}=$/i.test(hash ?? '')) {
      throw new Error('The Go checksum file contains an invalid module entry.');
    }
    return packageAt('Go', name, version.slice(1), file);
  });
}

export function runtimeLockPackages(directory, manifest, files, add, selectedLock) {
  const type = manifest.runtime?.type ?? 'node';
  const packages = [];
  let locks = 0;
  for (const file of files) {
    if (file.startsWith(BINARY_DIR + '/')) continue;
    if (type === 'node' && file.split('/').includes('node_modules')) continue;
    if (type === 'python' && file !== selectedLock) continue;
    const name = basename(file);
    if ((type === 'binary' || type === 'node') && !['Cargo.lock', 'go.sum'].includes(name)) continue;
    const skipped = () => add('SEC-LOCK-PARTIAL', file, 1, 'A dependency outside the public ecosystem was skipped.');
    const readers = {
      'Cargo.lock': text => cargoPackages(text, file, skipped),
      'go.sum': text => goPackages(text, file),
      'uv.lock': text => uvPackages(text, file, { skipped }),
      'requirements.txt': text => requirementsPackages(text, file, { requireHashes: type === 'python' }),
      'package-lock.json': text => npmLock(text, file),
      'npm-shrinkwrap.json': text => npmLock(text, file),
    };
    if (!Object.hasOwn(readers, name)) continue;
    try {
      const text = readLockText(directory, file);
      packages.push(...readers[name](text));
      locks++;
    } catch {
      add(type === 'container' ? 'SEC-SOURCE-LOCK-INVALID' : 'SEC-LOCK-INVALID', file, 1, 'Could not read exact dependency versions.');
    }
  }
  if (type === 'python' && !locks) add('SEC-LOCK-MISSING', selectedLock ?? 'requirements.txt', 1, '');
  if (type !== 'python' && !locks) add('SEC-SOURCE-LOCKS-ABSENT', 'agenthub.json', 1, '');
  return packages;
}

function npmLock(text, file) {
  const lock = JSON.parse(text);
  if (![1, 2, 3].includes(lock.lockfileVersion)) throw new Error('Unsupported npm lockfile version.');
  return npmPackages(lock).map(pkg => ({ ...pkg, lockfile: file }));
}
