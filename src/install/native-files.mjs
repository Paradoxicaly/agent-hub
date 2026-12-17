import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { nativeRelativePath } from '../sources/reviewed.mjs';
import { inside } from './tree.mjs';

const EXTENSION = /\.(?:node|dylib|so|dll|exe)$/i;
const MACH_O = new Set([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe]);
const FAT = new Set([0xcafebabe, 0xcafebabf, 0xbebafeca, 0xbfbafeca]);
const MAX_ENTRIES = 150_000;
// Every native file in the installed tree is recorded, dependency prebuilds for all platforms included (the Holepunch
// stack alone ships 600-800). Reviewed by Trac entries pin only the app's own files and keep their smaller cap.
export const MAX_RECORDED_NATIVE_FILES = 4096;
const MAX_DEPTH = 64;
const MAX_FILE_BYTES = 512 * 1024 * 1024;
const MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024;
const limitError = () => new Error('The native file check exceeded its safety limits.');

async function hasNativeMagic(handle, size) {
  const header = Buffer.alloc(64);
  const { bytesRead } = await handle.read(header, 0, header.length, 0);
  if (bytesRead < 4) return false;
  const magic = header.readUInt32BE();
  if (magic === 0x7f454c46 || MACH_O.has(magic)) return true;
  if (FAT.has(magic) && bytesRead >= 8) {
    // Java class files also start with CAFEBABE. A fat binary has a small architecture count here.
    const count = (magic === 0xbebafeca || magic === 0xbfbafeca) ? header.readUInt32LE(4) : header.readUInt32BE(4);
    const recordSize = (magic === 0xcafebabf || magic === 0xbfbafeca) ? 32 : 20;
    if (count > 0 && count <= 32 && size >= 8 + count * recordSize) return true;
  }
  if (bytesRead < 64 || header.readUInt16BE() !== 0x4d5a) return false;
  const offset = header.readUInt32LE(60);
  if (offset < 64 || offset > size - 4) return false;
  const signature = await handle.read(header, 0, 4, offset);
  return signature.bytesRead === 4 && header.readUInt32BE() === 0x50450000;
}

async function inspect(file, path, budget, alwaysHash = false) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error('Expected a regular file.');
    if (!alwaysHash && !EXTENSION.test(path) && !(await hasNativeMagic(handle, stat.size))) return;
    if (!nativeRelativePath(path) || stat.size > MAX_FILE_BYTES || ++budget.files > MAX_RECORDED_NATIVE_FILES) throw limitError();
    const hash = createHash('sha256');
    let read = 0;
    for await (const chunk of handle.createReadStream({ start: 0, autoClose: false })) {
      read += chunk.length;
      budget.bytes += chunk.length;
      if (read > MAX_FILE_BYTES || budget.bytes > MAX_HASH_BYTES) throw limitError();
      hash.update(chunk);
    }
    const after = await handle.stat();
    if (after.size !== read || after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) {
      throw new Error('A native file changed while it was being checked.');
    }
    return hash.digest('hex');
  } finally { await handle.close(); }
}

export async function collectNativeFiles(directory) {
  const root = await realpath(directory);
  const budget = { files: 0, bytes: 0 };
  const hashes = [];
  let entries = 0;
  async function walk(dir, base, depth) {
    if (depth > MAX_DEPTH) throw limitError();
    for await (const entry of await opendir(dir)) {
      if (++entries > MAX_ENTRIES) throw limitError();
      const file = join(dir, entry.name);
      const path = base + entry.name;
      if (entry.isDirectory()) {
        // Git's object store can be large. Managed app data lives outside the release directory.
        if (entry.name !== 'objects' || !/(?:^|\/)\.git\/$/.test(base)) await walk(file, path + '/', depth + 1);
        continue;
      }
      if (!entry.isFile() && !(entry.isSymbolicLink() && EXTENSION.test(path))) continue;
      const target = entry.isSymbolicLink() ? await realpath(file) : file;
      if (!inside(root, target)) throw new Error('A native file points outside the app directory.');
      const digest = await inspect(target, path, budget);
      if (digest) hashes.push([path, digest]);
    }
  }
  await walk(root, '', 0);
  return Object.fromEntries(hashes.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
}

// Native files inside package-manager folders come from packages the lockfile pins by hash (and the archive hash pins the
// lockfile); their exact set can depend on the user's platform. Reviewed by Trac therefore pins the app's OWN native
// files. Every native file, including dependencies, is still recorded at install and re-checked before each start.
const DEPENDENCY_DIR = new Set(['node_modules', 'site-packages', 'dist-packages']);
const BINARY_DIR = '.agenthub-bin'; // runtime/binary.mjs BINARY_DIR (imported there would close an import cycle)
export const ownNativeFiles = (files = {}) =>
  Object.fromEntries(Object.entries(files).filter(([path]) => !path.split('/').some(part => DEPENDENCY_DIR.has(part))));

// The platform helper AgentHub downloads into BINARY_DIR differs per platform. The release manifest pins its checksum for
// each platform and the reviewed entry pins that manifest (manifestSha256), so Reviewed by Trac leaves it out.
export const reviewedNativeFiles = (files = {}) =>
  Object.fromEntries(Object.entries(ownNativeFiles(files)).filter(([path]) => !path.startsWith(BINARY_DIR + '/')));

export function requireReviewedNativeFiles(allActual, allExpected = {}) {
  const actual = reviewedNativeFiles(allActual), expected = reviewedNativeFiles(allExpected);
  const extra = Object.keys(actual).find(path => !Object.hasOwn(expected, path));
  const missing = Object.keys(expected).find(path => !Object.hasOwn(actual, path));
  const changed = Object.keys(expected).find(path => Object.hasOwn(actual, path) && actual[path] !== expected[path]);
  if (extra || missing || changed) {
    throw new Error('Security check refused this reviewed release. Native files differ from Reviewed by Trac (' +
      (extra ? 'unexpected ' + extra : missing ? 'missing ' + missing : 'changed ' + changed) + ').');
  }
}

export async function verifyNativeFiles(directory, hashes = {}) {
  const paths = Object.keys(hashes);
  if (!paths.length) return;
  const budget = { files: 0, bytes: 0 };
  const root = await realpath(directory).catch(() => undefined);
  for (const path of paths) {
    try {
      if (!root || !nativeRelativePath(path)) throw new Error();
      const file = resolve(root, path);
      const target = await realpath(file);
      if (!inside(root, target) || !(await lstat(target)).isFile() || await inspect(target, path, budget, true) !== hashes[path]) {
        throw new Error();
      }
    } catch {
      throw Object.assign(new Error('Security check refused to start the app. A recorded native file changed or is missing: ' + path),
        { nativeIntegrity: true });
    }
  }
}
