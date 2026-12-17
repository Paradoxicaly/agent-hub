import { chmod, lstat, mkdir, realpath, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { download } from '../sources/http.mjs';
import { verifyDigest } from '../sources/signatures.mjs';
import { archivePath, extractTarGz } from '../install/tar.mjs';
import { inside } from '../install/tree.mjs';
import { extractZip } from '../install/zip.mjs';

export const BINARY_DIR = '.agenthub-bin';
export const ASSET_UNAVAILABLE_NOTE = 'The native helper is not available on this platform.';

export function binaryAsset(manifest, platform = process.platform, arch = process.arch) {
  const key = platform + '-' + arch;
  const { type, assets } = manifest.runtime ?? {};
  if (assets && Object.hasOwn(assets, key)) return assets[key];
  if (type === 'binary') throw new Error(`${manifest.name} has no binary release asset for ${key}.`);
}

export function binaryExecutable(app, asset) {
  return join(app, BINARY_DIR, asset.executable ?? asset.file);
}

export async function stageBinary(manifest, asset, app, { root, fetch, execute, findTool, archiveLimits }) {
  const { repo, tag } = manifest.source;
  const url = 'https://github.com/' + repo + '/releases/download/' + encodeURIComponent(tag) + '/' + encodeURIComponent(asset.file);
  const bytes = await download(fetch, url, archiveLimits);
  verifyDigest(bytes, asset.sha256);
  const notes = [];
  if (manifest.runtime.attestation) {
    const gh = findTool('gh');
    if (!gh) {
      notes.push('GitHub build attestation was skipped because gh is unavailable.');
    } else {
      const file = join(root, 'attestation-' + asset.file);
      await writeFile(file, bytes, { mode: 0o600, flag: 'wx' });
      try {
        const result = await execute([gh, 'attestation', 'verify', file, '--repo', manifest.runtime.attestation],
          { timeoutMs: 60_000, maxBytes: 64 * 1024 });
        if (result.code !== 0 || result.timedOut) throw new Error('Verification failed.');
      } catch {
        throw new Error('STOP: GitHub build attestation verification failed.');
      } finally {
        await rm(file, { force: true });
      }
    }
  }
  const target = join(app, BINARY_DIR);
  const executable = binaryExecutable(app, asset);
  if (archivePath(asset.executable ?? asset.file) !== (asset.executable ?? asset.file)) throw new Error('The executable path is invalid.');
  if (asset.archive) {
    const extract = asset.archive === 'zip' ? extractZip : extractTarGz;
    await extract(bytes, target, archiveLimits);
    const actual = await realpath(executable);
    if (!inside(await realpath(target), actual) || !(await lstat(executable)).isFile()) {
      throw new Error('The asset executable must be a regular file within the archive.');
    }
    await chmod(executable, 0o700);
  } else {
    await mkdir(target, { mode: 0o700 });
    await writeFile(executable, bytes, { mode: 0o700, flag: 'wx' });
  }
  return notes;
}
