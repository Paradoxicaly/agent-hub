import { lstat, readdir, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { requireManifest } from '../manifest/validate.mjs';
import { download } from '../sources/http.mjs';
import { githubArchive } from '../sources/github.mjs';
import { canonicalJson, releaseSignatureBytes, verifyDigest, verifySignature } from '../sources/signatures.mjs';
import { copyLocalTree, readReleaseJson } from './tree.mjs';
import { extractTarGz } from './tar.mjs';

const MANIFEST = 'agenthub.json';

export function releaseArchiveUrl(source) {
  return source.type === 'github' ? githubArchive(source.repo, source.tag) : source.url;
}

export async function archiveRoot(root) {
  const entries = await readdir(root, { withFileTypes: true });
  return entries.length === 1 && entries[0].isDirectory() ? join(root, entries[0].name) : root;
}

function readEmbeddedManifest(dir) {
  return readReleaseJson(dir, join(dir, MANIFEST), null);
}

function completeBuildDigests(embedded, manifest) {
  const runtime = embedded.runtime;
  if (manifest.runtime?.assets && runtime?.assets &&
      typeof runtime.assets === 'object' && !Array.isArray(runtime.assets)) {
    const assets = Object.fromEntries(Object.entries(runtime.assets).map(([platform, asset]) => [
      platform, asset && typeof asset === 'object' && !Array.isArray(asset) && !Object.hasOwn(asset, 'sha256')
        ? { ...asset, sha256: manifest.runtime.assets[platform]?.sha256 } : asset,
    ]));
    return { ...embedded, runtime: { ...runtime, assets } };
  }
  if (runtime?.type === 'container' && manifest.runtime?.type === 'container' &&
      runtime.image === manifest.runtime.image.split('@')[0]) {
    return { ...embedded, runtime: { ...runtime, image: manifest.runtime.image } };
  }
  return embedded;
}

export async function stageRelease(release, destination, { fetch = globalThis.fetch, archiveLimits } = {}) {
  const manifest = requireManifest(release.manifest);
  const source = manifest.source;
  if (source.type === 'local') {
    await copyLocalTree(await realpath(source.path), destination);
    const embedded = readEmbeddedManifest(destination);
    if (!embedded || canonicalJson({ ...embedded, source }) !== canonicalJson(manifest)) {
      throw new Error('The local manifest changed while the release was being staged.');
    }
    return { dir: destination, manifest, verified: true, publisherVerified: false };
  }

  const archive = await download(fetch, releaseArchiveUrl(source), archiveLimits);
  const archiveSha256 = verifyDigest(archive, source.sha256);
  let signature = release.signature;
  if (release.signatureUrl) {
    if (signature) throw new Error('The release specifies two signatures.');
    signature = await download(fetch, release.signatureUrl, { maxBytes: 1024 });
  }
  if (signature !== undefined) verifySignature(releaseSignatureBytes(manifest), signature, manifest.publisher?.key);
  await extractTarGz(archive, destination);
  const dir = await archiveRoot(destination);
  if (!(await lstat(dir)).isDirectory()) throw new Error('The release has no root folder.');
  if (release.trust !== 'verified') {
    const embedded = readEmbeddedManifest(dir);
    if (!embedded) throw new Error('The archive needs an agenthub.json file at its root.');
    // The detached manifest carries the digest of the archive it describes.
    const { sha256: embeddedDigest, ...embeddedSource } = embedded.source ?? {};
    const { sha256: digest, ...externalSource } = source;
    if (canonicalJson({ ...completeBuildDigests(embedded, manifest), source: embeddedSource }) !==
        canonicalJson({ ...manifest, source: externalSource })) {
      throw new Error('The archive manifest does not match its detached manifest.');
    }
  }
  return { dir, manifest, archiveSha256, verified: true, publisherVerified: signature !== undefined || release.trust === 'verified' };
}
