#!/usr/bin/env node
import { createPublicKey, sign } from 'node:crypto';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { stageRelease } from '../src/install/archive.mjs';
import { collectNativeFiles, requireReviewedNativeFiles, reviewedNativeFiles } from '../src/install/native-files.mjs';
import { GitHubReleases } from '../src/sources/github.mjs';
import { METADATA_LIMIT } from '../src/sources/http.mjs';
import { BUNDLED_REGISTRY, PINNED_TRAC_KEY, verifyRegistryIndex } from '../src/sources/registry.mjs';
import { matchesReviewed, PINNED_REVIEWED_KEY, REVIEWED_KEY_PLACEHOLDER, releaseRef, REVIEWED_LIMIT, REVIEWED_MAX_ENTRIES,
  validReviewedEntry, validRevocation, verifyReviewedList } from '../src/sources/reviewed.mjs';
import { loadPrivateKey, readBounded, writeSignedList } from './registry-build.mjs';

const INDEX = 'reviewed.json';
const SIGNATURE = 'reviewed.json.sig';
const REVOCATIONS = 'revocations.json';
const RESERVED_IDS_MESSAGE = 'This ID belongs to an official app: ';
const readJson = async (file, limit = REVIEWED_LIMIT) => JSON.parse(await readBounded(file, limit));

async function officialIds(indexFile) {
  const current = await readJson(indexFile, METADATA_LIMIT);
  if (current.version !== 1 || !Array.isArray(current.apps) || current.apps.length > REVIEWED_MAX_ENTRIES ||
      current.apps.some(entry => typeof entry?.manifest?.id !== 'string')) {
    throw new Error('The official index must contain its app manifests.');
  }
  const [shipped, signature] = await Promise.all([
    readBounded(new URL('index.json', BUNDLED_REGISTRY), METADATA_LIMIT),
    readBounded(new URL('index.json.sig', BUNDLED_REGISTRY), 1024),
  ]);
  const bundled = verifyRegistryIndex(shipped, signature, PINNED_TRAC_KEY);
  return new Set([...current.apps, ...bundled.apps].map(({ manifest }) => manifest.id));
}

function requireUnique(items, label) {
  const seen = new Set();
  for (const item of items) {
    const ref = releaseRef(item);
    if (seen.has(ref)) throw new Error('Duplicate ' + label + ' for ' + ref + '.');
    seen.add(ref);
  }
}

export async function buildReviewedList({ reviewedDir, outputDir, indexFile = join(outputDir, 'index.json'), keyFile,
  generatedAt = new Date().toISOString(), fetch = globalThis.fetch, archiveLimits } = {}) {
  if (!keyFile) throw new Error('Pass the reviewed-list Ed25519 private key with --key-file.');
  const key = await loadPrivateKey(keyFile);
  const publicKey = createPublicKey(key);
  const pin = 'ed25519:' + publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  if (pin === PINNED_TRAC_KEY) throw new Error('The reviewed list needs a separate key from the official list.');
  const reserved = await officialIds(indexFile);
  const files = (await readdir(reviewedDir)).filter(file => file.endsWith('.json') && file !== REVOCATIONS).sort();
  if (files.length > REVIEWED_MAX_ENTRIES) throw new Error('Supply at most ' + REVIEWED_MAX_ENTRIES + ' reviewed app entries.');
  let revoked;
  try { revoked = await readJson(join(reviewedDir, REVOCATIONS)); }
  catch (error) { if (error.code !== 'ENOENT') throw error; revoked = []; }
  if (!Array.isArray(revoked) || revoked.length > REVIEWED_MAX_ENTRIES || !revoked.every(validRevocation)) {
    throw new Error('The reviewed revocations file contains an invalid entry.');
  }
  requireUnique(revoked, 'revocation');
  for (const { id } of revoked) {
    if (reserved.has(id)) throw new Error(RESERVED_IDS_MESSAGE + id + '.');
  }
  const entries = [];
  for (const file of files) {
    const entry = await readJson(join(reviewedDir, file));
    if (!validReviewedEntry(entry)) throw new Error('Invalid reviewed entry in ' + file + '.');
    if (reserved.has(entry.id)) throw new Error(RESERVED_IDS_MESSAGE + entry.id + '.');
    entries.push(entry);
  }
  requireUnique(entries, 'reviewed entry');

  const github = new GitHubReleases(fetch);
  const apps = [];
  for (const entry of entries) {
    const { repo, tag } = entry.source;
    const release = await github.atTag(repo, tag);
    const [candidate] = await github.manifests(repo, undefined, { tag, releases: release ? [release] : [] });
    if (!candidate || !matchesReviewed(candidate, entry)) {
      throw new Error('The GitHub release manifest does not match the reviewed entry for ' + releaseRef(entry) + '.');
    }
    const scratch = await mkdtemp(join(tmpdir(), 'agent-hub-reviewed-'));
    try {
      const staged = await stageRelease(candidate, join(scratch, 'release'), { fetch, archiveLimits });
      const nativeFiles = await collectNativeFiles(staged.dir);
      if (entry.nativeFiles !== undefined) requireReviewedNativeFiles(nativeFiles, entry.nativeFiles);
      apps.push({ ...entry, nativeFiles: reviewedNativeFiles(nativeFiles) });
    } finally { await rm(scratch, { recursive: true, force: true }); }
  }
  const bytes = Buffer.from(JSON.stringify({ version: 1, generatedAt, apps, revoked }, null, 2) + '\n');
  const signature = sign(null, bytes, key);
  verifyReviewedList(bytes, signature, publicKey, { strict: true });
  await writeSignedList(outputDir, bytes, signature, { indexName: INDEX, signatureName: SIGNATURE });
  return { releases: apps.length, revoked: revoked.length };
}

export async function verifyBuiltReviewedList({ outputDir, publicKey = PINNED_REVIEWED_KEY }) {
  if (publicKey === REVIEWED_KEY_PLACEHOLDER) throw new Error('Set PINNED_REVIEWED_KEY to the reviewed-list publisher public key before publishing.');
  const [bytes, signature] = await Promise.all([
    readBounded(join(outputDir, INDEX), REVIEWED_LIMIT), readBounded(join(outputDir, SIGNATURE), 1024),
  ]);
  const { apps, revoked } = verifyReviewedList(bytes, signature, publicKey, { strict: true });
  return { releases: apps.size, revoked: revoked.size };
}

async function main() {
  const { values } = parseArgs({ options: {
    'reviewed-dir': { type: 'string' }, 'out-dir': { type: 'string' }, 'key-file': { type: 'string' }, verify: { type: 'boolean' },
  } });
  const outputDir = values['out-dir'];
  if (!outputDir || (!values.verify && !values['reviewed-dir'])) throw new Error('Pass --out-dir and either --verify or --reviewed-dir.');
  const result = values.verify ? await verifyBuiltReviewedList({ outputDir }) :
    await buildReviewedList({ outputDir, reviewedDir: values['reviewed-dir'], keyFile: values['key-file'] });
  console.log((values.verify ? 'Verified ' : 'Built and signed ') + result.releases + ' reviewed release(s) and ' + result.revoked + ' revocation(s).');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { await main(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
