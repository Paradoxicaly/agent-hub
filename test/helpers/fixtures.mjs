import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { crc32, deflateRawSync, gzipSync } from 'node:zlib';
import { hubPaths, ensureHome } from '../../src/paths.mjs';
import { sha256 } from '../../src/sources/signatures.mjs';

export async function tempHub(t) {
  const scratch = resolve('.tmp');
  await mkdir(scratch, { recursive: true });
  const directory = await mkdtemp(join(scratch, 'hub-test-'));
  const paths = ensureHome(hubPaths(join(directory, 'hub')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { directory, paths };
}

export function fixtureManifest(source, overrides = {}) {
  return {
    spec: 1, id: 'fixture-app', name: 'Fixture', version: '1.0.0', toolPrefix: 'fixture', source,
    runtime: { install: 'none' },
    run: {
      start: { argv: ['{node}', '{app}/index.mjs'], mode: 'foreground' },
      stop: { argv: ['{node}', '{app}/index.mjs'] },
      status: { argv: ['{node}', '{app}/index.mjs'], json: true, running: 'running' },
    },
    mcp: { transport: 'stdio', argv: ['{node}', '{app}/index.mjs'] },
    ...overrides,
  };
}

export const json = (path, value) => writeFile(path, JSON.stringify(value, null, 2));
export const response = (data, opts) => Response.json(data, opts);
export const emptyLock = { lockfileVersion: 3, packages: { '': { name: 'fixture-app', version: '1.0.0' } } };

export function tarFixture(entries) {
  const blocks = [];
  for (const { path, contents = '', type = '0', target = '', mode = 0o600, size } of entries) {
    const block = Buffer.alloc(512);
    const bytes = Buffer.from(contents);
    const actualSize = size ?? bytes.length;
    block.write(path, 0, 100);
    block.write(mode.toString(8).padStart(7, '0'), 100);
    block.write(actualSize.toString(8).padStart(11, '0'), 124);
    block.fill(32, 148, 156);
    block.write(type, 156);
    block.write(target, 157, 100);
    block.write('ustar\0', 257);
    const checksum = block.reduce((a, b) => a + b, 0);
    block.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(block, bytes, Buffer.alloc((512 - bytes.length % 512) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

export function externalRelease(overrides, files, asset, buildSource = manifest => manifest) {
  const tag = 'v1.0.0';
  const repo = 'fixture-owner/fixture-app';
  const source = { type: 'github', repo, tag };
  const embedded = fixtureManifest(source, overrides);
  const archive = tarFixture([
    { path: 'tagged-source/agenthub.json', contents: JSON.stringify(buildSource(structuredClone(embedded))) },
    ...Object.entries(files).map(([name, contents]) => ({ path: 'tagged-source/' + name, contents })),
  ]);
  const manifest = { ...embedded, source: { ...source, sha256: sha256(archive) } };
  const release = { manifest, trust: 'community', sourceId: 'test-runtime' };
  const calls = { asset: 0, source: 0, queries: [] };
  const fetch = async (url, options) => {
    if (url === 'https://codeload.github.com/' + repo + '/legacy.tar.gz/refs/tags/' + tag) {
      calls.source++;
      return new Response(archive);
    }
    if (asset && url === 'https://github.com/' + repo + '/releases/download/' + tag + '/' + asset.file) {
      calls.asset++;
      return new Response(asset.bytes);
    }
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const { queries } = JSON.parse(options.body);
      calls.queries.push(...queries);
      return Response.json({ results: queries.map(() => ({})) });
    }
    throw new Error('Unexpected fixture fetch ' + url);
  };
  return { release, fetch, calls };
}

export function zipFixture(entries) {
  const localRecords = [];
  const centralRecords = [];
  let offset = 0;
  let centralSize = 0;
  for (const { path, contents, symlink } of entries) {
    const name = Buffer.from(path);
    const bytes = Buffer.from(contents);
    const compressed = deflateRawSync(bytes);
    const checksum = crc32(bytes);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(bytes.length, 22);
    local.writeUInt16LE(name.length, 26);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(bytes.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(((symlink ? 0o120777 : 0o100644) * 65536) >>> 0, 38);
    central.writeUInt32LE(offset, 42);

    localRecords.push(local, name, compressed);
    centralRecords.push(central, name);
    offset += local.length + name.length + compressed.length;
    centralSize += central.length + name.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...localRecords, ...centralRecords, end]);
}
