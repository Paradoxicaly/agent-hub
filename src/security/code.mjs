import { basename, extname } from 'node:path';
import { PUBLIC_WEB, networkHost, publicWebHost } from '../manifest/network.mjs';
import { inspectSystemLine, systemRule, systemStatement } from './system.mjs';

const SOURCE = /\.(?:[cm]?[jt]sx?|sh|bash|zsh|fish|py|rb|pl|json|html|vue|svelte|ps1|bat|cmd|applescript|command|go|rs|c|cc|cpp|cs|swift|m|mm)$/i;
const JAVASCRIPT = /\.(?:[cm]?[jt]sx?|html|vue|svelte)$/i;
const FILE_IO = /\b(?:[A-Za-z]*File(?:Sync)?|readdir(?:Sync)?|createReadStream|open(?:Sync)?|readlink(?:Sync)?|stat(?:Sync)?|access(?:Sync)?|glob(?:Sync)?|read_text|read_bytes)\s*\(/;
const WRITE = /\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|createWriteStream|mkdir(?:Sync)?|chmod(?:Sync)?|write_text|write_bytes|symlink(?:Sync)?)\s*\(\s*(.+)/;
const SHELL_LITERAL = /\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:\/[\w/.-]+\/)?(?:ba|z|da|fi)?sh\b/;
const SHELL_FLAG = /\bshell\s*:\s*(?:true|['"\x60])/;
const FUNCTION_DECLARATION = /^(?:(?:export|default|declare|async)\s+)*function\s*\*?\s+[\w$]+(?=\s*\()/;
const DOWNLOAD = /\b(?:fetch\s*\(|axios\.(?:get|request)\s*\(|https?\.(?:get|request)\s*\(|(?:curl|wget)\s+https?:)/;
const EVAL = /\beval\s*\(|\bnew\s+Function\s*\(|\b(?:vm\s*\.\s*)?(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/;
const NETWORK = /\b(?:https?|wss?):\/\/[^\s'"\x60<>)\\,;]+/gi;
const NETWORK_CALL = /\b(?:fetch|fetchJson|request|getJson|openConnection|WebSocket|EventSource)\s*\(|\b(?:https?|axios|undici)\.(?:get|request)\s*\(/i;
const NETWORK_CONFIG = /(?:^|[^\w])(?:[\w-]*(?:rpc|endpoint|api|rest|websocket)[\w-]*|baseURL|baseUrl|wss|wsUrl)["']?\s*[:=]|"base"\s*:/i;
const NETWORK_LIST = /(?:\b[A-Z][A-Z0-9_]*(?:RPC|ENDPOINT|API|BASE_URL)[A-Z0-9_]*|"?(?:endpoints|rpcs|rpcUrls|websocket)"?)\s*[:=]\s*[[{]|^\s*"(?:endpoints|rpcs|rpcUrls|websocket)"\s*:\s*[[{]/i;
const LINK_METADATA = /"(?:explorer|docs|license|licenseUrl)"\s*:\s*"$/;
const SVG_NAMESPACE = /<svg\b[^<>]*\bxmlns\s*=\s*["']$/i;
const IO_RULES = [
  ['SEC-SSH-READ', /(?:[/\\]|['"\x60])\.ssh(?:[/\\]|['"\x60])/i],
  ['SEC-WALLET-READ', /(?:(?:[/\\]|['"\x60])\.(?:bitcoin|electrum)(?:[/\\]|['"\x60])|\.config[/\\]solana[/\\]id\.json|['"\x60]solana['"\x60].*['"\x60]id\.json|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|(?:MetaMask|Phantom)[/\\](?:Local|IndexedDB|Storage))/i],
  ['SEC-BROWSER-READ', /(?:Application Support[/\\](?:Google[/\\]Chrome|Firefox|BraveSoftware|Chromium)|\.mozilla[/\\]firefox|\.config[/\\](?:google-chrome|chromium|BraveSoftware)|Library[/\\]Cookies|cookies\.sqlite|Login Data|Network[/\\]Cookies|(?:Chrome|Firefox|Chromium|Brave|Edge)['"\x60].*(?:['"\x60]Cookies['"\x60]|Profiles))/i],
  ['SEC-ENV-READ', /(?:\.\.[/\\][^'"`\s]*\.env(?:\b|$)|(?:homedir\s*\(|process\.env\.HOME|~[/\\])[^\n]{0,160}\.env(?:\b|$)|['"\x60]\/[^'"\x60]*\/.env(?:['"\x60.]|$))/i],
];
const PERSISTENCE = /(?:LaunchAgents|LaunchDaemons|\blaunchctl\s+(?:load|bootstrap)|\bcrontab\s*(?:['"\x60,]|-[er]|$)|\.config[/\\]systemd[/\\]user|\bsystemctl\s+--user\s+enable|(?:\/(?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile)|['"\x60](?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile)['"\x60])|\bLoginItems\b|setLoginItemSettings)/i;
// permissions.inspect: apps that check the machine itself (health and safety tools) declare which private locations
// they look at. Those reads are then reported as declared (info) instead of stopping the install. Undeclared reads
// still stop it, and keychain access is never declarable.
export const INSPECT_AREAS = Object.freeze({ ssh: 'SEC-SSH-READ', browsers: 'SEC-BROWSER-READ', wallets: 'SEC-WALLET-READ', 'env-files': 'SEC-ENV-READ', startup: 'SEC-PERSISTENCE' });
const declaredInspect = (manifest, rule) => Array.isArray(manifest?.permissions?.inspect) &&
  manifest.permissions.inspect.some(area => INSPECT_AREAS[area] === rule);
const KEYCHAIN = /\bsecurity\s+find-(?:generic|internet)-password\b|['"\x60]security['"\x60][^\n]{0,85}['"\x60]find-(?:generic|internet)-password['"\x60]|\bsecret-tool\b/;
const OTHER_APP_DATA_DIR = /(?:~[/\\]|['"\x60]|[/\\])\.(intercom-[a-z\d-]+|agent-hub)(?=$|[/\\'"\x60])/gi;

export function isSource(file) {
  return SOURCE.test(file) && !['package.json', 'package-lock.json', 'agenthub.json'].includes(basename(file));
}

export function hostAllowed(host, permissions = []) {
  const value = networkHost(host);
  if (!value) return false;
  return permissions.some(item => {
    if (item === PUBLIC_WEB) return publicWebHost(value);
    const allowed = networkHost(item, { glob: true });
    if (allowed === 'localhost') return ['localhost', '[::1]', '0.0.0.0'].includes(value) || /^127(?:\.\d{1,3}){3}$/.test(value);
    return allowed !== 'p2p' && (value === allowed || allowed?.startsWith('*.') && value.endsWith(allowed.slice(1)));
  });
}

function ownData(line, manifest) {
  if (/\{data\}/.test(line)) return !/\{data\}[/\\][^'"\x60]*\.\.(?:[/\\]|['"\x60])/.test(line);
  const path = manifest.paths?.data?.replace(/^\{home\}/, '');
  if (path && (path.startsWith('/') || path.startsWith('\\')) && ["/", "\\", '"', "'", "`"].some(suffix => line.includes(path + suffix))) return true;
  return new RegExp('(?:[\\\\/]|[\'"\x60])data[\\\\/]'+ manifest.id + '(?=[\\\\/\'"\x60]|$)').test(line) ||
    new RegExp('[\'"\x60]data[\'"\x60]\\s*,\\s*[\'"\x60]'+ manifest.id + '[\'"\x60]').test(line);
}

function obviouslyOutside(target, manifest) {
  if (ownData(target, manifest)) return false;
  const literal = target.match(/^['"\x60]([^'"\x60]+)/)?.[1];
  if (literal && !literal.split(/[/\\]/).includes('..') &&
      manifest.permissions?.files?.some(path => literal === path || literal.startsWith(path + '/') ||
      (path === '{app}' && !/^(?:[/\\]|~|\{)|^[A-Za-z]:/.test(literal)))) return false;
  return !!literal ||
    /(?:homedir\s*\(|process\.env\.(?:HOME|USERPROFILE)|process\.cwd\s*\(|import\.meta\.dirname|__dirname)/.test(target);
}

function obfuscated(line, minLength) {
  if (/\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c/i.test(line)) return true;
  for (const [token] of line.matchAll(/[A-Za-z0-9+/]{160,}={0,2}/g)) {
    if (token.length < minLength || token.length > 100_000) continue;
    const encoding = /^[a-f0-9]+$/i.test(token) && token.length % 2 === 0 ? 'hex' : 'base64';
    const decoded = Buffer.from(token, encoding).toString('utf8');
    if (/\b(?:const|let|var|require|function|import|eval|process|module|console)\b/.test(decoded) &&
        /[();={}.]/.test(decoded) && !decoded.includes('\ufffd')) return true;
  }
  return false;
}

function shellBindings(text) {
  const inputs = [
    ...text.matchAll(/\bimport\s+(\{[^}]*\}|\*\s+as\s+[\w$]+|[\w$]+)\s+from\s+['"\x60](?:node:)?child_process['"\x60]/g),
    ...text.matchAll(/\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\s*\(\s*['"\x60](?:node:)?child_process['"\x60]/g),
  ];
  const functions = [];
  for (const [, input] of inputs) {
    if (!input.startsWith('{')) {
      functions.push(input.replace(/^\*\s+as\s+/, '').replaceAll('$', '\\$') + '\\s*\\.\\s*(?:exec|execSync)');
      continue;
    }
    for (const item of input.slice(1, -1).split(',')) {
      const matched = item.trim().match(/^(exec|execSync)(?:\s*(?:as\s+|:\s*)([\w$]+))?$/);
      if (matched) functions.push((matched[2] ?? matched[1]).replaceAll('$', '\\$'));
    }
  }
  return functions.length ? new RegExp('(?<![\\w.])(?:' + functions.join('|') + ')\\s*\\(') : null;
}

export function inspectCode(file, text, manifest, add, otherData = [], extensionlessNode = false) {
  const lines = text.split(/\r?\n/);
  const writes = lines.some(line => WRITE.test(line));
  const child = /['"\x60](?:node:)?child_process['"\x60]/.test(text);
  const shellCommand = child ? shellBindings(text) : null;
  const downloaded = DOWNLOAD.test(text);
  const shell = /\.(?:sh|bash|zsh|fish|command)$/i.test(file) || /^#![^\n]*\b(?:ba|z|da|fi)?sh\b/.test(text);
  const js = !shell && (extensionlessNode || JAVASCRIPT.test(file) || /^#![^\n]*\bnode\b/.test(text));
  const filesystem = FILE_IO.test(text) || writes || (shell && /^\s*(?:cat|head|tail|cp|tar|grep|find|ls)\s/m.test(text));
  const hostFindings = new Set();
  const system = systemRule(manifest.permissions);
  const systemPersistence = new Map();
  const testFile = /(?:^|\/)(?:test|tests|fixtures|__tests__)(?:\/|$)|\.(?:test|spec)\.[^.]+$/.test(file);
  let comment = false;
  let networkIndent = -1;
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    if (comment || line.startsWith('/*')) {
      comment = !line.includes('*/');
      continue;
    }
    if (!line || /^(?:\/\/|#(?!\!))/.test(line)) continue;
    const emit = (rule, evidence = line) => declaredInspect(manifest, rule)
      ? add('SEC-INSPECT-DECLARED', file, index + 1, rule + ': ' + evidence)
      : add(rule, file, index + 1, evidence);
    if (filesystem) {
      for (const [rule, pattern] of IO_RULES) {
        if (pattern.test(line) && !(rule === 'SEC-WALLET-READ' && ownData(line, manifest))) emit(rule);
      }
      const appFolders = [...line.matchAll(OTHER_APP_DATA_DIR)].map(match => match[1].toLowerCase());
      const own = '.' + manifest.id;
      const sameData = manifest.paths?.data?.endsWith('/' + own);
      const matchesData = otherData.some(path => typeof path === 'string' &&
        ['/', '\\', '"', "'", '\x60'].some(suffix => line.includes(path + suffix)));
      if (matchesData || appFolders.some(id => (id === 'agent-hub' ? !ownData(line, manifest) :
        id !== 'intercom-locks' && (id !== manifest.id || !sameData)))) {
        emit('SEC-APP-DATA');
      }
      if (appFolders.includes('intercom-locks') && writes && !manifest.permissions?.files?.some(path => path.endsWith('/.intercom-locks'))) {
        emit('SEC-WRITE-OUTSIDE');
      }
    }
    if (KEYCHAIN.test(line)) emit('SEC-KEYCHAIN-READ');
    const statement = systemStatement(lines, index);
    const { operations, persistence } = inspectSystemLine(statement, { declared: system === 'SEC-SYSTEM-DECLARED' });
    for (const operation of operations) emit(system, operation + ': ' + statement);
    if (persistence !== statement) {
      for (const [offset, masked] of persistence.split('\n').entries()) {
        if (masked !== lines[index + offset].trim()) systemPersistence.set(index + offset, masked);
      }
    }
    if (PERSISTENCE.test(systemPersistence.get(index) ?? line) && (filesystem || child || shell || /setLoginItemSettings/.test(line))) {
      emit('SEC-PERSISTENCE');
    }
    if (SHELL_LITERAL.test(line)) emit('SEC-DOWNLOAD-EXEC');
    if (child && (SHELL_FLAG.test(line) || shellCommand?.test(line.replace(FUNCTION_DECLARATION, 'function')) ||
        /\brequire\s*\(\s*['"\x60](?:node:)?child_process['"\x60]\s*\)\s*\.\s*exec(?:Sync)?\s*\(/.test(line) ||
        /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*['"\x60](?:\/[\w/.-]+\/)?(?:ba|z|da|fi)?sh['"\x60]\s*,\s*\[\s*['"\x60]-c/.test(line))) {
      emit('SEC-SHELL');
    }
    if (js && downloaded && EVAL.test(line)) emit('SEC-DYNAMIC-EVAL');
    if (child && downloaded && /\b(?:spawn|execFile)(?:Sync)?\s*\(\s*(?:download(?:ed)?(?:File|Path|Script|Binary)?|tmp(?:File|Path|Script|Binary)|scriptPath)\b/i.test(line)) {
      emit('SEC-DOWNLOAD-EXEC');
    }
    if (js && obfuscated(line, 160)) emit('SEC-OBFUSCATION', '[encoded code]');
    const indent = raw.length - raw.trimStart().length;
    if (indent <= networkIndent) networkIndent = -1;
    if (NETWORK_LIST.test(line)) networkIndent = indent;
    const networkCall = NETWORK_CALL.test(line) || /\b(?:curl|wget)\s+/.test(line);
    const networkConfig = NETWORK_CONFIG.test(line) || (networkIndent >= 0 && /^(?:["']https?:|"?(?:url|wss)["']?\s*:)/i.test(line));
    if (networkCall || (!testFile && networkConfig)) {
      for (const { 0: url, index: offset } of line.matchAll(NETWORK)) {
        const before = line.slice(Math.max(0, offset - 120), offset);
        if ((file.endsWith('.json') && LINK_METADATA.test(before)) ||
            (url === 'http://www.w3.org/2000/svg' && SVG_NAMESPACE.test(before))) continue;
        let host;
        try { host = new URL(url).hostname; } catch { continue; }
        if (testFile && /(?:^|\.)(?:example|invalid|test|example\.(?:com|org|net))$/i.test(host)) continue;
        if (hostAllowed(host, manifest.permissions?.network) || hostFindings.has(host)) continue;
        hostFindings.add(host);
        emit('SEC-NETWORK', host);
      }
    }
    const write = line.match(WRITE);
    if (write && obviouslyOutside(write[1], manifest)) emit('SEC-WRITE-OUTSIDE');
    if (child) {
      const command = line.match(/\b(?:spawn|execFile)(?:Sync)?\s*\(\s*(['"\x60])([\w/.-]+)\1/)?.[2];
      if (command && basename(command) !== 'node' && !manifest.permissions?.processes?.some(name => name === command || name === basename(command))) {
        emit('SEC-PROCESS', command);
      }
    }
  }
}

export function isBinary(file, stat, bytes) {
  return extname(file).toLowerCase() === '.node' || ((stat.mode & 0o111) !== 0 || /\.(?:dll|so|dylib|exe)$/i.test(file)) &&
    (bytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])) ||
     bytes.subarray(0, 2).toString() === 'MZ' ||
     /^(?:feedface|feedfacf|cefaedfe|cffaedfe|cafebabe|bebafeca)/.test(bytes.subarray(0, 4).toString('hex')) ||
     bytes.includes(0));
}
