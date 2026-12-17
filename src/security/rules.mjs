import { ASSET_UNAVAILABLE_NOTE } from '../runtime/binary.mjs';

const UNDECLARED_SYSTEM_SEVERITY = 'warn';

export const RULES = Object.freeze({
  'SEC-LOCK-MISSING': ['fail', 'A lockfile is required to review the exact dependency versions.'],
  'SEC-LOCK-INVALID': ['fail', 'The lockfile could not be read.'],
  'SEC-LOCK-PARTIAL': ['info', 'The lockfile includes a dependency outside the supported public ecosystem.'],
  'SEC-SOURCE-LOCK-INVALID': ['warn', 'A lockfile in the image source could not be read.'],
  'SEC-SOURCE-LOCKS-ABSENT': ['info', 'No readable dependency lockfiles were found in the source archive.'],
  'SEC-BINARY-ASSET': ['info', 'The manifest pins the platform asset checksum. Reachability is unknown for prebuilt binaries.'],
  'SEC-ASSET-UNAVAILABLE': ['info', ASSET_UNAVAILABLE_NOTE],
  'SEC-ATTESTATION-SKIPPED': ['info', 'GitHub build attestation was skipped because gh is unavailable.'],
  'SEC-LOCK-URL': ['warn', 'This dependency comes from a Git, HTTP or local file source.'],
  'SEC-OSV-MALWARE': ['fail', 'OSV lists this dependency version as malicious.'],
  'SEC-OSV-HIGH': ['warn', 'OSV lists a high or critical vulnerability for this dependency version.'],
  'SEC-OSV-HIGH-RUNTIME': ['fail', 'OSV lists a high or critical vulnerability for a dependency the app loads when it runs.'],
  'SEC-OSV-UNSCORED': ['warn', 'OSV reported a vulnerability whose severity could not be scored.'],
  'SEC-NPM-RECENT': ['warn', 'This package version was published less than 72 hours ago.'],
  'SEC-NPM-TYPO': ['warn', 'This dependency name is very similar to a widely used npm package.'],
  'SEC-SCAN-OFFLINE': ['info', 'Offline mode skipped OSV and npm publication date checks.'],
  'SEC-SCAN-UNAVAILABLE': ['warn', 'An online dependency check could not be completed.'],
  'SEC-SCAN-INPUT': ['fail', 'The file could not be read safely.'],
  'SEC-SCAN-SIZE': ['warn', 'This source file exceeds the text inspection limit.'],
  'SEC-REACHABILITY-LIMIT': ['warn', 'The scan could not finish following all files the app can load.'],
  'SEC-INSTALL-ROOT': ['fail', 'The app has an undeclared install lifecycle script.'],
  'SEC-INSTALL-DEP': ['warn', 'A dependency has an undeclared install lifecycle script.'],
  'SEC-SSH-READ': ['fail', 'The code accesses the user’s SSH files.'],
  'SEC-WALLET-READ': ['fail', 'The code accesses wallet files outside the app’s data.'],
  'SEC-BROWSER-READ': ['fail', 'The code accesses a browser profile or cookie store.'],
  'SEC-KEYCHAIN-READ': ['fail', 'The code accesses the operating system’s credential store.'],
  'SEC-APP-DATA': ['fail', 'The code accesses another app’s data or the hub’s private files.'],
  'SEC-ENV-READ': ['fail', 'The code accesses an environment file outside the app.'],
  'SEC-SHELL': ['fail', 'The code launches a command through a shell string.'],
  'SEC-DOWNLOAD-EXEC': ['fail', 'The code can execute a downloaded program or script.'],
  'SEC-DYNAMIC-EVAL': ['warn', 'The code evaluates data that may have been downloaded.'],
  'SEC-DYNAMIC-IMPORT': ['warn', 'The code chooses a module name while it runs. Check what files it can load.'],
  'SEC-OBFUSCATION': ['warn', 'The code contains encoded JavaScript or appears to be packed.'],
  'SEC-PERSISTENCE': ['fail', 'The code accesses an operating system or shell startup location.'],
  'SEC-INSPECT-DECLARED': ['info', 'The code looks at a private location that the app declares in its inspect permission.'],
  'SEC-SYSTEM-DECLARED': ['info', 'The app declares a system network helper. Check that the privileged code only administers networking and requires the user’s operating-system approval.'],
  'SEC-SYSTEM-UNDECLARED': [UNDECLARED_SYSTEM_SEVERITY, 'The code may request administrator rights or install a system service without a system network helper declaration.'],
  'SEC-NETWORK': ['warn', 'This network destination is missing from the manifest permissions.'],
  'SEC-NETWORK-DATA': ['warn', 'A network permission could not read any hosts from the stated data file.'],
  'SEC-BINARY': ['warn', 'The release contains a native binary the manifest does not explain.'],
  'SEC-WRITE-OUTSIDE': ['warn', 'The code writes to a location outside the declared data or file paths.'],
  'SEC-PROCESS': ['warn', 'This program is missing from the manifest process permissions.'],
  'SEC-MONEY-TOOLS': ['fail', 'An app that can move funds must identify its money tools.'],
});

export function maskEvidence(value, maxLength = 150) {
  return String(value ?? '')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----.*$/i, '[masked private key]')
    .replace(/\b(?:npm_|gh[pousr]_|github_pat_|sk-[a-zA-Z0-9_-]*|xox[baprs]-|AKIA)[A-Za-z0-9_-]{12,}\b/g, '[masked]')
    .replace(/(https?:\/\/)[^\s"'<>/@]+:[^\s"'<>/@]+@/gi, '$1[masked]@')
    .replace(/([?&][\w.-]+=)[^&\s"'\x60)]+/g, '$1[masked]')
    .replace(/\b((?:pass(?:word|phrase|wd)?|secret|token|mnemonic|seed|credential|(?:api|private|access)[_-]?key|authorization|cookie)[\w-]*\s*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|\x60[^\x60]*\x60|[^\s,;}]+)/gi, '$1[masked]')
    .replace(/\bBearer\s+[\w./+=-]+/gi, 'Bearer [masked]')
    .replace(/\b[A-Za-z0-9+/_=-]{32,}\b/g, '[masked]')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim().slice(0, maxLength);
}

export function finding(rule, file, line, evidence, runtime = true) {
  const [severity, message] = RULES[rule];
  if (runtime !== false) return { severity, rule, file, line, evidence: maskEvidence(evidence), note: message, runtime };
  const lowered = { fail: 'warn', warn: 'info', info: 'info' }[severity];
  const reason = ' The scan found no path from an entry point to this file.';
  const change = severity === 'fail' ? ' A failure was lowered to a warning.' : severity === 'warn' ? ' A warning was lowered to a note.' : '';
  return { severity: lowered, rule, file, line, evidence: maskEvidence(evidence), note: message + reason + change, runtime };
}
