import { hasSystemNetwork } from '../manifest/system.mjs';

// Match literal commands and the quoted tokens used in process argument arrays.
const gaps = String.raw`[\s"'\x60,\[\]\\^]+`;
const tokenEnd = String.raw`(?=[\s"'\x60,\[\]();|&]|$)`;
const command = (name, args = '') => new RegExp(String.raw`(?<![\w.-])(?:${name})${tokenEnd}${args}`, 'i');
const verb = (name, action) => command(name, gaps + action + tokenEnd);
const patterns = [
  ['Windows administrator prompt', /\bShellExecute(?:Ex)?[AW]?\b[^;]{0,240}?["'\x60]runas["'\x60]/i],
  ['Windows administrator prompt', /\b(?:lpVerb|Verb)\s*=\s*[Lu]?["'\x60]runas["'\x60]/i],
  ['Windows administrator prompt', command('Start-Process', String.raw`[^;]{0,240}?${gaps}-Verb(?:${gaps}|:\s*)runas${tokenEnd}`)],
  ['Windows service creation', verb(String.raw`sc\.exe`, 'create')],
  ['Windows service creation', command('New-Service')],
  ['macOS administrator prompt', /\b(?:osascript|do\s+shell\s+script)\b[^;]{0,500}?\bwith\s+administrator\s+privileges\b/i],
  ['Linux administrator prompt', command('pkexec|sudo')],
  ['Linux capability assignment', command('setcap')],
];
const systemctl = new RegExp(command('systemctl', String.raw`(?:${gaps}--[\w-]+)*${gaps}enable${tokenEnd}`), 'gi');
const userSystemctl = /(?:^|[\s"'\x60,\[\]])--(?:user|global)\b/i;
const daemonDirectory = '/Library/LaunchDaemons';
const daemons = String.raw`(?<![\w~./\\])${daemonDirectory}(?=[/'"\x60\s,)]|$)`;
const bootstrap = command('launchctl', String.raw`${gaps}bootstrap${gaps}system(?=/|[\s"'\x60,\[\]();|&]|$)(?:${gaps}${daemons})?`);
const writeFirst = String.raw`(?:writeFile|appendFile|createWriteStream|mkdir|chmod|write_text|write_bytes)`;
const writeSecond = String.raw`(?:copyFile|rename|link|symlink)`;
const daemonWrites = [
  new RegExp(String.raw`\b${writeFirst}(?:Sync)?\s*\(\s*["'\x60]?${daemons}`, 'i'),
  new RegExp(String.raw`\b${writeSecond}(?:Sync)?\s*\([^,;]{0,240},\s*["'\x60]?${daemons}`, 'i'),
  new RegExp(String.raw`\bopen(?:Sync)?\s*\(\s*["'\x60]${daemons}[^"'\x60]*["'\x60]\s*,\s*["'\x60](?:[wax][bt+]*|r\+)`, 'i'),
  new RegExp(String.raw`(?:>{1,2}\s*|\b(?:cp|mv|install|tee|mkdir|touch)\b[^;|&\r\n]{0,240}?\s)["'\x60]?${daemons}(?:/[^\s"'\x60,);|&<>]*)?["'\x60]?\s*(?=$|[;|&)<>\]])`, 'i'),
];
const hints = /ShellExecute|\b(?:lpVerb|Verb|Start-Process|sc\.exe|New-Service|osascript|do\s+shell\s+script|pkexec|sudo|setcap|systemctl|launchctl)\b|\/Library\/LaunchDaemons/i;
const writeCall = new RegExp(String.raw`\b(?:${writeFirst}|${writeSecond}|open)(?:Sync)?\s*\(`, 'i');
const continued = /[,([\\\x60^]$/;
const blank = match => match.replace(/[^\n]/g, ' ');

export const systemRule = permissions => hasSystemNetwork(permissions) ? 'SEC-SYSTEM-DECLARED' : 'SEC-SYSTEM-UNDECLARED';

export function systemStatement(lines, index) {
  let end = lines[index].trim();
  let statement = end;
  if (!hints.test(end) && !writeCall.test(end)) return statement;
  const limit = Math.min(lines.length, index + 5);
  for (let next = index + 1; next < limit && continued.test(end); next++) {
    end = lines[next].trim();
    if (!end || /^(?:\/\/|\/\*|#)/.test(end)) break;
    statement += '\n' + end;
  }
  return statement;
}

// A declared helper written in a compiled language names its service file in a constant and writes it elsewhere
// (Rust: `const REGISTRATION: &str = "/Library/LaunchDaemons/x.plist";`). Only a constant holding exactly one plist path
// in the system daemon folder counts, and only for an app that declares the system network helper.
const daemonConstant = new RegExp(String.raw`^(?:pub(?:\([\w:]+\))?\s+)?(?:const|static|let|var|final)\b[^=;]*=\s*["'\x60]${daemons}/[\w.-]+\.plist["'\x60]\s*;?$`, 'i');

export function inspectSystemLine(line, { declared = false } = {}) {
  if (!hints.test(line)) return { operations: [], persistence: line };
  const operations = new Set(patterns.filter(([, pattern]) => pattern.test(line)).map(([label]) => label));
  if (declared && daemonConstant.test(line.trim())) {
    operations.add('macOS system service file path');
    const at = line.toLowerCase().indexOf(daemonDirectory.toLowerCase());
    return { operations, persistence: line.slice(0, at) + blank(daemonDirectory) + line.slice(at + daemonDirectory.length) };
  }
  for (const enable of line.matchAll(systemctl)) {
    if (!userSystemctl.test(line.slice(enable.index, enable.index + 500).split(/[;|&)]/, 1)[0])) {
      operations.add('Linux system service enable');
    }
  }

  // The system-service rules cover these specific operations. Preserve other startup locations on the line.
  let persistence = line.replace(bootstrap, match => {
    operations.add('macOS system service bootstrap');
    return blank(match);
  });
  for (const write of daemonWrites) persistence = persistence.replace(write, match => {
    operations.add('macOS system service file write');
    const target = match.toLowerCase().lastIndexOf(daemonDirectory.toLowerCase());
    return match.slice(0, target) + blank(daemonDirectory) + match.slice(target + daemonDirectory.length);
  });
  return { operations, persistence };
}
