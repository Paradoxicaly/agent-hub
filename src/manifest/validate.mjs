import { readFileSync } from 'node:fs';
import { checkExpectSyntax } from './expand.mjs';
import { networkHost, networkJsonPath, releaseNetworkPath } from './network.mjs';
import { validRange } from './semver.mjs';
import { pythonRange } from './python-range.mjs';
import { keyPathTemplate } from './key-path.mjs';
import { hasSystemNetwork } from './system.mjs';

const schemas = new Map([
  [1, JSON.parse(readFileSync(new URL('../../schema/agenthub.v1.schema.json', import.meta.url)))],
]);
export const SHA256_PLACEHOLDER = 'TO_BE_FILLED_BY_REGISTRY_BUILD';
const PLACEHOLDER_FIELDS = new Set(['run', 'mcp', 'dashboard', 'paths', 'update']);
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const COMMAND_PLACEHOLDERS = ['app', 'data', 'config', 'node', 'binary', 'python'];

// Implements the small subset of JSON Schema used by the hub manifest.
function check(value, rule, path, options, definitions) {
  if (rule.$ref) {
    if (path === 'manifest.source.sha256' && options.allowSha256Placeholder && value === SHA256_PLACEHOLDER) return [];
    return check(value, definitions[rule.$ref.split('/').at(-1)], path, options, definitions);
  }
  const problem = message => [path + ' ' + message];
  if (rule.oneOf) {
    const typed = rule.oneOf.find(option => value?.type && option.properties?.type?.const === value.type);
    if (typed) return check(value, typed, path, options, definitions);
    const alternatives = rule.oneOf.map(option => check(value, option, path, options, definitions));
    if (alternatives.filter(errors => errors.length === 0).length === 1) return [];
    const closest = alternatives.filter(errors => errors.length).sort((a, b) => a.length - b.length)[0];
    return closest ?? problem('must match one allowed form.');
  }
  if (Object.hasOwn(rule, 'const') && value !== rule.const) return problem('must be ' + JSON.stringify(rule.const) + '.');
  if (rule.enum && !rule.enum.includes(value)) return problem('must be one of ' + rule.enum.join(', ') + '.');
  if (rule.type === 'object') {
    if (!isObject(value)) return problem('must be an object.');
    const errors = (rule.required ?? []).filter(key => !Object.hasOwn(value, key)).map(key => path + '.' + key + ' is required.');
    if (Object.keys(value).length < (rule.minProperties ?? 0)) errors.push(path + ' must declare at least one entry.');
    for (const [key, entry] of Object.entries(value)) {
      const child = path + '.' + key;
      const property = Object.hasOwn(rule.properties ?? {}, key) ? rule.properties[key] : rule.additionalProperties;
      if (rule.propertyNames) errors.push(...check(key, rule.propertyNames, child + ' (field name)', options, definitions));
      if (property === false) errors.push(child + ' is not allowed.');
      if (isObject(property)) errors.push(...check(entry, property, child, options, definitions));
    }
    if (rule.if) {
      const branch = check(value, rule.if, path, options, definitions).length ? rule.else : rule.then;
      if (branch) errors.push(...check(value, branch, path, options, definitions));
    }
    return errors;
  }
  if (rule.type === 'array') {
    if (!Array.isArray(value)) return problem('must be a list.');
    if (value.length < (rule.minItems ?? 0)) return problem('must contain at least ' + rule.minItems + ' item(s).');
    if (value.length > (rule.maxItems ?? Infinity)) return problem('must contain at most ' + rule.maxItems + ' item(s).');
    if (rule.uniqueItems && new Set(value).size !== value.length) return problem('must contain unique items.');
    return value.flatMap((entry, index) => check(entry, rule.prefixItems?.[index] ?? rule.items, path + '[' + index + ']', options, definitions));
  }
  if (rule.type === 'integer') {
    if (!Number.isSafeInteger(value)) return problem('must be an integer.');
    if (value < rule.minimum) return problem('must be at least ' + rule.minimum + '.');
    if (value > rule.maximum) return problem('must be at most ' + rule.maximum + '.');
  } else if (rule.type && typeof value !== rule.type) return problem('must be a ' + rule.type + '.');
  if (rule.type === 'string') {
    if (value.includes('\0')) return problem('must not contain a null character.');
    const length = [...value].length;
    if (length < (rule.minLength ?? 0) || length > (rule.maxLength ?? Infinity)) return problem('has an invalid length.');
    if (path.endsWith('.expect') && !checkExpectSyntax(value)) return problem('must be a valid expectation expression.');
    const invalid = [...value.matchAll(/\{([A-Za-z_][\w.-]*)\}/g)].find(([, name]) =>
      rule.pattern?.includes('app|data|config|node') && ![...COMMAND_PLACEHOLDERS, ...(path.startsWith('manifest.paths.') ? ['home'] : [])].includes(name));
    if (invalid) return problem('contains an unsupported placeholder ' + invalid[0] + '.');
    if (rule.pattern && (!new RegExp(rule.pattern).test(value) || (rule.pattern.endsWith('$') && value.endsWith('\n')))) {
      if (path === 'manifest.source.sha256') return problem('must be a 64-character hexadecimal digest.');
      if (path === 'manifest.source.repo') return problem('must be a GitHub repository in owner/repo form.');
      return problem('has an invalid format.');
    }
  }
  return [];
}

function placeholders(value, path, errors, runtime) {
  if (typeof value === 'string') {
    const allowed = new Set(['app', 'data', 'config', 'node']);
    if (path.startsWith('manifest.paths.')) allowed.add('home');
    else if (runtime === 'binary' || runtime === 'python') allowed.add(runtime);
    if (/^manifest\.keys\[\d+\]\.check\.argv\[/.test(path)) allowed.add('keyFile');
    for (const [token, name] of value.matchAll(/\{([A-Za-z_][\w.-]*)\}/g)) {
      if (!allowed.has(name)) errors.push(path + ' contains an unsupported placeholder ' + token + '.');
    }
  } else if (value && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      placeholders(item, Array.isArray(value) ? path + '[' + key + ']' : path + '.' + key, errors, runtime);
    }
  }
}

function validateKeys(manifest, runtime, errors) {
  if (!Array.isArray(manifest.keys)) return;
  const ids = new Set();
  for (const [index, key] of manifest.keys.entries()) {
    if (!isObject(key)) continue;
    const path = `manifest.keys[${index}]`;
    if (ids.has(key.id)) errors.push(path + '.id must be unique.');
    ids.add(key.id);
    if (Array.isArray(key.files)) for (const [i, file] of key.files.entries()) {
      if (typeof file === 'string' && (!keyPathTemplate(file) || (file === '{config}' && !manifest.paths?.config))) {
        errors.push(`${path}.files[${i}] must name a file or directory inside {data} without traversal.`);
      }
    }
    for (const name of ['public', 'check', 'reveal']) {
      const argv = key[name]?.argv;
      placeholders(argv, path + '.' + name + '.argv', errors, runtime);
      if (name === 'check' && Array.isArray(argv) && !argv.some(arg => typeof arg === 'string' && arg.includes('{keyFile}'))) {
        errors.push(path + '.check.argv must include {keyFile}.');
      }
    }
  }
}

export function validateManifest(manifest, options = {}) {
  const schema = schemas.get(manifest?.spec);
  if (!isObject(manifest)) return { ok: false, errors: ['manifest must be an object.'] };
  if (!schema) return { ok: false, errors: ['manifest.spec is required and must be a supported version.'] };
  const errors = check(manifest, schema, 'manifest', options, schema.$defs);
  if (isObject(manifest)) {
    const runtime = manifest.runtime?.type ?? 'node';
    if ((manifest.id === 'agent-hub' || manifest.kind === 'hub') &&
        (manifest.id !== 'agent-hub' || manifest.kind !== 'hub' || runtime !== 'node')) {
      errors.push('The agent-hub ID and hub kind must be used together for a Node release.');
    }
    for (const [field, value] of Object.entries(manifest)) {
      if (PLACEHOLDER_FIELDS.has(field)) placeholders(value, 'manifest.' + field, errors, runtime);
      if (field === 'install') placeholders(value?.checks, 'manifest.install.checks', errors, runtime);
    }
    validateKeys(manifest, runtime, errors);
    for (const [field, range] of [['runtime.node', manifest.runtime?.node], ['compat.hub', manifest.compat?.hub],
      ['compatibility.agentHub', manifest.compatibility?.agentHub]]) {
      if (range !== undefined && !validRange(range)) errors.push('manifest.' + field + ' must be a valid version range.');
    }
    const projects = manifest.runtime?.npmProjects;
    if (Array.isArray(projects) && (projects.length > 8 || projects.some(path =>
      typeof path === 'string' && path.split('/').some(part => /^node_modules$/i.test(part) || part.endsWith('.'))) ||
      (projects.length && manifest.runtime.install === 'none'))) {
      errors.push('manifest.runtime.npmProjects must name up to eight release folders outside node_modules and use npm-ci.');
    }
    if ((runtime === 'node' || runtime === 'binary') && typeof manifest.runtime?.attestation === 'string' &&
        manifest.runtime.attestation.toLowerCase() !== manifest.source?.repo?.toLowerCase?.()) {
      errors.push('manifest.runtime.attestation must name the tagged source repository.');
    }
    if (runtime === 'python' && !pythonRange(manifest.runtime.python)) {
      errors.push('manifest.runtime.python must be a valid Python version range.');
    }
    if (runtime === 'container' && Array.isArray(manifest.runtime.ports)) {
      const ports = new Set();
      for (const port of manifest.runtime.ports) {
        if (!isObject(port)) continue;
        const key = port.host + '/' + (port.protocol ?? 'tcp');
        if (ports.has(key)) errors.push('manifest.runtime.ports repeats a host port and protocol.');
        ports.add(key);
      }
    }
    const network = manifest.permissions?.network;
    if (Array.isArray(network)) for (const [index, declaration] of network.entries()) {
      const path = 'manifest.permissions.network[' + index + ']';
      if (typeof declaration === 'string' && !networkHost(declaration, { glob: true })) {
        errors.push(path + ' must name a host, a host glob, localhost or p2p.');
      } else if (isObject(declaration)) {
        if (!releaseNetworkPath(declaration.fromFile)) errors.push(path + '.fromFile must stay inside the release.');
        if (!networkJsonPath(declaration.jsonPath)) errors.push(path + '.jsonPath is invalid.');
      }
    }
    // An app that looks at private locations (permissions.inspect) may only talk to hosts it names: no peers, no
    // arbitrary public web, no host lists loaded from data, and it can never move funds.
    if (Array.isArray(manifest.permissions?.inspect) && manifest.permissions.inspect.length) {
      if (Array.isArray(network) && network.some(n => n === 'p2p' || n === 'web' || isObject(n))) {
        errors.push('manifest.permissions.inspect cannot be combined with p2p, web or listed network hosts: name each host.');
      }
      if (manifest.permissions.money === true) errors.push('manifest.permissions.inspect cannot be combined with money.');
      if (hasSystemNetwork(manifest.permissions)) errors.push('manifest.permissions.inspect cannot be combined with permissions.system.');
    }
    if (Array.isArray(manifest.features)) {
      const ids = new Set();
      for (const feature of manifest.features) {
        if (!isObject(feature)) continue;
        if (ids.has(feature.id)) errors.push(`manifest.features has "${feature.id}" twice.`);
        ids.add(feature.id);
        for (const need of feature.requires ?? []) {
          if (isObject(need) && need.app === manifest.id) errors.push(`manifest.features.${feature.id} cannot require the app itself.`);
        }
      }
    }
    const tabs = new Set(['overview']);
    if (Array.isArray(manifest.tabs)) for (const [index, tab] of manifest.tabs.entries()) {
      if (typeof tab?.id !== 'string') continue;
      if (tabs.has(tab.id)) errors.push(`manifest.tabs[${index}].id must be unique.`);
      tabs.add(tab.id);
    }
    if (Array.isArray(manifest.panels)) for (const [index, panel] of manifest.panels.entries()) {
      if (typeof panel?.tab === 'string' && !tabs.has(panel.tab)) {
        errors.push(`manifest.panels[${index}].tab must name a declared tab or overview.`);
      }
    }
  }
  return { ok: errors.length === 0, errors: [...new Set(errors)] };
}

export function requireManifest(manifest, options) {
  const result = validateManifest(manifest, options);
  if (!result.ok) throw new Error('Invalid app manifest. ' + result.errors.join(' '));
  return manifest;
}
