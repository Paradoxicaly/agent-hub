# agenthub.json, spec version 1

An app describes itself in one file, `agenthub.json`, at the root of its release. The hub reads it to install,
review, run, connect and update the app. The manifest only describes what the app already does on its own. A
app that has a manifest still works without the hub, exactly as before.

For an app whose repo must not change (for example a frozen kit), the manifest lives in the hub registry
(`registry/manifests/<id>.json`) instead.

The machine-readable schema is `schema/agenthub.v1.schema.json`. This page explains each field.

## Placeholders

String values in `run`, `mcp`, `dashboard`, `install.checks`, `update`, `paths` and key command arguments may use these placeholders. The hub
expands them before it runs anything. Nothing else is expanded, and no value is ever passed through a shell.

| Placeholder | Value |
|---|---|
| `{app}` | Absolute folder of the installed version, e.g. `~/.agent-hub/apps/intercom-dex/0.1.64` |
| `{data}` | Absolute data folder of this app (`paths.data`, after the user's choice) |
| `{config}` | Absolute path from `paths.config`, if the app declares one |
| `{node}` | Absolute path of the Node binary the hub chose for this app |
| `{binary}` | Installed executable selected by the binary runtime |
| `{python}` | Interpreter in the Python app's virtual environment |
| `{home}` | The user's home folder (only allowed inside `paths.*` defaults) |
| `{keyFile}` | The first imported file or directory in declaration order (only in `keys[].check.argv`) |

Inside container commands, `{app}` is `.` in the image's working directory, `{data}` is the container mount
target, `{config}` is relative to that target and `{node}` is the image's `node` command. HTTP probes and
host log file paths use host values.

## Fields

### Identity

- `spec` (required): `1`. AgentHub selects the schema using this number and keeps support for older versions.
- `id` (required): lowercase, `[a-z0-9-]`, 2-40 characters. Unique per publisher. Used as the tool prefix (`dex.` comes
  from `toolPrefix`, see below).
- `name` (required): short display name, at most 24 characters.
- `kind` is optional. `hub` is reserved for the `agent-hub` release in the signed Trac app list.
- `version` (required): semver of this release.
- `description`: one sentence, at most 140 characters.
- `toolPrefix`: prefix for the app's MCP tools in the hub, `[a-z][a-z0-9]{1,15}`. Default: `id` with dashes removed.
- `publisher`: `{ "name": "...", "key": "ed25519:<base64>" }`. The key signs release checksums (see Sources). On the first
  install the hub pins it; a different key later blocks updates until the user confirms.
- `homepage`, `license`.

### Keys

Use the optional `keys` array to expose up to 64 independently manageable wallets or identities in AgentHub 0.2.0.
Each entry has an app-local `id` (1–40 lowercase letters, digits or hyphens, starting with a letter or digit),
a `label` for the owner, and a `kind` such as `trac-wallet`, `network-identity`, `evm-wallet`,
`solana-wallet`, `bitcoin-wallet` or `other`. Custom kinds are allowed. A keyring with multiple keys in a single
file is one entry so its contents can be backed up and restored together.

```json
{
  "keys": [{
    "id": "wallet",
    "label": "Trac wallet",
    "kind": "trac-wallet",
    "files": ["{data}/wallet/keypair.json"],
    "public": {
      "argv": ["{node}", "{app}/bin/key-info.mjs", "show", "--data", "{data}"],
      "json": true
    },
    "check": {
      "argv": ["{node}", "{app}/bin/key-info.mjs", "check", "--file", "{keyFile}"],
      "json": true
    }
  }]
}
```

- `files` names 1–32 regular files or directories. Use slash-separated paths relative to `{data}`, with an
  optional `{data}/` prefix. `{config}` may name a declared config file inside the data folder. Declare only
  the files needed to preserve the identity. Paths must be distinct and must not overlap across entries.
  AgentHub rejects traversal, symlinks inside the data folder and special files. Directory entries include
  their contents recursively. For backups, individual files are limited to 1 MiB.
- `shareable: true` lets the owner copy a `network-identity` to or from another installed app that opts in.
  Both keys need a `public` command that reports the identity's `publicKey`. Declare all the source files and
  directories in the same order as their target counterparts. Source files cannot use hard links. Both apps
  need data folders that are separate from all other installed apps' data folders.
  AgentHub stops an active target, archives its previous key files, and checks that the target reports the
  source public key before restarting it.
- `public` is optional. Output a JSON object with the public string fields `address`, `publicKey` and/or `note`.
  Agents can see these fields. Keep the command read-only and safe to run while the app is running or stopped.
  AgentHub discards other fields and stderr, caps output at 8 KiB, gives the command four seconds and caches
  listings for 30 seconds.
- `check` is optional. AgentHub runs it against a private temporary data tree before the imported keys are
  activated. `{data}` points to that tree, and `{keyFile}` points to the first imported file or directory for
  the key. The command may inspect the other imported files in the tree. Report success with exit code 0 and
  the same public JSON shape. Use a nonzero exit code or `{ "ok": false }` to reject the candidate. The command
  must work with the app stopped and must not change the candidate or start the app.
- `reveal` is optional. Output `{ "value": "<secret to show the owner>" }`. AgentHub calls this command only
  after confirmation on the local page. The command must be read-only.

All three commands use argv arrays with `"json": true`. They receive the app’s declared environment secrets
from AgentHub’s keychain when available. The backup passphrase stays in the hub. Container hooks use
the installed image with a read-only data mount and networking disabled.

Backups contain the opaque files and recorded public info. A restore requires the app and the key declaration
to be installed and the saved paths to still match it. Missing files are omitted from the backup and kept in
place on restore. AgentHub archives the previous versions of replaced keys under `data-archive/`. Apps should
account for any separate data needed to use a restored key, such as an encrypted trade database.

### Source

`source` says where this exact version comes from:

- `{ "type": "github", "repo": "owner/name", "tag": "v0.1.64", "sha256": "<archive digest>" }` — the hub downloads the
  tag's tarball from GitHub and checks the digest.
- `{ "type": "url", "url": "https://...tar.gz", "sha256": "..." }` — any release archive.
- `{ "type": "local", "path": "/abs/path" }` — development only; marked Community and never offered for updates.

`sha256` is required for `github` and `url`. A registry entry or a release may add a detached signature
(`agenthub.sig`, ed25519 over the canonical manifest JSON plus the archive digest).

### Runtime

- `runtime.type`: `"node"` (default), `"binary"`, `"python"` or `"container"`. All four use spec 1. Manifests
  with no `runtime.type` keep the existing Node behavior.

#### Node

- `runtime.node`: semver range the app needs, e.g. `">=23.11.0"`. The install check fails with a plain message if the
  daemon's Node and installed Node versions do not match. If the daemon's Node is outside the range,
  the hub uses the highest matching version it finds in supported version managers, Homebrew, or PATH.
- `runtime.install`: how dependencies are installed, `"npm-ci"` (default when a `package-lock.json` exists) or `"none"`.
  The hub always runs `npm ci --ignore-scripts` first; lifecycle scripts run only after the security review passes.
- `runtime.npmProjects`: optional list of up to eight independent npm project folders inside the release. The hub
  installs the root project and each listed folder from its own `package.json` and `package-lock.json`. Use npm's
  `workspaces` for packages that share the root lockfile. DEX declares `["peer"]`.
- `runtime.assets` and `runtime.attestation` are optional for a Node app that ships a native helper. Use the same
  GitHub source, platform keys, checksums and archive format described under **Binary**. Attestation requires an
  asset map. If the current platform has no entry, the Node app can still install and the plan says
  “The native helper is not available on this platform.” Keep lifecycle and MCP commands on the Node entry point.
  App code can look for the helper at its declared path under `{app}/.agenthub-bin` and handle its absence.
  That directory is reserved for AgentHub and must be absent from the source archive.
- Set `compatibility.agentHub` to `">=0.2.49"` for Node releases using these fields. AgentHub 0.2.26 through
  0.2.48 silently ignore Node assets and attestation. The version requirement keeps the listing visible on those
  hubs and asks the user to update before installing.

#### Binary

- `runtime.assets` maps supported platforms to a GitHub release asset. Supported keys are `darwin-arm64`,
  `darwin-x64`, `linux-x64`, `linux-arm64`, `win32-x64` and `win32-arm64`. Each platform has a `file` (exact
  release asset name) and `sha256` (64 hex digits). Binary apps require an entry for the current platform.
  AgentHub 0.2.26 through 0.2.48 reject a binary manifest containing `win32-arm64` during validation.
- For a packaged asset, set `archive` to `"tar.gz"` or `"zip"` and set `executable` to the path inside it.
  For a single program, declare `file` and `sha256`. The hub verifies the selected asset, stages the full archive
  contents or single program under `{app}/.agenthub-bin`, and makes the selected program executable. Companion files
  such as DLLs stay alongside the executable. Assets are limited to a 200 MiB download, 50,000 archive entries and
  unpacked paths, and 1 GiB unpacked. Binary apps can refer to the executable as `{binary}`.
- `runtime.attestation` optionally names `owner/repo` and matches `source.repo`. The hub calls
  `gh attestation verify <file> --repo <repo>` on the original asset. Failure stops the plan. If `gh` is unavailable,
  the plan and scan include an informational note.
- Use a GitHub `source` with the exact tag and source archive checksum. The agent reads that tag and compares the build
  with the declared asset for both binary and Node apps. The scanner sends crates.io entries in `Cargo.lock` and
  Go module versions in `go.sum` from the source archive to OSV and reports unknown reachability for those dependencies.
  Node apps still receive the usual npm checks.

#### Python

- `runtime.python` is a numeric Python version range, for example `">=3.11,<3.15"`. Comparisons can be separated
  by commas or spaces. The hub selects a matching installed Python 3 interpreter from PATH.
- `runtime.lockfile` is optional and selects `"requirements.txt"` or `"uv.lock"` at the source root. If omitted, the
  hub uses `uv.lock` when present and `requirements.txt` otherwise. Use exact PyPI pins with SHA-256 hashes in
  `requirements.txt`. The hub runs `pip install --require-hashes --no-deps` with wheels and includes those pins
  in the OSV scan. A `uv.lock` release also carries `pyproject.toml` and requires `uv` on PATH. The hub runs
  `uv sync --frozen` with builds and local project installation disabled and scans the locked PyPI dependencies.
- The hub creates `{app}/.agenthub-venv` after confirmation. Use `{python}` for the interpreter in commands.
  The app can run its source files directly from `{app}`.

#### Container

- `runtime.image` is an OCI image reference pinned to `@sha256:<64 lowercase hex digits>`. Tags are refused.
  Unqualified image names resolve through Docker Hub. The hub selects a running Docker or Podman engine at planning
  and uses the same engine for that installation.
- `runtime.dataTarget` is the absolute container path for the app data bind mount and defaults to `"/data"`.
  The chosen host data folder must be accessible to the engine.
- `runtime.ports` is an optional list of `{ "host": 7420, "container": 8080, "protocol": "tcp" }`. Protocol defaults
  to TCP and can also be UDP. Every declared host port binds to `127.0.0.1`.
- The hub configures bridge networking and a single bind mount for the app data, with privileged mode disabled.
  It checks the mount and port bindings before starting. An image volume declaration is allowed for the data target.
- OSV checks supported source lockfiles when present, including npm, Cargo, Go and pinned PyPI requirements or
  `uv.lock`. The scan adds an informational note when no readable dependency lockfile is found.

Builds can add digests to the detached GitHub release manifest after publishing the source tag. In the
tagged manifest, a binary asset may omit its `sha256` and a container may give its image repository name alone.
Set every digest in the published manifest. Existing declarations in the source manifest, including any digests
already recorded there, must match.

### Paths

- `paths.data`: default data folder, e.g. `"{home}/.intercom-gator"`. Use the same default as the standalone app, so
  the hub and standalone use share one data folder and the user can switch freely. The user may pick another folder.
- `paths.config`: optional file inside the data folder that the app's commands take, e.g. `"{data}/trader.json"`.

### Run

Every command is an argv array. Use the runtime's executable or interpreter as the first item.

- `run.start` (required): `{ "argv": [...], "mode": "background" | "foreground", "env": {...} }`.
  `background` means the command starts the app and returns (DEX). `foreground` means the command is the app and
  keeps running; the hub supervises it as a child process and keeps its logs (Gator).
- `run.stop` (required): `{ "argv": [...] }`. Must respect the app's own guards. Exit code 0 = stopped.
  Optional `forceArgv` gives the app’s own forced stop command when the caller explicitly requests it.
- `run.status` (required): `{ "argv": [...], "json": true, "running": "<json path>" }`. Prints JSON. `running` names the
  boolean that says the app is up (default: exit code 0 means running). The hub uses status to attach to a copy that is
  already running standalone instead of starting a second one. A status command that exits unsuccessfully
  with empty stdout also indicates that startup has yet to complete or the app has stopped.
  Optional `starting` names a boolean JSON path that reports startup in progress while `running` is false.
  With that declaration, the hub waits past the initial start deadline only while the last status answer
  reported startup in progress, up to 10 minutes from the start of the readiness wait. A timed-out status
  command leaves the last answer in effect. Optional `step` names a JSON string with the current startup
  step, which the hub trims, redacts and limits to 80 characters for status and progress displays.
- `run.logs`: `{ "argv": [...] }`, `{ "files": ["{data}/logs/*.log"] }`, or `{ "captured": true }` for a foreground
  app that logs to stdout and stderr (the hub keeps the output in rotating files).
- `run.health`: `{ "argv": [...], "expect": "<json path>" }` or `{ "http": "http://127.0.0.1:<port>/health" }`.
- `run.stopGuard`: `{ "argv": [...], "expect": "<json path that must be true before stop or update>", "label": "no unfinished trades" }`.
  Without a guard, `run.stop` itself is trusted to refuse.

For containers, keep the `run` object and omit `run.stop` and `run.status`. The engine stops and inspects the
app, and defaults to reading its logs. An optional `run.start.argv` supplies the in-image executable and arguments.
Omitting it uses the image's default command. `run.start.env` can supply environment values in either case.
If `mode` is present, use `"background"`.
`run.stopGuard`, argv health checks and argv log commands run inside the container. An HTTP health check runs
from the hub and can use a published loopback port. The hub waits for the declared health check at container startup.

### Expectations

Wherever a field says `expect`, the value is one of: a JSON path (`running`, `network.peers`) that must be truthy, `!path`
that must be falsy, or `path == <JSON literal>` / `path != <JSON literal>` (`blockers.length == 0`). `.length` works on
arrays and strings. Anything else is a schema error.

### MCP

The app's own MCP server. The hub starts it and passes every tool, prompt and resource through to the user's agent,
unchanged except for the prefix.

Tool names in the hub are `<toolPrefix>_<name>`, because agents only accept `[A-Za-z0-9_-]` in tool names. A tool whose
name already starts with `<toolPrefix>_` keeps its name (DEX's `dex_take` stays `dex_take`; Gator's `node_status` becomes
`gator_node_status`). Prompts are prefixed the same way. Resources keep their URIs.

- `mcp.transport`: `"stdio"` (required in spec 1).
- `mcp.argv`: argv array, e.g. `["{node}", "{app}/src/mcp/server.mjs"]`.
- `mcp.env`: environment for the server, e.g. `{ "DEX_CONFIG": "{config}" }`.
- `mcp.startsApp`: `true` if connecting the MCP server starts the app by itself when it is not running. AgentHub then
  gives the MCP server the same `AGENT_HUB_ORIGIN` and App API variables as `run.start`, so the app it starts can
  be shown inside the AgentHub page and reach the App API. Pass them on to the app process.

For containers, `mcp.argv` runs inside the running container through engine stdio, and `mcp.startsApp` defaults
to `false`.

### Skill

- `skill`: path of the agent manual inside the release, default `"SKILL.md"`. The hub serves it to agents as the MCP
  resource `agent-hub://<id>/skill` and links it in the hub's instructions.

### Icon

- `icon` (optional, AgentHub 0.2.2 and newer; older hubs ignore it): path of the app icon inside the release, for
  example `"assets/icon.svg"`. Keep the file in the app's GitHub repository so it is part of the release tag.
  - Format: an SVG of at most 64 KB, or a square PNG of 128 to 2048 pixels and at most 256 KB.
  - Draw it edge to edge on a square; AgentHub rounds the corners and shows it from 16 to 44 pixels, so keep it bold
    and simple. An SVG may switch colours with `prefers-color-scheme`. It is drawn as an image, so scripts, fonts
    and external files in it never load.
  - Installed apps: the hub reads the icon from the installed release, which it already checked against the release
    digest. Apps in the library that are not installed yet: the hub reads the same file from
    `raw.githubusercontent.com` at the listed tag.
  - Use the same file as the app's own dashboard favicon so the browser tab matches.
  - An app without an icon gets a letter tile.

### Dashboard

An app's own page, shown as a tab in the hub.

- `dashboard.url`: fixed URL, e.g. `"http://127.0.0.1:7420/"`, or
- `dashboard.fromStatus`: JSON path in the status output that holds the URL (DEX prints its private link there), or
- `dashboard.ticket`: argv that prints JSON `{ "url": "..." }` with a one-time sign-in link for the local owner.
  It may return `expiresIn` in seconds. Tickets and private status URLs must point to loopback, and the hub's owner
  dashboard service is the only caller that receives them.

The hub shows the dashboard full width below its header; the page scrolls inside the frame. A page that reads well as
one tall page may opt in to being sized to its content by posting `{ type: 'agenthub:height', height }` to its parent
(see `page/API.md`, "Dashboard height").

- `dashboard.allow` (optional, AgentHub 0.2.38+): browser features the dashboard page may use inside the hub's frame,
  any of `microphone`, `camera`, `display-capture`, `autoplay`, `fullscreen`. Without it the frame gets none of them.
  The install and update sheets show "Its page can ask to use your microphone and camera", and the browser still asks
  the user before the page uses a device. Older hubs ignore the field (the frame then has no device access).

An app with a dashboard opens on it. The hub shows a spinner until the page loads, and a message with a Start button
when the app is stopped.

Inside AgentHub, do not repeat the hub's header: the hub already shows the app's icon and name above the frame. Detect
the frame early (before first paint, e.g. in a theme-boot script) and hide your own logo and app name, so your menu
starts at the top. Opened on its own, the page keeps its logo:

```js
try { if (window.top !== window.self) document.documentElement.classList.add('embedded'); }
catch { document.documentElement.classList.add('embedded'); }
```

Use the same file as the browser tab icon (`<link rel="icon">`) and as the manifest `icon`.

### Secrets

`secrets`: list of `{ "env": "NAME", "label": "Short label", "required": true|false, "help": "tooltip text" }`.
The hub stores them in the OS keychain on macOS and Linux or in DPAPI-encrypted files under the hub home's `secrets/` folder on Windows. The hub passes them only as environment variables to the app's own processes.
No tool, log, panel or agent ever sees a secret value.

### Permissions

What the app needs. The security scan compares these with what the code actually does; anything found but not declared
is a finding.

- `permissions.network` lists exact hosts, host globs like `"*.infura.io"`, `"p2p"` for peer connections such as
  Hyperswarm, or `"localhost"` for local connections. A glob matches subdomains of its suffix. List the suffix itself
  separately if the app connects to it. Use hostnames or IP addresses without a scheme, port or path.
- A network item can also be an object such as
  `{"fromFile":"data/chains.json","jsonPath":"$[*].endpoints[*].url"}`.
  The scan reads the JSON file inside the staged release. Paths start with `$` and support `.field`, `[0]`, `[*]`
  for all array items, and `.*` for all object fields. Selected strings can be hosts or HTTP(S) and WebSocket URLs.
  The scan uses the host from each URL. It also accepts a selected array of strings. Missing optional fields are
  skipped. If the file cannot be read or the path yields no hosts, the scan reports `SEC-NETWORK-DATA`.
- `permissions.money`: `true` if any tool can move funds. Such tools are listed in `permissions.moneyTools`
  (unprefixed names) and need the user's click in the page unless the user allowed the agent to decide.
- `permissions.files`: folders it writes outside `{data}` (should be empty).
- `permissions.processes`: programs it starts besides Node, e.g. `["circom"]`.
- `permissions.installScripts`: lifecycle scripts it needs after the review, e.g. `["sodium-native"]`.
  Name the npm package declaring each hook, including the root of an additional npm project and each pinned
  GitHub dependency that needs a hook.
- `permissions.system` (AgentHub 0.2.49): an optional list of distinct system helper kinds. Omit it if the app
  has no system helper. The only supported kind is `["network"]`. The app may install a system service that creates
  a virtual network adapter and changes routes and DNS after the person approves the operating system's administrator
  prompt. AgentHub shows this note at install confirmation, in the app's Settings and in the agent's install or update plan.

  > Can install a system network helper (asks for administrator approval) to send all of this computer’s traffic through the app.

  The declaration is compatible with `permissions.network` including `"p2p"`, `permissions.money`, and the ordinary
  file, process and install-script permissions. Those permissions still apply. A manifest that declares both
  `permissions.system` and a nonempty `permissions.inspect` is invalid.

  The scan records `SEC-SYSTEM-DECLARED` as information and asks the reviewer to check the helper's scope and its
  administrator prompt. It flags undeclared elevation or system-service installation as a warning (`SEC-SYSTEM-UNDECLARED`).
  The agent must review the warning and a person installing a community or reviewed release must accept it explicitly.
  Verified releases require a clean scan. Other scan rules still apply. Static matches provide file and line evidence for review.

  List the exact release-relative path to each shipped native helper in `permissions.processes`, for example
  `["{app}/.agenthub-bin/tracvpn-helper", "{app}/.agenthub-bin/tracvpn-helper.exe"]` for release assets.
  With the system declaration, the scan lists the helper files on this platform as declared helpers.
  Other native binaries without an existing binary runtime or package declaration still generate `SEC-BINARY`.

  Releases that offer this helper should declare `"compatibility": { "agentHub": ">=0.2.49" }`. AgentHub 0.2.26 through
  0.2.48 silently accepts the new permission key and omits the note and dedicated scan findings. The compatibility range
  keeps the release discoverable and asks the person to update AgentHub before installation, with an update offer when
  available. To support those older hubs, keep an older-compatible release whose code has no helper installation path.

### Panels

- `tabs` is an optional ordered list of `{ "id": "node", "label": "Node", "count": 2, "tone": "bad" }`. IDs use lowercase
  letters and digits separated by hyphens. They are unique, with `overview`, `dashboard`, `logs` and `settings` reserved.
  `count` is an optional nonnegative integer badge. Both page state and app detail include the tabs.
- `panels` is a list of `{ "type": "...", "title": "...", "source": {...}, "tab": "node", "wide": true }`. Types are
  `number`, `chart`, `table`, `list`, `timeline`, `form`, `kv`, `status` and `checks`. Omit `tab` for Overview, or
  name Overview or a declared tab by ID. `wide` is an optional boolean for a full-width panel; a wide `kv` or `status` card gets a row of its own above the
  other cards. Data shapes, including `kv` items with `wrap` and `qr`, are in `page/API.md`.
- `source` is `{ "status": "<json path>" }`, `{ "tool": "<tool name>", "args": {...}, "path": "<json path>" }` or
  `{ "http": "...", "path": "..." }`. The resolved JSON becomes the panel's `data`. For a form, put `layout: "row"` and
  the optional `meter` in that JSON. See [panel payloads](../page/API.md#panels).
- A `status` payload can contain `action`. A `list` item can contain `actions`. Each action names a tool of this app
  and its exact arguments. `disabled` gives the reason the button is unavailable. `confirm` gives the plain confirmation
  prompt. `money` supplies the value, unit and explanation for an amount confirmation. The page's inline confirmation
  counts as the owner's approval through the gateway. Agent calls follow the app's `moneyApproval` setting.

### Install

- `install.agentGuide`: file with the steps an agent follows after the hub has fetched and reviewed the release (for
  example creating a wallet with the app's own CLI).
- `install.checks`: list of `{ "label": "...", "argv": [...], "expect": "<json path>" | null }` (exit code 0 and, if
  given, a truthy value at the JSON path). They decide whether an install worked.

### Update

- `update.agentGuide`: file with update notes for agents (data migration, things to check).
- `update.channel`: `"github-releases"` (default for `github` sources) or `"registry"`.
- `update.keepPrevious`: default `true`; the previous version stays on disk for rollback.
- `update.whenIdle` means the app's stop guard must report idle before an app or hub update can proceed.
  The original DEX manifest uses its `trades` status list for hub updates.

### Features (AgentHub 0.2.43)

`features` (up to 4) lists optional parts of the app that the person turns on in AgentHub (app Settings, or an agent
with `hub_feature` after the person agrees). Each has `id`, `title`, `description`, and may have:

- `requires`: up to 2 apps the feature needs, each `{ "app": "<id>", "tools": ["<unprefixed tool>", ...] }`. AgentHub
  will not turn the feature on until those apps are installed (through the normal reviewed install). While the feature is
  on, the app's agent loop may also call exactly the listed tools of the required app.
- `agentLoop.web: true`: while the feature is on, the app's agent loop may search and read the web.
- `agentLoop` (any object, AgentHub 0.2.45): the feature works through the app's agent loop. Turning it on starts the
  app's schedule with the agent the person picks (every 8 hours, up to 15 minutes, first run at once) unless a schedule
  is already on; turning it off stops the schedule it started. A schedule the person set or changed stays as it is.

The app learns which features are on from `AGENTHUB_FEATURES` (comma list) at start; turning one on or off restarts a
running app. Older hubs ignore the field.

### App API (AgentHub 0.2.43)

At start a native app gets `AGENTHUB_APP_API` (`http://127.0.0.1:<port>/app-api/v1`) and `AGENTHUB_APP_TOKEN`. Calls use
`Authorization: Bearer <token>` and JSON:

| Call | Body | Effect |
|---|---|---|
| `POST /alerts` | `{ level: "alarm"\|"warn", key, title, text?, path? }` | Shown on the AgentHub page; sent to Telegram when the person connected it. Same key updates the open alert. 20 per hour. No paths, names or secrets in title/text. |
| `POST /alerts/clear` | `{ key }` | The condition is gone. |
| `POST /tasks` | `{ title, tool, args, machine? }` | Puts a task in the AgentHub inbox for the person's agent ("call <prefix>_<tool> with args"). The hub writes the text; `machine` sends it to a paired computer. 60 per hour. |
| `POST /tasks/withdraw` | `{ id }` | Takes back one of this app's own tasks (the `id` from `POST /tasks`) while no agent has picked it up; the page shows it as removed. Answers `{ withdrawn, delivery? }`; a task already picked up stays. The inbox holds at most 200 requests waiting for an agent; `POST /tasks` answers 429 when it is full. |
| `POST /machine-summary` | JSON object up to 8 KB | Shared, end-to-end encrypted, with the person's paired computers (at most every 5 minutes). |
| `GET /machines` | | The paired computers and their latest summary from this app. |
| `GET /agents` | | Agents connected to this hub right now: name, version, kind. |
| `GET /apps` | | Only for apps that declare `permissions.inspect` (apps that check the machine). Every installed app with name, version, process IDs (foreground apps) and the sizes the hub measured of its install folder and data folder, plus AgentHub's own folder. No paths, no file contents. Sizes are measured in the background (bounded, no symlinks) and cached for 6 hours; `measuring: true` until the first result. |
| `GET /agent-loop` | | This app's own agent schedule: `{ available, running, schedule: { enabled, agent, everyHours, nextRun, lastRun, byFeature } }` (schedule is null when none is set). `byFeature` names the feature that started it. |

### Compatibility

- `compatibility.agentHub` is the semver range the release requires, for example `">=0.1.1"`.
  When the running hub falls outside the range, AgentHub offers its own applicable update first.
- `compat.hub` is the original spelling. AgentHub continues to read it. If both fields are present, both must match.
- `compat.peers`: plain sentence about network compatibility, shown on the update sheet.
- `compat.breaking`: `true` if this version cannot talk to older peers. The update sheet says so plainly.

## What "hub-ready" means

1. A valid manifest (schema check passes).
2. Lifecycle commands for native apps, with JSON status. Container apps use the engine lifecycle.
3. A stdio MCP server with a parity test for the app's tools.
4. A data folder the app uses both standalone and through the hub. Keep database files in that folder.
5. Secrets only from the environment.
6. A health check.
7. Its own test suite passes standalone and through the hub.
