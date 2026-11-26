# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

**Re:Encrypt** is a Burp Suite extension (Montoya API) that decrypts/re-encrypts custom-encrypted HTTP traffic on the fly across Proxy, Repeater, and Intruder. For each match it either runs user-supplied shell commands or a built-in crypto engine.

Requires Java 21+ and Burp Suite v2024.x+ (target Montoya API `2025.8`).

## Build & Test

```bash
./gradlew build          # compiles, tests, and produces the loadable jar via shadowJar
./gradlew shadowJar      # build the jar only -> app/build/libs/re-encrypt.jar
./gradlew test           # run all JUnit 5 tests

# single test class / method
./gradlew test --tests "reencrypt.ShellCommandTest"
./gradlew test --tests "reencrypt.ShellCommandTest.testExecute_Echo_Normal"
```

- Single-module Gradle project (the module is `app`); `settings.gradle.kts` names the root `ReEncrypt`.
- The standard `jar` task is **disabled**; only `shadowJar` produces output. The shadow plugin is required because `net.openhft:zero-allocation-hashing` must be relocated (to `reencrypt.shaded.hashing`) to work inside Burp.
- The loadable artifact is always `app/build/libs/re-encrypt.jar`. Load it via Burp **Extensions > Installed > Add**.
- `reencrypt.App` is set as `mainClass`/`Main-Class` only to satisfy the application plugin; the real entry point is `App.initialize(MontoyaApi)`, which Burp calls.
- Tests that depend on POSIX shell behavior early-return on Windows (`os.name` check) rather than asserting.

## Architecture

`App.initialize()` is the single wiring point. It constructs one `Config` and one `ReEncrypt`, then registers **six** integration surfaces — keep this list in mind when a behavior change must apply everywhere:

| Surface | Class | Role |
|---|---|---|
| Suite config tab | `ui.SettingsTab` | The "Re:Encrypt" tab; defines patterns + all settings |
| Request/Response editor tabs | `ui.RequestTab` / `ui.ResponseTab` → `ui.RequestResponseTab` | Per-message custom editor (Repeater/Proxy): decrypts on display, re-encrypts on send |
| WebSocket editor tab | `ui.WebSocketTab` → `ui.RequestResponseTab` | Same tab on WebSocket messages; follows each frame's direction (client→server = request patterns) |
| Proxy patching | `ProxyHandler` | "Patch proxy": decrypt+re-encrypt in-flight for patterns with `patchProxy` on — HTTP, and WebSocket frames via `handleWebSocketCreation` |
| Intruder response decrypt | `IntruderHandler` (`HttpHandler`) | Decrypts Intruder responses so matches read against plaintext |
| Intruder payload processor | `IntruderPayloadProcessor` | Encrypts each payload with the pattern named by `Config.getIntruderPattern()`; the Burp payload-processing rule is its only on/off switch |

### Core flow (`ReEncrypt`)

`ReEncrypt` is the orchestration brain shared by all surfaces. The central contract:

- **Every capture regex must contain capturing group 1.** `searchPattern()` returns `matcher.start(1)/end(1)`; that span is the exact byte range extracted and later replaced. The bytes are matched as ISO-8859-1 so a char index *is* a byte index — decoding as UTF-8 shifts the splice past any multi-byte character. `PatternType.buildRegex()` generates these regexes (the group is the captured value) from friendly inputs (Header / URL param / JSON param / Whole Body / Custom Regex).
- `searchAndDecrypt` → finds the ciphertext span, decrypts it (with cache fallback), optionally logs.
- `encryptAndPatch` → re-encrypts plaintext and splices it back via `patchRequest` (raw byte array surgery, not Burp body APIs).
- `matchReplace` → replaces a span without crypto (used to show plaintext in read-only views).

### WebSockets

A pattern is for HTTP **or** WebSocket traffic, never both: `CapturePattern.isWebSocket()` (JSON
`isWebSocket`, default false, so everything written before WebSocket support stays HTTP). `isRequest` is
still the direction — client → server for a frame — and the dialog presents the pair as one choice of four
(HTTP request / HTTP response / WebSocket client → server / WebSocket server → client). Runtime surfaces
filter through `Config.getActivePatterns(isRequest, websocket)`; the one-argument form is the HTTP view.
A frame is matched as a bare payload, targeting runs against the upgrade request's URL, and text and binary
frames go through the same byte path. For a WebSocket pattern the dropdown drops the HTTP-only capture
types (`PatternType.isHttpOnly()`), and an import carrying one on a WebSocket pattern is rejected entry
by entry. Whole Body shows as "Whole Message", and `CapturePattern.setWebSocket()` swaps its regex for one
capturing the whole frame — the dialog, imports, auto-load and stored configs all go through it.

### Pattern model (`CapturePattern`)

The unit of configuration. `Config` keeps **one ordered list** (`Config.getPatterns()`) holding both
directions — `CapturePattern.isRequest()` says which half of the exchange a pattern applies to — so the
settings table is a single list the user can reorder freely, request and response rows mixed. Runtime
surfaces take the filtered view `getActivePatterns(isRequest)` (HTTP) or
`getActivePatterns(isRequest, websocket)`, which preserve relative order, so matching behaviour is unchanged by where a pattern sits among the other kind. `getPatterns(boolean)` mixes HTTP and
WebSocket patterns and is not for matching.
Every mutator is indexed into that one list (`addPattern`, `editPattern(index, …)`, `removePattern`,
`movePattern`, `clonePattern`). A pattern operates in one of two **mutually exclusive** modes, switched
by `usesEngine()` (i.e. `engineId != null`):

1. **Custom command mode** — runs `decCommand` / `encCommand` through `ShellCommand`.
2. **Engine mode** — uses a built-in `CryptoEngine` (`engineId` + flat `engineParams` map).

`CapturePattern` is a plain POJO persisted as JSON via `ConfigJson` (see below) — it is deliberately **not** `Serializable`. Note the multiple constructors, including a legacy one kept for callers. Targeting is decided by `isTarget()` (Burp project scope, or `urlTargetRegex`, or match-all when empty).

### Persistence and config transfer (`ConfigJson`, `ui.PatternIo`, `AutoLoader`)

One JSON format serves both Re:Encrypt's own persistence and the export/import files, so the exchange
code is exercised on every save instead of only when someone clicks Export.

- `ConfigJson.listToJson` / `listFromJson` — the pattern list, used for persistence under the single
  `patterns` key. Pre-2.0 installs stored `requestPatterns` / `responsePatterns` separately;
  `Config.migrateSplitLists()` folds those into one list (requests first) on first load and deletes the
  old keys.
- `ConfigJson.toFile` / `fromFile` — exchange files: `{"reencrypt":1,"exported":…,"patterns":[…],"settings":{…}}`.
  Pattern order in the file is the table order and is preserved on import. A pattern writes **every**
  field, defaults included (`"engineId": null` and `"engineParams": {}` for command mode) — a pattern
  decides what runs against live traffic, so a file states it rather than leaving it to be inferred;
  a field a file omits still falls back to its default on import. Each pattern carries `isRequest` but
  **no `enabled`**: whether a pattern runs is the importer's
  call (the import dialog's checkbox), and `fromNode` defaults it to true so auto-load — which has no
  prompt — takes effect. `settings` is omitted by a patterns-only export. Unknown keys are
  ignored; a bad entry is skipped and reported in `ImportResult.errors` rather than failing the file.
- **Settings carry only what changed.** `Config.defaultSettings()` is the factory value of every
  exported key; `exportSettings()` drops anything still equal to it and `importSettings()` restores
  the default for any key the file omits, so a `settings` block is authoritative and an untouched
  install exports none of them (notably not the machine-specific `logFilePath`). `ConfigSettingsTest`
  pins that, and doubles as the parity check between `defaultSettings()` and the constructor's
  fallbacks. Patterns get no such treatment — every field is written explicitly.
- **Exporting downgrades "Project In-Scope" to "Everything"** — that scope resolves against the receiving
  Burp project's Target scope, which a file cannot carry.
- `ui.PatternIo` — the file choosers, the import review dialog (the only place the user sees what code
  an import will run) and the collision policy. `PatternIo.sourcedInputs()` renders the commands and
  file paths a pattern uses to fetch key material; the settings table's Configuration column shares it
  so both places describe a pattern the same way.
- `AutoLoader` — a `ScheduledExecutorService` (single daemon thread) that applies the file on **every**
  tick, not only when the file changes: the file is the source of truth for the patterns it names, so
  a pattern edited or deleted inside Burp is restored on the next check. `Config.mergePatternsByName`
  reports whether anything actually moved (it diffs the serialized list), and a tick that changed
  nothing stays silent — no log line, no table rebuild, no persistence write. Auto-load is the **only**
  reader of a pattern's `enabled` field: absent means enabled (so a watched file is in force by
  default), and a producer can park one entry with `"enabled": false`. The manual import ignores the
  field — there the dialog's checkbox decides — and export never writes it. `tick()` catches **`Throwable`** and lets nothing escape: an exception out of a
  scheduled task cancels the whole schedule silently, which looks exactly like "auto-load ran once and
  then stopped" — the same shape as an `Error` killing a hand-rolled poll thread. **`App` registers an
  unloading handler** that stops it; without one, every extension reload left the previous watcher
  polling with a stale `Config` and writing that stale list back to the project's storage. It logs the
  resolved absolute path when it starts and when it stops, `statusLine()` feeds a live readout in the
  settings panel, and `reloadNow(path)` backs a "Reload now" button that applies the file immediately
  whether or not the watcher is running. Each reload merges by name
  (`Config.mergePatternsByName`): a name that already exists is replaced where it sits, new ones are
  appended, and patterns the file does not mention are left alone — so removing a pattern from the file
  does not remove it from Burp. Its `settings` block is ignored. It runs off the EDT, so it calls back
  through `setOnReload` (wired in `SettingsTab.setAutoLoader`) to refresh the table.

JSON comes from **Gson, shaded to `reencrypt.shaded.gson`**. Montoya ships a JSON API but it is backed
by an `ObjectFactoryLocator.FACTORY` that only Burp populates, so it is null under unit tests and would
make persistence untestable.

### Crypto engine layer (`reencrypt.engine`)

Pluggable built-in crypto, an alternative to shell commands. To add an engine: implement `CryptoEngine` (`encrypt`/`decrypt`/`validate` over a flat `Map<String,String>` params, plus a `createConfigPanel`), register it in `CryptoEngineRegistry`'s static block, and provide a matching `ui.EngineConfigPanel` subclass. The registry's order drives the UI dropdown; `getDropdownNames()` always prefixes `"Custom Command"`. Existing engines: `AesEngine` (CBC/ECB/GCM/CTR/CFB/OFB; raw / iv+ct / iv+ct+tag / OpenSSL / JWE structures) and `RsaEngine`. Shared helpers: `EncodingUtils`, `KeyLoader`.

### Shell command execution (`ShellCommand`)

Runs `bash -c` (POSIX) or `cmd.exe /c` (Windows). Two placeholders substitute the captured data: `{DATA}` (inline) and `{FILE}` (path to a temp file, auto-deleted, created owner-readable only since it holds plaintext). **Exactly one trailing newline is stripped** (`\r\n` or `\n`) to absorb `echo`-style output while preserving other whitespace — `ShellCommandTest` pins this behavior.

Two execution paths: `execute()` merges stderr into stdout so command errors surface in the editor tab, while `executeRawChecked()` (binary output, e.g. DER key bytes for `KeyLoader`) keeps stderr **out** of the returned bytes — a command that exits 0 while printing a warning would otherwise corrupt the key material — and redirects it to a file, reporting it only on a non-zero exit.

### Result & caching

- `OperationResult` carries output + exit code + cache flags. `getOutputCheckingExitCode()` throws `CommandException` on non-zero exit; `isCached()` marks results served from cache after a command failure.
- `DecryptionCache` is a persistent ciphertext→plaintext map keyed by an XXH3 64-bit hash (`Utils.getHash`), enabled per-pattern via `useCacheSystem`. When a decrypt command fails but a cached value exists, surfaces fall back to it and annotate the message.

### Conventions / gotchas

- Handlers compare an XXH3 hash of content before vs. after patching and only replace the message when it changed; they also recompute `Content-Length` on the new request/response.
- **A user's capture regex can hang Burp.** `searchPattern` runs several times per message on every
  surface, so a badly shaped one — classically an unanchored `[A-Za-z0-9+/=]{20,}` scanning a long
  base64 header, which backtracks quadratically — stalls the editor with no visible cause (measured:
  2019 ms vs 2 ms for the same match anchored on a literal prefix). Every match is timed; one that
  exceeds `ReEncrypt.SLOW_MATCH_MILLIS` marks the regex as slow **for the session** and logs once. The
  editor alert reads that sticky flag rather than a duration: a regex is matched several times per
  message and every run after the first is warm, so whatever the UI could measure would understate the
  delay the user actually waited on.
- Editors read/write bytes using the `Windows-1252` charset to round-trip binary faithfully (see `RequestResponseTab.setBytes`).
- `Config.getPatternsVersion()` is bumped on every pattern change; each editor tab remembers the version
  it last rendered and re-decodes when it moves. It replaced a consume-once boolean, which the first
  editor to render swallowed — leaving every other open message showing stale alerts and an empty Print
  Tab. Note that rebuilding the tab list is not enough on its own: the decode that fills the editors,
  the alerts and the Print Tab lives in `setBytes`, so `uiComponent()` re-runs it from the cached
  message rather than only calling `reloadEditors()`.
- Persisted state lives in Burp's `PersistedObject` (`persistence().extensionData()`), not files — except the human-readable activity log written to `~/reencrypt.log` (path configurable).
- `Config` records load failures in `getLoadErrors()`; `App` reports them via `logging().logToError()` so unreadable stored config is visible instead of silently producing an empty table.
