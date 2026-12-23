# Bloodring

Bloodring is a Blood rewrite of Rust's [`keyring`](https://crates.io/crates/keyring) crate model:
a small credential CLI and library that stores service/account secrets in the operating system's
credential manager instead of application files.

`bring` is the CLI. It keeps the keyring model of provider-backed, service/account credentials,
then adds a safer prompt and delivery layer for shells and Blood applications.

## What Bloodring adds over Rust keyring

- **CLI first**: interactive `set`, `get`, `has`, `delete`, and `prompt` commands.
- **Safer enrollment**: prompts for Service, Account, and Secret on `/dev/tty`; never reads a
  prompted secret from stdin.
- **Password display policy**: the newest character stays visible until the next key is typed,
  then becomes `*`; under `--silent` / `-s` every character is masked immediately. Enter masks the
  final character before the newline.
- **No secret on standard streams**: secret bytes are never written to stdout or stderr, and
  `--fd 1` / `--fd 2` are refused. Delivery is the OS clipboard by default or an inherited
  descriptor (`--fd N`, `N >= 3`) with no secret output.
- **Clipboard direction control**: `set -c` reads from the clipboard, immediately clears the source
  clipboard, and fails closed if it cannot clear it. `get` defaults to copying to the clipboard
  and prints a non-secret confirmation line, with `-q`/`--quiet` for silent CI use.
- **CI-safe delivery**: `--fd N` plus optional `--newline` for exact-byte pipes or files.
- **Opaque sealed handles for Blood applications**: a process-local `Vault` and `SealedSecret`
  API wraps the retrieved credential in AES-256-GCM ciphertext with random nonces and
  service/account-bound associated data. `SealedSecret.use` exposes plaintext only as a borrowed
  callback argument and wipes scratch memory afterward. Handles are not copyable, clonable,
  displayable, serializable, or packable.
- **Capability-limited**: the package requests no network capability. It uses filesystem, env,
  stdio, TTY, process, and random capabilities only.
- **Short-lived by design**: the CLI and application API focus on a brief handoff. Bloodring is not
  a persistent vault or long-lived secret manager.

Like Rust `keyring`, Bloodring uses service and account names and leaves long-term storage to the
OS credential manager. On macOS that is Keychain Services. Linux Secret Service and Windows
Credential Manager live backends are planned, not yet implemented in the current Blood package.

## Status and scope

Bloodring is an early, pre-alpha tool. It is suitable for local tooling and prototyping. Do not
treat it as production-grade secret management yet.

Its responsibility stops at a short handoff boundary:

1. Accept a credential safely from the user or another input source.
2. Store the original credential in the OS credential manager.
3. Retrieve it and expose it only briefly, through a callback, for an immediate operation.
4. Wipe Bloodring's own buffers and session keys.

Bloodring is **not a long-lived secret vault or an agent**. It does not keep credentials secure
across an application's full lifetime. Once an application receives a credential or chooses to
retain a `SealedSecret`, the application's developer owns that lifetime and its threat model.

## What is implemented

- `bring set`, `get`, `has`, `delete`, and `prompt`.
- Interactive Service, Account, and Secret prompts on `/dev/tty`.
- Default single-character reveal masking: the newest character is visible, previous characters
  are `*`, and Enter masks the final character before the newline.
- `--silent` / `-s` immediate `*` masking for every character.
- Input from `/dev/tty`, stdin (`set --stdin`), or the OS clipboard (`set -c`).
- Clipboard ingestion clears the source clipboard immediately after reading it and fails closed,
  wiping the captured value, if clearing fails.
- Secure output delivery through the OS clipboard by default, or an inherited descriptor
  `--fd N` with `N >= 3`. Secret bytes never go to stdout, stderr, argv, or the environment.
  `--fd 1` and `--fd 2` are refused.
- `--quiet` / `-q` suppresses the clipboard confirmation line.
- macOS Keychain storage through Blood's `ui.desktop.CredentialHost.Live`.
- Opaque `SealedSecret` and in-process `Vault` library API with AES-256-GCM, random nonces,
  service/account/purpose-bound associated data, `SealedSecret.use`, `Vault.ingest_bytes`,
  `Vault.ingest_fd`, `Vault.ingest_stdin`, `Vault.ingest_clipboard`, `Vault.retrieve`,
  `Vault.lock`, `Vault.close`, and `SealedSecret.release`.
- `SealedSecret` has private fields and no `Copy`, `Clone`, `Show`, JSON, or `bind.Pack`
  implementation.
- Volatile zeroization of Bloodring buffers on normal and handled error paths.
- Unit and integration tests covering the prompt, masking, UTF-8, backspace, keychain round-trip,
  clipboard clearing, fd delivery, wrong-key rejection, and vault lock invalidation.

## What is not implemented or not guaranteed

- Linux Secret Service and Windows Credential Manager live backends. The current live backend is
  macOS Keychain only; other platforms report `Unsupported`.
- A Windows console prompt equivalent. The prompt uses `/dev/tty` and POSIX terminal modes.
- `mlock`, `VirtualLock`, or anti-core-dump memory protection. Keys and scratch buffers can still
  be swapped or captured in core dumps.
- Protection against a same-user debugger, root, injected library, or memory-reading process.
- Enforcement against a callback copying plaintext out of `SealedSecret.use`.
- A long-lived vault, daemon, agent, hardware-backed key store, or cross-process sealed cache.
- Recovery from traps or forced termination during cleanup. Restoring terminal modes or zeroizing
  relies on normal returns, errors, and handled control keys.
- Automatic clearing of retrieval clipboards. `set -c` clears its source clipboard; `get` and
  `prompt` deliberately leave the delivered secret on the clipboard.
- Clipboard history, Universal Clipboard syncing, or third-party clipboard managers retaining old
  copies.
- Audited cryptography or an audited FFI boundary. Blood's `std.crypto` is pre-alpha and
  unaudited. The `ui.desktop` package uses C/Objective-C FFI for macOS Keychain access and links
  Apple frameworks. Blood's compiler and ownership checker are also pre-alpha.

## CLI usage

```sh
bring set                            # prompt Service, Account, Secret; store in keychain
bring set github work                # prompt only Secret
bring set -c github work             # read from clipboard, clear it, store in keychain
bring get github work                # copy to clipboard, print confirmation
bring get -q github work             # copy to clipboard, print nothing
bring get --fd 3 github work 3>secret # write only to inherited fd 3, print nothing
bring has github work                # exit 0 when present, 1 when absent
bring delete github work
bring prompt --fd 3                  # read a secret and write it only to fd 3
```

### Prompt masking

- Default: typed `a`, `b`, `c` displays `a`, then `*b`, then `**c`; Enter redraws `***` before
  the newline. Backspace updates the display and shows the new last character again.
- `--silent` / `-s`: displays `*`, `**`, `***` immediately. Use this when someone may be watching
  remotely or over a screen share.
- Service and account prompts are plain visible text. All prompts read `/dev/tty`, never stdin.
- Revealing one character at a time has a shoulder-surfing risk similar to watching the keyboard.

### Delivery and CI

- Default `get` copies to the clipboard and prints `Secret copied to clipboard`. `--quiet` / `-q`
  makes it silent.
- `--fd N` writes exact secret bytes to inherited descriptor `N >= 3`. No status is printed.
- Redirecting an inherited fd to a log or terminal is the caller's choice and defeats the output
  policy.
- `--clipboard` / `-c` is direction-aware: `set -c` reads and clears the source clipboard;
  `get -c` and `prompt -c` copy to the clipboard and print the default confirmation.

### Clipboard limitations

Clipboard ingestion clears the source immediately after a successful read. Clipboard managers,
clipboard history, Universal Clipboard syncing, an application that read the clipboard before the
clear, or the OS itself may still retain a copy. Clearing fails closed: if the clear operation
fails, the captured bytes are wiped and nothing is stored.

## Using Bloodring from a Blood application

```blood
provide { std.sys.Random.Live, ui.desktop.KeychainSys, ui.desktop.CredentialHost.Live } {
    let vault: Vault = Vault.open()?

    let sealed: SealedSecret = Vault.ingest_bytes(vault, "github", "work", move input)?

    let reply: str = SealedSecret.use(sealed, vault, |plain: [u8]| -> str {
        call_service_for_this_request(plain)
    })?

    SealedSecret.release(move sealed)

    Vault.lock(mut vault)?
    Vault.close(move vault)
}
```

`SealedSecret` is a short-lived least-exposure handle, not a bank vault. Intended use is:

1. Receive or retrieve a credential.
2. Seal it for a brief in-process handoff if useful.
3. Decrypt inside `SealedSecret.use` only for the immediate operation.
4. Let the callback return quickly, then release the sealed handle.
5. Fetch from the OS keychain again when needed.

A `SealedSecret` can mechanically be retained, but Bloodring does not promise that this protects
it over a long application lifetime. If an application wants long-lived secrets, locked memory,
or persistence across restarts, that is the application developer's responsibility.

## Responsibilities of the application developer

Once an application uses Bloodring, it must make its own decisions about:

- **Plaintext lifetime**: do not store the callback's `[u8]` in a struct, global, cache, log,
  error message, config file, or database. Perform the immediate operation inside `use`.
- **Callback duration**: the scratch plaintext stays alive for the whole callback. Keep it short;
  avoid network waits, sleeps, blocking locks, or unrelated work inside `use`.
- **Long-lived secrets**: if you retain a `SealedSecret`, you own its session key lifetime,
  rotation, locked memory, process hardening, core-dump policy, and swap risk. Prefer fetching on
  demand from the OS keychain instead.
- **Memory protection**: Bloodring does not call `mlock`, `VirtualLock`, or `madvise`. Use OS
  facilities for locked memory and dump exclusion if your threat model requires it.
- **Process and account security**: a same-user debugger, injected library, root user, or
  compromised process can read memory or call `use`.
- **Destination policy**: inherited fds, clipboard consumers, terminal recordings, shell history,
  and child processes may expose what you deliver. Bloodring cannot secure the recipient.
- **Keychain behavior**: OS credential store prompts, access control, Keychain sharing, backup,
  and user-visible entries are controlled by the OS and the user's account configuration.
- **Cryptography and dependencies**: Bloodring currently uses Blood's unaudited pre-alpha
  `std.crypto` and a C/Objective-C Keychain shim. For production security, plan an audited crypto
  backend and a narrowed, reviewed FFI boundary.
- **Cleanup gaps**: traps, `SIGKILL`, and unhandled termination can skip `defer` cleanup and leave
  terminal state or memory cleanup incomplete.
- **Linear-type enforcement**: Bloodring does not yet use Blood linear types for `Vault` or
  `SealedSecret`. Explicit cleanup is documented and expected, but not required by the compiler.

### Linear types and explicit cleanup

Blood supports linear types, but `bloodring.Vault` and `bloodring.SealedSecret` are currently
ordinary affine structs, not `linear struct` types.

That means:

- `SealedSecret.release(move sealed)` consumes the handle and wipes its buffers when called.
- `Vault.close(move vault)` consumes the vault and wipes its key schedule when called.
- `Vault.lock(mut vault)` wipes the old session key and installs a fresh one.
- `SealedSecret.use(sealed, vault, callback)` borrows the handle and does not consume it.
- The compiler does **not** currently force callers to call `release`, `close`, or `lock`.
- Dropping a `SealedSecret` or `Vault` without explicit cleanup does not invoke a wiping
  destructor. The ciphertext buffers or key schedule are left for ordinary stack or allocator
  reuse, and the caller has violated Bloodring's hardening expectations.
- The CLI uses `defer` for cleanup on normal and handled-error paths, but traps and forced
  termination can skip `defer`.

Callers should explicitly pair acquisition with cleanup on every path and keep `Vault` and
`SealedSecret` lifetimes as short as practical. Making these types `linear` so the Blood compiler
rejects implicit drops is a possible future hardening step.

## Sealed secret contract

- `SealedSecret` is not copyable, clonable, displayable, serializable, or packable.
- Its fields are private; callers cannot inspect its nonce, associated data, ciphertext, or
  session key.
- Plaintext is exposed only as a borrowed slice inside a short-lived `use` callback and is wiped
  before `use` returns, including on failure.
- `Vault.lock` wipes the old session key and installs a fresh random key, invalidating earlier
  handles. `Vault.close` wipes the key schedule. `SealedSecret.release` wipes its buffers.
- Inside `use`, code can technically copy raw bytes into a global, log, serialize, or return them.
  Doing so is outside Blood's enforcement and the Bloodring contract, defeats these protections,
  and weakens the user's security. The callback is for the immediate operation that needs the
  credential, not for storing it.

## Implementation notes and trusted base

- `Vault` holds a random AES-256-GCM key schedule. Sealing uses a fresh random 96-bit nonce and
  associated data binding the format version `bloodring.v1`, service, account, and purpose
  `credential`.
- The OS keychain stores the original credential encrypted by the OS. `Vault.retrieve` loads it
  and immediately seals it under the new process session key; the plaintext keychain response is
  zeroized.
- `Vault.ingest_bytes` seals first, stores through `ui.desktop.CredentialHost`, then zeroizes the
  input. `ingest_fd`, `ingest_stdin`, and `ingest_clipboard` read bounded input and use the same
  path. Clipboard ingestion also clears the source clipboard.
- `SealedSecret.use` authenticates and decrypts into a private `Bytes` scratch buffer, invokes
  the callback with a borrow, and zeroizes the scratch buffer on return or error.
- Bloodring's own `.blood` sources contain no FFI declarations or unsafe blocks. The trusted base
  includes the precompiled Blood standard library and compiler, `std.crypto`, and the `ui.desktop`
  Keychain package with its C/Objective-C sources and Apple framework links.

## Example application

`examples/vaultdemo` is a small Blood application that depends on Bloodring as a library and
retrieves the test credential `BringTest` / `btest` through `Vault.retrieve` and
`SealedSecret.use`, then prints it. It is intentionally a test app and therefore prints the value
to stdout, which the `bring` CLI itself never does.

```sh
cd examples/vaultdemo
blood build vaultdemo.main -o vaultdemo
./vaultdemo
```

The root `workspace.blood` declares the root package and the example together so the example can
use a `Path` dependency on Bloodring.

## Build and test

```sh
blood build bloodring.main -o bring
blood test
uv run --no-project python tests/test_bring.py
```

## Layout

- `prompt.blood` - `/dev/tty` raw-mode field prompt, `*` masking, UTF-8/backspace handling.
- `sealed.blood` - opaque `SealedSecret`, decrypt-on-use callback, release, `VaultError`.
- `vault.blood` - session-key `Vault`, AEAD sealing, keychain ingest/retrieve, fd/stdin/clipboard helpers.
- `main.blood` - CLI parser, commands, keychain calls, clipboard/fd delivery.
- `clipboard.blood` - OS clipboard subprocess bridge using stdin/stdout (secret never in argv or environment).
- `bloodring_tests.blood` - unit tests.
- `tests/test_bring.py` - PTY prompt tests and live Keychain/Clipboard/fd tests.

## Possible future work

- Linux Secret Service and Windows Credential Manager live backends.
- Windows console prompt equivalent and a standalone service package.
- Optional audited crypto backend, such as libsodium through a narrow FFI wrapper.
- Optional memory locking or dump exclusion, clearly owned by the application.
- Optional retrieval clipboard clearing after a timeout.
- Optional `list` / `diagnose` commands.
