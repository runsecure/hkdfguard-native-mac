# Fuzzing the C ABI

Fuzz harnesses for the library's C ABI and the parsers behind it, in-process, under AddressSanitizer.
They are the macOS counterpart of `hkdfguard-native-linux/fuzz`, target for target where the two libraries have the same surface.

Nothing here is part of a build that ships.
The harnesses compile the library's own source files into one binary with `HKDFGUARD_FUZZING` defined, which only `fuzz/build.sh` does.
That flag turns on the one hook the harnesses need: in `HkdfGuardKeychain.swift`, three `#if HKDFGUARD_FUZZING` branches replace the keychain lookup and the Secure Enclave with software keys held in memory (`Sources/Support/FuzzKEKStore.swift`).
Everything above those branches is the code that ships: the argument checks, the policy, the payload format, the key derivation and AES-GCM.
So the fuzz build never reads or writes a keychain, never uses the Secure Enclave, and runs on a hosted runner's VM, which has neither.

## Targets

| Target | What it drives | What it checks beyond "no crash" |
|---|---|---|
| `unwrap_dek` | `hkdfguard_unwrap_dek` on arbitrary bytes and on bit-flipped, truncated and extended copies of a genuine payload, under every shape of service string, payload pointer and length, and output buffer | the status is exactly the one `hkdfguard.h`'s order of checks gives; only the genuine payload unwraps, only under its own service, and only to its DEK; every failure zeroes the caller's buffer; `BUFFER_TOO_SMALL` reports 32 |
| `wrap_round_trip` | `hkdfguard_wrap_dek` (any DEK length, a NULL DEK, a length that lies), `hkdfguard_generate_and_wrap_dek`, `hkdfguard_kek_exists`, `hkdfguard_kek_fingerprint`, `hkdfguard_kek_suite`, `hkdfguard_keychain_mode`, `hkdfguard_machine_policy`, and unknown flags to `hkdfguard_harden_process_with_flags` | whatever wrap produces is 133 bytes, carries the KEK's fingerprint and suite, unwraps to the same DEK under either spelling of the service, and is never the same payload twice; a failure leaves the buffer and `*out_len` untouched; the fingerprint and suite match the ones payloads carry; `kek_exists` answers for exactly the created KEK |
| `open_file` | `hkdfguard_open_file` on arbitrary file contents under ten file modes, on arbitrary paths, and on a symbolic link, a hard link, a folder, a FIFO, a missing file, a relative path; and on a file or its folder carrying an access control list of up to four allow and deny entries, for this user, root, another user or a group | the status is the one the file's mode and bytes call for, by an independent restatement of the rules; the library's constant-time plaintext-key test agrees with the obvious one; success returns the file's own bytes; a refused file's bytes never reach the caller; a symbolic link is refused, not followed; an access control list is refused exactly when an allow entry gives anyone but root and this user a right that changes the file or its folder |
| `folder_trust` | `keyFileFoldersAreTrusted`, the walk behind `hkdfguard_open_file`, the policy file and the machine KEK files, on chains of up to four folders in fourteen modes, reached directly or through a symbolic link | the library refuses exactly when the rule does: the key's own folder writable by group or others, sticky or not, or a folder above it writable and not sticky; a link to a folder does not change the answer; `rootOnly` never accepts this user's folders |
| `policy` | `parseMachinePolicy` on arbitrary property lists and on dictionaries built from the real settings (the `Session*` and `Payload*` ones included), misspelt ones and values of every type; then that policy put in effect and read through the C ABI; `applyProductionMarker`, with the marker's folder missing, unwritable, a file or a link; and `loadPolicyFile` on a file in a folder that is not root's, a missing one, a link, and files macOS ships | the parser accepts exactly what a restatement of `hkdfguard.h`'s rules accepts; an invalid policy fails closed (`POLICY_INVALID` from every call); a valid one is reported back as written; a machine-scoped service is never served by the user-scoped KEK of the same name; the session settings and age limits are reported, and used, as written, the age limits only when set and never the encrypt one above the other; the marker with no policy is invalid, never development mode, and is never written through a link; a policy file is read whole or not at all, and never from a folder that is not root's |
| `kek_formats` | the machine KEK file and keychain item decoders on arbitrary bytes, on the encoders' output and on mutated encodings; `lengthPrefixedField` at any offset | decode and encode agree, and each format has one spelling; a truncated or oversized container is refused |
| `string_bounds` | every C string the ABI takes, through each of the nine functions that take a service and each of the three that take a path (`hkdfguard_open_file`, `hkdfguard_encrypt`, `hkdfguard_decrypt`): unterminated, at the longest valid length, one byte over, and with a NUL before other bytes. Each string ends against an inaccessible page | a read one byte past the bounded scan is a fault in any build; an over-long or unterminated string gets its documented refusal; bytes after the first NUL change nothing |
| `api_threads` | two to four threads at once, each a sequence of `create_kek`, `kek_exists`, `kek_fingerprint`, `kek_suite`, wrap, unwrap, `open_file` and `machine_policy` | every thread gets the answer the call gets alone: its own DEK back, a fingerprint that doesn't change, no KEK for a service without one |
| `hash_to_curve` | `hashToCurveP256` on any message and tag; `expandMessageXMD` at every length it is specified for; the field arithmetic under them (`reduce`, the SSWU map, point addition and doubling) on the input's own bytes | the point is on the curve, the same every time, and different for another message or tag; `reduce` agrees with a bit-by-bit reduction; P + (-P) is the point at infinity and 2P - P is P |
| `audit_quote` | `auditQuote`, and a whole audit record, with arbitrary bytes as the path; `auditOperationFailed` for every operation and status, with arbitrary bytes as the service | the field is one quoted run of printable ASCII that decodes back to the bytes, so no value can forge a second record; a failure writes at most one record, naming its operation and status |
| `decrypt` | `hkdfguard_decrypt` against a fixed key file: the input supplies the algorithm, the AAD (or a NULL one), the output buffer and either the value text itself or a value sealed by the harness with one byte changed and its end cut | the status is the one an oracle written with CryptoKit and Foundation gives, in the spec's order of checks; `OK` only for a value that really opens under the key file's DEK, with CryptoKit's plaintext; `out` zeroed on every other failure and untouched on `BUFFER_TOO_SMALL` |
| `encrypt_round_trip` | `hkdfguard_encrypt` of arbitrary plaintext with arbitrary AAD (or a NULL one) under either algorithm, or an unknown one | the value is strict padded base64 of exactly `HKDFGUARD_AEAD_VALUE_LEN(n)` characters and a NUL; CryptoKit opens it to the plaintext; `hkdfguard_decrypt` returns the input, and refuses it under the other algorithm; the size probe asks for the exact size; a NULL or negative argument, or an output buffer laid over an input, is `INVALID_ARGUMENT` from both functions |
| `aead_threads` | two to four threads encrypting and decrypting over three key files while the harness steps the refresher, moves the test clock (idle evictions, hard expiry), ends sessions and replaces key files with other DEKs, or hands the refreshing to the library's own thread | no crash or hang; every value a thread seals opens to its plaintext, except under a key file replaced in that run (`CIPHERTEXT_AUTH_FAILED`) or a suspended session |
| `session_states` | one thread and three key files, through sequences of encrypt and decrypt, refresher ticks, clock moves, refreshes forced to fail, to hang or to reveal another DEK, each session policy (strict, fail-open, one session, short idle, unlocked memory allowed, invalid), a low encryption limit, key memory that can't be locked, key files replaced, damaged, removed or left world-writable, a KEK revoked and replaced, and the caller's identity changed | every failure is one a model of the session's state allows; a value opens under a DEK its key file has held; a suspended or ended session holds no key bytes and an active one holds them in one region only; every reveal writes into the protected slab; each identity has exactly one session of its own for a key file it used |
| `decrypt_wrapped` | `hkdfguard_decrypt_wrapped`: the input supplies the payload (one of four the harness wrapped of one DEK, one with a byte changed, cut or extended, arbitrary bytes, one byte over `HKDFGUARD_WRAPPED_MAX_LEN`, or NULL), the service, the algorithm, the AAD, the output buffer, and the value text or a value sealed by the harness | the status is the one the spec's order of checks gives; for the harness's own payloads under its service, the `decrypt` oracle's answer, and `OK` only with CryptoKit's plaintext; any other payload is refused as unwrap would refuse it, and never reaches the session limit |
| `wrapped_threads` | one to four threads calling `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and `hkdfguard_wrapped_key_release` over four payloads of one DEK and a key file holding it: round trips from one payload to another or to the key file, the harness's sealed values, releases racing calls that use the session, corrupted payloads and size probes | every value a thread seals opens to its plaintext with any payload of the DEK or the key file, also while another thread releases the session; a corrupted payload is refused as unwrap refuses it; a size probe asks for exactly `HKDFGUARD_AEAD_VALUE_LEN(n) + 1` |
| `aead_format` | `aeadSeal`, `aeadOpen` and `strictBase64Decode` themselves: keys of any length, capacities of any size (negative ones too), a missing output buffer, values sealed by CryptoKit with one byte changed, and arbitrary bytes as a decoded value or as text | a key or buffer of the wrong size is refused with nothing written; a value opens exactly when CryptoKit opens it, to the same plaintext; nothing is written past the capacity; the decoder accepts exactly canonical padded base64 |

| `envelope` | `deliveryWrapEnvelope`, what `hkdfguard wrap --dek-envelope-*` calls, with a software delivery key, a pinned signer and one envelope the harness sealed: arbitrary bytes; that envelope with bytes changed, cut or extended; its fields re-encoded under another service, other times, another key ID or envelope ID; the envelope asked for under another service name | only the harness's own envelope is ever accepted, and every other input is refused before the delivery key's private half or the KEK is used; what parses re-encodes to the same bytes; the accepted envelope's payload opens to the DEK that was sealed, and once recorded the envelope is refused as a replay |
| `sealed_secret` | the same for what `hkdfguard protect --secret-envelope-*` calls, with one secret the harness sealed; also asked for under another secret name | as `envelope`, and no input parses as both a DEK's envelope and a sealed secret; the payload opens to the secret that was sealed, under its name |
| `wrap_secret` | `hkdfguard_wrap_secret` with arbitrary secrets and names, then `hkdfguard_unwrap_secret` of the payload with bytes changed, cut or extended, or under another name | a wrap succeeds exactly for a valid name and 1 to 256 bytes; the payload is 359 bytes and opens to the secret; nothing else opens, and `hkdfguard_unwrap_dek` refuses it; a failure zeroes `out` to its declared capacity and touches nothing past it |
| `delivery_key_file` | the stored delivery key ("HKDK") decoder on arbitrary bytes, on the encoder's output for arbitrary fields and on mutated encodings | decode and encode agree, and the format has one spelling; nothing truncated, oversized or with an empty blob decodes; the key ID is the encapsulation key's SHA-256 |
| `delivery_state_file` | the replay state ("HKDS") decoder on arbitrary bytes and mutated encodings; sequences of up to 64 deliveries with a handful of envelope IDs, from senders and a receiver whose clocks agree or do not | decode and encode agree; no envelope is accepted twice, however many came between; the floor never goes down or past this Mac's clock; the state never grows past the 255 entries its file holds |
Every harness aborts on a failed check, and on a Swift runtime trap, so the engine records the input.

### What is not ported from Linux

- **`unwrap_secret`, `wrap_secret_round_trip`**: `wrap_secret` is their counterpart.
- **`open_secret_file`**: `hkdfguard_open_secret_file` is `hkdfguard_open_file`'s code with another length, which `open_file` covers.
- **`tpm_key_file`**: `kek_formats` is its counterpart, for the macOS stored forms.
- **`path_walk`**: `folder_trust` is its counterpart. The macOS walk climbs from the key's folder by descriptor instead of resolving the path, so what varies is the folders, not the path's spelling.
- **`cli_args` and `cli_blackbox.py`**: not ported, so there is no CLI argument dictionary to add `decrypt`'s flags to (spec §15.8 item 5); the CLI tests cover its usage errors. The CLI is one `main.swift` with top-level code, so its private functions can't be compiled into a harness as Linux includes `hkdfguard.rs`; and `retire` and machine-scope `provision` go to the real keychain and LaunchDaemons, not through the library's seam.
- **The Secure Enclave and keychain paths** below the seam (`loadKEKDataRepresentation`, `reconstructKEK`, the machine KEK reads as root) are not reached. The unit tests and `scripts/verify-machine-scope.sh` cover those on real hardware.

### What the fuzz build cannot reach

Replaying the seeds reaches about 81% of the library's lines. The rest is out of reach by construction, not for want of a target:

- **Below the seam**: the keychain queries, the Secure Enclave key types, and so every P-256 KEK path (the software KEK is ML-KEM only, because the P-256 one is a Secure Enclave key by type). This is most of `HkdfGuardKeychain.swift` and `HkdfGuardKEK.swift`.
- **Root's work**: creating, reading and retiring machine KEK files and their LaunchDaemon, which the harnesses, never run as root, cannot do. This is most of `HkdfGuardMachineKEK.swift`.
- **Process hardening** (`HkdfGuardHardening.swift`): it would deny the sanitizer and the engine the debugging they rely on; only its refusal of unknown flags is driven.
- **Failures of the OS itself**: `mmap`, `mprotect`, `fstat`, `pthread_create` or the random number generator failing, and the guards that turn a state that cannot happen into `INTERNAL_ERROR`.

The unit tests cover the first three on real hardware.

## Running

### The seeds, as a regression suite

Needs nothing but Xcode, and takes a minute or two:

```sh
fuzz/replay-seeds.sh                 # every target
fuzz/replay-seeds.sh string_bounds   # or the ones named
```

It builds the harness with the standalone engine and runs each target's seeds once.
The seeds are listed in each target's source (`seeds:`), next to the decoder that reads them, and written to `fuzz/seeds/<target>/` (ignored by git) by `fuzz/make-seeds.sh`: about 2,500 inputs, each named for what it tries.

The standalone engine can also mutate inputs blindly, with no coverage feedback:

```sh
fuzz/run.sh unwrap_dek -mutate=100000 fuzz/seeds/unwrap_dek
```

An input that ends the process is written to `crash-<target>-<pid>` in the current folder; `fuzz/run.sh <target> <that file>` replays it.

### Coverage-guided campaigns

Xcode's toolchain compiles libFuzzer's instrumentation into Swift code but does not ship libFuzzer itself.
`fuzz/build-libfuzzer.sh` builds it once per machine, from one pinned commit of LLVM's source, into `fuzz/libfuzzer/`:

```sh
fuzz/build-libfuzzer.sh
fuzz/campaign.sh unwrap_dek 900    # the result, as the nightly workflow reports it
```

Or by hand, with any libFuzzer options:

```sh
fuzz/build.sh --engine libfuzzer
fuzz/run.sh policy fuzz/corpus/policy fuzz/seeds/policy -max_total_time=900 -dict=fuzz/policy.dict
```

A finding's input lands in `fuzz/artifacts/<target>/`.
Add a seed for every finding, named for it.

### Where the harnesses keep their files

The library refuses a key file under any folder that others can write, so the harnesses need a private folder whose every ancestor is root's or yours.
The default is `~/Library/Caches/hkdfguard-fuzz`; `HKDFGUARD_FUZZ_DIR` names another.
Each process works in its own subfolder and removes it when it ends normally.
Do not run the harnesses as root: several checks assume the caller is not.

### ThreadSanitizer

`api_threads`, `aead_threads` and `wrapped_threads` under AddressSanitizer find memory corruption, not a race that corrupts nothing on the day:

```sh
fuzz/build.sh --engine standalone --sanitizer thread
fuzz/run.sh api_threads fuzz/seeds/api_threads
fuzz/run.sh aead_threads fuzz/seeds/aead_threads -mutate=300
fuzz/run.sh wrapped_threads fuzz/seeds/wrapped_threads -mutate=3000
```

## Nightly campaigns

`.github/workflows/fuzz.yml` runs every target each night, and on demand from the Actions tab for any branch and time budget: 15 minutes each, on its own runner, through `fuzz/campaign.sh`.
Each night starts from the corpus the nights before built up (kept in the Actions cache, per target) and from the seeds.
The results:

- the run's **summary page**: a table per target with executions, corpus size, and whether there was a finding;
- a **failed run** when a target has a finding or no longer builds;
- for a finding, a **code scanning alert**: Security tab, tool `hkdfguard-fuzz`, filtered to the branch that was fuzzed. It says what failed and holds the input (base64, with the commands that replay it) and the end of the fuzzer's log (`fuzz/finding_sarif.py`);
- and a **second copy**, the artifact `fuzz-finding-<target>-<run id>`, kept 90 days: the same SARIF and the raw inputs, encrypted (S/MIME, AES-256) so only the maintainer's key and the report job's key open it.

A finding's input reproduces whatever it found.
So in CI the log and summary say only *that* a target failed, the only artifact is encrypted, and the alert is readable only by people with write access.
An alert is never closed by a later night: replay its input against the fix, dismiss it by hand, and add the input to the target's seeds.

The fuzz jobs run the fuzzed branch's code, so they hold no secret and no permission beyond reading the repository.
A separate `report` job, which runs nothing from that branch, holds `security-events: write` and the key that decrypts a finding, and uploads each one to code scanning.

### Where a finding goes: the two certificates

A finding is encrypted to the two certificates in `.github/fuzz-findings/`, read from the workflow's own commit (the default branch), not from the branch being fuzzed.
Until both are there and unexpired, every fuzz job fails before fuzzing, rather than lose a finding.
Make them once, outside the repository:

```sh
# The maintainer's: the key stays with you (a password manager, say), never in GitHub.
openssl req -x509 -newkey rsa:3072 -days 3650 -subj "/CN=hkdfguard fuzz findings: maintainer" \
  -keyout fuzz-findings-maintainer.key -out maintainer.pem
# The report job's: its key becomes the FUZZ_FINDINGS_CI_KEY secret, then is deleted here.
openssl req -x509 -newkey rsa:3072 -days 3650 -nodes -subj "/CN=hkdfguard fuzz findings: CI" \
  -keyout fuzz-findings-ci.key -out ci.pem
```

Commit `maintainer.pem` and `ci.pem` to `.github/fuzz-findings/` on the default branch.
Create the environment `fuzz-report` (Settings → Environments), restricted to the default branch, and give it the secret `FUZZ_FINDINGS_CI_KEY` holding the whole of `fuzz-findings-ci.key`; then delete that file.

To read the second copy, download the artifact from the run and:

```sh
openssl smime -decrypt -binary -inform DER -in finding.p7m \
  -inkey fuzz-findings-maintainer.key -recip maintainer.pem -out finding.tar
tar -xf finding.tar   # finding.sarif, finding.env, inputs/
```

Replace both certificates before they expire (ten years from when they were made).

A scheduled workflow runs from the default branch's copy of the file and fuzzes `develop`.
