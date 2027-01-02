# Issue #165: a `KeyPair` is never written to or read from JSON

Issue: [#165](https://github.com/OpaqAI/crypto-dotnet/issues/165). Milestone 3.0.0. Branch `fix/keypair-json-issue-165`. #163,
#164 and #168, which it was built on, are merged, and the pull request goes to `main`.

## Problem

`JsonSerializer.Serialize(keyPair)` writes `PrivateKey` in base64, for every key type. Published 1.0.0, 1.9.1 and 2.0.0
do the same.

## Decided by the owner (1 January 2027)

Refuse in both directions with a clear error that names what to use instead. Do not write only the public half: an
application that saves keys this way would lose the private key without noticing. The approach is approved, so this
plan has no extra approval stop.

## Design

- `[JsonConverter]` on `KeyPair` names a converter that throws `NotSupportedException` from `Read` and `Write`. It never
  reads the key pair or the JSON, so its message cannot contain key bytes.
- **The converter is public.** The first idea was an internal one. It was tried first in a small library and a consumer project (SDK
  10.0.405), and System.Text.Json's source generator cannot create an internal converter:

  | Consumer with a source-generated context | Internal converter | Public converter |
  |---|---|---|
  | Build | Warnings SYSLIB1220 and SYSLIB1030 | Clean |
  | Context with a list or dictionary of the type | Does not compile: CS0103 in generated code | Clean |
  | Object with a `KeyPair` property, context in `Serialization` mode, or combined with the reflection resolver | **Writes the object without the property, no error** | Throws our message |
  | The type itself | Throws "metadata was not provided" | Throws our message |

  The third row is the silent loss the owner ruled out. So `KeyPairJsonConverter` is a new public type, hidden from
  editor completion, sealed, and declared in `PublicAPI.Unshipped.txt`.
- Other secret-holding types: look at each, record the result below, and change none unless it has the same fault.

## Steps

- [x] Converter, attribute, XML docs, public API file
- [x] Tests: every `KeyType`, direct and nested, both directions; source-generated context in a project that sees only the public
  API; the other secret-holding types; the changelog's migration program, run as published
- [x] PRD (FR-1, NFR-2), README, changelog, Keys sample
- [x] Trimming and Native AOT: publish a consumer, compare warnings before and after
- [x] Each guard undone once, after the last code change
- [x] Release build, full suite, samples, API coverage, script tests, smoke program against a packed package
- [x] Independent adversarial pass on the final product code
- [x] Merge the base branch forward (`c4cbeea`), open the pull request (#169), six checks passed on `7f5424f`
- [x] Merge the base again at `7f550c9`, which brings the fixes after the first external review of #164, and `main` with #168
- [x] PRD: move the section in FR-1 after the two criteria that it separated from their paragraph. No word changed
- [x] Run the gates again on the merged result
- [x] Six checks passed on `fa14acd`
- [x] First external review: two statements corrected, see "After the first external review"
- [ ] Six checks on the new head, second look by the reviewer, merge by the owner

## Review

### Other types that hold or return a secret

Each was written with System.Text.Json (fields included), Newtonsoft.Json, `XmlSerializer`, `DataContractSerializer`, a
logger that writes an object's properties (Serilog `{@}`), and `ToString()`. The other request records were only read.

| Type | Result |
|---|---|
| `KeyPair` | Had the fault. System.Text.Json refuses it now; the other serializers and the logger still write the key. `ToString()` does not |
| `KeyPairSigner`, `KeyInstanceSigner` | Fine. The properties are the key type, the public key and its text form |
| `TransferableKeyMaterial`, `KeyImportRequest` | Fine. The private key comes out only through `Consume` |
| `KemEncapsulation` | Fine. The secret is behind a method since #72 |
| `CapableInMemoryKeyStore`, `InMemoryKeyStoreBackend` | Fine. One property, the namespace id, and none |
| Mutation result and receipts, `StoredKeyInfo`, `PublicKeyReference` | Fine. They hold no secret |
| The other request records | Fine. They hold no key. `KeySignRequest.Data` is the caller's own data |
| `JsonWebKey` from `ToPrivateJwk()` | Writes the private key. That is its purpose, and it is the way to export one |

Nothing else was changed.

### Trimming and Native AOT

The library declares neither `IsTrimmable` nor `IsAotCompatible`. FR-24 says that both work without new warnings, and that is still true. A
consumer with a generated context was published trimmed and with Native AOT against a package of the base and of this
change: the same warnings, and the base wrote the private key where this change refuses. An app that uses no JSON grows by 16
bytes with Native AOT and by 50 KB when trimmed.

### Adversarial passes

Each was made by a separate agent that had not written the code, with exploit code against its own copy and the packed package.

| Pass | Commit | Defects in `src/` | Led to |
|---|---|---|---|
| 1 | `cbe29c8` | None | The migration program refused a stored uncompressed public key and gave a false reason. "At any depth" was wrong. A converter that wrote the key reversed passed all tests |
| 2 | `cfb817f` | None | A context compiled against 2.x still writes the key. `string` was missing from the advice for generated contexts. A converter that wrote the key only in some cases passed all tests |

**The second pass covers the final product code.** After `cfb817f`, `src/` has changed in XML docs only.
The documentation, the tests and one error message of the changelog's program changed after it, and no agent has attacked those changes.
The case with 2.x was reproduced again by hand.

What the passes tried without finding anything: every key type in about 30 shapes, with the reflection serializer and with generated
contexts in each mode; streams, pipes, async sequences and output already sent before the exception; reference handling, populate,
polymorphism, modifiers and schema export; ASP.NET Core; pairs that are empty, disposed, of the wrong length or of an unknown type; the other types above;
bit flips, swapped halves and wrong numbers in the migration program, on what the published packages write.

The passes also found that `1.0.0-preview.1` accepted an EC private key one byte short, which the migration program refuses.
I did not act on it then. It was not the whole case: see "After the first external review".

### Guards undone

Done on `e8b0d0b`, after the last change to the code and the tests, one at a time in a copy. Only the two new test classes
were run. They passed before and after the run, and all 48 changes were caught: 47 by a failing test, and the internal converter because
the consumer's project no longer compiles.

- **`KeyPair`:** the attribute removed; replaced by `[JsonIgnore]` on `PrivateKey`.
- **Converter declaration:** internal; not sealed; not hidden from completion; `null` handled; a pair written as a dictionary key.
- **`Write`:** writes `null`, the public half, or the key reversed before it throws; writes or skips only some pairs (empty key, unknown
  type, types new in 3.0.0, an uncompressed P-256 key, indented output); puts the key in `Data`, `HelpLink` or an
  inner exception; reads the pair or flushes the writer first; another message or exception type.
- **`Read`:** returns `null`, always or for `true` and `false`; returns a pair without a private key; puts the JSON in the message or in
  `Data`; consumes the JSON first; another message or exception type.
- **Other types:** a property with the secret on `KeyPairSigner` and on `KemEncapsulation`.
- **The changelog's program:** the number cast; 7 missing; 8 accepted; the public key not checked, or only in part, or only for some
  types; encodings compared; key or JSON in a message; private key, key pair or document not cleared; missing `using`; a nullable
  warning.

### Runs on the merged result

On `e6f76bc`, after the second merge. The commit after it changes this file only.

- Release build with warnings as errors: no warning. Full suite: 4060 + 94 passed.
- All ten samples, the API coverage check, the pin check and the 49 script tests pass. A package was packed locally: its contents
  check and the release smoke program pass.
- **The Keys sample fails when the refusal is missing.** Without the attribute on `KeyPair`, in a copy, it prints the failed
  check and ends with exit code 1. The failed check throws `InvalidOperationException`, which the sample's
  `catch (NotSupportedException)` does not catch.
- What this change adds to `src/` is the same, line for line, as before the merge. The same is true of its tests, changelog and
  README. So the 48 guards were not undone again, and there was no new adversarial pass. **No pass has attacked the merged
  revision as a whole.**

### After the first external review

[The review](https://github.com/OpaqAI/crypto-dotnet/pull/169#pullrequestreview-6590208811) of `fa14acd` found no fault in the code and
two wrong statements. Both were reproduced.

1. **PRD FR-1, rule 3.** "It skips a property without a setter" was too wide. A get-only property that a constructor
   parameter fills is read, so the pair is refused, at `$.Key`. Corrected, with a test for each case. Without the attribute on
   `KeyPair` the constructor test fails. The other test passes either way: it records what System.Text.Json does.
2. **Changelog, the migration program.** The text promised every earlier version. Both previews stored P-256, P-384 and P-521 private
   keys that the program refuses. What `FromPrivateKey` accepted, tried with the published packages on arm64:

   | Version | macOS | Linux (Debian 12) |
   |---|---|---|
   | `1.0.0-preview.1`, `1.0.0-preview.2` | Full length and one byte short. Also numbers above the order of the curve | Every length tried, from 1 byte to 2 bytes too long. A key that is too long needs zero bytes in front |
   | `1.0.0`, `2.0.0` | Full length only | Full length only |

   All 15 published versions were tried on macOS with keys 2 bytes short to 1 byte long: from `1.0.0` on, all refuse a wrong
   length. The text now covers 1.0.0 to 2.0.0, and a note says how to change a pair from a preview. The program's code is the
   same; only its comment changed. Of the 316 pairs that the previews wrote in this trial it read 12 and
   refused 304, and it restored all 304 after the change, with the stored public key. The same was true of the 12 pairs above the order. A test does this for one key per
   curve, one byte short, and fails if the program adds the zero byte itself. Windows was not tried.

- Release build with warnings as errors: no warning. Full suite: 4064 + 97 passed. The coverage check, the pin check and the 49 script
  tests pass.
- No statement in `src/` changed, so there was no new adversarial pass.

### Not checked

- The debugger was not tried. That it shows the properties is general knowledge.
- Windows and Linux: only through the checks on the pull request.
