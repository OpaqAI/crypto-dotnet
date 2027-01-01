# Issue #165: a `KeyPair` is never written to or read from JSON

Issue: [#165](https://github.com/OpaqAI/crypto-dotnet/issues/165). Milestone 3.0.0. Branch `fix/keypair-json-issue-165`, based on
`feat/ml-dsa-87-issue-70` (#164), which is based on #163. Both must merge first.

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

- [ ] Converter, attribute, XML docs, public API file
- [ ] Tests: every `KeyType`, direct and nested, both directions; source-generated context in a project that sees only the public
  API; the other secret-holding types; the changelog's migration program, run as published
- [ ] PRD (FR-1, NFR-2), README, changelog, Keys sample
- [ ] Trimming and Native AOT: publish a consumer, compare warnings before and after
- [ ] Each guard undone once, after the last code change
- [ ] Release build, full suite, samples, API coverage, script tests, smoke program against a packed package
- [ ] Independent adversarial pass on the final product code
- [ ] Merge the base branch forward, open the pull request, wait for six checks

## Review

To be filled in.
