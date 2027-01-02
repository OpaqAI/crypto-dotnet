# Issue #167: a random-source test that fails with nothing wrong

Issue: [#167](https://github.com/OpaqAI/crypto-dotnet/issues/167), milestone 3.0.0. Branch
`fix/flaky-allocation-test-issue-167`, from `main` at `0a2ad73`. The owner approved fixing it now.
PRD: FR-23 rule 3. Tests only; `src/` does not change, so no adversarial pass is needed.

## Cause, confirmed

`GC.GetAllocatedBytesForCurrentThread()` counts a thread's whole allocation buffer (8 KB) when the
thread gets it, and subtracts the unused part when it is read. When a background collection ends its
mark phase, the runtime drops the buffer without subtracting that part (`void_allocation` in
`gc.cpp`, .NET 10.0.16; the path every other collection takes, `fix_allocation_context`, does
subtract it). From then on the counter includes it.

Measured with a background collection that ends between two readings, and no allocation between them:

| Used of the buffer | Background collection | Blocking collection | No collection | `DOTNET_gcConcurrent=0` |
| --- | --- | --- | --- | --- |
| almost nothing | +8,152 | 0 | 0 | 0 |
| 2,000 bytes | +6,128 | 0 | 0 | 0 |
| 6,000 bytes | +2,128 | 0 | 0 | 0 |
| 8,000 bytes | +128 | 0 | 0 | 0 |

So a reading can be too high by at most the buffer, and never too low.

**Why only the 1 MiB case was seen failing.** Arrays that large start background collections
themselves, and a reading is open for about 400 µs; for 4,096 bytes it is about 1 µs. The fault is the
same. Looped inside the full suite, the old test failed 981 of 95,363 times at 1 MiB and 742 of
5,173,076 times at 4,096 bytes.

## Decision

Take ten readings in a row and check the smallest against the same limit, `count + 256`, for both sizes.

- A second buffer allocated on every call is in all ten readings. The excess is not: it needs a
  background collection to end inside each one.
- The loop allocates nothing but the arrays. A dropped buffer is then not replaced between the 1 MiB
  readings, so at most one of them can be too high.
- `count + count / 2` was not chosen: it is less strict, and the 4,096-byte case needs another answer anyway.
- Turning background collection off for the test project would make the counter exact, but the whole suite
  would then run in a mode consumers do not use.

## Steps

- [x] Confirm the cause and the size of the error
- [x] Change the test and its comment
- [x] Old test fails under the load, new one passes 1,000 times in a row, alone and inside the full suite
- [x] New test fails with a second buffer in `GetBytes`, both sizes, every run
- [x] Check the other tests that read the counter, on `main` and on #164's branch
- [x] Release build, full suite, script tests
- [ ] Pull request, six checks green on the first attempt

## Results

macOS arm64, .NET 10.0.16, Release. Every run calls the compiled test method after a 100-byte
allocation. "Load" is three other threads: one allocates 1 MiB arrays, one allocates 2,000-byte arrays,
one keeps starting background collections.

| Failed runs | Old, 1 MiB | New, 1 MiB | Old, 4,096 | New, 4,096 |
| --- | --- | --- | --- | --- |
| Load, separate process | 42 of 3,000 | 0 of 5,000 | 1 of 150,000 | 0 of 50,000 |
| Inside the full suite, 90 s | 981 of 95,363 | 0 of 15,989 | 742 of 5,173,076 | 0 of 1,259,978 |

The new test against copies of `GetBytes` that were changed on purpose, half of the runs under load:

| Change to `GetBytes` | 4,096 (4,000 runs) | 1 MiB (2,000 runs) |
| --- | --- | --- |
| Fill a second array of `count` bytes, copy it | failed all | failed all |
| Fill the result, return a copy | failed all | failed all |
| Fill through one 512-byte array | failed all | failed all |
| Scratch buffer from `ArrayPool` | passed all | passed all |
| 4 KB scratch buffer on the stack | passed all | passed all |

The last two are not visible to this counter, in the old test either. It did fail against them in some
runs, but the first failure of each set was 5,776 to 7,608 bytes over, which is the false one above and
not a second buffer. A buffer allocated on only some calls is not visible to the new test, because it
keeps the smallest reading. The old test, with its single reading, could have met such a call by chance.

**Other tests that read the counter.** Six on `main`: `RecoverableDigestSignerTests`,
`CapableKeyStoreBoundaryTests`, `GeneratorOwnershipTests`, and three in `KeyInstanceSignerTests`. None
needs a change. Each checks that a 1 or 16 MiB buffer is not copied, with a limit of 64 KiB or more. They
allocate 528 to 3,448 bytes, so even a whole lost buffer (8 KB) leaves them far below it. Nothing uses
`GetTotalAllocatedBytes`. #164's branch at `c4cbeea` has the same seven tests and no others.
