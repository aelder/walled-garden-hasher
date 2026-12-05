# Architecture and performance

Implementation details, protocol decisions, and measurements for the native
Apple silicon engine are recorded below. User installation and operation are
covered in [`../README.md`](../README.md) and [`../INSTALL.md`](../INSTALL.md).

## Engine architecture

The engine is a C++ implementation of VerusHash 2.2 and 2.3 using ARM
crypto intrinsics directly. It does not route x86 intrinsics through
`sse2neon`. The production miner links only project-owned code; upstream Verus
and `sse2neon` sources are present solely for the independent cross-check.

The main components are:

| Path | Responsibility |
|---|---|
| `include/vh22/arch.h` | NEON primitives and explicit instruction choices |
| `include/vh22/haraka.h` | Fused Haraka-256/512 and keyed/truncated variants |
| `include/vh22/clhash_bodies.h` | Eight CLHash step bodies and the VerusHash 2.3 step |
| `include/vh22/overlay.h` | Shared pristine key with per-lane slot maps and write logs |
| `src/clhash_wave.cpp` | N-way interleaved, case-bucketed kernel |
| `src/verushash.cpp` | Template setup, key expansion, and nonce driver |
| `ref/` | Intrinsic-free reference implementation |

### Dispatch and interleaving

Verus CLHash selects one of eight step bodies from data. Dispatching each lane
independently creates an unpredictable branch that flushes unrelated work from
the pipeline. The native engine groups lanes by case, making dispatch loop
control predictable while retaining enough independent work to cover latency.

Against an identity-order control, case-bucketed dispatch measured 45% faster
at 16 lanes and 69% faster at 64 lanes. Without bucketing, 64 lanes were slower
than 16; with bucketing, throughput continued to improve through 64 lanes.

The wave now runs up to 128 lanes and dispatches statically: each step visits
every bucket directly, with no switch and no record of which buckets are
occupied; an empty bucket takes zero iterations. The two cases with
data-dependent loops are divided further so that their loop branches predict:

- Case 5 runs a number of AES iterations set by the data. Its body does a
  fixed three, masking off the ones a lane does not need, and a lane that needs
  more finishes in a rarely taken loop. On key copies, lanes are also bucketed
  by that count.
- Case 6's inner loop runs one to eight times. Lanes are bucketed by that trip
  count, so each bucket runs a loop of known length.

After each step, a pass of its own sorts the lanes into the buckets of their
next case. Doing that from the end of each lane's step, as the engine first
did, puts a store in the step loop whose address depends on the accumulator
that step has just produced, the last value on the lane's dependency chain.
That store stays unresolved for tens of cycles while later lanes' loads issue,
and the core must hold those loads back or guess that they do not alias. In a
separate pass every accumulator is already stored and the addresses resolve at
once.

These are build-time choices, set by `ENGINE_DEFS` in the `Makefile`. Every
combination computes the same hashes, and `make ENGINE_DEFS=` builds the plain
bucketed wave.

### Key storage

A hash mutates up to 64 of the key's 552 vectors, and the key must be pristine
again for the next nonce. The engine has two ways to arrange that and picks by
lane count:

- **Key copies**, above 64 lanes. Each lane owns an 8.8 KB copy of the key,
  mutates it in place, and restores the touched slots afterwards.
- **Shared-key overlay**, at 64 lanes and below. Every lane reads one pristine
  key through a per-lane slot map and writes to a small per-lane log. A lane
  costs 2.2 KB instead of 8.8 KB, and cleaning up after a hash rewrites at most
  64 map entries. Each key read costs two loads instead of one.

The final keyed Haraka is computed for two lanes side by side, as independent
AES chains the core can overlap.

### Instruction selection

- `SQRDMULH` replaces the longer translated sequence for the signed high-half
  multiply. The `-32768 * -32768` saturation difference is handled when a
  candidate is re-verified on the exact path.
- Fused AES chains keep `AESE` and `AESMC` adjacent. The disassembly audit
  checks this property because functional tests cannot detect a scheduling
  regression.
- Reduction shuffle indices are proven to remain in `[0, 15]`, allowing the
  defensive mask used by the translated implementation to be removed.
- On the tested M5, clang's `DUP` plus `PMULL2` sequence outperformed a forced
  `EXT` plus `PMULL` sequence.
- Software prefetching is disabled because its extra memory operations reduced
  throughput at the tested lane counts.

### Hash-loop optimizations

- Making case 3's value-dependent coin flip branchless improved throughput by
  8.4%.
- Case 6 hoists the key XOR, carry-less product, and division away from the
  accumulator dependency chain.
- The CL transform of the four copied preimage vectors is computed once per
  hash rather than in cases 1, 2, and 3.

### VerusHash 2.3

VerusHash 2.3 applies from solution version 9. It changes only the CLHash walk:
each of the 32 steps ends with a mixing step. With `p, q, px, qx` the four
buffer vectors in the step's order and `R` the step number plus one under an
all-ones high half:

```text
clp  = CL(p ^ qx ^ key[prand] ^ key[prandex])    the two slots as the step left them
clq  = CL(q ^ px ^ p ^ clp ^ R)
acc ^= clp ^ clq ^ R
```

Key generation, the header chain, the final keyed Haraka512, and the nonce
layout are unchanged.

`build_template` reads the solution version from the preimage and selects the
hash; a mining context takes it from the template on every job, so one context
follows a chain across the activation. The stratum client needs no change.

The step costs two carry-less multiplies per step. Three things keep the rest
of it cheap:

- `p ^ qx` and `q ^ px ^ p` depend only on the buffer and the step's base, so
  both are computed once per hash for each of the four bases.
- The wave passes the bodies a key pointer that remembers what was stored
  through it. The 2.3 step takes the two written vectors from registers and
  does not load them back.
- The wave is compiled once per hash version, as two separate functions.
  VerusHash 2.2 runs the same code as before.

The same upstream change corrects a store order that affects VerusHash 2.2.
Case 3's even side and case 4 now load `prandex`, store `prandex`, then store
`prand`, so when both are the same vector it keeps its old value. That happens
on one step in 512. The engine and its reference previously followed the older
ccminer order and kept the new value.

## Protocol implementation

`net/` implements the Verus PBaaS stratum protocol and contains a small JSON
parser for the required nested objects, arrays, strings, and numbers.

For solution version 7 with a descriptor, canonical header fields are not part
of the hashed preimage. The previous hash, merkle root, sapling root, nBits,
and 32-byte nonce are zeroed; identifying data is carried in the solution's
nonce space.

The engine varies the final 15 solution bytes used by VerusHashHalf: 11 bytes
of nonce space followed by the counting nonce. These begin at solution byte
1329 because the final partial block is preimage bytes 1472 through 1486 and
the solution follows a three-byte CompactSize prefix. The submission must
splice those bytes into the solution returned to the pool. Sending the
unchanged solution from `mining.notify` produces a well-formed share for a
different preimage and is rejected.

The same values are also written to the header: the counting nonce at word 30
and the per-worker tag at word 32. The solution remains authoritative for the
hash.

### Connection behavior

- Connect, handshake, first-job, and silence intervals are bounded.
- Reconnect backoff doubles from one second to 30 seconds and resets after a
  session reaches Ready.
- A reconnect discards the old job, target, and extranonce.
- Unanswered shares become stale because their outcome cannot be known.
- `client.reconnect` is honored.
- Stopped or disconnected work is reported as stalled, not mining.

## Verification

Release verification uses four complementary gates:

| Gate | Detects |
|---|---|
| `make test` | Engine differences from the intrinsic-free specification reference |
| `make crosscheck` | Shared misreadings in the engine and local reference |
| `make stratum-test` | Share construction, submission, and accounting errors |
| `tools/audit-disas.py` | Performance-sensitive code-generation regressions |

The mock pool validates submit parameter count, nonce length, the `fd4005`
CompactSize prefix, and hex encoding. It also reconstructs the preimage from
the submitted nonce and solution, hashes it, and checks both the solved digest
and target. A negative test submits the unmodified solution and requires the
re-derived digest to differ.

This combination caught an interpretation error that passed 70,255 checks
against the local reference. Upstream case 4 shadows the global Haraka
round-constant table with key material. The native engine and local reference
both initially used the global table; the deployed-implementation cross-check
detected the difference.

Recorded validation result: 70,255 differential checks and 2,800 upstream
cross-checks with zero failures.

With VerusHash 2.3, every gate covers both hash versions. The cross-check links
the hash source of monkins1010/ccminer, branch `Verus2.3`, and the mock pool
issues one job at solution version 7 and one at version 9. Recorded result:
97,049 differential checks and 20,301 upstream cross-checks with zero failures.

With the 128-lane engine, the differential test also covers the overlay wave
directly, lane counts either side of the 64- and 128-lane hit-mask boundaries,
nonces across the 32-bit wrap, scattered nonce lists against a target that
rejects about half of them, and repeated waves on one context. The cross-check
and the mock-pool test each run both key arrangements. Recorded result: 154,886
differential checks and 22,989 upstream cross-checks with zero failures.
Both counts include several hundred steps whose two key slots coincide.

## Performance

### Sustained comparison

Measured on an M5 with four performance and six efficiency cores, 128 KB L1D,
clang 21, and `-O3 -mcpu=native`. The comparison used the tuned production
`sse2neon` miner on the same machine and work.

| Threads | Production | Native engine | Change |
|---:|---:|---:|---:|
| 1 | 3.85 MH/s | **4.97 MH/s** | +29% |
| 10 | 26.21 MH/s | **29.28 MH/s** | +12% |

At ten threads, power and memory bandwidth become limiting, so the full-machine
gain is smaller than the single-thread engine gain.

### VerusHash 2.3

Measured on an M2 Max with eight performance and four efficiency cores,
macOS 27.2, Apple clang 21.0.0, and `-O3 -mcpu=native`. Three-second
`vh22-bench` runs, interleaved and two seconds apart; medians of five runs on
one thread and three on twelve. "Before" is the 1.1.2 engine.

| Threads | Lanes | 2.2 before | 2.2 | 2.3 | 2.3 against 2.2 |
|---:|---:|---:|---:|---:|---:|
| 1 | 64 | 3.59 MH/s | 3.58 MH/s | 3.15 MH/s | 88% |
| 12 | 64 | 31.03 MH/s | 30.91 MH/s | 27.49 MH/s | 89% |
| 12 | 32 | 30.21 MH/s | 29.84 MH/s | 26.74 MH/s | 90% |

VerusHash 2.2 is level with the earlier engine on one thread, at 64 and at 32
lanes. At twelve threads and 32 lanes it measured 0.6% to 1.2% lower in every
one of seven interleaved pairs; the cause was not found. At 64 lanes, the
miner's default, the twelve-thread difference was within the spread between
runs.

VerusHash 2.3 was not measured on the M5 used for the figures above, and lane
counts were not retuned for it.

### 128-lane engine

Same M2 Max, macOS 27.2, Apple clang 21.0.0, `-O3 -mcpu=native` plus the
`ENGINE_DEFS` in the `Makefile`. Three-second `vh22-bench` runs, stride pad 64,
one benchmark at a time, interleaved in the order of the columns with ten
seconds between runs on one and eight threads and eight seconds on twelve;
medians of three. "1.2.0" is that release's engine at 64 lanes, its default;
"now" is this engine at 96 lanes, its default.

| Threads | 2.2 in 1.2.0 | 2.2 now | 2.3 in 1.2.0 | 2.3 now | 2.3 now against 2.2 in 1.2.0 |
|---:|---:|---:|---:|---:|---:|
| 1 | 3.41 MH/s | 4.18 MH/s | 3.06 MH/s | 3.76 MH/s | +10% |
| 8 | 26.22 MH/s | 30.19 MH/s | 23.46 MH/s | 28.79 MH/s | +10% |
| 12 | 30.95 MH/s | 34.36 MH/s | 27.53 MH/s | 32.03 MH/s | +3% |

VerusHash 2.3 on this engine is faster than VerusHash 2.2 was on the last one
at every thread count measured. It is still slower than 2.2 on the same
engine, by 10% on one thread and 7% on twelve: the extra work in the 2.3 step
is part of the algorithm.

The absolute figures for 1.2.0 differ from the table above because the two
sets were taken in different sessions; compare within a table.

Lane counts on VerusHash 2.3, same machine and build, three-second runs eight
to ten seconds apart, medians of two or three:

| Threads | 48 | 64 | 80 | 96 | 128 |
|---:|---:|---:|---:|---:|---:|
| 1 | — | — | 3.71 | 3.77 | 3.78 MH/s |
| 8 | — | — | 28.62 | 28.82 | 28.70 MH/s |
| 12 | 31.91 | 31.28 | 32.32 | 32.37 | 30.81 MH/s |

96 lanes is the best or level with the best at each thread count, and is the
miner's default. The 48- and 64-lane columns run on the shared-key overlay,
the others on key copies. The 64-lane figure used stride pad 0.

None of this was measured on an M5 or any machine other than the M2 Max, and
the build choices were tuned on Apple performance cores.

### Sorting pass and 48 lanes

Same M2 Max, compiler and method as the table above; eight seconds between
runs at eight and twelve threads, ten on one; medians of three. "1.3.0" is that
release's build at 96 lanes. "Now" adds the sorting pass and runs case 5 in
three slots instead of four.

| Threads | Hash | 1.3.0, 96 lanes | Now, 48 lanes | Change | Now, 96 lanes |
|---:|---|---:|---:|---:|---:|
| 1 | 2.3 | 3.83 MH/s | 3.94 MH/s | +3% | 4.00 MH/s |
| 1 | 2.2 | 4.26 MH/s | 4.33 MH/s | +1% | 4.41 MH/s |
| 8 | 2.3 | 29.14 MH/s | 30.14 MH/s | +3% | — |
| 8 | 2.2 | 30.28 MH/s | 32.82 MH/s | +8% | — |
| 12 | 2.3 | 33.02 MH/s | 34.28 MH/s | +4% | — |
| 12 | 2.2 | 34.78 MH/s | 37.89 MH/s | +9% | — |

The new build was ahead in every one of the eighteen pairs. The figures for
1.3.0 are higher here than in the table above; the two sets were taken in
different sessions.

The sorting pass by itself behaves differently on the two key arrangements.
On key copies at 96 lanes it measured 3% faster on one thread and on four, and
4.6% slower on eight, where four cores share each L2 cache. On the shared-key
overlay at 48 lanes, whose lane state stays near the size of the L1 cache, it
is faster at every thread count, so the default moves to 48 lanes. On one
thread 96 lanes remains about 1.5% faster than 48.

Tried on top of this and not kept, VerusHash 2.3 at twelve threads against
34.3 to 34.6 MH/s: two case-5 slots (34.3), no case-5 slots (32.0), four
(33.8 to 34.1), a branching case 3 (32.0), case-5 buckets on the overlay
(33.6 to 34.0), 44, 52 and 56 lanes (33.8 to 34.4).

Also tried and not kept:

- Splitting the wave into two to four staggered groups, so that one group is
  sorted while another runs, was 10% to 25% slower. Each bucket loop costs
  about six cycles to enter and leave, and smaller groups mean more loops per
  lane.
- Rewriting each lane's whole slot map after a hash, in place of clearing the
  entries it touched, retired 3% fewer instructions and was 1.5% slower.
- Giving threads on efficiency cores their own lane count or build options.
  An efficiency core delivers about 1.08 MH/s on VerusHash 2.3 against about
  3.4 for a performance core, and no lane count from 32 to 96 or build option
  improved that by more than 8%.

### Peak protocol

`vh22-bench --peak` reports sampled peak windows in addition to the run
average. The best recorded CPU-only result used eight seconds, 64 lanes, and
ten threads:

```text
PEAK      30.47 MH/s   (best 100 ms window)
          30.33 MH/s   (best 500 ms)
          30.20 MH/s   (best 1 s)
average   29.69 MH/s   (239415296 hashes in 8.06 s)
```

A separate cold run measured 30.42 MH/s peak and 29.59 MH/s average. The 1 s
window tracking the 100 ms result indicates a short operating point rather
than a scheduler burst.

Peak results depend heavily on machine state. The quoted run began at load
average 1.74 on a session-cold machine. The same binary later measured
28.6–29.1 MH/s at load 3.10 with accumulated heat. Absolute peaks are comparable
only under matched thermal conditions; the benchmark protocol uses interleaved
A/B pairs within one short window.

`tools/quiet-peak.sh` automates the cold eight-second protocol and records
machine state before and after the run.

## GPU evaluation

`tools/sieve_oracle.cpp` measures the upper bound of filtering nonces by
predicted CPU cost. At ten threads, the most practical configuration improved
per-hash cost by 3–7% but required 171 million forecasts per second. Measured
GPU throughput was below that requirement, so the shipping miner remains
CPU-only.
