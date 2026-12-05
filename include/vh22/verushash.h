// VerusHash 2.2 and 2.3 — the whole thing, nonce in, 256-bit digest out.
//
// 2.3 (solution version >= 9, monkins1010/ccminer branch Verus2.3) differs
// from 2.2 only inside the CLHash walk; see StepConst23 in clhash_bodies.h.
#pragma once

#include "vh22/clhash.h"
#include "vh22/haraka.h"
#include "vh22/overlay.h"

#include <stddef.h>
#include <stdint.h>

namespace vh22 {

// Preserve one hit bit per lane for the extended CPU wave.
using HitMask = __uint128_t;

// Everything that does not depend on the nonce. Built once per block template;
// the 276 chained Haraka256 calls behind `key` are ~8300 serial cycles and must
// never land in the per-nonce path.
struct Template {
	alignas(64) uint8_t half[64];
	v128 *key = nullptr;  // kKeyVecs vectors, owned
	v128 fill1;
	uint8_t first_byte = 0;
	bool v2_3 = false;  // hash with VerusHash 2.3 instead of 2.2

	Template();
	~Template();
	Template(const Template &) = delete;
	Template &operator=(const Template &) = delete;
};

// Haraka512 chain over the header, then the 16-byte tail fill.
void hash_half(uint8_t out[64], const uint8_t *data, size_t len);
// 276 chained Haraka256 from a 32-byte seed.
void gen_key(const uint8_t seed[32], v128 *key_out);

// Solution version that activates VerusHash 2.3 (SOLUTION_VERUSHHASH_V2_3).
enum : uint32_t { kSolutionV2_3 = 9 };
// The solution version of a serialized 1487-byte block header (140 header
// bytes, the compact size fd 40 05, then the solution, whose first four bytes
// are the little-endian version). Zero when `data` is not such a header.
uint32_t solution_version(const uint8_t *data, size_t len);

// Selects 2.3 when solution_version(data, len) >= kSolutionV2_3, as ccminer
// does from the pool's solution; anything else hashes as 2.2.
void build_template(Template &t, const uint8_t *data, size_t len);
// Override the version build_template chose. Contexts pick it up on reset().
void set_hash_version(Template &t, bool v2_3);
// Bytes 32..42 of the working buffer carry the pool's nonce space. Patching
// them does not disturb the key seed (bytes 0..31) or the tail fill.
void set_nonce_space(Template &t, const uint8_t *space, size_t len);

// ccminer target semantics: eight little-endian 32-bit words, most significant
// first.
bool hash_meets_target(const uint32_t hash[8], const uint32_t target[8]);

// Wave key representation (vh22/overlay.h):
//   VH22_OVERLAY=0  every lane mutates and restores its own key copy.
//   VH22_OVERLAY=1  every wave reads one shared pristine key through per-lane
//                   slot maps and write logs.
//   VH22_OVERLAY=2  overlay when lanes <= VH22_OVERLAY_AUTO_LANES, else copies:
//                   the overlay wins where few lanes fit L1 and the L2 is
//                   shared by busy cores; copies win for one worker at 128.
// run_one and hash_exact always use full key copies.
#ifndef VH22_OVERLAY
#define VH22_OVERLAY 0
#endif
#ifndef VH22_OVERLAY_AUTO_LANES
#define VH22_OVERLAY_AUTO_LANES 64
#endif

// A mining context. Owns `lanes` mutable key copies plus one pristine copy
// (with VH22_OVERLAY, one key copy for run_one plus per-lane maps and logs).
class Hasher {
public:
	// stride_pad shifts consecutive lane keys apart by extra bytes (§8).
	//
	// The notes expect this to matter a lot, reasoning from regions exactly
	// 8192 B apart, whose bases then differ only in high address bits. That is
	// not this allocation: VERUSKEYSIZE is 8832 = 138 cache lines, not a power
	// of two, so consecutive lane bases already walk through the sets. The
	// residual is small and real -- measured on M5 at 64 lanes, 1 thread,
	// interleaved 20 s runs: 4430 kH/s at 64 B against 4397 kH/s at 0, +0.75%,
	// with everything from 384 B up clearly worse (512 B costs 1.6%).
	//
	// Must be a multiple of 64; it is rounded down if not.
	explicit Hasher(int lanes, size_t stride_pad = 64);
	~Hasher();
	Hasher(const Hasher &) = delete;
	Hasher &operator=(const Hasher &) = delete;

	bool valid() const { return storage_ != nullptr; }
	int lanes() const { return lanes_; }
	// True when this context's waves use the shared-key overlay.
	bool overlay() const { return overlay_; }
	// True when the loaded template hashes with VerusHash 2.3.
	bool v2_3() const { return v2_3_; }

	void reset(const Template &t);

	// Evaluate `lanes()` consecutive nonces from `base`. Returns a bitmask of
	// lanes whose pre-filter word passed; hash_of(lane) then holds the digest.
	HitMask run_wave(uint32_t base, uint32_t high_target);
	// Same, for an arbitrary list of `lanes()` nonces. Nonce selection is what
	// a sieve does, so it must not have to be contiguous.
	HitMask run_wave_list(const uint32_t *nonces, uint32_t high_target);
	// Single stream, same semantics, one nonce.
	bool run_one(uint32_t nonce, uint32_t high_target);

	const uint32_t *hash_of(int lane) const { return hashes_ + 8 * lane; }

	// Independent recomputation with exact mulhrs and a fresh key copy. Shares
	// no state with the wave loops, so a wrong lane/nonce mapping or a
	// corrupted lane key shows up as a mismatch rather than a bad share.
	void hash_exact(uint32_t nonce, uint8_t out[32]) const;

private:
	void prepare(int lane, uint32_t nonce);
	template <class P>
	bool finalize_with(int lane, uint32_t high_target, P key);
	template <class P>
	uint32_t final_highword(int lane, P rc);
	template <class KeyFn, class RestoreFn>
	HitMask finish_wave(uint32_t high_target, KeyFn key, RestoreFn restore);
	HitMask finish(uint32_t high_target);

	int lanes_;
#if VH22_OVERLAY
	bool overlay_ = false;
#else
	static constexpr bool overlay_ = false;
#endif
	size_t stride_vecs_;
	uint8_t *storage_ = nullptr;
	v128 *keys_[kMaxLanes];
	const uint8_t *bufptrs_[kMaxLanes];
	uint32_t *touchptrs_[kMaxLanes];
	v128 *pristine_ = nullptr;
#if VH22_OVERLAY
	v128 *logs_[kMaxLanes];
	MapEntry *maps_[kMaxLanes];
	uint32_t clean_base_[kMaxLanes];
#endif
	v128 *scratch_ = nullptr;
	alignas(64) uint8_t bufs_[kMaxLanes][64];
	alignas(64) uint32_t touched_[kMaxLanes][kSteps];
	alignas(16) uint32_t hashes_[kMaxLanes * 8];
	uint64_t intermediate_[kMaxLanes];
	alignas(64) uint8_t half_[64];
	v128 fill1_;
	uint8_t first_byte_ = 0;
	bool v2_3_ = false;
};

} // namespace vh22
