// §6 + §7c: N-way stream interleaving with case-bucketed dispatch.
//
// The core loop is latency-bound, not throughput-bound. `selector = acc[63:0]`
// at the top of each step makes a single stream strictly serial, with roughly
// 15-18 cycles of critical path during which a 4-wide NEON pipeline is mostly
// idle. Running independent nonces concurrently in one thread is the only fix.
//
// But interleaving and branch misprediction fight each other: the 8-way
// dispatch on cryptographically random data mispredicts ~87.5% of the time,
// and a flush discards in-flight work from *every* lane, so the cost does not
// amortise. Bucketing the lanes by case turns that unpredictable indirect
// branch into predictable loop control -- one hoisted dispatch per distinct
// case per wave, with a plain counted loop over that case's lanes inside.
//
// The buckets for the next wave are built by each step's tail rather than by a
// separate sort pass, double-buffered on wave parity.
//
// Measured against an identity-order control -- same interleaving, same bodies,
// lanes walked in index order so the dispatch is one unpredictable indirect
// branch per lane per step (VH22_WAVE_BUCKET=0). M5, 1 thread, 8 s:
//
//     lanes    bucketed     identity order
//     16       4313 kH/s    2980 kH/s      +45%
//     64       4667 kH/s    2762 kH/s      +69%
//
// Both halves of §7 hold, and hold hard. The mispredict term dominates; and
// without bucketing, going from 16 lanes to 64 makes things *worse*, which is
// exactly the predicted fight between interleaving and misprediction -- more
// streams in flight means a flush discards more work. Bucketing removes the
// conflict, and only then does lane count scale monotonically.
#include "vh22/clhash.h"
#include "vh22/overlay.h"

#include <type_traits>

#ifndef M5_BUCKET_UNROLL
#define M5_BUCKET_UNROLL 0
#endif

#ifndef M5_WIDE_COUNTS
#define M5_WIDE_COUNTS 0
#endif
#if M5_WIDE_COUNTS
using BucketCount = uint32_t;
#else
using BucketCount = uint8_t;
#endif

// Give each case-6 trip count (1..8) its own bucket, so the body runs a
// compile-time iteration count. Its loop exit branch was the largest
// remaining source of mispredicts once case 5 stopped branching.
#ifndef VH22_CASE6_SPLIT
#define VH22_CASE6_SPLIT 0
#endif

namespace vh22 {
namespace {

// Buckets 0..7 are cases; with the split, 8..15 are case 6 by trip count and
// bucket 6 stays empty.
// Same for case 5 (VH22_CASE5_SPLIT): buckets 16..23 by trip count, bucket 5
// stays empty. Applies to the key-copy wave; the overlay wave has its own
// switch (VH22_OVERLAY_CASE5_SPLIT), because at the lane counts the overlay
// runs at, more buckets cost more loop-exit mispredicts than they save.
//
// Measured on an M2 Max P-core (3 s, interleaved, 128 lanes, one thread):
// 4.12 -> 4.21 MH/s (+2.5%). The M5 screen had found it 1% slower. With the
// overlay at 48 lanes it was 4.10 -> 3.95.
#ifndef VH22_CASE5_SPLIT
#define VH22_CASE5_SPLIT 0
#endif
#ifndef VH22_OVERLAY_CASE5_SPLIT
#define VH22_OVERLAY_CASE5_SPLIT 0
#endif
#if VH22_OVERLAY_CASE5_SPLIT && !VH22_CASE6_SPLIT
#error "VH22_OVERLAY_CASE5_SPLIT requires VH22_CASE6_SPLIT"
#endif
#if VH22_CASE5_SPLIT && !VH22_CASE6_SPLIT
#error "VH22_CASE5_SPLIT requires VH22_CASE6_SPLIT"
#endif
constexpr int kBuckets =
	(VH22_CASE5_SPLIT || VH22_OVERLAY_CASE5_SPLIT) ? 24 : VH22_CASE6_SPLIT ? 16 : 8;

// Key access policies. Plain: each lane owns a mutable key copy. Overlay: all
// lanes read one pristine key through a per-lane slot map and log their writes
// (see vh22/overlay.h).
struct PlainPol {
	using Ptr = v128 *;
	static constexpr bool kSplit5 = VH22_CASE5_SPLIT;
	struct alignas(32) Ctx {
		v128 acc;
		v128 *key;
		uint32_t *touched;
	};
	static inline __attribute__((always_inline)) Ptr ptr(Ctx &c, uint32_t idx, uint32_t *) { return c.key + idx; }
};

struct OverlayPol {
	using Ptr = OvKey;
	static constexpr bool kSplit5 = VH22_OVERLAY_CASE5_SPLIT;
	struct alignas(16) Ctx {
		v128 acc;
		v128 *key;  // lane log base
		MapEntry *map;
		uint32_t *touched;
	};
	static inline __attribute__((always_inline)) Ptr ptr(Ctx &c, uint32_t idx, uint32_t *wpos)
	{
		return {c.key, c.map, idx, wpos};
	}
};

template <class Ptr>
using BodyT = void (*)(v128 &, uint64_t, const StepConst &, Ptr, Ptr);

// The pointer type a wave's bodies are instantiated with: the policy's own,
// or for 2.3 one that keeps the stored vectors for the mixing step.
template <class Pol, bool V23>
using StepPtr = typename std::conditional<V23 && VH22_V23_TRACK, Tracked<typename Pol::Ptr>,
                                          typename Pol::Ptr>::type;

// V23 selects VerusHash 2.3: every lane then carries the larger StepConst23
// and each step ends with detail::v23_mix. Both forms are compiled; the caller
// picks one per wave, so 2.2 pays nothing for it.
template <class Pol, bool V23 = false>
struct WaveState {
	using WaveCtx = typename Pol::Ctx;
	using Const = typename std::conditional<V23, StepConst23, StepConst>::type;
	WaveCtx *ctx;
	Const *constants;
	uint8_t (*buckets)[kBuckets][kMaxLanes];
	BucketCount (*bucklen)[kBuckets];
	uint32_t *nonempty;
	uint64_t *out;
};

// §8 says not to prefetch at all: the accesses are random and
// address-dependent, so software prefetch can only pollute.
//
// It was worth doubting. That reasoning assumes the key is L1-resident, which
// holds at the lane counts §6 suggests (N ~ 8-14) but not here -- at 64 lanes
// the working set is 565 KB and lives in L2, where a full wave of lead time
// looks like it should pay. It does not. Measured on M5, 8 s runs:
//
//     config              none     +2 slots   +deep walk
//     64 lanes,  1 thr    4645 kH/s  4528       4363      -6.5%
//     16 lanes,  1 thr    4265 kH/s    --       4062      -5.0%
//     64 lanes, 10 thr   28177 kH/s    --      26470      -6.4%
//     scalar kernel       2142 kH/s    --       2142      (control: no
//                                                          prefetches there)
//
// Four prfm per lane per step is 128 extra memory-pipe operations per hash,
// and the addresses are only known one step ahead -- far too late to cover an
// L2 hit, early enough to compete with the loads that matter. §8 was right.
//
// Kept switchable because it is the kind of thing that flips with cache
// hierarchy: VH22_PREFETCH 0 none, 1 the next step's two slots, 2 also two
// lines deeper when the next case is 5 or 6, which walk up to 40 vectors
// forward from prand.
#ifndef VH22_PREFETCH
#define VH22_PREFETCH 0
#endif

// Visit all eight buckets directly; avoids maintaining a mask per lane and
// dispatching through a switch in each wave. Empty buckets take zero iterations.
#ifndef VH22_STATIC_DISPATCH
#define VH22_STATIC_DISPATCH 0
#endif

// §7c: bucket the lanes by case so the unpredictable 8-way indirect branch
// becomes predictable loop control. Set to 0 for the identity-order control.
#ifndef VH22_WAVE_BUCKET
#define VH22_WAVE_BUCKET 1
#endif

// Sort lanes into their next buckets in a pass of its own after each step,
// instead of from the tail of each lane's step.
//
// The insertion is a store whose address depends on the accumulator the step
// has just produced, the last value on the lane's dependency chain. Inside the
// step loop that store sits unresolved for tens of cycles while later lanes'
// loads issue, and the core must either hold those loads back or guess that
// they do not alias. In a separate pass every accumulator has been stored
// already, the addresses resolve at once, and the step loop is left with
// stores whose addresses come from the selector it loaded first.
//
// Measured on an M2 Max, VerusHash 2.3, 3 s runs interleaved with the
// in-loop insertion: one thread at 96 lanes on key copies +3% in five of five
// pairs; twelve threads at 48 lanes on the overlay 33.3-33.7 MH/s against
// 32.0-32.7 for the previous default (96 lanes, key copies). It is slower
// with key copies when every core is busy (eight threads, 96 lanes: -4.6%),
// so the lane count that goes with it is 48. Requires static dispatch.
#ifndef VH22_SORT_PASS
#define VH22_SORT_PASS 0
#endif
#if VH22_SORT_PASS && !(VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH)
#error "VH22_SORT_PASS requires static bucketed dispatch"
#endif

#if VH22_SORT_PASS && VH22_CASE6_SPLIT
// bucket = lut[case | trips << 3]: one byte load in place of two compares and
// two selects.
template <bool Split5>
struct BucketLut {
	uint8_t v[64];
	constexpr BucketLut() : v{}
	{
		for (int i = 0; i < 64; ++i) {
			const int cs = i & 7, r0 = i >> 3;
			v[i] = (uint8_t)(cs == 6 ? 8 + r0 : (Split5 && cs == 5) ? 16 + r0 : cs);
		}
	}
};
template <bool Split5>
alignas(64) inline constexpr BucketLut<Split5> kBucketLut{};
#endif

template <bool Split5>
VH_INLINE uint32_t bucket_of(uint64_t sel)
{
	const uint32_t cs = (uint32_t)((sel >> 2) & 7);
#if VH22_SORT_PASS && VH22_CASE6_SPLIT
	return kBucketLut<Split5>.v[cs | ((uint32_t)(sel >> 61) << 3)];
#elif VH22_CASE6_SPLIT
	const uint32_t r0 = (uint32_t)(sel >> 61);
	if constexpr (Split5)
		return cs == 6 ? 8 + r0 : cs == 5 ? 16 + r0 : cs;
	return cs == 6 ? 8 + r0 : cs;
#else
	return cs;
#endif
}

// A lane's tail: publish acc, derive the next selector, drop the lane into its
// next-wave bucket, and start the two random key loads a full wave ahead.
template <bool Final = false, class Pol, bool V23>
VH_INLINE void lane_tail(WaveState<Pol, V23> &w, typename Pol::Ctx &c, v128 acc, int nxt, uint8_t lane)
{
	if constexpr (Final) {
		w.out[lane] = precomp_reduction64(vxor(acc, vfrom_u64(0x10000)));
		return;
	}
	c.acc = acc;
	const uint64_t nsel = vlow64(acc);

#if VH22_SORT_PASS
	// Placed by the sort pass once the step is over.
	(void)nsel;
	(void)nxt;
	(void)lane;
#elif VH22_WAVE_BUCKET
	const uint32_t nb = bucket_of<Pol::kSplit5>(nsel);
	w.buckets[nxt][nb][w.bucklen[nxt][nb]++] = lane;
#if !VH22_STATIC_DISPATCH
	w.nonempty[nxt] |= (1u << nb);
#endif
#else
	(void)nxt;
	(void)lane;
#endif

#if VH22_PREFETCH > 0
	v128 *nprand = c.key + ((nsel >> 5) & 511);
	__builtin_prefetch(nprand, 1, 3);
	__builtin_prefetch(c.key + ((nsel >> 32) & 511), 1, 3);
#if VH22_PREFETCH > 1
	const uint32_t ncs = (uint32_t)((nsel >> 2) & 7);
	// Re-touching line 0 for the shallow cases (walk == 0) keeps the
	// multi-thread bandwidth cost proportional; the LSU dedupes it.
	const uint64_t walk = ((ncs == 5) | (ncs == 6)) ? 128 : 0;
	__builtin_prefetch((const char *)nprand + walk, 0, 3);
	__builtin_prefetch((const char *)nprand + 2 * walk, 0, 3);
#endif
#endif
}

template <class Pol, bool V23, BodyT<StepPtr<Pol, V23>> Fn, bool Final = false>
VH_INLINE void run_bucket(WaveState<Pol, V23> &w, const uint8_t *lanes, int cnt, int step, int nxt)
{
	const v128 rcst = detail::v23_rcst(step);
	(void)rcst;
#if M5_BUCKET_UNROLL
#pragma clang loop unroll_count(2)
#endif
	for (int j = 0; j < cnt; ++j) {
		const uint8_t lane = lanes[j];
		typename Pol::Ctx &c = w.ctx[lane];
		uint64_t selector;
		__asm__("ldr %0, %1" : "=r"(selector) : "m"(c.acc));
		const uint32_t prand_idx = (uint32_t)((selector >> 5) & 511);
		const uint32_t prandex_idx = (uint32_t)((selector >> 32) & 511);
		c.touched[step] = prand_idx | (prandex_idx << 16);

		v128 acc = c.acc;
		uint32_t wpos = 2 * (uint32_t)step;
		if constexpr (V23 && VH22_V23_TRACK) {
			v128 wa, wb;
			Fn(acc, selector, w.constants[lane],
			   Tracked<typename Pol::Ptr>{Pol::ptr(c, prand_idx, &wpos), &wa},
			   Tracked<typename Pol::Ptr>{Pol::ptr(c, prandex_idx, &wpos), &wb});
			// One slot written twice reads back the same vector twice, and
			// the two cancel.
			v128 written = vxor(wa, wb);
			if (__builtin_expect(prand_idx == prandex_idx, 0))
				written = vzero();
			acc = detail::v23_mix(acc, selector, w.constants[lane], written, rcst);
		} else {
			Fn(acc, selector, w.constants[lane], Pol::ptr(c, prand_idx, &wpos),
			   Pol::ptr(c, prandex_idx, &wpos));
			if constexpr (V23)
				acc = detail::v23_mix(acc, selector, w.constants[lane], Pol::ptr(c, prand_idx, &wpos),
				                      Pol::ptr(c, prandex_idx, &wpos), rcst);
		}
		lane_tail<Final>(w, c, acc, nxt, lane);
	}
}

#if VH22_CASE6_SPLIT && !(VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH)
#error "VH22_CASE6_SPLIT requires static bucketed dispatch"
#endif

#if VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH
// One step over every bucket in a fixed order; empty buckets take zero
// iterations.
template <bool Final, class Pol, bool V23>
VH_INLINE void run_static(WaveState<Pol, V23> &w, int par, int step, int nxt)
{
	uint8_t (*b)[kMaxLanes] = w.buckets[par];
	BucketCount *len = w.bucklen[par];
	run_bucket<Pol, V23, detail::case0<false, StepPtr<Pol, V23>>, Final>(w, b[0], len[0], step, nxt);
	run_bucket<Pol, V23, detail::case1<false, StepPtr<Pol, V23>>, Final>(w, b[1], len[1], step, nxt);
	run_bucket<Pol, V23, detail::case2<false, StepPtr<Pol, V23>>, Final>(w, b[2], len[2], step, nxt);
	run_bucket<Pol, V23, detail::case3<false, StepPtr<Pol, V23>>, Final>(w, b[3], len[3], step, nxt);
	run_bucket<Pol, V23, detail::case4<false, StepPtr<Pol, V23>>, Final>(w, b[4], len[4], step, nxt);
	if constexpr (Pol::kSplit5) {
	run_bucket<Pol, V23, detail::case5n<false, 1, StepPtr<Pol, V23>>, Final>(w, b[16], len[16], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 2, StepPtr<Pol, V23>>, Final>(w, b[17], len[17], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 3, StepPtr<Pol, V23>>, Final>(w, b[18], len[18], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 4, StepPtr<Pol, V23>>, Final>(w, b[19], len[19], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 5, StepPtr<Pol, V23>>, Final>(w, b[20], len[20], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 6, StepPtr<Pol, V23>>, Final>(w, b[21], len[21], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 7, StepPtr<Pol, V23>>, Final>(w, b[22], len[22], step, nxt);
	run_bucket<Pol, V23, detail::case5n<false, 8, StepPtr<Pol, V23>>, Final>(w, b[23], len[23], step, nxt);
	} else {
	run_bucket<Pol, V23, detail::case5<false, StepPtr<Pol, V23>>, Final>(w, b[5], len[5], step, nxt);
	}
#if VH22_CASE6_SPLIT
	run_bucket<Pol, V23, detail::case6n<false, 1, StepPtr<Pol, V23>>, Final>(w, b[8], len[8], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 2, StepPtr<Pol, V23>>, Final>(w, b[9], len[9], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 3, StepPtr<Pol, V23>>, Final>(w, b[10], len[10], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 4, StepPtr<Pol, V23>>, Final>(w, b[11], len[11], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 5, StepPtr<Pol, V23>>, Final>(w, b[12], len[12], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 6, StepPtr<Pol, V23>>, Final>(w, b[13], len[13], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 7, StepPtr<Pol, V23>>, Final>(w, b[14], len[14], step, nxt);
	run_bucket<Pol, V23, detail::case6n<false, 8, StepPtr<Pol, V23>>, Final>(w, b[15], len[15], step, nxt);
#else
	run_bucket<Pol, V23, detail::case6<false, StepPtr<Pol, V23>>, Final>(w, b[6], len[6], step, nxt);
#endif
	run_bucket<Pol, V23, detail::case7<false, StepPtr<Pol, V23>>, Final>(w, b[7], len[7], step, nxt);
}
#endif

#if !VH22_WAVE_BUCKET
// One lane, dispatched on its own case. Used only by the unbucketed control.
template <bool V23>
VH_INLINE void run_bucket_one(WaveState<PlainPol, V23> &w, uint8_t lane, int step, int nxt)
{
	PlainPol::Ctx &c = w.ctx[lane];
	uint64_t selector;
		__asm__("ldr %0, %1" : "=r"(selector) : "m"(c.acc));
	const uint32_t prand_idx = (uint32_t)((selector >> 5) & 511);
	const uint32_t prandex_idx = (uint32_t)((selector >> 32) & 511);
	c.touched[step] = prand_idx | (prandex_idx << 16);

	v128 acc = c.acc;
	v128 *prand = c.key + prand_idx;
	v128 *prandex = c.key + prandex_idx;
	switch ((selector >> 2) & 7) {
	case 0: detail::case0<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 1: detail::case1<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 2: detail::case2<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 3: detail::case3<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 4: detail::case4<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 5: detail::case5<false>(acc, selector, w.constants[lane], prand, prandex); break;
	case 6: detail::case6<false>(acc, selector, w.constants[lane], prand, prandex); break;
	default: detail::case7<false>(acc, selector, w.constants[lane], prand, prandex); break;
	}
	if constexpr (V23)
		acc = detail::v23_mix(acc, selector, w.constants[lane], prand, prandex, detail::v23_rcst(step));
	lane_tail(w, c, acc, nxt, lane);
}
#endif

} // namespace

template <class Pol, bool V23, class Init>
VH_INLINE void wave_impl(Init init, const uint8_t *const *bufs, uint64_t *out, int nlanes)
{
	using WaveCtx = typename Pol::Ctx;
	if (nlanes < 1)
		nlanes = 1;
	if (nlanes > kMaxLanes)
		nlanes = kMaxLanes;
	const int n = nlanes;

	alignas(64) WaveCtx ctx[kMaxLanes];
	alignas(64) typename WaveState<Pol, V23>::Const constants[kMaxLanes];
	alignas(64) uint8_t buckets[2][kBuckets][kMaxLanes];
	BucketCount bucklen[2][kBuckets] = {{0}, {0}};
	uint32_t nonempty[2] = {0, 0};

	WaveState<Pol, V23> w = {ctx, constants, buckets, bucklen, nonempty, out};

	for (int l = 0; l < n; ++l) {
		WaveCtx &c = ctx[l];
		step_const_init(constants[l], bufs[l]);
		init(c, l);
		const uint64_t sel = vlow64(c.acc);

		const uint32_t cs = bucket_of<Pol::kSplit5>(sel);
		buckets[0][cs][bucklen[0][cs]++] = (uint8_t)l;
#if !VH22_STATIC_DISPATCH
		nonempty[0] |= (1u << cs);
#endif
#if VH22_PREFETCH > 0
		__builtin_prefetch(c.key + ((sel >> 5) & 511), 1, 3);
		__builtin_prefetch(c.key + ((sel >> 32) & 511), 1, 3);
#endif
	}

	for (int step = 0; step < kSteps - (VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH ? 1 : 0); ++step) {
		const int par = step & 1;
		const int nxt = par ^ 1;

#if VH22_WAVE_BUCKET
#if VH22_STATIC_DISPATCH
		run_static<false, Pol>(w, par, step, nxt);
#if VH22_SORT_PASS
		for (int l = 0; l < n; ++l) {
			uint64_t sel;
			__asm__("ldr %0, %1" : "=r"(sel) : "m"(ctx[l].acc));
			const uint32_t nb = bucket_of<Pol::kSplit5>(sel);
			buckets[nxt][nb][bucklen[nxt][nb]++] = (uint8_t)l;
		}
#endif
#else
		// One hoisted dispatch per distinct case; empty buckets are skipped
		// by a ctz walk. This avoids visiting empty groups at small lane counts.
		for (uint32_t mask = nonempty[par]; mask; mask &= (mask - 1)) {
			const int cs = __builtin_ctz(mask);
			const uint8_t *lanes = buckets[par][cs];
			const int cnt = bucklen[par][cs];
			switch (cs) {
			case 0: run_bucket<PlainPol, V23, detail::case0<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 1: run_bucket<PlainPol, V23, detail::case1<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 2: run_bucket<PlainPol, V23, detail::case2<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 3: run_bucket<PlainPol, V23, detail::case3<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 4: run_bucket<PlainPol, V23, detail::case4<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 5: run_bucket<PlainPol, V23, detail::case5<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			case 6: run_bucket<PlainPol, V23, detail::case6<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			default: run_bucket<PlainPol, V23, detail::case7<false, StepPtr<PlainPol, V23>>>(w, lanes, cnt, step, nxt); break;
			}
		}

#endif

		for (int c = 0; c < kBuckets; ++c)
			bucklen[par][c] = 0;
		nonempty[par] = 0;
#else
		// Control: identical interleaving, identical bodies, but lanes are
		// walked in index order so the dispatch is one unpredictable indirect
		// branch per lane per step. The delta against the bucketed path is
		// what case-bucketing is actually worth.
		(void)nxt;
		for (int l = 0; l < n; ++l) {
			const uint8_t lane = (uint8_t)l;
			run_bucket_one(w, lane, step, nxt);
		}
#endif
	}

#if VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH
    // No successor wave exists: finish each lane directly, without building
    // unused buckets or reloading its accumulator in a separate reduction pass.
	run_static<true, Pol>(w, 1, kSteps - 1, 0);
#else
	const v128 length_hash = vfrom_u64(0x10000);
	for (int l = 0; l < n; ++l)
		out[l] = precomp_reduction64(vxor(ctx[l].acc, length_hash));
#endif
}

// Each hash version gets a wave function of its own rather than two inlined
// copies behind a branch: a shared frame would hold both versions' lane state
// and move the 2.2 arrays, which measured 0.5-1% slower on 2.2.
template <bool V23>
__attribute__((noinline)) static void wave_plain(v128 *const *keys, const uint8_t *const *bufs,
                                                 uint32_t *const *touched, uint64_t *out, int nlanes)
{
	wave_impl<PlainPol, V23>(
		[&](PlainPol::Ctx &c, int l) {
			c.key = keys[l];
			c.touched = touched[l];
			c.acc = vload(c.key + kMutableVecs + 1);
		},
		bufs, out, nlanes);
}

void clhash_wave(v128 *const *keys, const uint8_t *const *bufs, uint32_t *const *touched,
                 uint64_t *out, int nlanes, bool v2_3)
{
	if (v2_3)
		wave_plain<true>(keys, bufs, touched, out, nlanes);
	else
		wave_plain<false>(keys, bufs, touched, out, nlanes);
}

#if VH22_WAVE_BUCKET && VH22_STATIC_DISPATCH
template <bool V23>
__attribute__((noinline)) static void wave_overlay(const v128 *pristine, v128 *const *logs,
                                                   MapEntry *const *maps, const uint8_t *const *bufs,
                                                   uint32_t *const *touched, uint64_t *out, int nlanes)
{
	const v128 acc0 = vload(pristine + kMutableVecs + 1);
	wave_impl<OverlayPol, V23>(
		[&](OverlayPol::Ctx &c, int l) {
			c.key = logs[l];
			c.map = maps[l];
			c.touched = touched[l];
			c.acc = acc0;
		},
		bufs, out, nlanes);
}

void clhash_wave_overlay(const v128 *pristine, v128 *const *logs, MapEntry *const *maps,
                         const uint8_t *const *bufs, uint32_t *const *touched, uint64_t *out,
                         int nlanes, bool v2_3)
{
	if (v2_3)
		wave_overlay<true>(pristine, logs, maps, bufs, touched, out, nlanes);
	else
		wave_overlay<false>(pristine, logs, maps, bufs, touched, out, nlanes);
}
#endif

} // namespace vh22
