// Shared pristine key + per-lane write log ("overlay").
//
// Instead of an 8.8 KB mutable key copy per lane (1.1 MB at 128 lanes, which
// lives in L2 and must be restored slot by slot after every hash), every lane
// reads the one pristine key through a per-lane slot map:
//
//   map[s]   uint16, the index of slot s relative to the lane's log base.
//            Clean slots hold (pristine - log)/16 + s, so they address the
//            pristine key itself; written slots hold their log position.
//   log[p]   the value of the p-th store this hash. Every CLHash step stores
//            exactly two vectors after all of its reads, so step i's stores
//            land at positions 2i and 2i+1 in call order. When both stores hit
//            the same slot the second map update wins, as the second store
//            does in the reference.
//
// A read is two dependent L1 loads (LDRH, then LDR Q with the scaled map
// value) and no compare or select. Clearing after a hash rewrites at most 64
// map entries from the touched list. Per lane: 1152 B of map + 1 KB of log,
// against 8.8 KB of key.
//
// Measured on an M2 Max (P-core, 3 s runs, interleaved): one thread is no
// faster -- 4.12 MH/s at 48 lanes against 4.13 for key copies at 128 -- since
// every read now costs two loads and cannot pair into LDP, and the fewer lanes
// that fit L1 leave smaller buckets (13% of issue slots discarded against 7%).
// With every core busy the shared L2 is the bottleneck of the key-copy engine,
// and the overlay's smaller footprint wins: 12 workers at 48 lanes 35.1 MH/s
// against 33.4 for key copies at their best (80 lanes). A byte map with a
// pristine/log select per read was 11% slower than the uint16 map.
#pragma once

#include "vh22/arch.h"

namespace vh22 {

enum : int {
	kLogVecs = 64,     // 32 steps x 2 stores
	kMapEntries = 552, // every key vector a walk or the final Haraka can read
	kMapStride = 576,  // entries per lane map (1152 B, 18 cache lines)
};

using MapEntry = uint16_t;

struct OvKey {
	v128 *base;     // lane log; clean map entries point past it into pristine
	MapEntry *map;  // lane slot map
	uint32_t idx;   // slot this pointer designates
	uint32_t *wpos; // next log position (shared by a step's two pointers)

	inline __attribute__((always_inline)) v128 operator[](uint32_t j) const
	{
		return vload(base + map[idx + j]);
	}
	inline __attribute__((always_inline)) OvKey operator+(uint32_t k) const
	{
		return {base, map, idx + k, wpos};
	}
	inline __attribute__((always_inline)) bool operator==(const OvKey &o) const
	{
		return idx == o.idx;
	}
};

VH_INLINE v128 vload(const OvKey &p) { return p[0]; }
VH_INLINE void vstore(const OvKey &p, v128 x)
{
	const uint32_t pos = (*p.wpos)++;
	vstore(p.base + pos, x);
	p.map[p.idx] = (MapEntry)pos;
}

// Clean map value for slot 0 of a lane whose log starts at `log`. The log
// must lie below pristine, within 65536 - kMapEntries vectors of it.
VH_INLINE uint32_t overlay_clean_base(const v128 *log, const v128 *pristine)
{
	return (uint32_t)(pristine - log);
}

VH_INLINE void overlay_init_map(MapEntry *map, uint32_t clean_base)
{
	for (int s = 0; s < kMapStride; ++s)
		map[s] = (MapEntry)(clean_base + (uint32_t)(s < kMapEntries ? s : 0));
}

// Return the <= 64 slots a walk wrote to pristine (the overlay's restore).
VH_INLINE void overlay_clear(const uint32_t *touched, MapEntry *map, uint32_t clean_base)
{
	for (int i = 0; i < 32; ++i) {
		const uint32_t packed = touched[i];
		const uint32_t a = packed & 0xffff;
		const uint32_t b = packed >> 16;
		map[a] = (MapEntry)(clean_base + a);
		map[b] = (MapEntry)(clean_base + b);
	}
}

} // namespace vh22
