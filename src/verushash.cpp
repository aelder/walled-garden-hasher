#include "vh22/verushash.h"

#include <stdlib.h>
#include <string.h>

namespace vh22 {

Template::Template()
{
	key = (v128 *)aligned_alloc(64, kKeyVecs * sizeof(v128));
	fill1 = vzero();
}
Template::~Template() { free(key); }

void hash_half(uint8_t out[64], const uint8_t *data, size_t len)
{
	alignas(64) uint8_t buf1[64] = {0}, buf2[64] = {0};
	uint8_t *cur = buf1, *res = buf2;
	size_t curPos = 0;

	for (size_t pos = 0; pos < len;) {
		const size_t room = 32 - curPos;
		if (len - pos >= room) {
			memcpy(cur + 32 + curPos, data + pos, room);
			haraka512(res, cur);
			uint8_t *tmp = cur;
			cur = res;
			res = tmp;
			pos += room;
			curPos = 0;
		} else {
			memcpy(cur + 32 + curPos, data + pos, len - pos);
			curPos += len - pos;
			pos = len;
		}
	}
	memcpy(cur + 47, cur, 16);
	memcpy(cur + 63, cur, 1);
	memcpy(out, cur, 64);
}

void gen_key(const uint8_t seed[32], v128 *key_out)
{
	uint8_t *pkey = (uint8_t *)key_out;
	const uint8_t *psrc = seed;
	const size_t blocks = kKeyBytes >> 5;
	const size_t extra = kKeyBytes & 0x1f;
	for (size_t i = 0; i < blocks; ++i) {
		haraka256(pkey, psrc);
		psrc = pkey;
		pkey += 32;
	}
	if (extra) {
		alignas(16) uint8_t tail[32];
		haraka256(tail, psrc);
		memcpy(pkey, tail, extra);
	}
}

uint32_t solution_version(const uint8_t *data, size_t len)
{
	if (len != 1487 || data[140] != 0xfd || data[141] != 0x40 || data[142] != 0x05)
		return 0;
	uint32_t version;
	memcpy(&version, data + 143, sizeof(version));
	return version;
}

void set_hash_version(Template &t, bool v2_3) { t.v2_3 = v2_3; }

void build_template(Template &t, const uint8_t *data, size_t len)
{
	t.v2_3 = solution_version(data, len) >= kSolutionV2_3;
	hash_half(t.half, data, len);
	gen_key(t.half, t.key);
	const v128 first = vload(t.half);
	t.fill1 = vextq_u8(first, first, 1);  // bytes 1..15 then byte 0
	t.first_byte = t.half[0];
}

void set_nonce_space(Template &t, const uint8_t *space, size_t len)
{
	if (len > 11)
		len = 11;
	memcpy(t.half + 32, space, len);
}

bool hash_meets_target(const uint32_t hash[8], const uint32_t target[8])
{
	for (int i = 7; i >= 0; --i) {
		if (hash[i] > target[i])
			return false;
		if (hash[i] < target[i])
			return true;
	}
	return true;
}

// --- Hasher ---------------------------------------------------------------

// Two lanes' truncated Haraka512 side by side: independent AES chains the
// core can overlap, instead of relying on the window to reach the next lane.
// M2 Max, one thread, 3 s interleaved: +1.2% on the overlay at 48 lanes
// (4.09 -> 4.14 MH/s), neutral on key copies at 128. Finalisation is ~5% of
// a hash, so there is little more to take here.
#ifndef VH22_FINAL_PAIRS
#define VH22_FINAL_PAIRS 0
#endif

Hasher::Hasher(int lanes, size_t stride_pad) : lanes_(lanes)
{
	if (lanes_ < 1)
		lanes_ = 1;
	if (lanes_ > kMaxLanes)
		lanes_ = kMaxLanes;
	stride_pad &= ~(size_t)63;
	stride_vecs_ = (kKeyBytes + stride_pad) / sizeof(v128);
#if VH22_OVERLAY
	overlay_ = VH22_OVERLAY == 1 || lanes_ <= VH22_OVERLAY_AUTO_LANES;
#endif

	// 16 KB alignment gives explicit control over set mapping (§8).
	const size_t align = 16384;
#if VH22_OVERLAY
	if (overlay_) {
		// [lane logs][pristine][run_one key][scratch][lane maps]. Every log
		// sits below pristine and within 1 MB of it, so a clean map entry
		// (pristine - log)/16 + slot fits in 16 bits.
		const size_t log_vecs = (size_t)lanes_ * kLogVecs;
		const size_t bytes = (log_vecs + 3 * stride_vecs_) * sizeof(v128) +
		                     (size_t)lanes_ * kMapStride * sizeof(MapEntry);
		storage_ = (uint8_t *)aligned_alloc(align, (bytes + align - 1) & ~(align - 1));
		if (!storage_)
			return;
		v128 *const vbase = (v128 *)storage_;
		pristine_ = vbase + log_vecs;
		keys_[0] = pristine_ + stride_vecs_;
		scratch_ = pristine_ + 2 * stride_vecs_;
		MapEntry *const mbase = (MapEntry *)(pristine_ + 3 * stride_vecs_);
		for (int l = 0; l < lanes_; ++l) {
			logs_[l] = vbase + (size_t)l * kLogVecs;
			maps_[l] = mbase + (size_t)l * kMapStride;
			clean_base_[l] = overlay_clean_base(logs_[l], pristine_);
			bufptrs_[l] = bufs_[l];
			touchptrs_[l] = touched_[l];
		}
	} else
#endif
	{
		const size_t bytes = stride_vecs_ * sizeof(v128) * (size_t)(lanes_ + 2);
		storage_ = (uint8_t *)aligned_alloc(align, (bytes + align - 1) & ~(align - 1));
		if (!storage_)
			return;
		for (int l = 0; l < lanes_; ++l) {
			keys_[l] = (v128 *)storage_ + (size_t)l * stride_vecs_;
			bufptrs_[l] = bufs_[l];
			touchptrs_[l] = touched_[l];
		}
		pristine_ = (v128 *)storage_ + (size_t)lanes_ * stride_vecs_;
		scratch_ = (v128 *)storage_ + (size_t)(lanes_ + 1) * stride_vecs_;
	}
	memset(bufs_, 0, sizeof(bufs_));
	memset(hashes_, 0, sizeof(hashes_));
	fill1_ = vzero();
}

Hasher::~Hasher() { free(storage_); }

void Hasher::reset(const Template &t)
{
	memcpy(half_, t.half, 64);
	fill1_ = t.fill1;
	first_byte_ = t.first_byte;
	v2_3_ = t.v2_3;
	memcpy(pristine_, t.key, kKeyBytes);
#if VH22_OVERLAY
	if (overlay_) {
		memcpy(keys_[0], pristine_, kKeyBytes);
		for (int l = 0; l < lanes_; ++l) {
			overlay_init_map(maps_[l], clean_base_[l]);
			memcpy(bufs_[l], half_, 64);
		}
		return;
	}
#endif
	for (int l = 0; l < lanes_; ++l) {
		memcpy(keys_[l], pristine_, kKeyBytes);
		memcpy(bufs_[l], half_, 64);
	}
}

void Hasher::prepare(int lane, uint32_t nonce)
{
	uint8_t *buf = bufs_[lane];
	vstore(buf + 48, fill1_);
	buf[47] = first_byte_;
	memcpy(buf + 43, &nonce, sizeof(nonce));
}

// The tail refill plus the truncated Haraka512 pre-filter. `rc` is the lane's
// mutated key at the intermediate's offset, so this must run before the
// lane's key is restored.
template <class P>
inline __attribute__((always_inline)) uint32_t Hasher::final_highword(int lane, P rc)
{
	uint8_t *buf = bufs_[lane];
	const uint64_t intermediate = intermediate_[lane];
	const uint8x16_t repeated = vreinterpretq_u8_u64(vdupq_n_u64(intermediate));
	vstore(buf + 48, vextq_u8(repeated, repeated, 1));
	buf[47] = (uint8_t)intermediate;
	return haraka512_keyed_highword(buf, rc);
}

template <class P>
inline __attribute__((always_inline)) bool Hasher::finalize_with(int lane, uint32_t high_target, P key)
{
	const auto rc = key + (uint32_t)(intermediate_[lane] & 511);
	if (final_highword(lane, rc) > high_target)
		return false;
	haraka512_keyed((uint8_t *)(hashes_ + 8 * lane), bufs_[lane], rc);
	return true;
}

// Finalise every lane of a completed wave against its mutated key (a key copy
// or the pristine key through the lane's overlay), then restore that key.
// `key(lane)` gives the key, `restore(lane)` puts it back.
template <class KeyFn, class RestoreFn>
inline __attribute__((always_inline)) HitMask Hasher::finish_wave(uint32_t high_target, KeyFn key,
                                                                    RestoreFn restore)
{
	HitMask hit = 0;
	int l = 0;
#if VH22_FINAL_PAIRS
	for (; l + 1 < lanes_; l += 2) {
		const auto r0 = key(l) + (uint32_t)(intermediate_[l] & 511);
		const auto r1 = key(l + 1) + (uint32_t)(intermediate_[l + 1] & 511);
		const uint32_t h0 = final_highword(l, r0);
		const uint32_t h1 = final_highword(l + 1, r1);
		if (__builtin_expect(h0 <= high_target, 0)) {
			haraka512_keyed((uint8_t *)(hashes_ + 8 * l), bufs_[l], r0);
			hit |= HitMask{1} << l;
		}
		if (__builtin_expect(h1 <= high_target, 0)) {
			haraka512_keyed((uint8_t *)(hashes_ + 8 * (l + 1)), bufs_[l + 1], r1);
			hit |= HitMask{1} << (l + 1);
		}
		restore(l);
		restore(l + 1);
	}
#endif
	for (; l < lanes_; ++l) {
		if (finalize_with(l, high_target, key(l)))
			hit |= HitMask{1} << l;
		restore(l);
	}
	return hit;
}

HitMask Hasher::finish(uint32_t high_target)
{
#if VH22_OVERLAY
	if (overlay_) {
		clhash_wave_overlay(pristine_, logs_, maps_, bufptrs_, touchptrs_, intermediate_, lanes_,
		                    v2_3_);
		return finish_wave(
			high_target, [&](int l) { return OvKey{logs_[l], maps_[l], 0, nullptr}; },
			[&](int l) { overlay_clear(touched_[l], maps_[l], clean_base_[l]); });
	}
#endif
	clhash_wave(keys_, bufptrs_, touchptrs_, intermediate_, lanes_, v2_3_);
	return finish_wave(
		high_target, [&](int l) { return keys_[l]; },
		[&](int l) { restore_key(touched_[l], keys_[l], pristine_); });
}

HitMask Hasher::run_wave(uint32_t base, uint32_t high_target)
{
	for (int l = 0; l < lanes_; ++l) prepare(l, base + (uint32_t)l);
	return finish(high_target);
}

HitMask Hasher::run_wave_list(const uint32_t *nonces, uint32_t high_target)
{
	for (int l = 0; l < lanes_; ++l) prepare(l, nonces[l]);
	return finish(high_target);
}

bool Hasher::run_one(uint32_t nonce, uint32_t high_target)
{
	prepare(0, nonce);
	intermediate_[0] = clhash_scalar<false>(keys_[0], bufs_[0], touched_[0], v2_3_);
	const bool hit = finalize_with(0, high_target, keys_[0]);
	restore_key(touched_[0], keys_[0], pristine_);
	return hit;
}

void Hasher::hash_exact(uint32_t nonce, uint8_t out[32]) const
{
	Hasher *self = const_cast<Hasher *>(this);
	memcpy(self->scratch_, pristine_, kKeyBytes);

	alignas(64) uint8_t buf[64];
	memcpy(buf, half_, 64);
	vstore(buf + 48, fill1_);
	buf[47] = first_byte_;
	memcpy(buf + 43, &nonce, sizeof(nonce));

	uint32_t touched[kSteps];
	const uint64_t intermediate = clhash_scalar<true>(self->scratch_, buf, touched, v2_3_);

	const uint8x16_t repeated = vreinterpretq_u8_u64(vdupq_n_u64(intermediate));
	vstore(buf + 48, vextq_u8(repeated, repeated, 1));
	buf[47] = (uint8_t)intermediate;

	haraka512_keyed(out, buf, self->scratch_ + (intermediate & 511));
}

} // namespace vh22
