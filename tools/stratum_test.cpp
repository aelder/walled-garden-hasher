// End-to-end stratum exercise against tools/mock_pool.py.
//
// Connects, takes a job, assembles the preimage, mines it with the engine
// until the pool's target is met, submits, and checks the accounting. The
// mock validates the submit framing from its side, so between them the whole
// path is covered without pointing anything at a real pool.
#include "stratum.h"
#include "vh22/verushash.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <string>

using namespace vh22;

static int fails = 0;
static void check(bool ok, const char *what)
{
	printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
	if (!ok)
		++fails;
}

int main(int argc, char **argv)
{
	stratum::Config cfg;
	cfg.host = "127.0.0.1";
	cfg.port = "13956";
	cfg.user = "RTestWorker.vh22";
	cfg.pass = "x";
	// --expect-hash 2.2|2.3: the hash version the pool's job must select.
	int expect_v2_3 = -1;
	for (int i = 1; i < argc; ++i) {
		if (!strcmp(argv[i], "--port") && i + 1 < argc)
			cfg.port = argv[++i];
		else if (!strcmp(argv[i], "--expect-hash") && i + 1 < argc)
			expect_v2_3 = !strcmp(argv[++i], "2.3");
	}

	stratum::Client client;
	client.start(cfg);

	// Wait for a job with a target attached.
	stratum::Job job;
	bool got = false;
	for (int i = 0; i < 200 && !got; ++i) {
		if (client.current(job) && job.valid)
			got = true;
		else
			usleep(50000);
	}
	printf("stratum end-to-end\n");
	check(got, "received a job with a target");
	if (!got) {
		client.stop();
		return 1;
	}
	check(!job.id.empty(), "job id present");
	check(job.difficulty > 0, "difficulty derived from set_target");

	// The preimage must be exactly what VerusHashHalf consumes.
	uint8_t pre[stratum::kFullBytes];
	job.build_preimage(pre);
	check(pre[140] == 0xfd && pre[141] == 0x40 && pre[142] == 0x05,
	      "CompactSize prefix precedes the solution");

	const bool pbaas = job.solution[0] >= 7 && job.solution[5] > 0;
	if (pbaas) {
		bool zeroed = true;
		for (int i = 4; i < 100; ++i)
			if (pre[i])
				zeroed = false;
		for (int i = 104; i < 140; ++i)
			if (pre[i])
				zeroed = false;
		check(zeroed, "PBaaS v7: canonical header fields zeroed");
	} else {
		check(pre[4] != 0, "pre-v7: header fields retained");
	}

	// Mine it for real against the pool's target.
	Template tpl;
	build_template(tpl, pre, stratum::kFullBytes);
	set_nonce_space(tpl, job.nonce_space, sizeof(job.nonce_space));

	// Solution version 9 and above is VerusHash 2.3; the job alone decides.
	printf("  solution version %d, hashing VerusHash %s\n", job.solution[0],
	       tpl.v2_3 ? "2.3" : "2.2");
	check(tpl.v2_3 == (job.solution[0] >= 9), "hash version follows the solution version");
	if (expect_v2_3 >= 0)
		check(tpl.v2_3 == (expect_v2_3 == 1), "hash version is the one expected");

	// The job's hash version also picks the wave form under test: the
	// shared-key overlay for one run, per-lane key copies for the other.
	Hasher h(tpl.v2_3 ? 96 : 64);
	check(h.valid(), "hasher allocated");
	h.reset(tpl);
	check(h.v2_3() == tpl.v2_3, "mining context uses the job's hash version");

	bool found = false;
	uint32_t found_nonce = 0;
	// The mock's target passes one hash in 2^20; this many nonces cannot miss.
	for (uint32_t base = 0; base < (1u << 26) && !found; base += (uint32_t)h.lanes()) {
		const HitMask hit = h.run_wave(base, job.target[7]);
		if (!hit)
			continue;
		for (int l = 0; l < h.lanes(); ++l) {
			if (!((hit >> l) & 1))
				continue;
			if (!hash_meets_target(h.hash_of(l), job.target))
				continue;
			found = true;
			found_nonce = base + (uint32_t)l;

			// Independent confirmation on the exact path before submitting.
			uint8_t exact[32];
			h.hash_exact(found_nonce, exact);
			check(memcmp(exact, h.hash_of(l), 32) == 0,
			      "candidate confirmed on the exact path");
			break;
		}
	}
	check(found, "found a share at the pool's target");

	// The other hash version must not also call this nonce a share, or the
	// version selection above would be untested by the share itself.
	if (found) {
		Template other;
		build_template(other, pre, stratum::kFullBytes);
		set_nonce_space(other, job.nonce_space, sizeof(job.nonce_space));
		set_hash_version(other, !tpl.v2_3);
		Hasher oh(1);
		oh.reset(other);
		uint8_t a[32], b[32];
		h.hash_exact(found_nonce, a);
		oh.hash_exact(found_nonce, b);
		check(memcmp(a, b, 32) != 0, "the other hash version gives another digest");
	}

	// The check the framing tests cannot make.
	//
	// A pool does not take our word for a share: it rebuilds the preimage from
	// the job it issued plus the nonce and solution we submitted, hashes that,
	// and compares. So do exactly that here. Submitting the solution as the
	// pool issued it passes every structural test and still fails this one,
	// which is how a build that "worked" against the mock was rejected by every
	// real pool it ever touched.
	if (found) {
		uint8_t submitted[stratum::kSolutionBytes];
		memcpy(submitted, job.solution, sizeof(submitted));
		uint8_t space[stratum::kNonceSpaceBytes];
		const uint32_t tag = 0;
		memcpy(space, job.nonce_space, 7);
		memcpy(space + 7, &tag, 4);
		memcpy(space + 11, &found_nonce, 4);
		memcpy(submitted + stratum::kNonceSpaceOffset, space, sizeof(space));

		stratum::Job asPool = job;
		memcpy(asPool.header + stratum::kNonceOffsetWord, &found_nonce, 4);
		memcpy(asPool.header + 32, &tag, 4);
		memcpy(asPool.solution, submitted, sizeof(submitted));

		uint8_t pool_pre[stratum::kFullBytes];
		asPool.build_preimage(pool_pre);
		Template pool_tpl;
		build_template(pool_tpl, pool_pre, stratum::kFullBytes);
		Hasher ph(1);
		ph.reset(pool_tpl);
		uint8_t pool_hash[32];
		ph.hash_exact(found_nonce, pool_hash);

		uint8_t mined[32];
		h.hash_exact(found_nonce, mined);
		check(memcmp(pool_hash, mined, 32) == 0,
		      "pool re-derives the same hash from the submission");
		check(hash_meets_target((const uint32_t *)pool_hash, job.target),
		      "the re-derived hash meets the target");

		// Negative coverage for the previous unspliced-solution bug, which
		// passed every structural check. Send the solution as the pool issued
		// it; the re-derived digest must differ from the mined digest.
		stratum::Job asSent = asPool;
		memcpy(asSent.solution, job.solution, sizeof(submitted));
		uint8_t unspliced_pre[stratum::kFullBytes];
		asSent.build_preimage(unspliced_pre);
		Template unspliced_tpl;
		build_template(unspliced_tpl, unspliced_pre, stratum::kFullBytes);
		Hasher uh(1);
		uh.reset(unspliced_tpl);
		uint8_t unspliced_hash[32];
		uh.hash_exact(found_nonce, unspliced_hash);
		check(memcmp(unspliced_hash, mined, 32) != 0,
		      "an unspliced solution re-derives differently (the old bug)");
	}

	if (found) {
		client.submit(job.serial, found_nonce, 0);
		for (int i = 0; i < 100; ++i) {
			if (client.stats().submitted)
				break;
			usleep(50000);
		}
		check(client.stats().submitted == 1, "share submitted");

		for (int i = 0; i < 100; ++i) {
			if (client.stats().accepted || client.stats().rejected ||
			    client.stats().stale)
				break;
			usleep(50000);
		}
		const uint64_t a = client.stats().accepted;
		const uint64_t r = client.stats().rejected;
		const uint64_t s = client.stats().stale;
		printf("  accounting: accepted %llu rejected %llu stale %llu\n",
		       (unsigned long long)a, (unsigned long long)r, (unsigned long long)s);
		check(a + r + s == 1, "exactly one share accounted");
	}

	client.stop();
	printf("\n%d failure(s)\n", fails);
	return fails ? 1 : 0;
}
