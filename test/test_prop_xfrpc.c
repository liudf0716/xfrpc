// SPDX-License-Identifier: GPL-3.0-only
/*
 * Universal-quantified, bug-derived property test suite for xfrpc.
 *
 * Every property executes >= 250 randomized trials with deterministic seed logging
 * (--seed <val> or XFRPC_PROP_SEED=<val>).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#ifdef HAVE_NGTCP2
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include "quic_transport.h"
#endif

#include "aead_stream.h"
#include "client.h"
#include "commandline.h"
#include "common.h"
#include "config.h"
#include "control.h"
#include "crypto.h"
#include "crypto_stream.h"
#include "../debug.h"
#include "ini.h"
#include "login.h"
#include "mongoose.h"
#include "msg.h"
#include "plugins/https2http.h"
#include "plugins/std_plugins.h"
#include "proxy.h"
#include "quic_client_transport.h"
#include "tcpmux.h"
#include "toml_parser.h"
#include "utils.h"
#include "vendor/snappy/snappy.h"
#include "wire_v2.h"
#include "ws_transport.h"

struct frp_coder *clone_coder(const struct frp_coder *coder);

#define PROP_TRIALS 250
#define PROP_FUZZ_TRIALS 300

/* ========================================================================
 * Deterministic PRNG (SplitMix64 + xorshift64*)
 * ======================================================================== */
static uint64_t g_seed = 0x5a17c0de20261206ULL;
static uint64_t g_rng_state = 0;

static uint64_t splitmix64(uint64_t *x)
{
	uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

static void rng_seed(uint64_t seed)
{
	g_seed = seed;
	uint64_t s = seed;
	g_rng_state = splitmix64(&s);
	if (g_rng_state == 0)
		g_rng_state = 0xdeadbeefcafebabeULL;
}

static uint64_t rng_u64(void)
{
	uint64_t x = g_rng_state;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	g_rng_state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(void)
{
	return (uint32_t)(rng_u64() >> 32);
}

static size_t rng_range(size_t lo, size_t hi)
{
	if (lo >= hi)
		return lo;
	return lo + (size_t)(rng_u64() % (uint64_t)(hi - lo + 1));
}

static void rng_bytes(uint8_t *buf, size_t len)
{
	size_t i = 0;
	while (i < len) {
		uint64_t v = rng_u64();
		size_t take = (len - i) < 8 ? (len - i) : 8;
		memcpy(buf + i, &v, take);
		i += take;
	}
}

static void rng_alnum_str(char *buf, size_t min_len, size_t max_len)
{
	static const char alphabet[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
	size_t len = rng_range(min_len, max_len);
	for (size_t i = 0; i < len; i++)
		buf[i] = alphabet[rng_u32() % (sizeof(alphabet) - 1)];
	buf[len] = '\0';
}

static void rng_ascii_printable(char *buf, size_t min_len, size_t max_len)
{
	size_t len = rng_range(min_len, max_len);
	for (size_t i = 0; i < len; i++) {
		char c = (char)rng_range(33, 126);
		if (c == '"' || c == '\\')
			c = '_';
		buf[i] = c;
	}
	buf[len] = '\0';
}

static int bind_ephemeral_tcp_loopback(uint16_t *out_port)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	int one = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	socklen_t slen = sizeof(sin);
	assert(getsockname(fd, (struct sockaddr *)&sin, &slen) == 0);
	assert(listen(fd, 16) == 0);
	*out_port = ntohs(sin.sin_port);
	return fd;
}

static uint64_t fnv1a_hash_buf(const uint8_t *buf, size_t len)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		h ^= buf[i];
		h *= 1099511628211ULL;
	}
	return h;
}

/* ========================================================================
 * 1. wire_v2 64-bit length encoding/decoding & boundary checks
 *    Commits: e87e06e (64-bit shift), 2c1c50c (P0 64-bit len truncation),
 *             179662a (wire_v2)
 * ======================================================================== */
static void prop_wire_v2_length_and_framing(void)
{
	static const enum msg_type valid_types[18] = {
		TypeLogin, TypeLoginResp, TypeNewProxy, TypeNewProxyResp,
		TypeCloseProxy, TypeNewWorkConn, TypeReqWorkConn, TypeStartWorkConn,
		TypeNewVisitorConn, TypeNewVisitorConnResp, TypePing, TypePong,
		TypeUDPPacket, TypeNatHoleVisitor, TypeNatHoleClient,
		TypeNatHoleResp, TypeNatHoleSid, TypeNatHoleReport
	};

	uint8_t *payload = malloc(65536 + 16);
	assert(payload != NULL);

	for (int t = 0; t < PROP_FUZZ_TRIALS; t++) {
		/* A. 64-bit ntoh64/hton64 bijectivity, including high-32-bit values */
		uint64_t v64 = rng_u64();
		if (t % 3 == 0)
			v64 |= (1ULL << rng_range(32, 63));
		assert(ntoh64(hton64(v64)) == v64);
		assert(hton64(ntoh64(v64)) == v64);

		/* B. wire_v2_encode_frame / wire_v2_parse_frame round-trip & bounds */
		uint32_t plen;
		if (t % 15 == 0)
			plen = 0;
		else if (t % 15 == 1)
			plen = 65536;
		else
			plen = (uint32_t)rng_range(1, 65536);

		uint16_t ftype = (uint16_t)rng_u32();
		rng_bytes(payload, plen);

		uint8_t *frame = NULL;
		size_t flen = 0;
		assert(wire_v2_encode_frame(ftype, payload, plen, &frame, &flen) == 0);
		assert(flen == (size_t)plen + 8);

		uint16_t out_type = 0;
		const uint8_t *out_pl = NULL;
		uint32_t out_plen = 0;
		int consumed = wire_v2_parse_frame(frame, flen, &out_type, &out_pl, &out_plen);
		assert(consumed == (int)flen);
		assert(out_type == ftype);
		assert(out_plen == plen);
		if (plen > 0)
			assert(memcmp(out_pl, payload, plen) == 0);

		/* Truncated prefix must return 0 (incomplete) */
		size_t cut = rng_range(0, flen - 1);
		assert(wire_v2_parse_frame(frame, cut, &out_type, &out_pl, &out_plen) == 0);

		/* Non-zero flags must fail with -1 */
		uint8_t bad_flags_hdr[8];
		memcpy(bad_flags_hdr, frame, 8);
		uint16_t bad_flags = (uint16_t)rng_range(1, 65535);
		bad_flags_hdr[2] = (uint8_t)(bad_flags >> 8);
		bad_flags_hdr[3] = (uint8_t)bad_flags;
		assert(wire_v2_parse_frame(bad_flags_hdr, sizeof(bad_flags_hdr),
					   &out_type, &out_pl, &out_plen) == -1);

		/* Oversized payload > 64 KiB must fail with -1 */
		uint32_t big_len = (uint32_t)rng_range(65537, 0x7fffffffU);
		uint8_t big_hdr[8] = {
			frame[0], frame[1], 0, 0,
			(uint8_t)(big_len >> 24), (uint8_t)(big_len >> 16),
			(uint8_t)(big_len >> 8), (uint8_t)big_len
		};
		assert(wire_v2_parse_frame(big_hdr, sizeof(big_hdr),
					   &out_type, &out_pl, &out_plen) == -1);
		free(frame);

		/* B2. wire_v2_encode_frame / encode_message overflow & NULL-guard rejection (INV-XFRPC-02) */
		uint8_t *bad_frame = NULL;
		size_t bad_flen = 0;
		uint32_t over_plen = (t % 3 == 0)
			? (0xFFFFFFF8U + (uint32_t)(t % 8)) /* 32-bit 8+plen wraparound danger zone */
			: ((t % 3 == 1)
			   ? (WIRE_V2_MAX_PAYLOAD + 1U)
			   : (uint32_t)rng_range(WIRE_V2_MAX_PAYLOAD + 1U, 0xFFFFFFF7U));
		assert(wire_v2_encode_frame(ftype, payload, over_plen, &bad_frame, &bad_flen) == -1);
		assert(bad_frame == NULL && bad_flen == 0);
		assert(wire_v2_encode_frame(ftype, NULL, (uint32_t)rng_range(1, WIRE_V2_MAX_PAYLOAD),
					    &bad_frame, &bad_flen) == -1);
		assert(wire_v2_encode_frame(ftype, payload, 1, NULL, &bad_flen) == -1);
		assert(wire_v2_encode_frame(ftype, payload, 1, &bad_frame, NULL) == -1);
		/* Zero-length payload with NULL pointer is valid and produces an 8-byte header frame */
		uint8_t *empty_frame = NULL;
		size_t empty_flen = 0;
		assert(wire_v2_encode_frame(ftype, NULL, 0, &empty_frame, &empty_flen) == 0);
		assert(empty_frame != NULL && empty_flen == 8);
		free(empty_frame);

		size_t bad_jlen = (t & 1) ? ((size_t)WIRE_V2_MAX_PAYLOAD - 1U) : SIZE_MAX;
		assert(wire_v2_encode_message(TypeLogin, (const char *)payload, bad_jlen,
					      &bad_frame, &bad_flen) == -1);
		assert(wire_v2_encode_message(TypeLogin, NULL, 16, &bad_frame, &bad_flen) == -1);
		assert(wire_v2_payload_to_v1(NULL, 4, &bad_frame, &bad_flen) == -1);
		assert(wire_v2_payload_to_v1(payload, 4, NULL, &bad_flen) == -1);
		assert(wire_v2_payload_to_v1(payload, 4, &bad_frame, NULL) == -1);

		/* C. wire_v2_encode_message <-> wire_v2_payload_to_v1 */
		enum msg_type mt = valid_types[rng_u32() % 18];
		size_t jlen = rng_range(0, 4096);
		rng_bytes(payload, jlen);
		uint8_t *mframe = NULL;
		size_t mflen = 0;
		assert(wire_v2_encode_message(mt, (const char *)payload, jlen, &mframe, &mflen) == 0);
		assert(wire_v2_parse_frame(mframe, mflen, &out_type, &out_pl, &out_plen) == (int)mflen);
		assert(out_type == WIRE_V2_FRAME_MESSAGE);
		assert(out_plen == (uint32_t)(2 + jlen));

		uint8_t *v1 = NULL;
		size_t v1_len = 0;
		assert(wire_v2_payload_to_v1(out_pl, out_plen, &v1, &v1_len) == 0);
		assert(v1_len == sizeof(struct msg_hdr) + jlen);
		struct msg_hdr *mh = (struct msg_hdr *)v1;
		assert((enum msg_type)mh->type == mt);
		assert(msg_ntoh(mh->length) == (uint64_t)jlen);
		if (jlen > 0)
			assert(memcmp(mh->data, payload, jlen) == 0);
		free(v1);
		free(mframe);

		/* Reject unmapped msg_type and short/unknown v2 message payload */
		assert(wire_v2_encode_message(TypeNatHoleClientDetectOK, "{}", 2, &mframe, &mflen) == -1);
		uint8_t bad_pl[2] = { 0, 0 };
		assert(wire_v2_payload_to_v1(bad_pl, 1, &v1, &v1_len) == -1);
		assert(wire_v2_payload_to_v1(bad_pl, 2, &v1, &v1_len) == -1);

		/* D. wire_v2_hash_transcript 64-bit length framing & sensitivity */
		size_t ch_len = rng_range(1, 512);
		size_t sh_len = rng_range(1, 512);
		uint8_t ch[512], sh[512];
		rng_bytes(ch, ch_len);
		rng_bytes(sh, sh_len);
		uint8_t d1[32], d2[32], d_swap[32], d_len[32];
		wire_v2_hash_transcript(ch, ch_len, sh, sh_len, d1);
		wire_v2_hash_transcript(ch, ch_len, sh, sh_len, d2);
		assert(memcmp(d1, d2, 32) == 0);
		/* Flip 1 random bit in ch or sh */
		if (t & 1) {
			size_t idx = rng_range(0, ch_len - 1);
			ch[idx] ^= (uint8_t)(1U << rng_range(0, 7));
			wire_v2_hash_transcript(ch, ch_len, sh, sh_len, d2);
			ch[idx] ^= (uint8_t)(1U << rng_range(0, 7)); /* restore not needed below */
		} else {
			size_t idx = rng_range(0, sh_len - 1);
			sh[idx] ^= (uint8_t)(1U << rng_range(0, 7));
			wire_v2_hash_transcript(ch, ch_len, sh, sh_len, d2);
		}
		assert(memcmp(d1, d2, 32) != 0);
		/* Length change by 1 byte changes digest */
		wire_v2_hash_transcript(ch, ch_len, sh, sh_len - 1, d_len);
		assert(memcmp(d1, d_len, 32) != 0);
		if (ch_len != sh_len || memcmp(ch, sh, ch_len) != 0) {
			wire_v2_hash_transcript(sh, sh_len, ch, ch_len, d_swap);
			assert(memcmp(d1, d_swap, 32) != 0);
		}

		/* E. ClientHello / ServerHello JSON builder & parser */
		const char *transports[4] = { "tcp", "kcp", "quic", "websocket" };
		uint8_t *chj = NULL;
		size_t chj_len = 0;
		assert(wire_v2_build_client_hello_json(transports[t % 4], t & 1, (t >> 1) & 1,
						       &chj, &chj_len) == 0);
		assert(chj != NULL && chj_len > 20);
		free(chj);

		char alg[64] = {0}, errbuf[128] = {0};
		const char *ok_sh = "{\"selected\":{\"crypto\":{\"algorithm\":\"aes-256-gcm\"}}}";
		assert(wire_v2_parse_server_hello_json((const uint8_t *)ok_sh, strlen(ok_sh),
						       alg, sizeof(alg), errbuf, sizeof(errbuf)) == 0);
		assert(strcmp(alg, WIRE_V2_ALG_AES256GCM) == 0);

		char bad_alg[64];
		rng_alnum_str(bad_alg, 3, 16);
		char bad_sh[192];
		int bl = snprintf(bad_sh, sizeof(bad_sh),
				  "{\"selected\":{\"crypto\":{\"algorithm\":\"%s\"}}}", bad_alg);
		assert(wire_v2_parse_server_hello_json((const uint8_t *)bad_sh, (size_t)bl,
						       alg, sizeof(alg), errbuf, sizeof(errbuf)) == -1);

		char err_sh[192];
		bl = snprintf(err_sh, sizeof(err_sh), "{\"error\":\"err-%s\"}", bad_alg);
		assert(wire_v2_parse_server_hello_json((const uint8_t *)err_sh, (size_t)bl,
						       alg, sizeof(alg), errbuf, sizeof(errbuf)) == -1);
		assert(strstr(errbuf, bad_alg) != NULL);

		/* F. control.c 64-bit forged msg_hdr.length safety (v1 pre-login) */
		char tmp_ini[128];
		snprintf(tmp_ini, sizeof(tmp_ini), "/tmp/xfrpc_prop_v2_%d.ini", getpid());
		FILE *fp = fopen(tmp_ini, "w");
		assert(fp != NULL);
		fprintf(fp, "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n");
		fclose(fp);
		load_config(tmp_ini);
		unlink(tmp_ini);
		control_set_logged_in_for_test(0);

		uint8_t forged[64];
		rng_bytes(forged, sizeof(forged));
		struct msg_hdr *fmh = (struct msg_hdr *)forged;
		fmh->type = TypeLoginResp;
		/* Test high-bit 64-bit length that truncates to small 32-bit int */
		uint64_t trunc_trap = ((uint64_t)rng_range(1, 0xffffffffU) << 32) |
				      (uint64_t)rng_range(1, 32);
		fmh->length = msg_hton(trunc_trap);
		handle_frps_msg(forged, (int)sizeof(forged), NULL);
		free_all_proxy_services();
		free_common_config();
	}

	free(payload);
	printf("PASS: prop_wire_v2_length_and_framing (%d trials)\n", PROP_FUZZ_TRIALS);
}

/* ========================================================================
 * 2. aead_stream arbitrary chunking, tamper detection, nonce uniqueness
 *    Commits: 2c1c50c (chunk > AEAD_MAX_PAYLOAD), 179662a
 * ======================================================================== */
static void prop_aead_stream_chunk_tamper_nonce(void)
{
	uint64_t *nonce_hashes = calloc(PROP_TRIALS, sizeof(uint64_t));
	uint8_t *nonces = calloc(PROP_TRIALS, AEAD_GCM_NONCE_SIZE);
	assert(nonce_hashes && nonces);

	for (int t = 0; t < PROP_TRIALS; t++) {
		uint8_t key[AEAD_KEY_SIZE];
		rng_bytes(key, sizeof(key));

		/* Verify derive_v2_control_keys direction separation & sensitivity */
		uint8_t tok[64], tr[32], c2s[AEAD_KEY_SIZE], s2c[AEAD_KEY_SIZE];
		size_t tok_len = rng_range(1, sizeof(tok));
		rng_bytes(tok, tok_len);
		rng_bytes(tr, sizeof(tr));
		assert(derive_v2_control_keys(tok, tok_len, tr, WIRE_V2_ALG_AES256GCM, c2s, s2c) == 0);
		assert(memcmp(c2s, s2c, AEAD_KEY_SIZE) != 0);

		uint8_t tr2[32];
		memcpy(tr2, tr, sizeof(tr2));
		tr2[rng_range(0, 31)] ^= 0x01;
		uint8_t c2s_b[AEAD_KEY_SIZE], s2c_b[AEAD_KEY_SIZE];
		assert(derive_v2_control_keys(tok, tok_len, tr2, WIRE_V2_ALG_AES256GCM, c2s_b, s2c_b) == 0);
		assert(memcmp(c2s, c2s_b, AEAD_KEY_SIZE) != 0);

		struct aead_writer w;
		struct aead_reader r;
		assert(aead_writer_init(&w, key) == 0);
		assert(aead_reader_init(&r, key) == 0);

		/* Nonce uniqueness across all trials */
		memcpy(nonces + (size_t)t * AEAD_GCM_NONCE_SIZE, w.stream_nonce, AEAD_GCM_NONCE_SIZE);
		nonce_hashes[t] = fnv1a_hash_buf(w.stream_nonce, AEAD_GCM_NONCE_SIZE);
		for (int prev = 0; prev < t; prev++) {
			if (nonce_hashes[prev] == nonce_hashes[t]) {
				assert(memcmp(nonces + (size_t)prev * AEAD_GCM_NONCE_SIZE,
					      w.stream_nonce, AEAD_GCM_NONCE_SIZE) != 0);
			}
		}

		/* Multi-seal stream covering > AEAD_MAX_PAYLOAD (65536) */
		size_t n_seals = rng_range(1, 3);
		size_t total_pt = 0;
		uint8_t *all_pt = NULL;
		size_t total_ct = 0;
		uint8_t *all_ct = NULL;

		for (size_t s = 0; s < n_seals; s++) {
			size_t pt_len;
			if (s == 0 && (t % 10 == 0))
				pt_len = 65536;
			else if (s == 0 && (t % 10 == 1))
				pt_len = 65537;
			else if (s == 0 && (t % 10 == 2))
				pt_len = rng_range(65538, 140000);
			else
				pt_len = rng_range(1, 4096);

			uint8_t *pt = malloc(pt_len);
			assert(pt != NULL);
			rng_bytes(pt, pt_len);

			uint8_t *ct = NULL;
			size_t ct_len = 0;
			assert(aead_writer_seal(&w, pt, pt_len, &ct, &ct_len) == 0);
			assert(ct != NULL && ct_len > pt_len);

			all_pt = realloc(all_pt, total_pt + pt_len);
			assert(all_pt != NULL);
			memcpy(all_pt + total_pt, pt, pt_len);
			total_pt += pt_len;

			all_ct = realloc(all_ct, total_ct + ct_len);
			assert(all_ct != NULL);
			memcpy(all_ct + total_ct, ct, ct_len);
			total_ct += ct_len;

			free(pt);
			free(ct);
		}

		/* Zero-length seal must fail */
		uint8_t *dummy_out = NULL;
		size_t dummy_len = 0;
		assert(aead_writer_seal(&w, (const uint8_t *)"x", 0, &dummy_out, &dummy_len) == -1);

		/* Arbitrary split feeding into aead_reader */
		size_t off = 0;
		while (off < total_ct) {
			size_t step = (off < 20) ? rng_range(1, 7) : rng_range(1, 2048);
			if (step > total_ct - off)
				step = total_ct - off;
			assert(aead_reader_feed(&r, all_ct + off, step) == 0);
			off += step;
		}
		assert(r.pt_len == total_pt);
		assert(memcmp(r.pt_buf, all_pt, total_pt) == 0);
		assert(r.frame_count == w.frame_count);

		/* Tamper detection: flip 1 random bit in ciphertext/tag/nonce */
		uint8_t *tampered = malloc(total_ct + 65536);
		assert(tampered != NULL);
		memcpy(tampered, all_ct, total_ct);
		/* Pick any byte after the 4-byte first frame length or in the 12B stream nonce */
		size_t flip_pos = (t % 4 == 0) ? rng_range(0, AEAD_GCM_NONCE_SIZE - 1)
					       : rng_range(AEAD_GCM_NONCE_SIZE + 4, total_ct - 1);
		tampered[flip_pos] ^= (uint8_t)(1U << rng_range(0, 7));

		struct aead_reader bad_r;
		assert(aead_reader_init(&bad_r, key) == 0);
		assert(aead_reader_feed(&bad_r, tampered, total_ct) == -1);
		aead_reader_free(&bad_r);

		/* Invalid frame length (< 16 or > AEAD_MAX_PAYLOAD + 16) */
		struct aead_reader bad_len_r;
		assert(aead_reader_init(&bad_len_r, key) == 0);
		memcpy(tampered, all_ct, AEAD_GCM_NONCE_SIZE + 4);
		uint32_t bad_fl = (t & 1) ? (uint32_t)rng_range(0, AEAD_GCM_TAG_SIZE - 1)
					  : (uint32_t)rng_range(AEAD_MAX_PAYLOAD + AEAD_GCM_TAG_SIZE + 1,
								0x7fffffffU);
		tampered[AEAD_GCM_NONCE_SIZE + 0] = (uint8_t)(bad_fl >> 24);
		tampered[AEAD_GCM_NONCE_SIZE + 1] = (uint8_t)(bad_fl >> 16);
		tampered[AEAD_GCM_NONCE_SIZE + 2] = (uint8_t)(bad_fl >> 8);
		tampered[AEAD_GCM_NONCE_SIZE + 3] = (uint8_t)bad_fl;
		assert(aead_reader_feed(&bad_len_r, tampered, AEAD_GCM_NONCE_SIZE + 4) == -1);
		aead_reader_free(&bad_len_r);

		free(tampered);
		free(all_pt);
		free(all_ct);
		aead_writer_free(&w);
		aead_reader_free(&r);
	}

	free(nonce_hashes);
	free(nonces);
	printf("PASS: prop_aead_stream_chunk_tamper_nonce (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 3. crypto_stream & crypto.c IV uniqueness, PBKDF2 "frp" salt, chunking
 *    Commits: ffc8f66, 82968bc, cd87e12, 87446f2, 2b29e63, b7887bc, 012f0fc
 * ======================================================================== */
static void prop_crypto_stream_and_coder_iv(void)
{
	uint8_t *ivs = calloc(PROP_TRIALS, 16);
	assert(ivs != NULL);

	for (int t = 0; t < PROP_TRIALS; t++) {
		char tok[513];
		size_t tok_len = rng_range(0, 512);
		for (size_t i = 0; i < tok_len; i++)
			tok[i] = (char)rng_range(1, 126);
		tok[tok_len] = '\0';

		uint8_t derived[16] = {0}, ref_key[16] = {0};
		assert(crypto_derive_key(tok, derived) == 0);
		assert(PKCS5_PBKDF2_HMAC_SHA1(tok, (int)tok_len,
					      (const unsigned char *)"frp", 3,
					      64, 16, ref_key) == 1);
		assert(memcmp(derived, ref_key, 16) == 0);

		struct crypto_ctx *w = crypto_ctx_new_writer(derived);
		struct crypto_ctx *r = crypto_ctx_new_reader(derived);
		assert(w && r);

		uint8_t iv[16] = {0};
		assert(crypto_get_iv(w, iv) == 0);
		uint8_t zeros[16] = {0};
		assert(memcmp(iv, zeros, 16) != 0);
		memcpy(ivs + (size_t)t * 16, iv, 16);
		for (int prev = 0; prev < t; prev++)
			assert(memcmp(ivs + (size_t)prev * 16, iv, 16) != 0);

		assert(crypto_set_iv(r, iv) == 0);
		assert(crypto_reader_iv_received(r) == 1);

		size_t len = rng_range(1, 8192);
		uint8_t *plain = malloc(len);
		uint8_t *work = malloc(len);
		assert(plain && work);
		rng_bytes(plain, len);
		memcpy(work, plain, len);

		/* Encrypt with random chunk splits */
		size_t off = 0;
		while (off < len) {
			size_t chunk = rng_range(1, 1024);
			if (chunk > len - off)
				chunk = len - off;
			assert(crypto_encrypt(w, work + off, chunk) == 0);
			off += chunk;
		}
		/* Decrypt with DIFFERENT random chunk splits */
		off = 0;
		while (off < len) {
			size_t chunk = rng_range(1, 777);
			if (chunk > len - off)
				chunk = len - off;
			assert(crypto_decrypt(r, work + off, chunk) == 0);
			off += chunk;
		}
		assert(memcmp(work, plain, len) == 0);
		free(plain);
		free(work);
		crypto_ctx_free(w);
		crypto_ctx_free(r);

		/* crypto.c: init_main_decoder + init_main_encoder must NEVER reuse IV */
		char tmp_ini[128];
		snprintf(tmp_ini, sizeof(tmp_ini), "/tmp/xfrpc_prop_cry_%d.ini", getpid());
		FILE *fp = fopen(tmp_ini, "w");
		assert(fp != NULL);
		fprintf(fp, "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\ntoken = %s\n", tok);
		fclose(fp);
		load_config(tmp_ini);
		unlink(tmp_ini);

		uint8_t srv_iv[16];
		rng_bytes(srv_iv, sizeof(srv_iv));
		struct frp_coder *dec = init_main_decoder(srv_iv);
		struct frp_coder *enc = init_main_encoder();
		assert(dec && enc);
		assert(memcmp(enc->iv, dec->iv, 16) != 0);

		/* Interleaved dual coders + per-packet IV */
		struct frp_coder *c_enc = new_coder(tok, "frp");
		struct frp_coder *c_dec = clone_coder(c_enc);
		assert(c_enc && c_dec);
		for (int k = 0; k < 2; k++) {
			size_t plen = rng_range(1, 512);
			uint8_t *p = malloc(plen);
			assert(p != NULL);
			rng_bytes(p, plen);
			uint8_t *ce = NULL, *cd = NULL;
			size_t el = encrypt_data(p, plen, c_enc, &ce);
			assert(el == plen && ce != NULL);
			size_t dl = decrypt_data(ce, el, c_dec, &cd);
			assert(dl == plen && memcmp(cd, p, plen) == 0);
			free(ce);
			free(cd);

			uint8_t pkt_iv[16];
			rng_bytes(pkt_iv, sizeof(pkt_iv));
			el = encrypt_data_with_iv(p, plen, c_enc, pkt_iv, &ce);
			assert(el == plen);
			dl = decrypt_data_with_iv(ce, el, c_dec, pkt_iv, &cd);
			assert(dl == plen && memcmp(cd, p, plen) == 0);
			free(ce);
			free(cd);
			free(p);
		}
		free_encoder(c_enc);
		free_encoder(c_dec);
		free_crypto_resources();
		free_all_proxy_services();
		free_common_config();
	}

	free(ivs);
	printf("PASS: prop_crypto_stream_and_coder_iv (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 4. snappy compress/decompress & Snappy Framing Format round-trip & limits
 *    Commits: ffc8f66, 8da7a67, e5402de, 93601ee, cd87e12
 * ======================================================================== */
static void prop_snappy_compress_and_framing(void)
{
	for (int t = 0; t < PROP_TRIALS; t++) {
		size_t len;
		if (t % 12 == 0)
			len = 65536;
		else if (t % 12 == 1)
			len = 65537;
		else if (t % 12 == 2)
			len = rng_range(65538, 135000);
		else
			len = rng_range(1, 16384);

		uint8_t *in = malloc(len);
		assert(in != NULL);

		int profile = t % 4;
		if (profile == 0) {
			/* Highly compressible repetitive bytes */
			uint8_t fill = (uint8_t)rng_u32();
			memset(in, fill, len);
		} else if (profile == 1) {
			/* Semi-compressible mixed blocks */
			size_t pos = 0;
			while (pos < len) {
				size_t run = rng_range(1, 128);
				if (run > len - pos)
					run = len - pos;
				if (rng_u32() & 1)
					memset(in + pos, (uint8_t)rng_u32(), run);
				else
					rng_bytes(in + pos, run);
				pos += run;
			}
		} else {
			/* Incompressible random bytes */
			rng_bytes(in, len);
		}

		/* A. Raw Snappy round-trip + undersized output check + corruption check */
		size_t max_c = snappy_max_compressed_length(len);
		uint8_t *comp = malloc(max_c);
		uint8_t *decomp = malloc(len);
		assert(comp && decomp);
		size_t clen = 0, dlen = 0;
		assert(xfrpc_compress(in, len, comp, &clen) == 0);
		assert(clen > 0 && clen <= max_c);
		assert(xfrpc_decompress(comp, clen, decomp, len, &dlen) == 0);
		assert(dlen == len && memcmp(decomp, in, len) == 0);

		/* Output buffer too small by 1 byte must fail cleanly */
		assert(xfrpc_decompress(comp, clen, decomp, len - 1, &dlen) == -1);

		/* Corrupting compressed payload (past varint header) rejected or size mismatch */
		if (clen > 4) {
			size_t bad_idx = rng_range(2, clen - 1);
			comp[bad_idx] ^= 0xffU;
			/* Note: raw snappy uncompressed literal bytes could still decompress to wrong content
			 * without CRC, whereas framing format has CRC/structure checks; just ensure no crash/OOB */
			(void)xfrpc_decompress(comp, clen, decomp, len, &dlen);
		}
		free(comp);
		free(decomp);

		/* B. Snappy Framing Format round-trip with arbitrary feed chunking & skippable chunks */
		struct evbuffer *framed = evbuffer_new();
		struct evbuffer *feed = evbuffer_new();
		struct evbuffer *out = evbuffer_new();
		assert(framed && feed && out);

		int hdr_sent = 0;
		assert(xfrpc_snappy_frame_encode(in, len, &hdr_sent, framed) == 0);
		assert(hdr_sent == 1);

		/* Inject a skippable chunk (0x80..0xfe) and empty uncompressed chunk */
		uint8_t skip_type = (uint8_t)rng_range(0x80, 0xfe);
		uint8_t skip_len = (uint8_t)rng_range(0, 16);
		uint8_t skip_buf[4 + 16];
		skip_buf[0] = skip_type;
		skip_buf[1] = skip_len;
		skip_buf[2] = 0;
		skip_buf[3] = 0;
		rng_bytes(skip_buf + 4, skip_len);
		evbuffer_add(framed, skip_buf, (size_t)(4 + skip_len));

		uint8_t empty_uncomp[4] = { 0x01, 4, 0, 0 };
		uint8_t crc_pad[4] = { 0, 0, 0, 0 };
		evbuffer_add(framed, empty_uncomp, 4);
		evbuffer_add(framed, crc_pad, 4);

		size_t total_f = evbuffer_get_length(framed);
		uint8_t *fbytes = malloc(total_f);
		assert(fbytes != NULL);
		evbuffer_remove(framed, fbytes, total_f);

		size_t pos = 0;
		while (pos < total_f) {
			size_t step = (pos < 20) ? rng_range(1, 5) : rng_range(1, 2048);
			if (step > total_f - pos)
				step = total_f - pos;
			evbuffer_add(feed, fbytes + pos, step);
			assert(xfrpc_snappy_frame_decode(feed, out) == 0);
			pos += step;
		}
		assert(evbuffer_get_length(feed) == 0);
		assert(evbuffer_get_length(out) == len);
		uint8_t *got = evbuffer_pullup(out, (ev_ssize_t)len);
		assert(got && memcmp(got, in, len) == 0);

		/* C. Reject invalid framing headers (chunk_len > 76496, chunk_len < 4, bad type) */
		struct evbuffer *bad = evbuffer_new();
		struct evbuffer *bad_out = evbuffer_new();
		uint32_t bad_clen = (uint32_t)rng_range(76497, 0xffffffU);
		uint8_t bad_hdr[4] = {
			0x00,
			(uint8_t)(bad_clen & 0xff),
			(uint8_t)((bad_clen >> 8) & 0xff),
			(uint8_t)((bad_clen >> 16) & 0xff)
		};
		evbuffer_add(bad, bad_hdr, 4);
		assert(xfrpc_snappy_frame_decode(bad, bad_out) == -1);
		evbuffer_free(bad);

		bad = evbuffer_new();
		uint8_t bad_type_hdr[8] = { (uint8_t)rng_range(0x02, 0x7f), 4, 0, 0, 0, 0, 0, 0 };
		evbuffer_add(bad, bad_type_hdr, 8);
		assert(xfrpc_snappy_frame_decode(bad, bad_out) == -1);
		evbuffer_free(bad);

		bad = evbuffer_new();
		uint8_t short_len = (uint8_t)rng_range(0, 3);
		uint8_t bad_short_hdr[4] = { (uint8_t)(t & 1), short_len, 0, 0 };
		evbuffer_add(bad, bad_short_hdr, 4);
		assert(xfrpc_snappy_frame_decode(bad, bad_out) == -1);
		evbuffer_free(bad);
		evbuffer_free(bad_out);

		free(fbytes);
		evbuffer_free(framed);
		evbuffer_free(feed);
		evbuffer_free(out);
		free(in);
	}

	printf("PASS: prop_snappy_compress_and_framing (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 5. TOML/INI config parser fuzz/malformed-input safety & config rules
 *    Commits: 7e00296, fdb2b1a, 0aef9fb, 29d9950, 1fbb0b6, 2b00441,
 *             389fa20, a1da78d, 2c1c50c, a401c84, cd87e12
 * ======================================================================== */
struct ini_fuzz_state {
	size_t count;
};

static int prop_ini_handler(void *user, const char *section,
			    const char *name, const char *value)
{
	struct ini_fuzz_state *st = (struct ini_fuzz_state *)user;
	assert(section != NULL && name != NULL && value != NULL);
	/* Verify NUL termination and bounds */
	assert(strlen(section) < 50);
	assert(strlen(name) < INI_MAX_LINE);
	assert(strlen(value) < INI_MAX_LINE);
	st->count++;
	return 1;
}

struct mem_reader_ctx {
	const char *buf;
	size_t len;
	size_t pos;
};

static char *mem_ini_reader(char *str, int num, void *stream)
{
	struct mem_reader_ctx *mc = (struct mem_reader_ctx *)stream;
	if (!mc || mc->pos >= mc->len || num <= 1)
		return NULL;
	size_t out = 0;
	while (mc->pos < mc->len && (int)out < num - 1) {
		char c = mc->buf[mc->pos++];
		str[out++] = c;
		if (c == '\n')
			break;
	}
	str[out] = '\0';
	return out > 0 ? str : NULL;
}

static void prop_toml_ini_fuzz_and_config_rules(void)
{
	char toml_path[128];
	snprintf(toml_path, sizeof(toml_path), "/tmp/xfrpc_prop_fuzz_%d.toml", getpid());

	/* A. Malformed / fuzzed TOML inputs (300 trials) */
	for (int t = 0; t < PROP_FUZZ_TRIALS; t++) {
		size_t flen = rng_range(0, 2048);
		uint8_t *buf = malloc(flen + 1);
		assert(buf != NULL);
		if (t % 3 == 0) {
			/* Structural TOML fragments + random mutations */
			const char *seeds[] = {
				"[[proxies]]\nname = \"p\"\n[a.b.c]\n",
				"serverPort = 7000\nfoo = [1, 2, \"x\n",
				"[[[[[[[[[[[[[[[[[[\n",
				"a = { b = { c = \"unterminated\n",
				"k = '''multiline\n'''\n\"\"\"x\"\"\"\n",
				"\xef\xbb\xbf[common]\n[[visitors]]\n",
			};
			const char *s = seeds[t % 6];
			size_t sl = strlen(s);
			size_t copy = flen < sl ? flen : sl;
			memcpy(buf, s, copy);
			if (flen > copy)
				rng_bytes(buf + copy, flen - copy);
			/* Replace any NULs with random bytes or keep a few NULs */
			for (size_t i = 0; i < flen; i++) {
				if ((rng_u32() & 15) == 0)
					buf[i] = (uint8_t)rng_range(1, 127);
			}
		} else {
			rng_bytes(buf, flen);
		}
		FILE *f = fopen(toml_path, "wb");
		assert(f != NULL);
		if (flen > 0)
			fwrite(buf, 1, flen, f);
		fclose(f);
		free(buf);

		struct toml_doc *doc = NULL;
		if (xfrpc_toml_parse_file(toml_path, &doc) == 0 && doc != NULL) {
			void *root = xfrpc_toml_find_array_section(doc, "", -1);
			if (root) {
				(void)xfrpc_toml_get(root, "serverAddr");
				(void)xfrpc_toml_get(root, "serverPort");
				(void)xfrpc_toml_get_table_pairs(root, "metadatas");
			}
			int cnt = xfrpc_toml_count_array_sections(doc, "proxies");
			for (int i = 0; i < cnt && i < 8; i++) {
				void *sec = xfrpc_toml_find_array_section(doc, "proxies", i);
				if (sec) {
					(void)xfrpc_toml_get(sec, "name");
					(void)xfrpc_toml_get(sec, "type");
					(void)xfrpc_toml_get_table_pairs(sec, "requestHeaders.set");
				}
			}
			xfrpc_toml_doc_free(doc);
		}
	}

	/* B. Valid randomized TOML round-trip (250 trials) */
	for (int t = 0; t < PROP_TRIALS; t++) {
		char srv[32], pname[32], hdr_k[16], hdr_v[16];
		rng_alnum_str(srv, 3, 20);
		rng_alnum_str(pname, 3, 20);
		rng_alnum_str(hdr_k, 2, 12);
		rng_alnum_str(hdr_v, 2, 12);
		int port = (int)rng_range(1, 65535);
		int stime = (int)rng_range(0, 23);
		int etime = (int)rng_range(0, 23);
		const char *stypes[] = { "ssh", "rdp", "http", "https" };
		const char *st = stypes[t % 4];

		FILE *f = fopen(toml_path, "w");
		assert(f != NULL);
		fprintf(f,
			"serverAddr = \"%s\"\n"
			"serverPort = %d\n"
			"transport.tls.enable = %s\n\n"
			"[[proxies]]\n"
			"name = \"%s\"\n"
			"type = \"tcp\"\n"
			"localIP = \"127.0.0.1\"\n"
			"localPort = 8080\n"
			"remotePort = 9000\n"
			"serviceType = \"%s\"\n"
			"startTime = %d\n"
			"endTime = %d\n"
			"[proxies.requestHeaders.set]\n"
			"%s = \"%s\"\n",
			srv, port, (t & 1) ? "true" : "false",
			pname, st, stime, etime, hdr_k, hdr_v);
		fclose(f);

		struct toml_doc *doc = NULL;
		assert(xfrpc_toml_parse_file(toml_path, &doc) == 0 && doc != NULL);
		void *root = xfrpc_toml_find_array_section(doc, "", -1);
		assert(root != NULL);
		assert(strcmp(xfrpc_toml_get(root, "serverAddr"), srv) == 0);
		assert(atoi(xfrpc_toml_get(root, "serverPort")) == port);
		assert(strcmp(xfrpc_toml_get(root, "transport.tls.enable"), (t & 1) ? "1" : "0") == 0);
		assert(xfrpc_toml_count_array_sections(doc, "proxies") == 1);
		void *sec = xfrpc_toml_find_array_section(doc, "proxies", 0);
		assert(sec != NULL);
		assert(strcmp(xfrpc_toml_get(sec, "name"), pname) == 0);
		assert(strcmp(xfrpc_toml_get(sec, "serviceType"), st) == 0);
		assert(atoi(xfrpc_toml_get(sec, "startTime")) == stime);
		assert(atoi(xfrpc_toml_get(sec, "endTime")) == etime);
		const char *pairs = xfrpc_toml_get_table_pairs(sec, "requestHeaders.set");
		char expected[64];
		snprintf(expected, sizeof(expected), "%s=%s", hdr_k, hdr_v);
		assert(pairs && strcmp(pairs, expected) == 0);
		xfrpc_toml_doc_free(doc);
	}
	unlink(toml_path);

	/* C. Malformed / long-line INI fuzzing (300 trials) */
	for (int t = 0; t < PROP_FUZZ_TRIALS; t++) {
		size_t ilen = rng_range(0, 3072);
		char *ibuf = malloc(ilen + 1);
		assert(ibuf != NULL);
		for (size_t i = 0; i < ilen; i++) {
			static const char ini_chars[] =
				"abcdefghijklmnopqrstuvwxyz0123456789[]=:;# \t\r\n_-./";
			if (i == 0 && (t % 5 == 0) && ilen >= 3) {
				ibuf[0] = (char)0xEF;
				ibuf[1] = (char)0xBB;
				ibuf[2] = (char)0xBF;
				i = 2;
			} else if (t % 7 == 0) {
				/* High-byte UTF-8 / control bytes without NUL */
				uint8_t c = (uint8_t)rng_range(1, 255);
				ibuf[i] = (char)c;
			} else {
				ibuf[i] = ini_chars[rng_u32() % (sizeof(ini_chars) - 1)];
			}
		}
		ibuf[ilen] = '\0';

		struct mem_reader_ctx mc = { .buf = ibuf, .len = ilen, .pos = 0 };
		struct ini_fuzz_state st = { .count = 0 };
		(void)ini_parse_stream(mem_ini_reader, &mc, prop_ini_handler, &st);
		free(ibuf);
	}

	/* D. validate_proxy invariants across randomized service configurations (250 trials) */
	for (int t = 0; t < PROP_TRIALS; t++) {
		static const char *const ptypes[] = {
			"tcp", "udp", "socks5", "http", "https",
			"tcpmux", "stcp", "xtcp", "sudp", "invalid_type"
		};
		struct proxy_service ps;
		memset(&ps, 0, sizeof(ps));
		char pname[32], lip[16], dom[32], sk[32], upath[64], hr[32];
		rng_alnum_str(pname, 3, 20);
		snprintf(lip, sizeof(lip), "127.0.0.%u", (unsigned)rng_range(1, 254));
		rng_alnum_str(dom, 4, 16);
		rng_alnum_str(sk, 4, 16);
		snprintf(upath, sizeof(upath), "/tmp/%s.sock", pname);
		rng_alnum_str(hr, 4, 16);

		const char *pt = ptypes[t % 10];
		ps.proxy_name = pname;
		ps.proxy_type = (char *)pt;

		if (strcmp(pt, "invalid_type") == 0) {
			ps.local_ip = lip;
			ps.local_port = 8080;
			assert(validate_proxy(&ps) == 0);
		} else if (strcmp(pt, "socks5") == 0) {
			/* socks5 allowed without local_port, defaults remote_port */
			assert(validate_proxy(&ps) == 1);
			assert(ps.remote_port == DEFAULT_SOCKS5_PORT);
		} else if (strcmp(pt, "tcp") == 0 && (t % 5 == 0)) {
			/* unix_domain_socket allowed without local_port when plugin_unix_path set */
			ps.plugin = "unix_domain_socket";
			ps.plugin_unix_path = (t & 1) ? upath : NULL;
			int ok = validate_proxy(&ps);
			assert(ok == (ps.plugin_unix_path != NULL ? 1 : 0));
			free(ps.local_ip);
		} else if (strcmp(pt, "tcp") == 0 && (t % 5 == 1)) {
			/* telnetd gating via XFRPC_ENABLE_UNSAFE_PLUGINS */
			ps.plugin = "telnetd";
			int ok = validate_proxy(&ps);
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
			assert(ok == 1);
			free(ps.local_ip);
#else
			assert(ok == 0);
#endif
		} else if (strcmp(pt, "tcp") == 0 && (t % 5 == 2)) {
			/* https2http rejects control characters in host_header_rewrite */
			ps.plugin = "https2http";
			ps.local_ip = lip;
			ps.local_port = 80;
			char bad_hr[64];
			snprintf(bad_hr, sizeof(bad_hr), "%s%cbad", hr,
				 (t & 1) ? '\r' : (char)rng_range(1, 31));
			ps.plugin_host_header_rewrite = bad_hr;
			assert(validate_proxy(&ps) == 0);
		} else if (strcmp(pt, "http") == 0 || strcmp(pt, "https") == 0 || strcmp(pt, "tcpmux") == 0) {
			ps.local_ip = lip;
			ps.local_port = (int)rng_range(1, 65535);
			int mode = t % 3;
			if (mode == 0)
				ps.custom_domains = dom;
			else if (mode == 1)
				ps.subdomain = dom;
			else {
				ps.custom_domains = dom;
				ps.subdomain = dom;
			}
			assert(validate_proxy(&ps) == (mode == 2 ? 0 : 1));
		} else if (strcmp(pt, "stcp") == 0 || strcmp(pt, "xtcp") == 0 || strcmp(pt, "sudp") == 0) {
			ps.local_ip = lip;
			ps.local_port = (int)rng_range(1, 65535);
			ps.sk = (t & 1) ? sk : NULL;
			assert(validate_proxy(&ps) == (ps.sk ? 1 : 0));
		} else {
			ps.local_ip = lip;
			ps.local_port = (t & 1) ? (int)rng_range(1, 65535) : 0;
			assert(validate_proxy(&ps) == (ps.local_port > 0 ? 1 : 0));
		}
	}

	printf("PASS: prop_toml_ini_fuzz_and_config_rules (%d fuzz / %d config trials)\n",
	       PROP_FUZZ_TRIALS, PROP_TRIALS);
}

/* ========================================================================
 * 6. tcpmux stream/window accounting conservation & bounds
 *    Commits: 2c1c50c, 07f329e, 02617a6, 5330aaf, 93601ee, 1b8c8cc, b3b1a55
 * ======================================================================== */
static size_t g_tmux_cb_bytes = 0;

static void prop_tmux_dummy_cb(uint8_t *buf, int len, void *param)
{
	(void)buf;
	(void)param;
	if (len > 0)
		g_tmux_cb_bytes += (size_t)len;
}

static void prop_tcpmux_window_conservation_and_framing(void)
{
	/* Setup common config with tcp_mux = 1 BEFORE first tcp_mux_flag() call */
	char tmp_ini[128];
	snprintf(tmp_ini, sizeof(tmp_ini), "/tmp/xfrpc_prop_mux_%d.ini", getpid());
	FILE *fp = fopen(tmp_ini, "w");
	assert(fp != NULL);
	fprintf(fp, "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\ntcp_mux = true\n");
	fclose(fp);
	load_config(tmp_ini);
	unlink(tmp_ini);

	init_main_control();
	struct control *ctl = get_main_control();
	assert(ctl != NULL && ctl->connect_base != NULL);

	struct bufferevent *ctl_pair[2] = {NULL, NULL};
	assert(bufferevent_pair_new(ctl->connect_base, BEV_OPT_CLOSE_ON_FREE, ctl_pair) == 0);
	bufferevent_enable(ctl_pair[0], EV_READ | EV_WRITE);
	bufferevent_enable(ctl_pair[1], EV_READ | EV_WRITE);
	ctl->connect_bev = ctl_pair[0];

	for (int t = 0; t < PROP_TRIALS; t++) {
		/* A. Header encode & validate_tcp_mux_protocol */
		struct tcp_mux_header hdr;
		enum tcp_mux_type mtype = (enum tcp_mux_type)(rng_u32() % 4);
		enum tcp_mux_flag mflags = (enum tcp_mux_flag)(rng_u32() & 0x0f);
		uint32_t sid_raw = rng_u32();
		uint32_t len_raw = rng_u32();
		tcp_mux_encode(mtype, mflags, sid_raw, len_raw, &hdr);
		assert(hdr.version == 0);
		assert(hdr.type == (uint8_t)mtype);
		assert(ntohs(hdr.flags) == (uint16_t)mflags);
		assert(ntohl(hdr.stream_id) == sid_raw);
		assert(ntohl(hdr.length) == len_raw);
		assert(validate_tcp_mux_protocol(&hdr) == 1);

		hdr.version = (uint8_t)rng_range(1, 255);
		assert(validate_tcp_mux_protocol(&hdr) == 0);
		hdr.version = 0;
		hdr.type = (uint8_t)rng_range(GO_AWAY + 1, 255);
		assert(validate_tcp_mux_protocol(&hdr) == 0);

		/* A2. tmux_calc_send_len 64-bit size_t clamping before uint32_t cast (INV-XFRPC-06) */
		uint32_t sw_test = (t % 10 == 0) ? 0U : (uint32_t)rng_range(1, MAX_YAMUX_WINDOW_SIZE);
		size_t avail_test;
		if (sizeof(size_t) >= 8) {
			if (t % 4 == 0)
				avail_test = (size_t)((uint64_t)rng_range(1, 1024) << 32); /* exact 4GiB multiple */
			else if (t % 4 == 1)
				avail_test = SIZE_MAX;
			else if (t % 4 == 2)
				avail_test = (size_t)(((uint64_t)rng_range(1, 16) << 32) | rng_range(0, 4096));
			else
				avail_test = rng_range(0, MAX_STREAM_WINDOW_SIZE);
		} else {
			avail_test = rng_range(0, MAX_STREAM_WINDOW_SIZE);
		}
		uint32_t calc_len = tmux_calc_send_len(avail_test, sw_test);
		size_t exp_len = avail_test;
		if (exp_len > (size_t)sw_test)
			exp_len = (size_t)sw_test;
		if (exp_len > (size_t)DEFAULT_MAX_FRAME_SIZE)
			exp_len = (size_t)DEFAULT_MAX_FRAME_SIZE;
		assert((size_t)calc_len == exp_len);
		if (avail_test > 0 && sw_test > 0)
			assert(calc_len > 0 && calc_len <= sw_test && calc_len <= DEFAULT_MAX_FRAME_SIZE);
		else
			assert(calc_len == 0);

		/* A3. tmux_stream_close transitions INIT -> CLOSED and cleans up client (INV-XFRPC-07) */
		struct tmux_stream standalone_init;
		memset(&standalone_init, 0, sizeof(standalone_init));
		uint32_t sinit_id = (uint32_t)rng_range(0x10000001U, 0x7ffffffeU) | 1U;
		init_tmux_stream(&standalone_init, sinit_id, INIT);
		assert(standalone_init.state == INIT);
		assert(tmux_stream_close(ctl_pair[0], &standalone_init) == 0);
		assert(standalone_init.state == CLOSED);
		assert(evbuffer_get_length(bufferevent_get_input(ctl_pair[1])) == sizeof(struct tcp_mux_header));
		struct tcp_mux_header fin_hdr;
		evbuffer_remove(bufferevent_get_input(ctl_pair[1]), &fin_hdr, sizeof(fin_hdr));
		assert(fin_hdr.type == WINDOW_UPDATE);
		assert((ntohs(fin_hdr.flags) & FIN) != 0);
		assert(ntohl(fin_hdr.stream_id) == sinit_id);
		/* Closing again in CLOSED is a no-op */
		assert(tmux_stream_close(ctl_pair[0], &standalone_init) == 0);
		assert(standalone_init.state == CLOSED);
		assert(evbuffer_get_length(bufferevent_get_input(ctl_pair[1])) == 0);

		struct proxy_client *pc_init = new_proxy_client();
		assert(pc_init != NULL);
		uint32_t pc_init_sid = pc_init->stream_id;
		assert(pc_init->stream.state == INIT);
		assert(tmux_stream_close(ctl_pair[0], &pc_init->stream) == 0);
		assert(get_stream_by_id(pc_init_sid) == NULL);
		assert(get_proxy_client(pc_init_sid) == NULL);
		evbuffer_drain(bufferevent_get_input(ctl_pair[1]),
			       evbuffer_get_length(bufferevent_get_input(ctl_pair[1])));

		/* B. Send window conservation across random writes and WINDOW_UPDATEs */
		struct proxy_client *pc = new_proxy_client();
		assert(pc != NULL);
		uint32_t sid = pc->stream_id;
		pc->stream.state = ESTABLISHED;
		assert(pc->stream.send_window == 256 * 1024);
		assert(pc->stream.recv_window == MAX_STREAM_WINDOW_SIZE);

		struct evbuffer *src = evbuffer_new();
		assert(src != NULL);
		uint8_t *chunk = malloc(300000);
		assert(chunk != NULL);

		for (int step = 0; step < 5; step++) {
			size_t add_len = rng_range(1, 300000);
			memset(chunk, (int)(t + step), add_len);
			evbuffer_add(src, chunk, add_len);

			uint32_t sw_before = pc->stream.send_window;
			size_t src_before = evbuffer_get_length(src);
			int w = tmux_stream_write(ctl_pair[0], src, &pc->stream);
			if (sw_before == 0) {
				assert(w == 0);
				assert(evbuffer_get_length(src) == src_before);
			} else {
				uint32_t exp = (uint32_t)src_before;
				if (exp > sw_before)
					exp = sw_before;
				if (exp > DEFAULT_MAX_FRAME_SIZE)
					exp = DEFAULT_MAX_FRAME_SIZE;
				assert(w == (int)exp);
				assert(pc->stream.send_window == sw_before - exp);
				assert(evbuffer_get_length(src) == src_before - exp);
			}
			/* Drain output side of ctl_pair so buffers stay bounded */
			evbuffer_drain(bufferevent_get_input(ctl_pair[1]),
				       evbuffer_get_length(bufferevent_get_input(ctl_pair[1])));

			/* Send WINDOW_UPDATE with randomized delta */
			uint32_t inc = (uint32_t)rng_range(1, MAX_STREAM_WINDOW_SIZE + 4096);
			struct tcp_mux_header wup;
			tcp_mux_encode(WINDOW_UPDATE, ACK, sid, inc, &wup);
			handle_tcp_mux_stream(&wup, prop_tmux_dummy_cb);
			assert(pc->stream.send_window <= MAX_YAMUX_WINDOW_SIZE);
		}
		free(chunk);
		evbuffer_free(src);

		/* C. Receive window accounting, drain-on-overflow, and early-return FIN/RST flags */
		struct bufferevent *in_pair[2] = {NULL, NULL};
		assert(bufferevent_pair_new(ctl->connect_base, BEV_OPT_CLOSE_ON_FREE, in_pair) == 0);
		bufferevent_enable(in_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(in_pair[1], EV_READ | EV_WRITE);

		uint32_t rx_len = (uint32_t)rng_range(1, 32768);
		uint8_t *rx_buf = malloc(rx_len);
		assert(rx_buf != NULL);
		rng_bytes(rx_buf, rx_len);
		assert(bufferevent_write(in_pair[1], rx_buf, rx_len) == 0);
		free(rx_buf);

		uint32_t rw_before = pc->stream.recv_window;
		g_tmux_cb_bytes = 0;
		int proc = process_data(in_pair[0], &pc->stream, rx_len, ZERO, prop_tmux_dummy_cb, pc);
		assert(proc == (int)rx_len);
		assert(g_tmux_cb_bytes == rx_len);
		/* ZERO-flag process_data auto-replenishes recv_window via send_window_update */
		assert(pc->stream.recv_window == MAX_STREAM_WINDOW_SIZE);
		assert(evbuffer_get_length(bufferevent_get_input(in_pair[0])) == 0);
		assert(evbuffer_get_length(bufferevent_get_input(ctl_pair[1])) == sizeof(struct tcp_mux_header));
		evbuffer_drain(bufferevent_get_input(ctl_pair[1]), sizeof(struct tcp_mux_header));

		/* FIN-flag process_data debits recv_window without auto-sending WINDOW_UPDATE */
		uint32_t rx2 = (uint32_t)rng_range(1, 16384);
		uint8_t *rx2_buf = malloc(rx2);
		assert(rx2_buf != NULL);
		rng_bytes(rx2_buf, rx2);
		assert(bufferevent_write(in_pair[1], rx2_buf, rx2) == 0);
		free(rx2_buf);

		rw_before = pc->stream.recv_window;
		g_tmux_cb_bytes = 0;
		proc = process_data(in_pair[0], &pc->stream, rx2, FIN, prop_tmux_dummy_cb, pc);
		assert(proc == (int)rx2);
		assert(g_tmux_cb_bytes == rx2);
		assert(pc->stream.recv_window == rw_before - rx2);
		assert(pc->stream.state == REMOTE_CLOSE);

		/* Explicit send_window_update replenishes recv_window back to MAX_STREAM_WINDOW_SIZE */
		send_window_update(ctl_pair[0], &pc->stream, rx2);
		assert(pc->stream.recv_window == MAX_STREAM_WINDOW_SIZE);
		evbuffer_drain(bufferevent_get_input(ctl_pair[1]),
			       evbuffer_get_length(bufferevent_get_input(ctl_pair[1])));

		/* Exceed recv_window intentionally + pass RST flag -> must drain input AND close stream */
		pc->stream.recv_window = (uint32_t)rng_range(0, 64);
		uint32_t over_len = pc->stream.recv_window + (uint32_t)rng_range(1, 512);
		uint8_t *over_buf = malloc(over_len);
		assert(over_buf != NULL);
		rng_bytes(over_buf, over_len);
		assert(bufferevent_write(in_pair[1], over_buf, over_len) == 0);
		free(over_buf);

		proc = process_data(in_pair[0], &pc->stream, over_len, RST, prop_tmux_dummy_cb, pc);
		assert(proc == (int)over_len);
		/* Input drained so yamux stream stays aligned */
		assert(evbuffer_get_length(bufferevent_get_input(in_pair[0])) == 0);
		/* RST flag MUST still have been processed despite early window-exceeded path */
		assert(get_stream_by_id(sid) == NULL);
		assert(get_proxy_client(sid) == NULL);

		evbuffer_drain(bufferevent_get_input(ctl_pair[1]),
			       evbuffer_get_length(bufferevent_get_input(ctl_pair[1])));
		bufferevent_free(in_pair[0]);
		bufferevent_free(in_pair[1]);
	}

	ctl->connect_bev = NULL;
	bufferevent_free(ctl_pair[0]);
	bufferevent_free(ctl_pair[1]);
	clear_all_proxy_client();
	get_common_config()->tcp_mux = 0;
	close_main_control();
	free_all_proxy_services();
	free_common_config();
	printf("PASS: prop_tcpmux_window_conservation_and_framing (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 7. msg.c JSON marshalling/unmarshalling, get_auth_key & utils parsing
 *    Commits: 29d9950, e6563fa, 87446f2, cd87e12, 2c1c50c, b3b1a55
 * ======================================================================== */
static void prop_msg_json_and_utils_parsing(void)
{
	for (int t = 0; t < PROP_FUZZ_TRIALS; t++) {
		/* A. Arbitrary token length get_auth_key (0..1024 bytes) */
		char tok[1025];
		rng_ascii_printable(tok, 0, 1024);
		time_t ts = 0;
		char *ak = get_auth_key(tok, &ts);
		assert(ak != NULL);
		assert(strlen(ak) == 32);
		for (int i = 0; i < 32; i++)
			assert((ak[i] >= '0' && ak[i] <= '9') || (ak[i] >= 'a' && ak[i] <= 'f'));

		/* Cross-check with EVP_MD5 */
		char seed_buf[1060];
		int sn = snprintf(seed_buf, sizeof(seed_buf), "%s%jd", tok, (intmax_t)ts);
		assert(sn >= 0 && (size_t)sn < sizeof(seed_buf));
		uint8_t digest[16] = {0};
		unsigned int mdlen = 0;
		EVP_MD_CTX *mctx = EVP_MD_CTX_new();
		assert(mctx != NULL);
		assert(EVP_DigestInit_ex(mctx, EVP_md5(), NULL) == 1);
		assert(EVP_DigestUpdate(mctx, seed_buf, (size_t)sn) == 1);
		assert(EVP_DigestFinal_ex(mctx, digest, &mdlen) == 1);
		EVP_MD_CTX_free(mctx);
		char exp_hex[33];
		for (int i = 0; i < 16; i++)
			snprintf(exp_hex + i * 2, 3, "%02x", digest[i]);
		assert(strcmp(ak, exp_hex) == 0);
		free(ak);

		/* B. Malformed JSON fuzz across all unmarshalers */
		size_t jlen = rng_range(0, 512);
		char *jbuf = malloc(jlen + 1);
		assert(jbuf != NULL);
		for (size_t i = 0; i < jlen; i++) {
			static const char jch[] = "{}[]:,\"nulltruefalse0123456789-abc\\ \n";
			jbuf[i] = jch[rng_u32() % (sizeof(jch) - 1)];
		}
		jbuf[jlen] = '\0';

		struct login_resp *lr = login_resp_unmarshal(jbuf);
		login_resp_free(lr);
		struct new_proxy_response *npr = new_proxy_resp_unmarshal(jbuf);
		new_proxy_resp_free(npr);
		struct start_work_conn_resp *sr = start_work_conn_resp_unmarshal(jbuf);
		start_work_conn_resp_free(sr);
		struct control_response *cr = control_response_unmarshal(jbuf);
		control_response_free(cr);
		struct udp_packet *up = udp_packet_unmarshal(jbuf);
		udp_packet_free(up);
		struct nathole_resp_msg *nr = nathole_resp_unmarshal(jbuf);
		nathole_resp_msg_free(nr);
		free(jbuf);

		/* C. Structured randomized JSON: omitted login fields & nathole compaction/64-cap */
		char err_str[32], pn[32];
		rng_alnum_str(err_str, 1, 24);
		rng_alnum_str(pn, 1, 24);

		char ljson[128];
		if (t & 1)
			snprintf(ljson, sizeof(ljson), "{\"error\":\"%s\"}", err_str);
		else
			snprintf(ljson, sizeof(ljson), "{\"version\":\"0.72.0\",\"run_id\":\"%s\"}", pn);
		lr = login_resp_unmarshal(ljson);
		assert(lr != NULL);
		if (t & 1) {
			assert(lr->version == NULL && lr->run_id == NULL);
			assert(lr->error && strcmp(lr->error, err_str) == 0);
		} else {
			assert(lr->run_id && strcmp(lr->run_id, pn) == 0);
		}
		login_resp_free(lr);

		int n_addrs = (int)rng_range(0, 90);
		int n_ports = (int)rng_range(0, 90);
		char *nh_json = malloc(16384);
		assert(nh_json != NULL);
		int pos = snprintf(nh_json, 16384,
				   "{\"transaction_id\":\"tx\",\"sid\":\"s\",\"candidate_addrs\":[");
		int expected_valid_addrs = 0;
		for (int i = 0; i < n_addrs; i++) {
			if (i > 0)
				pos += snprintf(nh_json + pos, 16384 - (size_t)pos, ",");
			if (i % 4 == 0) {
				pos += snprintf(nh_json + pos, 16384 - (size_t)pos, "null");
			} else if (i % 4 == 1) {
				pos += snprintf(nh_json + pos, 16384 - (size_t)pos, "%d", i);
			} else {
				if (i < 64)
					expected_valid_addrs++;
				pos += snprintf(nh_json + pos, 16384 - (size_t)pos,
						"\"127.0.0.1:%d\"", 10000 + i);
			}
		}
		pos += snprintf(nh_json + pos, 16384 - (size_t)pos,
				"],\"detect_behavior\":{\"candidate_ports\":[");
		for (int i = 0; i < n_ports; i++) {
			pos += snprintf(nh_json + pos, 16384 - (size_t)pos,
					"%s{\"from\":%d,\"to\":%d}",
					i ? "," : "", 20000 + i, 20010 + i);
		}
		snprintf(nh_json + pos, 16384 - (size_t)pos, "]}}");

		nr = nathole_resp_unmarshal(nh_json);
		assert(nr != NULL);
		assert(nr->candidate_addrs_count == expected_valid_addrs);
		assert(nr->candidate_addrs_count <= 64);
		assert(nr->candidate_ports_count == (n_ports > 64 ? 64 : n_ports));
		nathole_resp_msg_free(nr);
		free(nh_json);

		/* D. dns_unified & is_valid_ip_address bounds and properties */
		char dname[128], out_dname[128];
		size_t dl = rng_range(0, 64);
		for (size_t i = 0; i < dl; i++) {
			static const char dc[] = "AaBbCcDdEe123.-/";
			dname[i] = dc[rng_u32() % (sizeof(dc) - 1)];
		}
		dname[dl] = '\0';
		size_t buf_cap = rng_range(1, 128);
		memset(out_dname, 0x5a, sizeof(out_dname));
		int drc = dns_unified(dname, out_dname, (int)buf_cap);
		if (drc == 0) {
			assert(strlen(out_dname) < buf_cap);
			assert(strchr(out_dname, '/') == NULL);
			assert(strchr(out_dname, '.') != NULL);
			for (size_t i = 0; out_dname[i]; i++)
				assert(!isupper((unsigned char)out_dname[i]));
		}
		/* Sentinel bytes beyond buf_cap untouched */
		for (size_t i = buf_cap; i < sizeof(out_dname); i++)
			assert((unsigned char)out_dname[i] == 0x5a);

		char ip_str[32];
		snprintf(ip_str, sizeof(ip_str), "%u.%u.%u.%u",
			 (unsigned)rng_range(0, 300), (unsigned)rng_range(0, 255),
			 (unsigned)rng_range(0, 255), (unsigned)rng_range(0, 255));
		struct sockaddr_in sa;
		int ref_ip = inet_pton(AF_INET, ip_str, &sa.sin_addr);
		assert(is_valid_ip_address(ip_str) == ref_ip);
	}

	printf("PASS: prop_msg_json_and_utils_parsing (%d trials)\n", PROP_FUZZ_TRIALS);
}

/* ========================================================================
 * 8. HTTP (mg_http_parse + https2http), WebSocket (ws_transport) & commandline
 *    Commits: cd87e12, 6fe2a25, 02617a6, 2b00441
 * ======================================================================== */
struct ws_prop_srv {
	struct event_base *base;
	struct evconnlistener *listener;
	struct bufferevent *srv_bev;
	const uint8_t *expected_tx;
	size_t expected_tx_len;
	const uint8_t *reply_payload;
	size_t reply_len;
	int mode; /* 0 = normal echo, 1 = >16MiB frame, 2 = bad HTTP 403 */
	int mask_reply;
	int handshake_done;
	int rx_ok;
	uint8_t *rx_acc;
	size_t rx_acc_len;
};

struct ws_prop_cli {
	struct event_base *base;
	const uint8_t *tx;
	size_t tx_len;
	const uint8_t *expected_rx;
	size_t expected_rx_len;
	uint8_t *rx_buf;
	size_t rx_len;
	int connected;
	int got_err;
	int done;
};

static void ws_prop_srv_read_cb(struct bufferevent *bev, void *arg)
{
	struct ws_prop_srv *s = (struct ws_prop_srv *)arg;
	struct evbuffer *in = bufferevent_get_input(bev);

	if (!s->handshake_done) {
		struct evbuffer_ptr eoh = evbuffer_search(in, "\r\n\r\n", 4, NULL);
		if (eoh.pos < 0)
			return;
		evbuffer_drain(in, (size_t)eoh.pos + 4);
		s->handshake_done = 1;

		if (s->mode == 2) {
			const char *bad_resp =
				"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
			bufferevent_write(bev, bad_resp, strlen(bad_resp));
			return;
		}
		const char *ok_resp =
			"HTTP/1.1 101 Switching Protocols\r\n"
			"Upgrade: websocket\r\n"
			"Connection: Upgrade\r\n"
			"Sec-WebSocket-Accept: dummy=\r\n\r\n";
		bufferevent_write(bev, ok_resp, strlen(ok_resp));

		if (s->mode == 1) {
			/* Unmasked server binary frame with 64-bit length > 16 MiB */
			uint64_t huge = (16ULL * 1024ULL * 1024ULL) + 1ULL + (rng_u64() & 0xffffULL);
			uint8_t hdr[10] = { 0x82, 127 };
			for (int i = 0; i < 8; i++)
				hdr[2 + i] = (uint8_t)((huge >> ((7 - i) * 8)) & 0xff);
			bufferevent_write(bev, hdr, sizeof(hdr));
			return;
		}
	}

	/* Parse client masked binary frames */
	while (evbuffer_get_length(in) >= 2) {
		uint8_t hdr[14];
		size_t avail = evbuffer_get_length(in);
		evbuffer_copyout(in, hdr, avail < 14 ? avail : 14);
		int masked = (hdr[1] & 0x80) != 0;
		assert(masked == 1); /* RFC 6455 client frames MUST be masked */
		uint64_t plen = hdr[1] & 0x7f;
		size_t hlen = 2;
		if (plen == 126) {
			if (avail < 4)
				break;
			plen = ((uint64_t)hdr[2] << 8) | hdr[3];
			hlen = 4;
		} else if (plen == 127) {
			if (avail < 10)
				break;
			plen = 0;
			for (int i = 0; i < 8; i++)
				plen = (plen << 8) | hdr[2 + i];
			hlen = 10;
		}
		if (avail < hlen + 4 + plen)
			break;
		const uint8_t *mkey = hdr + hlen;
		hlen += 4;
		evbuffer_drain(in, hlen);
		if (plen > 0) {
			uint8_t *pl = malloc((size_t)plen);
			assert(pl != NULL);
			evbuffer_remove(in, pl, (size_t)plen);
			for (uint64_t i = 0; i < plen; i++)
				pl[i] ^= mkey[i & 3];
			s->rx_acc = realloc(s->rx_acc, s->rx_acc_len + (size_t)plen);
			assert(s->rx_acc != NULL);
			memcpy(s->rx_acc + s->rx_acc_len, pl, (size_t)plen);
			s->rx_acc_len += (size_t)plen;
			free(pl);
		}
	}

	if (s->mode == 0 && !s->rx_ok && s->rx_acc_len == s->expected_tx_len) {
		if (s->expected_tx_len > 0)
			assert(memcmp(s->rx_acc, s->expected_tx, s->expected_tx_len) == 0);
		s->rx_ok = 1;

		/* Send reply frame (masked or unmasked) */
		uint8_t rhdr[14];
		size_t rhlen = 2;
		rhdr[0] = 0x82;
		uint8_t mbit = s->mask_reply ? 0x80 : 0x00;
		if (s->reply_len <= 125) {
			rhdr[1] = mbit | (uint8_t)s->reply_len;
		} else if (s->reply_len <= 65535) {
			rhdr[1] = mbit | 126;
			rhdr[2] = (uint8_t)(s->reply_len >> 8);
			rhdr[3] = (uint8_t)s->reply_len;
			rhlen = 4;
		} else {
			rhdr[1] = mbit | 127;
			uint64_t l64 = (uint64_t)s->reply_len;
			for (int i = 0; i < 8; i++)
				rhdr[2 + i] = (uint8_t)((l64 >> ((7 - i) * 8)) & 0xff);
			rhlen = 10;
		}
		uint8_t mkey[4] = { 0xaa, 0x55, 0x13, 0x37 };
		if (s->mask_reply) {
			memcpy(rhdr + rhlen, mkey, 4);
			rhlen += 4;
		}
		bufferevent_write(bev, rhdr, rhlen);
		if (s->reply_len > 0) {
			if (s->mask_reply) {
				uint8_t *tmp = malloc(s->reply_len);
				assert(tmp != NULL);
				for (size_t i = 0; i < s->reply_len; i++)
					tmp[i] = s->reply_payload[i] ^ mkey[i & 3];
				bufferevent_write(bev, tmp, s->reply_len);
				free(tmp);
			} else {
				bufferevent_write(bev, s->reply_payload, s->reply_len);
			}
		}
		/* Send RFC 6455 Close frame so ws_transport cleanly tears down ws_ctx */
		uint8_t close_frm[2] = { 0x88, 0x00 };
		bufferevent_write(bev, close_frm, sizeof(close_frm));
	}
}

static void ws_prop_accept_cb(struct evconnlistener *lev, evutil_socket_t fd,
			      struct sockaddr *sa, int slen, void *arg)
{
	(void)lev; (void)sa; (void)slen;
	struct ws_prop_srv *s = (struct ws_prop_srv *)arg;
	assert(s->srv_bev == NULL);
	s->srv_bev = bufferevent_socket_new(s->base, fd, BEV_OPT_CLOSE_ON_FREE);
	assert(s->srv_bev != NULL);
	bufferevent_setcb(s->srv_bev, ws_prop_srv_read_cb, NULL, NULL, s);
	bufferevent_enable(s->srv_bev, EV_READ | EV_WRITE);
}

static void ws_prop_cli_read_cb(struct bufferevent *bev, void *arg)
{
	struct ws_prop_cli *c = (struct ws_prop_cli *)arg;
	struct evbuffer *in = bufferevent_get_input(bev);
	size_t n = evbuffer_get_length(in);
	if (n > 0) {
		c->rx_buf = realloc(c->rx_buf, c->rx_len + n);
		assert(c->rx_buf != NULL);
		evbuffer_remove(in, c->rx_buf + c->rx_len, n);
		c->rx_len += n;
	}
	if (c->rx_len >= c->expected_rx_len) {
		c->done = 1;
		event_base_loopbreak(c->base);
	}
}

static void ws_prop_cli_ev_cb(struct bufferevent *bev, short what, void *arg)
{
	struct ws_prop_cli *c = (struct ws_prop_cli *)arg;
	if (what & BEV_EVENT_CONNECTED) {
		c->connected = 1;
		if (c->tx_len > 0) {
			bufferevent_write(bev, c->tx, c->tx_len);
		} else {
			c->done = 1;
			event_base_loopbreak(c->base);
		}
	}
	if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
		struct evbuffer *in = bufferevent_get_input(bev);
		size_t n = evbuffer_get_length(in);
		if (n > 0) {
			c->rx_buf = realloc(c->rx_buf, c->rx_len + n);
			assert(c->rx_buf != NULL);
			evbuffer_remove(in, c->rx_buf + c->rx_len, n);
			c->rx_len += n;
		}
		if (c->expected_rx_len > 0 && c->rx_len >= c->expected_rx_len)
			c->done = 1;
		c->got_err = 1;
		event_base_loopbreak(c->base);
	}
}

static void ws_prop_timeout_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)fd; (void)what;
	struct event_base *eb = (struct event_base *)arg;
	event_base_loopbreak(eb);
}

static void prop_http_ws_and_commandline(void)
{
	/* A. mg_http_parse & https2http_ssl_read_cb (250 trials) */
	struct event_base *eb = event_base_new();
	assert(eb != NULL);

	for (int t = 0; t < PROP_TRIALS; t++) {
		/* Fuzzed HTTP request never crashes mg_http_parse */
		char fhttp[512];
		size_t fl = rng_range(0, sizeof(fhttp) - 1);
		for (size_t i = 0; i < fl; i++)
			fhttp[i] = (char)rng_range(1, 126);
		fhttp[fl] = '\0';
		struct mg_http_message hm;
		(void)mg_http_parse(fhttp, fl, &hm);

		/* Valid randomized HTTP request */
		static const char *const methods[4] = { "GET", "POST", "PUT", "HEAD" };
		char path[32], orig_host[32], new_host[32], body[64];
		rng_alnum_str(path, 1, 20);
		rng_alnum_str(orig_host, 3, 20);
		rng_alnum_str(new_host, 3, 20);
		rng_alnum_str(body, 0, 48);
		int is_ws_upg = (t & 1);

		char req[512];
		int rlen = snprintf(req, sizeof(req),
				    "%s /%s HTTP/1.1\r\n"
				    "%s: %s\r\n"
				    "%s"
				    "Connection: keep-alive\r\n\r\n%s",
				    methods[t % 4], path,
				    (t & 2) ? "host" : "Host", orig_host,
				    is_ws_upg ? "Upgrade: websocket\r\n" : "",
				    body);
		assert(rlen > 0 && (size_t)rlen < sizeof(req));
		assert(mg_http_parse(req, (size_t)rlen, &hm) > 0);

		struct bufferevent *in_pair[2] = {NULL, NULL};
		struct bufferevent *out_pair[2] = {NULL, NULL};
		assert(bufferevent_pair_new(eb, 0, in_pair) == 0);
		assert(bufferevent_pair_new(eb, 0, out_pair) == 0);

		struct proxy_service hps;
		memset(&hps, 0, sizeof(hps));
		hps.proxy_name = "h2h_prop";
		hps.plugin = "https2http";
		hps.plugin_host_header_rewrite = new_host;

		struct proxy_client pcl;
		memset(&pcl, 0, sizeof(pcl));
		pcl.ps = &hps;
		pcl.local_proxy_bev = out_pair[0];

		bufferevent_setcb(in_pair[0], https2http_ssl_read_cb, NULL, NULL, &pcl);
		bufferevent_enable(in_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(in_pair[1], EV_READ | EV_WRITE);
		bufferevent_enable(out_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(out_pair[1], EV_READ | EV_WRITE);

		/* Feed HTTP request in random split chunks */
		size_t pos = 0;
		while (pos < (size_t)rlen) {
			size_t step = rng_range(1, 32);
			if (step > (size_t)rlen - pos)
				step = (size_t)rlen - pos;
			assert(bufferevent_write(in_pair[1], req + pos, step) == 0);
			event_base_loop(eb, EVLOOP_NONBLOCK);
			pos += step;
		}
		event_base_loop(eb, EVLOOP_NONBLOCK);

		char got[1024] = {0};
		int gn = evbuffer_remove(bufferevent_get_input(out_pair[1]), got, sizeof(got) - 1);
		assert(gn > 0);
		char exp_host[64];
		snprintf(exp_host, sizeof(exp_host), "Host: %s\r\n", new_host);
		assert(strstr(got, exp_host) != NULL);
		if (is_ws_upg) {
			assert(strstr(got, "Connection: Upgrade\r\n\r\n") != NULL);
			assert(strstr(got, "Connection: close") == NULL);
		} else {
			assert(strstr(got, "Connection: close\r\n\r\n") != NULL);
		}
		if (body[0] != '\0')
			assert(strstr(got, body) != NULL);

		bufferevent_free(in_pair[0]);
		bufferevent_free(in_pair[1]);
		bufferevent_free(out_pair[0]);
		bufferevent_free(out_pair[1]);
	}

	/* B. ws_transport RFC 6455 round-trip & boundary rejection (250 trials) */
	struct sockaddr_in lsin;
	memset(&lsin, 0, sizeof(lsin));
	lsin.sin_family = AF_INET;
	lsin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	for (int t = 0; t < PROP_TRIALS; t++) {
		int mode = (t % 10 == 0) ? 1 : ((t % 10 == 1) ? 2 : 0);
		size_t tx_len = 0, rx_len = 0;
		if (mode == 0) {
			if (t % 5 == 2)
				tx_len = rng_range(126, 512);
			else if (t % 5 == 3)
				tx_len = rng_range(33000, 38000); /* crosses WS_MAX_FRAME_CHUNK 32768 */
			else
				tx_len = rng_range(1, 125);
			rx_len = rng_range(1, 512);
		}
		uint8_t *tx = tx_len ? malloc(tx_len) : NULL;
		uint8_t *rx = rx_len ? malloc(rx_len) : NULL;
		if (tx_len)
			rng_bytes(tx, tx_len);
		if (rx_len)
			rng_bytes(rx, rx_len);

		struct ws_prop_srv srv;
		memset(&srv, 0, sizeof(srv));
		srv.base = eb;
		srv.expected_tx = tx;
		srv.expected_tx_len = tx_len;
		srv.reply_payload = rx;
		srv.reply_len = rx_len;
		srv.mode = mode;
		srv.mask_reply = (t & 1);
		srv.listener = evconnlistener_new_bind(
			eb, ws_prop_accept_cb, &srv,
			LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE,
			4, (struct sockaddr *)&lsin, sizeof(lsin));
		assert(srv.listener != NULL);

		struct sockaddr_in bound;
		socklen_t blen = sizeof(bound);
		assert(getsockname(evconnlistener_get_fd(srv.listener),
				   (struct sockaddr *)&bound, &blen) == 0);
		int port = (int)ntohs(bound.sin_port);

		struct bufferevent *raw = bufferevent_socket_new(eb, -1, BEV_OPT_CLOSE_ON_FREE);
		assert(bufferevent_socket_connect(raw, (struct sockaddr *)&bound, sizeof(bound)) == 0);
		struct bufferevent *wbev = ws_wrap_bev(eb, raw, "127.0.0.1", port, 0);
		assert(wbev != NULL);

		struct ws_prop_cli cli;
		memset(&cli, 0, sizeof(cli));
		cli.base = eb;
		cli.tx = tx;
		cli.tx_len = tx_len;
		cli.expected_rx = rx;
		cli.expected_rx_len = rx_len;

		bufferevent_setcb(wbev, ws_prop_cli_read_cb, NULL, ws_prop_cli_ev_cb, &cli);
		bufferevent_enable(wbev, EV_READ | EV_WRITE);

		struct event *to_ev = evtimer_new(eb, ws_prop_timeout_cb, eb);
		assert(to_ev != NULL);
		struct timeval tv = { 2, 0 };
		evtimer_add(to_ev, &tv);
		event_base_dispatch(eb);
		event_free(to_ev);

		if (mode == 0) {
			if (!(cli.connected == 1 && cli.done == 1 && srv.rx_ok == 1 &&
			      cli.rx_len == rx_len && memcmp(cli.rx_buf, rx, rx_len) == 0)) {
				fprintf(stderr,
					"WS FAIL t=%d tx_len=%zu rx_len=%zu srv.hs=%d srv.rx_acc=%zu srv.rx_ok=%d cli.conn=%d cli.rx=%zu cli.done=%d cli.err=%d\n",
					t, tx_len, rx_len, srv.handshake_done, srv.rx_acc_len,
					srv.rx_ok, cli.connected, cli.rx_len, cli.done, cli.got_err);
			}
			assert(cli.connected == 1);
			assert(cli.done == 1);
			assert(srv.rx_ok == 1);
			assert(cli.rx_len == rx_len);
			assert(memcmp(cli.rx_buf, rx, rx_len) == 0);
		} else {
			assert(cli.got_err == 1);
		}

		bufferevent_free(wbev);
		if (srv.srv_bev)
			bufferevent_free(srv.srv_bev);
		evconnlistener_free(srv.listener);
		free(srv.rx_acc);
		free(cli.rx_buf);
		free(tx);
		free(rx);
	}
	event_base_loop(eb, EVLOOP_NONBLOCK);
	event_base_free(eb);

	/* C. commandline SIGHUP reload flag & forked parse_commandline CLI matrix (250 trials) */
	char cli_toml[128];
	snprintf(cli_toml, sizeof(cli_toml), "/tmp/xfrpc_prop_cli_%d.toml", getpid());

	for (int t = 0; t < PROP_TRIALS; t++) {
		clear_reload_flag();
		assert(check_reload_flag() == 0);

		int expect_rc = 0;
		int mode = t % 5;
		if (mode == 2 || mode == 3) {
			char srv[24], pname[24];
			rng_alnum_str(srv, 3, 16);
			rng_alnum_str(pname, 3, 16);
			FILE *f = fopen(cli_toml, "w");
			assert(f != NULL);
			if (mode == 2) {
				/* Valid TOML for verify */
				fprintf(f,
					"serverAddr = \"%s\"\nserverPort = %d\n"
					"[[proxies]]\nname = \"%s\"\ntype = \"tcp\"\n"
					"localIP = \"127.0.0.1\"\nlocalPort = %d\nremotePort = %d\n",
					srv, (int)rng_range(1, 65535), pname,
					(int)rng_range(1, 65535), (int)rng_range(1, 65535));
				expect_rc = 0;
			} else {
				/* Invalid proxy (missing local_port/sk) fails verify */
				fprintf(f,
					"serverAddr = \"%s\"\nserverPort = 7000\n"
					"[[proxies]]\nname = \"%s\"\ntype = \"stcp\"\n",
					srv, pname);
				expect_rc = 1;
			}
			fclose(f);
		} else if (mode == 4) {
			expect_rc = 1;
		}

		int err_pipe[2];
		assert(pipe(err_pipe) == 0);
		pid_t pid = fork();
		assert(pid >= 0);
		if (pid == 0) {
			close(err_pipe[0]);
			int devnull = open("/dev/null", O_RDWR);
			if (devnull >= 0) {
				dup2(devnull, STDOUT_FILENO);
				if (devnull > STDERR_FILENO)
					close(devnull);
			}
			dup2(err_pipe[1], STDERR_FILENO);
			close(err_pipe[1]);
			optind = 1;
			opterr = 0;
			if (mode == 0) {
				char *av[] = { "xfrpc", "version", NULL };
				parse_commandline(2, av);
			} else if (mode == 1) {
				char *av[] = { "xfrpc", "-h", NULL };
				parse_commandline(2, av);
			} else if (mode == 2 || mode == 3) {
				char *av[] = { "xfrpc", "verify", "-c", cli_toml, NULL };
				parse_commandline(4, av);
			} else {
				char *av[] = { "xfrpc", "-f", NULL }; /* missing -c */
				parse_commandline(2, av);
			}
			_exit(99);
		}
		close(err_pipe[1]);
		char child_err[2048] = {0};
		ssize_t cerr_n = read(err_pipe[0], child_err, sizeof(child_err) - 1);
		close(err_pipe[0]);
		int status = 0;
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status));
		if (mode == 3) {
			assert(WEXITSTATUS(status) != 0);
		} else {
			if (WEXITSTATUS(status) != expect_rc) {
				fprintf(stderr, "CLI FAIL t=%d mode=%d got=%d expected=%d stderr:\n%s\n",
					t, mode, WEXITSTATUS(status), expect_rc,
					cerr_n > 0 ? child_err : "(empty)");
			}
			assert(WEXITSTATUS(status) == expect_rc);
		}
	}
	unlink(cli_toml);

	printf("PASS: prop_http_ws_and_commandline (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 8b. std_plugins parse_host_port strict host & port validation (INV-XFRPC-08)
 * ======================================================================== */
static void prop_std_plugins_parse_host_port(void)
{
	for (int t = 0; t < PROP_TRIALS; t++) {
		char host[64];
		int port = -1;

		/* Valid IPv4 + explicit port */
		int p_ok = (int)rng_range(1, 65535);
		char in[384];
		snprintf(in, sizeof(in), "%u.%u.%u.%u:%d",
			 (unsigned)rng_range(1, 223), (unsigned)rng_range(0, 255),
			 (unsigned)rng_range(0, 255), (unsigned)rng_range(1, 254), p_ok);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 80) == 0);
		assert(port == p_ok && host[0] != '\0');

		/* Valid hostname without explicit port uses def_port */
		char hname[24];
		rng_alnum_str(hname, 3, 18);
		int def_p = (int)rng_range(1, 65535);
		assert(std_plugin_parse_host_port(hname, host, sizeof(host), &port, def_p) == 0);
		assert(strcmp(host, hname) == 0 && port == def_p);

		/* Valid bracketed IPv6 with explicit port & default port */
		char ip6[48];
		snprintf(ip6, sizeof(ip6), "2001:db8:%x::%x",
			 (unsigned)rng_range(0, 0xffff), (unsigned)rng_range(1, 0xffff));
		snprintf(in, sizeof(in), "[%s]:%d", ip6, p_ok);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 443) == 0);
		assert(strcmp(host, ip6) == 0 && port == p_ok);

		snprintf(in, sizeof(in), "[%s]", ip6);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, def_p) == 0);
		assert(strcmp(host, ip6) == 0 && port == def_p);

		/* Empty host cases MUST be rejected */
		const char *empty_hosts[] = { "", ":80", ":", "[]", "[]:80", "[]:443" };
		for (size_t i = 0; i < sizeof(empty_hosts) / sizeof(empty_hosts[0]); i++) {
			port = 1234;
			assert(std_plugin_parse_host_port(empty_hosts[i], host, sizeof(host), &port, 80) == -1);
			assert(host[0] == '\0');
		}

		/* Invalid ports in BOTH bracketed IPv6 and unbracketed host branches */
		char bad_ports[9][32];
		snprintf(bad_ports[0], sizeof(bad_ports[0]), "0");
		snprintf(bad_ports[1], sizeof(bad_ports[1]), "%u", (unsigned)rng_range(65536, 999999));
		snprintf(bad_ports[2], sizeof(bad_ports[2]), "-%u", (unsigned)rng_range(1, 65535));
		snprintf(bad_ports[3], sizeof(bad_ports[3]), "+%d", p_ok);
		snprintf(bad_ports[4], sizeof(bad_ports[4]), " %d", p_ok);
		snprintf(bad_ports[5], sizeof(bad_ports[5]), "%dabc", p_ok);
		snprintf(bad_ports[6], sizeof(bad_ports[6]), "abc");
		bad_ports[7][0] = '\0';
		snprintf(bad_ports[8], sizeof(bad_ports[8]), "999999999999999999999");

		for (size_t i = 0; i < 9; i++) {
			snprintf(in, sizeof(in), "[%s]:%s", ip6, bad_ports[i]);
			assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 443) == -1);
			assert(host[0] == '\0');

			snprintf(in, sizeof(in), "%s:%s", hname, bad_ports[i]);
			assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 80) == -1);
			assert(host[0] == '\0');
		}

		/* Missing closing bracket, trailing junk after ']', bare IPv6, bad def_port, undersized hcap */
		snprintf(in, sizeof(in), "[%s", ip6);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 443) == -1);
		snprintf(in, sizeof(in), "[%s]junk", ip6);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 443) == -1);
		assert(std_plugin_parse_host_port(ip6, host, sizeof(host), &port, 443) == -1);
		assert(std_plugin_parse_host_port(hname, host, sizeof(host), &port, 0) == -1);
		assert(std_plugin_parse_host_port(hname, host, sizeof(host), &port, 65536) == -1);
		snprintf(in, sizeof(in), "[%s]", ip6);
		assert(std_plugin_parse_host_port(in, host, sizeof(host), &port, 0) == -1);
		assert(std_plugin_parse_host_port(hname, host, strlen(hname), &port, 80) == -1);
		assert(std_plugin_parse_host_port(NULL, host, sizeof(host), &port, 80) == -1);
		assert(std_plugin_parse_host_port(hname, NULL, sizeof(host), &port, 80) == -1);
		assert(std_plugin_parse_host_port(hname, host, 1, &port, 80) == -1);
		assert(std_plugin_parse_host_port(hname, host, sizeof(host), NULL, 80) == -1);
	}

	printf("PASS: prop_std_plugins_parse_host_port (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 8c. https2http drain, backpressure & deferred EOF FIN close (commit 9f5224b)
 * ======================================================================== */
static void prop_https2http_drain_and_backpressure(void)
{
	char tmp_ini[128];
	snprintf(tmp_ini, sizeof(tmp_ini), "/tmp/xfrpc_prop_h2h_%d.ini", getpid());
	FILE *fp = fopen(tmp_ini, "w");
	assert(fp != NULL);
	fprintf(fp, "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\ntcp_mux = true\n");
	fclose(fp);
	load_config(tmp_ini);
	unlink(tmp_ini);

	init_main_control();
	struct control *ctl = get_main_control();
	assert(ctl != NULL && ctl->connect_base != NULL);

	struct bufferevent *ctl_pair[2] = {NULL, NULL};
	assert(bufferevent_pair_new(ctl->connect_base, BEV_OPT_CLOSE_ON_FREE, ctl_pair) == 0);
	bufferevent_enable(ctl_pair[0], EV_READ | EV_WRITE);
	bufferevent_enable(ctl_pair[1], EV_READ | EV_WRITE);
	ctl->connect_bev = ctl_pair[0];

	struct proxy_service hps;
	memset(&hps, 0, sizeof(hps));
	hps.proxy_name = "h2h_bp";
	hps.plugin = "https2http";

	for (int t = 0; t < PROP_TRIALS; t++) {
		/* A. 64KB watermark backpressure in https2http_local_read_cb */
		struct bufferevent *loc_pair[2] = {NULL, NULL};
		struct bufferevent *ssl_pair[2] = {NULL, NULL};
		assert(bufferevent_pair_new(ctl->connect_base, 0, loc_pair) == 0);
		assert(bufferevent_pair_new(ctl->connect_base, 0, ssl_pair) == 0);
		bufferevent_enable(loc_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(loc_pair[1], EV_READ | EV_WRITE);
		/* Disable EV_WRITE on ssl_pair[0] so bytes accumulate in ssl_bev output */
		bufferevent_disable(ssl_pair[0], EV_WRITE);

		struct proxy_client bp_cli;
		memset(&bp_cli, 0, sizeof(bp_cli));
		bp_cli.ps = &hps;
		bp_cli.ssl_bev = ssl_pair[0];

		int trigger_bp = (t & 1);
		size_t bp_len = trigger_bp ? rng_range(65536, 73728) : rng_range(1, 32768);
		uint8_t *bp_buf = malloc(bp_len);
		assert(bp_buf != NULL);
		rng_bytes(bp_buf, bp_len);
		assert(bufferevent_write(loc_pair[1], bp_buf, bp_len) == 0);
		https2http_local_read_cb(loc_pair[0], &bp_cli);
		assert(evbuffer_get_length(bufferevent_get_output(ssl_pair[0])) == bp_len);
		if (trigger_bp)
			assert((bufferevent_get_enabled(loc_pair[0]) & EV_READ) == 0);
		else
			assert((bufferevent_get_enabled(loc_pair[0]) & EV_READ) != 0);
		free(bp_buf);
		bufferevent_free(loc_pair[0]);
		bufferevent_free(loc_pair[1]);
		bufferevent_free(ssl_pair[0]);
		bufferevent_free(ssl_pair[1]);

		/* B. Bridge drain window stall -> deferred EOF close -> WINDOW_UPDATE drain -> FIN */
		struct proxy_client *pc = new_proxy_client();
		assert(pc != NULL);
		uint32_t sid = pc->stream_id;
		pc->ps = &hps;
		pc->ctl_bev = ctl_pair[0];
		pc->stream.state = ESTABLISHED;
		pc->pending_close = 1;

		struct bufferevent *br_pair[2] = {NULL, NULL};
		struct bufferevent *lp_pair[2] = {NULL, NULL};
		assert(bufferevent_pair_new(ctl->connect_base, 0, br_pair) == 0);
		assert(bufferevent_pair_new(ctl->connect_base, 0, lp_pair) == 0);
		bufferevent_enable(br_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(br_pair[1], EV_READ | EV_WRITE);
		bufferevent_enable(lp_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(lp_pair[1], EV_READ | EV_WRITE);
		pc->bridge_bev = br_pair[0];
		pc->local_proxy_bev = lp_pair[0];

		int use_enc = (t % 3 == 0);
		uint8_t key[16];
		struct proxy_client dec_cli;
		memset(&dec_cli, 0, sizeof(dec_cli));
		if (use_enc) {
			rng_bytes(key, sizeof(key));
			pc->use_encryption = 1;
			pc->use_compression = 1;
			pc->encrypt_ctx = crypto_ctx_new_writer(key);
			assert(pc->encrypt_ctx != NULL);
			dec_cli.use_encryption = 1;
			dec_cli.use_compression = 1;
			dec_cli.decrypt_ctx = crypto_ctx_new_reader(key);
			assert(dec_cli.decrypt_ctx != NULL);
		}

		size_t plen = rng_range(512, 3072);
		uint8_t *plain = malloc(plen);
		assert(plain != NULL);
		rng_bytes(plain, plen);
		assert(bufferevent_write(br_pair[1], plain, plen) == 0);

		/* Tight initial window guarantees a stall (return 1) */
		pc->stream.send_window = (uint32_t)rng_range(1, 128);
		int rc = https2http_bridge_drain(pc);
		assert(rc == 1);
		assert(pc->stream.send_window == 0);
		assert((bufferevent_get_enabled(pc->bridge_bev) & EV_READ) == 0);
		assert((bufferevent_get_enabled(pc->local_proxy_bev) & EV_READ) == 0);

		/* Bridge EOF while data still pending / window == 0 MUST defer FIN */
		https2http_bridge_event_cb(pc->bridge_bev, BEV_EVENT_EOF, pc);
		assert(pc->bridge_eof == 1);
		assert(pc->stream.state == ESTABLISHED);
		assert(pc->pending_close == 1);

		/* Incrementally grant WINDOW_UPDATE credits until stream drains and sends FIN */
		struct evbuffer *rx_stream = evbuffer_new();
		assert(rx_stream != NULL);
		int saw_fin = 0;
		int guard = 0;
		while (!saw_fin && guard++ < 200) {
			/* Parse any mux frames currently emitted to ctl_pair[1] */
			struct evbuffer *cin = bufferevent_get_input(ctl_pair[1]);
			while (evbuffer_get_length(cin) >= sizeof(struct tcp_mux_header)) {
				struct tcp_mux_header fh;
				evbuffer_copyout(cin, &fh, sizeof(fh));
				uint32_t flen = ntohl(fh.length);
				uint16_t fflags = ntohs(fh.flags);
				assert(ntohl(fh.stream_id) == sid);
				if (fh.type == TMUX_DATA) {
					if (evbuffer_get_length(cin) < sizeof(fh) + flen)
						break;
					evbuffer_drain(cin, sizeof(fh));
					assert(evbuffer_remove_buffer(cin, rx_stream, flen) == (ev_ssize_t)flen);
				} else if (fh.type == WINDOW_UPDATE) {
					evbuffer_drain(cin, sizeof(fh));
					if (fflags & FIN)
						saw_fin = 1;
				} else {
					assert(0 && "unexpected mux frame type");
				}
			}
			if (saw_fin)
				break;

			uint32_t inc = (uint32_t)rng_range(64, 512);
			struct tcp_mux_header wup;
			tcp_mux_encode(WINDOW_UPDATE, ACK, sid, inc, &wup);
			handle_tcp_mux_stream(&wup, prop_tmux_dummy_cb);
		}
		assert(saw_fin == 1);
		assert(pc->stream.state == LOCAL_CLOSE);
		assert(pc->pending_close == 0);
		assert(evbuffer_get_length(bufferevent_get_input(pc->bridge_bev)) == 0);
		if (pc->enc_pending)
			assert(evbuffer_get_length(pc->enc_pending) == 0);

		if (use_enc) {
			struct evbuffer *decoded = evbuffer_new();
			assert(decoded != NULL);
			proxy_crypto_decode_evbuffer(&dec_cli, rx_stream, decoded);
			assert(evbuffer_get_length(decoded) == plen);
			uint8_t *got = evbuffer_pullup(decoded, (ev_ssize_t)plen);
			assert(got && memcmp(got, plain, plen) == 0);
			evbuffer_free(decoded);
			if (dec_cli.decomp_buf)
				evbuffer_free(dec_cli.decomp_buf);
			crypto_ctx_free(dec_cli.decrypt_ctx);
		} else {
			assert(evbuffer_get_length(rx_stream) == plen);
			uint8_t *got = evbuffer_pullup(rx_stream, (ev_ssize_t)plen);
			assert(got && memcmp(got, plain, plen) == 0);
		}

		evbuffer_free(rx_stream);
		free(plain);
		pc->bridge_bev = NULL;
		pc->local_proxy_bev = NULL;
		pc->ctl_bev = NULL;
		del_proxy_client_by_stream_id(sid);
		bufferevent_free(br_pair[0]);
		bufferevent_free(br_pair[1]);
		bufferevent_free(lp_pair[0]);
		bufferevent_free(lp_pair[1]);
		evbuffer_drain(bufferevent_get_input(ctl_pair[1]),
			       evbuffer_get_length(bufferevent_get_input(ctl_pair[1])));
	}

	ctl->connect_bev = NULL;
	bufferevent_free(ctl_pair[0]);
	bufferevent_free(ctl_pair[1]);
	clear_all_proxy_client();
	get_common_config()->tcp_mux = 0;
	close_main_control();
	free_all_proxy_services();
	free_common_config();
	printf("PASS: prop_https2http_drain_and_backpressure (%d trials)\n", PROP_TRIALS);
}

/* ========================================================================
 * 9. #ifdef HAVE_NGTCP2 QUIC framing, packet fuzzing & stream properties
 *    Commits: 79c9e25, 00e1fb7, ab640bd, d8a36f6, b7887bc, 2b29e63, 7211030,
 *             87446f2, cd87e12
 * ======================================================================== */
#ifdef HAVE_NGTCP2
struct quic_prop_peer {
	struct event_base *base;
	struct quic_ctx *qc;
	struct quic_prop_peer *other;
	int ready;
	size_t rx_total;
	uint8_t *rx_buf;
	size_t target_bytes;
};

static void qp_srv_ready(void *ud)
{
	struct quic_prop_peer *p = (struct quic_prop_peer *)ud;
	p->ready++;
	if (p->ready && p->other && p->other->ready)
		event_base_loopbreak(p->base);
}

static void qp_cli_ready(void *ud)
{
	struct quic_prop_peer *p = (struct quic_prop_peer *)ud;
	p->ready++;
	if (p->ready && p->other && p->other->ready)
		event_base_loopbreak(p->base);
}

static void qp_srv_recv(int64_t sid, const uint8_t *data, size_t len, void *ud)
{
	(void)sid;
	struct quic_prop_peer *p = (struct quic_prop_peer *)ud;
	if (len > 0) {
		p->rx_buf = realloc(p->rx_buf, p->rx_total + len);
		assert(p->rx_buf != NULL);
		memcpy(p->rx_buf + p->rx_total, data, len);
		p->rx_total += len;
	}
	if (p->rx_total >= p->target_bytes)
		event_base_loopbreak(p->base);
}

static int bind_ephemeral_udp_loopback(struct sockaddr_in *out_sa)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	socklen_t sl = sizeof(sa);
	assert(getsockname(fd, (struct sockaddr *)&sa, &sl) == 0);
	if (out_sa)
		*out_sa = sa;
	return fd;
}

static void prop_quic_framing_and_packets(void)
{
	assert(quic_transport_available() == 1);

	/* A. ngtcp2 packet header decode fuzzing & round-trip (250 trials) */
	for (int t = 0; t < PROP_TRIALS; t++) {
		uint8_t pkt[128];
		size_t plen = rng_range(1, sizeof(pkt));
		rng_bytes(pkt, plen);
		if ((t % 3 == 0) && plen >= 16) {
			/* Construct valid-shaped Long Header QUIC packet */
			uint8_t dcid_len = (uint8_t)rng_range(1, 20);
			uint8_t scid_len = (uint8_t)rng_range(1, 20);
			if ((size_t)(7 + dcid_len + scid_len) <= plen) {
				pkt[0] = 0xc0 | (uint8_t)(rng_u32() & 0x3f);
				pkt[1] = 0x00; pkt[2] = 0x00; pkt[3] = 0x00; pkt[4] = 0x01;
				pkt[5] = dcid_len;
				pkt[6 + dcid_len] = scid_len;
			}
		}
		ngtcp2_version_cid vc;
		int rv = ngtcp2_pkt_decode_version_cid(&vc, pkt, plen, 8);
		if (rv == 0 && (pkt[0] & 0x80) != 0) {
			assert(vc.dcidlen <= NGTCP2_MAX_CIDLEN);
			assert(vc.scidlen <= NGTCP2_MAX_CIDLEN);
		}
		ngtcp2_pkt_hd hd;
		(void)ngtcp2_pkt_decode_hd_long(&hd, pkt, plen);
		(void)ngtcp2_pkt_decode_hd_short(&hd, pkt, plen, 8);
	}

	/* B. Live QUIC P2P tunnel: 250 malformed UDP packets + 250 randomized stream writes */
	struct event_base *eb = event_base_new();
	assert(eb != NULL);

	struct sockaddr_in ssa, csa;
	int sfd = bind_ephemeral_udp_loopback(&ssa);
	int cfd = bind_ephemeral_udp_loopback(&csa);
	int fuzz_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	assert(fuzz_fd >= 0);

	struct quic_prop_peer psrv = { .base = eb };
	struct quic_prop_peer pcli = { .base = eb };
	psrv.other = &pcli;
	pcli.other = &psrv;
	struct quic_config scfg = { .alpn = "frp", .max_idle_timeout_sec = 5, .max_streams = 8, .is_server = 1 };
	struct quic_config ccfg = { .alpn = "frp", .max_idle_timeout_sec = 5, .max_streams = 8, .is_server = 0 };
	struct quic_stream_callbacks scbs = {
		.on_conn_ready = qp_srv_ready,
		.on_recv = qp_srv_recv,
		.user_data = &psrv
	};
	struct quic_stream_callbacks ccbs = {
		.on_conn_ready = qp_cli_ready,
		.user_data = &pcli
	};

	psrv.qc = quic_ctx_new(eb, sfd, &csa, &scfg, &scbs);
	pcli.qc = quic_ctx_new(eb, cfd, &ssa, &ccfg, &ccbs);
	assert(psrv.qc != NULL && pcli.qc != NULL);

	/* Run handshake */
	struct event *qto = evtimer_new(eb, ws_prop_timeout_cb, eb);
	assert(qto != NULL);
	struct timeval tv = { 3, 0 };
	evtimer_add(qto, &tv);
	event_base_dispatch(eb);
	evtimer_del(qto);
	assert(psrv.ready == 1 && pcli.ready == 1);
	assert(quic_ctx_is_ready(psrv.qc) && quic_ctx_is_ready(pcli.qc));

	/* Inject 250 malformed UDP packets into server socket without breaking session */
	for (int t = 0; t < PROP_TRIALS; t++) {
		uint8_t junk[256];
		size_t jlen = rng_range(1, sizeof(junk));
		rng_bytes(junk, jlen);
		(void)sendto(fuzz_fd, junk, jlen, 0, (struct sockaddr *)&ssa, sizeof(ssa));
	}
	struct timeval tv_drain = { 0, 20000 };
	evtimer_add(qto, &tv_drain);
	event_base_dispatch(eb);
	evtimer_del(qto);
	assert(quic_ctx_is_ready(psrv.qc));

	/* Write 250 randomized chunks across quic_stream_write & quic_stream_write_evbuf */
	uint8_t *expected = NULL;
	size_t expected_len = 0;
	for (int t = 0; t < PROP_TRIALS; t++) {
		size_t clen = rng_range(1, 512);
		uint8_t *buf = malloc(clen);
		assert(buf != NULL);
		rng_bytes(buf, clen);
		expected = realloc(expected, expected_len + clen);
		assert(expected != NULL);
		memcpy(expected + expected_len, buf, clen);
		expected_len += clen;

		if (t & 1) {
			assert(quic_stream_write(pcli.qc, -1, buf, clen) == 0);
		} else {
			struct evbuffer *ebuf = evbuffer_new();
			assert(ebuf != NULL);
			evbuffer_add(ebuf, buf, clen);
			assert(quic_stream_write_evbuf(pcli.qc, -1, ebuf) == (ssize_t)clen);
			evbuffer_free(ebuf);
		}
		free(buf);
	}

	psrv.target_bytes = expected_len;
	struct timeval tv_rx = { 3, 0 };
	evtimer_add(qto, &tv_rx);
	event_base_dispatch(eb);
	event_free(qto);

	assert(psrv.rx_total == expected_len);
	assert(memcmp(psrv.rx_buf, expected, expected_len) == 0);

	/* C. quic_connect_to_server invalid input & reset invariants */
	assert(quic_connect_to_server(eb, "", 20999, NULL, NULL) == -1);
	assert(quic_connect_to_server(NULL, "127.0.0.1", 20999, NULL, NULL) == -1);
	quic_transport_reset();

	free(expected);
	free(psrv.rx_buf);
	quic_ctx_free(pcli.qc);
	quic_ctx_free(psrv.qc);
	close(fuzz_fd);
	close(cfd);
	close(sfd);
	event_base_free(eb);

	printf("PASS: prop_quic_framing_and_packets (%d trials)\n", PROP_TRIALS);
}
#else
static void prop_quic_framing_and_packets(void)
{
	assert(quic_transport_available() == 0);
	printf("SKIP: prop_quic_framing_and_packets (HAVE_NGTCP2 not enabled)\n");
}
#endif

/* ========================================================================
 * Main entry point
 * ======================================================================== */
int main(int argc, char **argv)
{
	signal(SIGPIPE, SIG_IGN);

	const char *env_seed = getenv("XFRPC_PROP_SEED");
	uint64_t seed = g_seed;
	if (env_seed && *env_seed)
		seed = strtoull(env_seed, NULL, 0);
	for (int i = 1; i + 1 < argc; i++) {
		if (strcmp(argv[i], "--seed") == 0)
			seed = strtoull(argv[i + 1], NULL, 0);
	}
	rng_seed(seed);
	printf("[PROP] seed=0x%016" PRIx64 "\n", g_seed);

	/* Silence expected debug error spam during negative/fuzz trials */
	debugconf.debuglevel = LOG_EMERG;
	debugconf.log_stderr = 0;
	debugconf.log_syslog = 0;

	/* Unused helper silencer if compiled without certain paths */
	(void)bind_ephemeral_tcp_loopback;

	prop_wire_v2_length_and_framing();
	prop_aead_stream_chunk_tamper_nonce();
	prop_crypto_stream_and_coder_iv();
	prop_snappy_compress_and_framing();
	prop_toml_ini_fuzz_and_config_rules();
	prop_tcpmux_window_conservation_and_framing();
	prop_msg_json_and_utils_parsing();
	prop_http_ws_and_commandline();
	prop_std_plugins_parse_host_port();
	prop_https2http_drain_and_backpressure();
	prop_quic_framing_and_packets();

	printf("ALL PROPERTY TESTS PASSED!\n");
	return 0;
}
