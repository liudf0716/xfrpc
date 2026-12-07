// SPDX-License-Identifier: GPL-3.0-only
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/dns.h>
#include <event2/event.h>
#include <event2/http.h>
#include <event2/listener.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

#include "client.h"
#include "config.h"
#include "control.h"
#include "crypto.h"
#include "crypto_stream.h"
#include "debug.h"
#include "mongoose.h"
#include "msg.h"
#include "oidc_auth.h"
#include "plugins/httpd.h"
#include "plugins/https2http.h"
#include "plugins/instaloader.h"
#include "plugins/std_plugins.h"
#include "proxy.h"
#include "quic_client_transport.h"
#include "quic_transport.h"
#include "ssl_compat.h"
#include "tcp_redir.h"
#include "tcpmux.h"
#include "tls.h"
#include "visitor.h"
#include "wire_v2.h"
#include "ws_transport.h"
#include "xtcp_client.h"
#include "xtcp_visitor.h"

struct frp_coder *clone_coder(const struct frp_coder *coder);

#ifdef XFRPC_CERTS_DIR
#define CERTS_DIR XFRPC_CERTS_DIR
#else
#define CERTS_DIR "test/e2e/certs"
#endif

static int g_next_port = 20200;

static int alloc_port_af(int family)
{
	for (int tries = 0; tries < 500; tries++) {
		int p = g_next_port++;
		if (g_next_port > 20999)
			g_next_port = 20200;
		int fd = socket(family, SOCK_STREAM, 0);
		if (fd < 0)
			continue;
		int one = 1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (family == AF_INET) {
			struct sockaddr_in sa;
			memset(&sa, 0, sizeof(sa));
			sa.sin_family = AF_INET;
			sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			sa.sin_port = htons((uint16_t)p);
			if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
				close(fd);
				return p;
			}
		} else {
			struct sockaddr_in6 sa6;
			memset(&sa6, 0, sizeof(sa6));
			sa6.sin6_family = AF_INET6;
			sa6.sin6_addr = in6addr_loopback;
			sa6.sin6_port = htons((uint16_t)p);
			if (bind(fd, (struct sockaddr *)&sa6, sizeof(sa6)) == 0) {
				close(fd);
				return p;
			}
		}
		close(fd);
	}
	assert(0 && "failed to allocate loopback port in 20200..20999");
	return -1;
}

static int alloc_udp_port(int *out_fd, struct sockaddr_in *out_sa)
{
	for (int tries = 0; tries < 500; tries++) {
		int p = g_next_port++;
		if (g_next_port > 20999)
			g_next_port = 20200;
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		if (fd < 0)
			continue;
		struct sockaddr_in sa;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sa.sin_port = htons((uint16_t)p);
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			evutil_make_socket_nonblocking(fd);
			if (out_fd)
				*out_fd = fd;
			else
				close(fd);
			if (out_sa)
				*out_sa = sa;
			return p;
		}
		close(fd);
	}
	assert(0 && "failed to allocate UDP loopback port in 20200..20999");
	return -1;
}

/* ========================================================================
 * 1. crypto_stream.c Snappy limits (chunk_len <= 76496, 0xfe, uncomp == 0)
 * ======================================================================== */
static void test_snappy_limits(void)
{
	/* Stream identifier + 0xfe skippable chunk + uncomp_len == 0 chunk + 65536B incompressible */
	struct evbuffer *raw_in = evbuffer_new();
	struct evbuffer *dst = evbuffer_new();
	assert(raw_in && dst);

	static const uint8_t stream_hdr[10] = {
		0xff, 0x06, 0x00, 0x00, 0x73, 0x4e, 0x61, 0x50, 0x70, 0x59
	};
	evbuffer_add(raw_in, stream_hdr, sizeof(stream_hdr));

	/* Skippable chunk 0xfe with 6 bytes payload */
	uint8_t skip_chunk[4 + 6] = { 0xfe, 6, 0, 0, 1, 2, 3, 4, 5, 6 };
	evbuffer_add(raw_in, skip_chunk, sizeof(skip_chunk));

	/* Uncompressed chunk 0x01 with 4-byte CRC and 0 payload bytes (uncomp_len == 0) */
	uint8_t empty_uncomp[8] = { 0x01, 4, 0, 0, 0, 0, 0, 0 };
	evbuffer_add(raw_in, empty_uncomp, sizeof(empty_uncomp));

	/* Encode 65536 random incompressible bytes (encoded compressed chunk_len > 65536, <= 76496) */
	uint8_t *rnd = malloc(65536);
	assert(rnd != NULL);
	assert(RAND_bytes(rnd, 65536) == 1);
	int header_sent = 1; /* already added header above */
	assert(xfrpc_snappy_frame_encode(rnd, 65536, &header_sent, raw_in) == 0);
	assert(xfrpc_snappy_frame_decode(raw_in, dst) == 0);
	assert(evbuffer_get_length(dst) == 65536);
	uint8_t *dec = evbuffer_pullup(dst, 65536);
	assert(dec && memcmp(dec, rnd, 65536) == 0);
	free(rnd);
	evbuffer_free(raw_in);
	evbuffer_free(dst);

	/* Reject compressed chunk with chunk_len == 76497 (> 76496) */
	struct evbuffer *bad = evbuffer_new();
	struct evbuffer *out = evbuffer_new();
	evbuffer_add(bad, stream_hdr, sizeof(stream_hdr));
	uint32_t bad_len = 76497;
	uint8_t hdr[4] = {
		0x00,
		(uint8_t)(bad_len & 0xff),
		(uint8_t)((bad_len >> 8) & 0xff),
		(uint8_t)((bad_len >> 16) & 0xff),
	};
	evbuffer_add(bad, hdr, 4);
	uint8_t *zeros = calloc(1, bad_len);
	assert(zeros != NULL);
	evbuffer_add(bad, zeros, bad_len);
	free(zeros);
	assert(xfrpc_snappy_frame_decode(bad, out) == -1);
	evbuffer_free(bad);
	evbuffer_free(out);

	printf("PASS: test_snappy_limits\n");
}

/* ========================================================================
 * 2. crypto.c per-coder EVP_CIPHER_CTX & IV re-init
 * ======================================================================== */
static void test_crypto_per_coder(void)
{
	struct frp_coder *enc1 = new_coder("secret-alpha", "frp");
	struct frp_coder *enc2 = new_coder("secret-beta", "frp");
	assert(enc1 && enc2);
	struct frp_coder *dec1 = clone_coder(enc1);
	struct frp_coder *dec2 = clone_coder(enc2);
	assert(dec1 && dec2);
	assert(enc1->cipher_ctx == NULL && dec1->cipher_ctx == NULL);

	/* Interleave continuous CFB stream calls between coder 1 and coder 2 */
	const char *p1a = "AlphaMessagePartOne-12345";
	const char *p2a = "BetaMessagePartOne-99999";
	const char *p1b = "AlphaMessagePartTwo-67890";
	const char *p2b = "BetaMessagePartTwo-00000";

	uint8_t *c1a = NULL, *c2a = NULL, *c1b = NULL, *c2b = NULL;
	size_t l1a = encrypt_data((const uint8_t *)p1a, strlen(p1a), enc1, &c1a);
	size_t l2a = encrypt_data((const uint8_t *)p2a, strlen(p2a), enc2, &c2a);
	size_t l1b = encrypt_data((const uint8_t *)p1b, strlen(p1b), enc1, &c1b);
	size_t l2b = encrypt_data((const uint8_t *)p2b, strlen(p2b), enc2, &c2b);
	assert(l1a == strlen(p1a) && l2a == strlen(p2a));
	assert(l1b == strlen(p1b) && l2b == strlen(p2b));

	uint8_t *d1a = NULL, *d2a = NULL, *d1b = NULL, *d2b = NULL;
	assert(decrypt_data(c1a, l1a, dec1, &d1a) == l1a);
	assert(decrypt_data(c2a, l2a, dec2, &d2a) == l2a);
	assert(decrypt_data(c1b, l1b, dec1, &d1b) == l1b);
	assert(decrypt_data(c2b, l2b, dec2, &d2b) == l2b);
	assert(memcmp(d1a, p1a, l1a) == 0 && memcmp(d2a, p2a, l2a) == 0);
	assert(memcmp(d1b, p1b, l1b) == 0 && memcmp(d2b, p2b, l2b) == 0);
	free(c1a); free(c2a); free(c1b); free(c2b);
	free(d1a); free(d2a); free(d1b); free(d2b);

	/* Per-packet IV re-init on the same coder */
	struct frp_coder *pkt_enc = new_coder("xtcp-key", "xtcp-tunnel");
	struct frp_coder *pkt_dec = new_coder("xtcp-key", "xtcp-tunnel");
	assert(pkt_enc && pkt_dec);
	for (int k = 0; k < 4; k++) {
		uint8_t iv[16];
		assert(RAND_bytes(iv, sizeof(iv)) == 1);
		char msg[64];
		snprintf(msg, sizeof(msg), "xtcp packet payload #%d", k);
		uint8_t *ce = NULL, *cd = NULL;
		size_t el = encrypt_data_with_iv((const uint8_t *)msg, strlen(msg),
						 pkt_enc, iv, &ce);
		assert(el == strlen(msg) && ce != NULL);
		/* Decrypt out of order / distinct IV works independently */
		size_t dl = decrypt_data_with_iv(ce, el, pkt_dec, iv, &cd);
		assert(dl == strlen(msg) && memcmp(cd, msg, dl) == 0);
		free(ce);
		free(cd);
	}

	free_encoder(enc1);
	free_encoder(enc2);
	free_encoder(dec1);
	free_encoder(dec2);
	free_encoder(pkt_enc);
	free_encoder(pkt_dec);
	free_crypto_resources();
	printf("PASS: test_crypto_per_coder\n");
}

/* ========================================================================
 * 3. msg.c compaction & candidate_ports cap + clamping
 * ======================================================================== */
static void test_msg_json_compaction_and_clamp(void)
{
	/* JSON with null/non-string items and 80 candidate_ports (> 64 cap) */
	char json[8192];
	int pos = snprintf(json, sizeof(json),
		"{\"transaction_id\":\"t1\",\"sid\":\"s1\",\"protocol\":\"kcp\","
		"\"candidate_addrs\":[123,null,\"127.0.0.1:20001\",false,\"127.0.0.1:20002\"],"
		"\"assisted_addrs\":[null,\"127.0.0.1:20003\"],"
		"\"detect_behavior\":{\"role\":\"sender\",\"candidate_ports\":[");
	for (int i = 0; i < 80; i++) {
		pos += snprintf(json + pos, sizeof(json) - (size_t)pos,
				"%s{\"from\":%d,\"to\":%d}",
				i ? "," : "", 18000 + i, 18010 + i);
	}
	snprintf(json + pos, sizeof(json) - (size_t)pos, "]}}");

	struct nathole_resp_msg *resp = nathole_resp_unmarshal(json);
	assert(resp != NULL);
	assert(resp->candidate_addrs_count == 2);
	assert(strcmp(resp->candidate_addrs[0], "127.0.0.1:20001") == 0);
	assert(strcmp(resp->candidate_addrs[1], "127.0.0.1:20002") == 0);
	assert(resp->assisted_addrs_count == 1);
	assert(strcmp(resp->assisted_addrs[0], "127.0.0.1:20003") == 0);
	assert(resp->candidate_ports_count == 64);
	assert(resp->candidate_ports_from[63] == 18063);
	nathole_resp_msg_free(resp);

	printf("PASS: test_msg_json_compaction_and_clamp\n");
}

/* ========================================================================
 * 4. config.c group pollution removal + TOML/INI process_plugin_conf
 * ======================================================================== */
static void test_config_plugin_and_socks5(void)
{
	char ini_path[128], toml_path[128], docroot[128];
	snprintf(docroot, sizeof(docroot), "/tmp/xfrpc_cfg_doc_%d", getpid());
	mkdir(docroot, 0755);

	/* INI config: plugin before/after options, socks5 without group */
	snprintf(ini_path, sizeof(ini_path), "/tmp/xfrpc_test_%d.ini", getpid());
	FILE *f = fopen(ini_path, "w");
	assert(f != NULL);
	fprintf(f,
		"[common]\nserver_addr = 127.0.0.1\nserver_port = 20900\n"
		"[s5]\ntype = socks5\nremote_port = 0\n"
		"[web]\ntype = tcp\nplugin = httpd\n"
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
		"[tel]\ntype = tcp\nplugin = telnetd\n"
#endif
		"[h2h]\ntype = tcp\nplugin = https2http\nhost_header_rewrite = api.example.com\n"
		"plugin_crt_path = %s/server.crt\nplugin_key_path = %s/server.key\n",
		CERTS_DIR, CERTS_DIR);
	fclose(f);

	load_config(ini_path);
	struct proxy_service *s5 = get_proxy_service("s5");
	assert(s5 != NULL);
	assert(s5->group == NULL); /* SET_STRING_VALUE(group) removed! */
	assert(s5->remote_port == DEFAULT_SOCKS5_PORT);

	struct proxy_service *web = get_proxy_service("web");
	assert(web != NULL && web->local_port == XFRPC_PLUGIN_HTTPD_PORT);
	assert(web->local_ip && strcmp(web->local_ip, "127.0.0.1") == 0);
	assert(web->s_root_dir && strcmp(web->s_root_dir, "/var/www/html") == 0);

#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
	struct proxy_service *tel = get_proxy_service("tel");
	assert(tel != NULL && tel->local_port == XFRPC_PLUGIN_TELNETD_PORT);
#endif

	struct proxy_service *h2h = get_proxy_service("h2h");
	assert(h2h != NULL && h2h->local_port == 80);
	assert(h2h->plugin_host_header_rewrite &&
	       strcmp(h2h->plugin_host_header_rewrite, "api.example.com") == 0);
	https2http_free_service(h2h);

	free_all_proxy_services();
	free_common_config();
	unlink(ini_path);

	/* TOML config: process_plugin_conf must also run on TOML proxies */
	snprintf(toml_path, sizeof(toml_path), "/tmp/xfrpc_test_%d.toml", getpid());
	f = fopen(toml_path, "w");
	assert(f != NULL);
	fprintf(f,
		"serverAddr = \"127.0.0.1\"\nserverPort = 20900\n\n"
		"[[proxies]]\nname = \"s5_toml\"\ntype = \"socks5\"\n\n"
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
		"[[proxies]]\nname = \"tel_toml\"\ntype = \"tcp\"\nplugin.type = \"telnetd\"\n\n"
#endif
		"[[proxies]]\nname = \"h2h_toml\"\ntype = \"tcp\"\n"
		"plugin.type = \"https2http\"\nhostHeaderRewrite = \"toml.example.com\"\n"
		"plugin.crtPath = \"%s/server.crt\"\nplugin.keyPath = \"%s/server.key\"\n",
		CERTS_DIR, CERTS_DIR);
	fclose(f);

	load_config(toml_path);
	s5 = get_proxy_service("s5_toml");
	assert(s5 != NULL && s5->group == NULL && s5->remote_port == DEFAULT_SOCKS5_PORT);
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
	tel = get_proxy_service("tel_toml");
	assert(tel != NULL && tel->local_port == XFRPC_PLUGIN_TELNETD_PORT);
	assert(tel->local_ip && strcmp(tel->local_ip, "127.0.0.1") == 0);
#endif
	h2h = get_proxy_service("h2h_toml");
	assert(h2h != NULL && h2h->local_port == 80);
	assert(h2h->plugin_host_header_rewrite &&
	       strcmp(h2h->plugin_host_header_rewrite, "toml.example.com") == 0);
	https2http_free_service(h2h);

	/* Direct validate_proxy() callers must get plugin defaults when enabled,
	 * and reject unsupported / compiled-out plugins cleanly */
	struct proxy_service direct_tel = {0};
	direct_tel.proxy_name = "direct_tel";
	direct_tel.proxy_type = "tcp";
	direct_tel.plugin = "telnetd";
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
	assert(validate_proxy(&direct_tel) == 1);
	assert(direct_tel.local_ip != NULL && strcmp(direct_tel.local_ip, "127.0.0.1") == 0);
	assert(direct_tel.local_port == XFRPC_PLUGIN_TELNETD_PORT);
	free(direct_tel.local_ip);
#else
	assert(validate_proxy(&direct_tel) == 0);
#endif

	struct proxy_service unsupported_h2h = {0};
	unsupported_h2h.proxy_name = "bad_http2http";
	unsupported_h2h.proxy_type = "tcp";
	unsupported_h2h.plugin = "http2http";
	unsupported_h2h.local_ip = "127.0.0.1";
	unsupported_h2h.local_port = 8080;
	assert(validate_proxy(&unsupported_h2h) == 0);

	struct proxy_service direct_s5 = {0};
	direct_s5.proxy_name = "direct_s5";
	direct_s5.proxy_type = "socks5";
	direct_s5.local_ip = "127.0.0.1";
	direct_s5.local_port = 1080;
	assert(validate_proxy(&direct_s5) == 1);
	assert(direct_s5.remote_port == DEFAULT_SOCKS5_PORT);

	free_all_proxy_services();
	free_common_config();
	unlink(toml_path);
	rmdir(docroot);
	printf("PASS: test_config_plugin_and_socks5\n");
}

/* ========================================================================
 * 5. https2http strict explicit cert/key validation
 * ======================================================================== */
static void test_https2http_strict_certs(void)
{
	struct proxy_service ps;
	memset(&ps, 0, sizeof(ps));
	ps.proxy_name = "h2h_unit";
	ps.plugin = "https2http";
	ps.local_port = 8080;

	/* Explicit nonexistent cert path MUST fail instead of self-signed fallback */
	ps.plugin_crt_path = "/tmp/nonexistent_cert_test_12345.crt";
	ps.plugin_key_path = "/tmp/nonexistent_key_test_12345.key";
	assert(https2http_init_service(&ps) < 0);
	assert(ps.ssl_ctx == NULL);

	/* Single cert without key MUST fail */
	ps.plugin_crt_path = CERTS_DIR "/server.crt";
	ps.plugin_key_path = NULL;
	assert(https2http_init_service(&ps) < 0);
	assert(ps.ssl_ctx == NULL);

	/* Single key without cert MUST fail */
	ps.plugin_crt_path = NULL;
	ps.plugin_key_path = CERTS_DIR "/server.key";
	assert(https2http_init_service(&ps) < 0);
	assert(ps.ssl_ctx == NULL);

	/* Valid explicit pair MUST succeed */
	ps.plugin_crt_path = CERTS_DIR "/server.crt";
	ps.plugin_key_path = CERTS_DIR "/server.key";
	assert(https2http_init_service(&ps) == 0);
	assert(ps.ssl_ctx != NULL);
	https2http_free_service(&ps);
	assert(ps.ssl_ctx == NULL);

	/* WebSocket Upgrade header preserves Connection: Upgrade while standard HTTP uses Connection: close */
	{
		struct event_base *eb = event_base_new();
		assert(eb != NULL);
		struct bufferevent *in_pair[2] = {NULL, NULL};
		struct bufferevent *out_pair[2] = {NULL, NULL};
		assert(bufferevent_pair_new(eb, 0, in_pair) == 0);
		assert(bufferevent_pair_new(eb, 0, out_pair) == 0);

		struct proxy_service hps;
		memset(&hps, 0, sizeof(hps));
		hps.proxy_name = "h2h_ws";
		hps.plugin = "https2http";
		hps.plugin_host_header_rewrite = "backend.internal:8080";

		struct proxy_client pcl;
		memset(&pcl, 0, sizeof(pcl));
		pcl.ps = &hps;
		pcl.local_proxy_bev = out_pair[0];

		bufferevent_setcb(in_pair[0], https2http_ssl_read_cb, NULL, NULL, &pcl);
		bufferevent_enable(in_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(in_pair[1], EV_READ | EV_WRITE);
		bufferevent_enable(out_pair[0], EV_READ | EV_WRITE);
		bufferevent_enable(out_pair[1], EV_READ | EV_WRITE);

		const char *ws_req =
			"GET /ws/chat HTTP/1.1\r\n"
			"Host: public.example.com\r\n"
			"Upgrade: websocket\r\n"
			"Connection: Upgrade\r\n"
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
		assert(bufferevent_write(in_pair[1], ws_req, strlen(ws_req)) == 0);
		event_base_loop(eb, EVLOOP_NONBLOCK);

		char got[1024] = {0};
		int n = evbuffer_remove(bufferevent_get_input(out_pair[1]), got, sizeof(got) - 1);
		assert(n > 0);
		assert(strstr(got, "Host: backend.internal:8080\r\n") != NULL);
		assert(strstr(got, "Upgrade: websocket\r\n") != NULL);
		assert(strstr(got, "Connection: Upgrade\r\n\r\n") != NULL);
		assert(strstr(got, "Connection: close") == NULL);

		pcl.header_rewritten = 0;
		const char *http_req =
			"GET /index.html HTTP/1.1\r\n"
			"Host: public.example.com\r\n"
			"Connection: keep-alive\r\n\r\n";
		assert(bufferevent_write(in_pair[1], http_req, strlen(http_req)) == 0);
		event_base_loop(eb, EVLOOP_NONBLOCK);

		memset(got, 0, sizeof(got));
		n = evbuffer_remove(bufferevent_get_input(out_pair[1]), got, sizeof(got) - 1);
		assert(n > 0);
		assert(strstr(got, "Host: backend.internal:8080\r\n") != NULL);
		assert(strstr(got, "Connection: close\r\n\r\n") != NULL);

		bufferevent_free(in_pair[0]);
		bufferevent_free(in_pair[1]);
		bufferevent_free(out_pair[0]);
		bufferevent_free(out_pair[1]);
		event_base_free(eb);
	}

	printf("PASS: test_https2http_strict_certs\n");
}

/* ========================================================================
 * 6 & 7. Ephemeral cert helper for IPv4 + IPv6 TLS & OIDC tests
 * ======================================================================== */
static void generate_test_cert(const char *dir, const char *ca_crt_out,
			       const char *srv_crt_out, const char *srv_key_out,
			       const char *san_line)
{
	char cmd[1024];
	char ext_path[256];
	snprintf(ext_path, sizeof(ext_path), "%s/ext.cnf", dir);
	FILE *ef = fopen(ext_path, "w");
	assert(ef != NULL);
	fprintf(ef, "subjectAltName=%s\nextendedKeyUsage=serverAuth\n", san_line);
	fclose(ef);

	snprintf(cmd, sizeof(cmd),
		 "openssl req -x509 -newkey rsa:2048 -nodes -days 2 "
		 "-keyout %s/ca.key -out %s -subj '/CN=TestTestCA' 2>/dev/null && "
		 "openssl req -new -newkey rsa:2048 -nodes "
		 "-keyout %s -out %s/srv.csr -subj '/CN=localhost' 2>/dev/null && "
		 "openssl x509 -req -in %s/srv.csr -CA %s -CAkey %s/ca.key "
		 "-CAcreateserial -out %s -days 2 -extfile %s 2>/dev/null",
		 dir, ca_crt_out, srv_key_out, dir, dir, ca_crt_out, dir,
		 srv_crt_out, ext_path);
	assert(system(cmd) == 0);
}

struct tls_srv_ctx {
	SSL_CTX *ctx;
	int listen_fd;
	int got_sni;
	char sni_seen[128];
	int handshake_ok;
};

static void *tls_srv_thread(void *arg)
{
	struct tls_srv_ctx *sc = arg;
	int cfd = accept(sc->listen_fd, NULL, NULL);
	if (cfd < 0)
		return NULL;
	SSL *ssl = SSL_new(sc->ctx);
	SSL_set_fd(ssl, cfd);
	sc->handshake_ok = (SSL_accept(ssl) == 1) ? 1 : 0;
	const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
	if (sni) {
		sc->got_sni = 1;
		snprintf(sc->sni_seen, sizeof(sc->sni_seen), "%s", sni);
	}
	SSL_shutdown(ssl);
	SSL_free(ssl);
	close(cfd);
	return NULL;
}

static void tls_client_ev_cb(struct bufferevent *bev, short what, void *arg)
{
	int *state = arg;
	(void)bev;
	if (what & BEV_EVENT_CONNECTED)
		*state = 1;
	else if (what & (BEV_EVENT_ERROR | BEV_EVENT_EOF))
		*state = -1;
}

static void test_tls_sni_and_verification(void)
{
	char cert_dir[128], ca_crt[160], srv_crt[160], srv_key[160];
	snprintf(cert_dir, sizeof(cert_dir), "/tmp/xfrpc_tlstest_%d", getpid());
	mkdir(cert_dir, 0755);
	snprintf(ca_crt, sizeof(ca_crt), "%s/ca.crt", cert_dir);
	snprintf(srv_crt, sizeof(srv_crt), "%s/srv.crt", cert_dir);
	snprintf(srv_key, sizeof(srv_key), "%s/srv.key", cert_dir);
	generate_test_cert(cert_dir, ca_crt, srv_crt, srv_key,
			   "DNS:localhost,IP:127.0.0.1,IP:::1");

	/* Load common_conf via minimal temp ini */
	char ini[160];
	snprintf(ini, sizeof(ini), "%s/c.ini", cert_dir);
	FILE *f = fopen(ini, "w");
	assert(f != NULL);
	fprintf(f,
		"[common]\nserver_addr = 127.0.0.1\nserver_port = 20900\n"
		"tls_enable = true\ntls_trusted_ca_file = %s\n",
		ca_crt);
	fclose(f);
	load_config(ini);
	struct common_conf *cc = get_common_config();
	assert(cc != NULL);

	/* Mismatched single-sided tls_cert_file without tls_key_file MUST fail */
	cc->tls_cert_file = strdup(srv_crt);
	assert(tls_init() == -1);
	free(cc->tls_cert_file);

	/* Empty "" cert/key strings (TOML defaults) are treated as unset */
	cc->tls_cert_file = strdup("");
	cc->tls_key_file = strdup("");
	assert(tls_init() == 0);

	struct event_base *base = event_base_new();
	assert(base != NULL);

	/* Case A: empty server_addr + empty tls_server_name on a REAL fd MUST be rejected */
	char *saved_addr = cc->server_addr;
	cc->server_addr = strdup("");
	cc->tls_server_name = strdup("");
	int sp_empty[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp_empty) == 0);
	struct bufferevent *real_empty = bufferevent_socket_new(base, sp_empty[0], BEV_OPT_CLOSE_ON_FREE);
	assert(tls_wrap_bev(base, real_empty) == NULL);
	close(sp_empty[1]);
	free(cc->server_addr);
	cc->server_addr = saved_addr;

	/* Helper SSL_CTX for server */
	SSL_CTX *srv_ctx = SSL_CTX_new(TLS_server_method());
	assert(srv_ctx != NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv_ctx, srv_crt) == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv_ctx, srv_key, SSL_FILETYPE_PEM) == 1);

	/* Case B: IPv4 127.0.0.1 with empty tls_server_name == "" -> falls back to server_addr,
	 * verifies IP-SAN, and skips SNI */
	int port = alloc_port_af(AF_INET);
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = htons((uint16_t)port);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 1) == 0);

	struct tls_srv_ctx sc = { .ctx = srv_ctx, .listen_fd = lfd };
	pthread_t tid;
	assert(pthread_create(&tid, NULL, tls_srv_thread, &sc) == 0);

	struct bufferevent *raw = bufferevent_socket_new(base, -1, BEV_OPT_CLOSE_ON_FREE);
	assert(bufferevent_socket_connect(raw, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	struct bufferevent *tbev = tls_wrap_bev(base, raw);
	assert(tbev != NULL);
	int state = 0;
	bufferevent_setcb(tbev, NULL, NULL, tls_client_ev_cb, &state);
	bufferevent_enable(tbev, EV_READ | EV_WRITE);
	while (state == 0)
		event_base_loop(base, EVLOOP_ONCE);
	pthread_join(tid, NULL);
	close(lfd);
	bufferevent_free(tbev);
	assert(state == 1 && sc.handshake_ok == 1);
	assert(sc.got_sni == 0); /* SNI skipped on IPv4 */

	/* Case C: IPv6 ::1 -> verifies IPv6 IP-SAN and skips SNI */
	int port6 = alloc_port_af(AF_INET6);
	int lfd6 = socket(AF_INET6, SOCK_STREAM, 0);
	setsockopt(lfd6, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in6 sa6 = {0};
	sa6.sin6_family = AF_INET6;
	sa6.sin6_addr = in6addr_loopback;
	sa6.sin6_port = htons((uint16_t)port6);
	assert(bind(lfd6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);
	assert(listen(lfd6, 1) == 0);
	free(cc->server_addr);
	cc->server_addr = strdup("::1");

	memset(&sc, 0, sizeof(sc));
	sc.ctx = srv_ctx;
	sc.listen_fd = lfd6;
	assert(pthread_create(&tid, NULL, tls_srv_thread, &sc) == 0);
	raw = bufferevent_socket_new(base, -1, BEV_OPT_CLOSE_ON_FREE);
	assert(bufferevent_socket_connect(raw, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);
	tbev = tls_wrap_bev(base, raw);
	assert(tbev != NULL);
	state = 0;
	bufferevent_setcb(tbev, NULL, NULL, tls_client_ev_cb, &state);
	bufferevent_enable(tbev, EV_READ | EV_WRITE);
	while (state == 0)
		event_base_loop(base, EVLOOP_ONCE);
	pthread_join(tid, NULL);
	close(lfd6);
	bufferevent_free(tbev);
	assert(state == 1 && sc.handshake_ok == 1);
	assert(sc.got_sni == 0); /* SNI skipped on IPv6 */

	/* Case D: Wrong hostname fails verification */
	port = alloc_port_af(AF_INET);
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sa.sin_port = htons((uint16_t)port);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 1) == 0);
	free(cc->tls_server_name);
	cc->tls_server_name = strdup("wrong.invalid");

	memset(&sc, 0, sizeof(sc));
	sc.ctx = srv_ctx;
	sc.listen_fd = lfd;
	assert(pthread_create(&tid, NULL, tls_srv_thread, &sc) == 0);
	raw = bufferevent_socket_new(base, -1, BEV_OPT_CLOSE_ON_FREE);
	assert(bufferevent_socket_connect(raw, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	tbev = tls_wrap_bev(base, raw);
	assert(tbev != NULL);
	state = 0;
	bufferevent_setcb(tbev, NULL, NULL, tls_client_ev_cb, &state);
	bufferevent_enable(tbev, EV_READ | EV_WRITE);
	while (state == 0)
		event_base_loop(base, EVLOOP_ONCE);
	pthread_join(tid, NULL);
	close(lfd);
	bufferevent_free(tbev);
	assert(state == -1); /* Verification rejected */

	SSL_CTX_free(srv_ctx);
	event_base_free(base);
	tls_cleanup();
	free_all_proxy_services();
	free_common_config();

	char rmcmd[256];
	snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s", cert_dir);
	(void)system(rmcmd);
	printf("PASS: test_tls_sni_and_verification\n");
}

struct oidc_srv_ctx {
	SSL_CTX *ctx;
	int listen_fd;
	int got_sni;
	char host_hdr[128];
	int req_ok;
};

static void *oidc_srv_thread(void *arg)
{
	struct oidc_srv_ctx *oc = arg;
	int cfd = accept(oc->listen_fd, NULL, NULL);
	if (cfd < 0)
		return NULL;
	SSL *ssl = SSL_new(oc->ctx);
	SSL_set_fd(ssl, cfd);
	if (SSL_accept(ssl) == 1) {
		const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
		oc->got_sni = sni ? 1 : 0;
		char req[2048];
		int rn = SSL_read(ssl, req, sizeof(req) - 1);
		if (rn > 0) {
			req[rn] = '\0';
			char *h = strcasestr(req, "\r\nHost: ");
			if (h) {
				h += 8;
				char *e = strstr(h, "\r\n");
				if (e) {
					size_t hl = (size_t)(e - h);
					if (hl < sizeof(oc->host_hdr)) {
						memcpy(oc->host_hdr, h, hl);
						oc->host_hdr[hl] = '\0';
					}
				}
			}
			oc->req_ok = 1;
			const char *resp =
				"HTTP/1.1 200 OK\r\n"
				"Content-Type: application/json\r\n"
				"Content-Length: 31\r\n"
				"Connection: close\r\n\r\n"
				"{\"access_token\":\"tok-ipv6-ok\"}";
			SSL_write(ssl, resp, (int)strlen(resp));
		}
	}
	SSL_shutdown(ssl);
	SSL_free(ssl);
	close(cfd);
	return NULL;
}

static void test_oidc_ipv6_and_ipsan(void)
{
	char cert_dir[128], ca_crt[160], srv_crt[160], srv_key[160];
	snprintf(cert_dir, sizeof(cert_dir), "/tmp/xfrpc_oidctest_%d", getpid());
	mkdir(cert_dir, 0755);
	snprintf(ca_crt, sizeof(ca_crt), "%s/ca.crt", cert_dir);
	snprintf(srv_crt, sizeof(srv_crt), "%s/srv.crt", cert_dir);
	snprintf(srv_key, sizeof(srv_key), "%s/srv.key", cert_dir);
	generate_test_cert(cert_dir, ca_crt, srv_crt, srv_key, "IP:::1,IP:127.0.0.1");

	SSL_CTX *srv_ctx = SSL_CTX_new(TLS_server_method());
	assert(srv_ctx != NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv_ctx, srv_crt) == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv_ctx, srv_key, SSL_FILETYPE_PEM) == 1);

	/* 1) Valid [::1]:port OIDC HTTPS request with IPv6 SAN */
	int port6 = alloc_port_af(AF_INET6);
	int lfd6 = socket(AF_INET6, SOCK_STREAM, 0);
	int one = 1;
	setsockopt(lfd6, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in6 sa6 = {0};
	sa6.sin6_family = AF_INET6;
	sa6.sin6_addr = in6addr_loopback;
	sa6.sin6_port = htons((uint16_t)port6);
	assert(bind(lfd6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0);
	assert(listen(lfd6, 1) == 0);

	struct oidc_srv_ctx oc = { .ctx = srv_ctx, .listen_fd = lfd6 };
	pthread_t tid;
	assert(pthread_create(&tid, NULL, oidc_srv_thread, &oc) == 0);

	char url[128];
	snprintf(url, sizeof(url), "https://[::1]:%d/oauth/token", port6);
	char *tok = oidc_fetch_token(url, "cid", "csec", NULL, NULL, ca_crt, 0);
	pthread_join(tid, NULL);
	close(lfd6);
	assert(tok != NULL && strcmp(tok, "tok-ipv6-ok") == 0);
	assert(oc.got_sni == 0); /* SNI must NOT be sent for IPv6 literal */
	assert(strcmp(oc.host_hdr, "[::1]") == 0);
	free(tok);

	/* 2) Reject unbracketed IPv6 / invalid port / missing bracket cleanly */
	assert(oidc_fetch_token("https://::1:18000/token", "c", "s", NULL, NULL, ca_crt, 1) == NULL);
	assert(oidc_fetch_token("https://[::1/token", "c", "s", NULL, NULL, ca_crt, 1) == NULL);
	assert(oidc_fetch_token("https://[::1]:99999/token", "c", "s", NULL, NULL, ca_crt, 1) == NULL);

	/* 3) Untrusted cert / wrong IP SAN rejected (127.0.0.1 cert tested against wrong CA) */
	int port4 = alloc_port_af(AF_INET);
	int lfd4 = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(lfd4, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa4 = {0};
	sa4.sin_family = AF_INET;
	sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa4.sin_port = htons((uint16_t)port4);
	assert(bind(lfd4, (struct sockaddr *)&sa4, sizeof(sa4)) == 0);
	assert(listen(lfd4, 1) == 0);
	memset(&oc, 0, sizeof(oc));
	oc.ctx = srv_ctx;
	oc.listen_fd = lfd4;
	assert(pthread_create(&tid, NULL, oidc_srv_thread, &oc) == 0);
	snprintf(url, sizeof(url), "https://127.0.0.1:%d/token", port4);
	/* Use wrong CA (e2e ca.crt) -> verification MUST reject */
	assert(oidc_fetch_token(url, "cid", "csec", NULL, NULL, CERTS_DIR "/ca.crt", 0) == NULL);
	pthread_join(tid, NULL);
	close(lfd4);

	SSL_CTX_free(srv_ctx);
	char rmcmd[256];
	snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s", cert_dir);
	(void)system(rmcmd);
	printf("PASS: test_oidc_ipv6_and_ipsan\n");
}

/* ========================================================================
 * 8. ws_transport.c EOF cleanup & >16MiB frame cap
 * ======================================================================== */
struct ws_srv_mode {
	int listen_fd;
	int mode; /* 0 = echo, 1 = oversized 17MiB frame, 2 = close mid-handshake */
};

static void *ws_srv_thread(void *arg)
{
	struct ws_srv_mode *wm = arg;
	int cfd = accept(wm->listen_fd, NULL, NULL);
	if (cfd < 0)
		return NULL;
	if (wm->mode == 2) {
		close(cfd);
		return NULL;
	}
	char req[2048];
	int n = recv(cfd, req, sizeof(req) - 1, 0);
	if (n > 0) {
		const char *resp =
			"HTTP/1.1 101 Switching Protocols\r\n"
			"Upgrade: websocket\r\n"
			"Connection: Upgrade\r\n"
			"Sec-WebSocket-Accept: dummy=\r\n\r\n";
		send(cfd, resp, strlen(resp), 0);
		if (wm->mode == 1) {
			/* Unmasked server binary frame with 64-bit length = 17 MiB */
			uint8_t hdr[10] = { 0x82, 127, 0, 0, 0, 0, 0x01, 0x10, 0x00, 0x00 };
			send(cfd, hdr, sizeof(hdr), 0);
			usleep(50000);
		}
	}
	close(cfd);
	return NULL;
}

struct ws_test_state {
	struct event_base *base;
	int got_event;
	int got_eof_or_err;
};

static void ws_test_ev_cb(struct bufferevent *bev, short what, void *arg)
{
	struct ws_test_state *st = arg;
	(void)bev;
	if (what & BEV_EVENT_CONNECTED)
		st->got_event = 1;
	if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
		st->got_eof_or_err = 1;
		event_base_loopexit(st->base, NULL);
	}
}

static void run_ws_failure_case(int mode)
{
	int port = alloc_port_af(AF_INET);
	int lfd = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = htons((uint16_t)port);
	assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(lfd, 1) == 0);

	struct ws_srv_mode wm = { .listen_fd = lfd, .mode = mode };
	pthread_t tid;
	assert(pthread_create(&tid, NULL, ws_srv_thread, &wm) == 0);

	struct event_base *base = event_base_new();
	struct bufferevent *raw = bufferevent_socket_new(base, -1, BEV_OPT_CLOSE_ON_FREE);
	assert(bufferevent_socket_connect(raw, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	struct bufferevent *wbev = ws_wrap_bev(base, raw, "127.0.0.1", port, 0);
	assert(wbev != NULL);

	struct ws_test_state st = { .base = base };
	bufferevent_setcb(wbev, NULL, NULL, ws_test_ev_cb, &st);
	bufferevent_enable(wbev, EV_READ | EV_WRITE);
	struct timeval tv = { 3, 0 };
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);

	pthread_join(tid, NULL);
	close(lfd);
	bufferevent_free(wbev);
	event_base_free(base);
	assert(st.got_eof_or_err == 1);
}

static void test_ws_transport_limits_and_cleanup(void)
{
	run_ws_failure_case(1); /* > 16 MiB frame cap */
	run_ws_failure_case(2); /* Mid-handshake EOF cleanup */
	printf("PASS: test_ws_transport_limits_and_cleanup\n");
}

/* ========================================================================
 * 10. quic_client_transport.c TLS + work streams + EOF + queuing
 * ======================================================================== */
struct mock_qserver {
	struct event_base *base;
	int udp_fd;
	struct event *udp_ev;
	struct event *timer_ev;
	SSL_CTX *ssl_ctx;
	SSL *ssl;
	ngtcp2_crypto_ossl_ctx *ossl_ctx;
	ngtcp2_conn *conn;
	ngtcp2_crypto_conn_ref conn_ref;
	ngtcp2_cid scid;
	ngtcp2_cid dcid;
	struct sockaddr_in peer_addr;
	socklen_t peer_len;
	int saw_sni;
	uint64_t initial_max_stream_data;
	int64_t fin_seen_sid;
	size_t work_bytes_received;
	uint8_t work_xor;
	int ctrl_bytes_received;
	uint8_t ctrl_xor;
	int stop_ctrl_target;
	int drop_first_1rtt;
	int dropped_1rtt;
	int send_close_on_ctrl;
	int close_sent;
};

static ngtcp2_tstamp mq_ts(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static ngtcp2_conn *mq_get_conn(ngtcp2_crypto_conn_ref *ref)
{
	struct mock_qserver *s =
		(struct mock_qserver *)((char *)ref - offsetof(struct mock_qserver, conn_ref));
	return s->conn;
}

static void mq_rand(uint8_t *dest, size_t len, const ngtcp2_rand_ctx *ctx)
{
	(void)ctx;
	RAND_bytes(dest, (int)len);
}

static int mq_get_new_cid(ngtcp2_conn *c, ngtcp2_cid *cid, uint8_t *token,
			  size_t cidlen, void *ud)
{
	(void)c; (void)ud;
	RAND_bytes(cid->data, (int)cidlen);
	cid->datalen = cidlen;
	RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
	return 0;
}

static int mq_recv_stream_data(ngtcp2_conn *c, uint32_t flags, int64_t sid,
			       uint64_t off, const uint8_t *data, size_t len,
			       void *ud, void *sud)
{
	struct mock_qserver *s = ud;
	(void)c; (void)off; (void)sud;
	if (sid == 0) {
		s->ctrl_bytes_received += (int)len;
		for (size_t i = 0; i < len; i++)
			s->ctrl_xor ^= data[i];
		if (s->stop_ctrl_target > 0 && s->ctrl_bytes_received >= s->stop_ctrl_target)
			event_base_loopexit(s->base, NULL);
	} else {
		s->work_bytes_received += len;
		for (size_t i = 0; i < len; i++)
			s->work_xor ^= data[i];
		if (flags & NGTCP2_STREAM_DATA_FLAG_FIN)
			s->fin_seen_sid = sid;
	}
	ngtcp2_conn_extend_max_stream_offset(c, sid, len);
	ngtcp2_conn_extend_max_offset(c, len);
	return 0;
}

static int mq_recv_crypto(ngtcp2_conn *c, ngtcp2_encryption_level level,
			  uint64_t off, const uint8_t *data, size_t len, void *ud)
{
	struct mock_qserver *s = ud;
	int rv = ngtcp2_crypto_recv_crypto_data_cb(c, level, off, data, len, ud);
	if (rv != 0) {
		fprintf(stderr, "MQ recv_crypto level=%d rv=%d tls_err=%d\n",
			(int)level, rv, ngtcp2_conn_get_tls_error(c));
		ERR_print_errors_fp(stderr);
	}
	if (rv == 0 && s->ssl) {
		const char *sni = SSL_get_servername(s->ssl, TLSEXT_NAMETYPE_host_name);
		if (sni)
			s->saw_sni = 1;
	}
	return rv;
}

static int mq_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
			  const unsigned char *in, unsigned int inlen, void *arg)
{
	(void)ssl; (void)arg;
	static const unsigned char alpn[] = { 3, 'f', 'r', 'p' };
	for (unsigned int i = 0; i + 1 <= inlen; ) {
		unsigned char l = in[i];
		if (i + 1 + l > inlen) break;
		if (l == alpn[0] && memcmp(in + i + 1, alpn + 1, l) == 0) {
			*out = in + i + 1;
			*outlen = l;
			return SSL_TLSEXT_ERR_OK;
		}
		i += 1 + l;
	}
	return SSL_TLSEXT_ERR_NOACK;
}

static void mq_write(struct mock_qserver *s)
{
	if (!s->conn) return;
	uint8_t wbuf[1452];
	ngtcp2_path_storage ps;
	struct sockaddr_in la;
	socklen_t al = sizeof(la);
	getsockname(s->udp_fd, (struct sockaddr *)&la, &al);
	ngtcp2_path_storage_init(&ps, (struct sockaddr *)&la, al,
				 (struct sockaddr *)&s->peer_addr, s->peer_len, NULL);
	ngtcp2_pkt_info pi;
	memset(&pi, 0, sizeof(pi));
	for (;;) {
		if (s->send_close_on_ctrl && s->ctrl_bytes_received > 0 && !s->close_sent) {
			s->close_sent = 1;
			ngtcp2_ccerr ccerr;
			ngtcp2_ccerr_default(&ccerr);
			ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
			ngtcp2_ssize cw = ngtcp2_conn_write_connection_close(
				s->conn, &ps.path, &pi, wbuf, sizeof(wbuf), &ccerr, mq_ts());
			if (cw > 0) {
				sendto(s->udp_fd, wbuf, (size_t)cw, 0,
				       (struct sockaddr *)&s->peer_addr, s->peer_len);
			}
			return;
		}
		ngtcp2_ssize nw = ngtcp2_conn_writev_stream(
			s->conn, &ps.path, &pi, wbuf, sizeof(wbuf), NULL,
			NGTCP2_WRITE_STREAM_FLAG_NONE, -1, NULL, 0, mq_ts());
		if (nw <= 0) {
			if (nw == NGTCP2_ERR_WRITE_MORE) continue;
			break;
		}
		sendto(s->udp_fd, wbuf, (size_t)nw, 0,
		       (struct sockaddr *)&s->peer_addr, s->peer_len);
	}
}

static ngtcp2_callbacks mq_cbs = {
	.recv_client_initial      = ngtcp2_crypto_recv_client_initial_cb,
	.recv_crypto_data         = mq_recv_crypto,
	.encrypt                  = ngtcp2_crypto_encrypt_cb,
	.decrypt                  = ngtcp2_crypto_decrypt_cb,
	.hp_mask                  = ngtcp2_crypto_hp_mask_cb,
	.recv_stream_data         = mq_recv_stream_data,
	.get_new_connection_id    = mq_get_new_cid,
	.update_key               = ngtcp2_crypto_update_key_cb,
	.rand                     = mq_rand,
	.delete_crypto_aead_ctx   = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
	.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
	.get_path_challenge_data  = ngtcp2_crypto_get_path_challenge_data_cb,
};

static void mq_udp_cb(evutil_socket_t fd, short what, void *arg)
{
	struct mock_qserver *s = arg;
	(void)what;
	uint8_t buf[2048];
	struct sockaddr_in from;
	socklen_t from_len = sizeof(from);
	ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len);
	if (n <= 0) return;
	s->peer_addr = from;
	s->peer_len = from_len;

	if (s->drop_first_1rtt && !s->dropped_1rtt && (buf[0] & 0x80) == 0 && n > 200) {
		s->dropped_1rtt = 1;
		return;
	}

	struct sockaddr_in la;
	socklen_t lal = sizeof(la);
	getsockname(fd, (struct sockaddr *)&la, &lal);
	ngtcp2_path path;
	ngtcp2_addr_init(&path.local, (struct sockaddr *)&la, lal);
	ngtcp2_addr_init(&path.remote, (struct sockaddr *)&from, from_len);

	if (!s->conn) {
		ngtcp2_version_cid vc;
		if (ngtcp2_pkt_decode_version_cid(&vc, buf, (size_t)n, 8) != 0)
			return;
		ngtcp2_cid scid;
		RAND_bytes(scid.data, 8);
		scid.datalen = 8;
		ngtcp2_settings settings;
		ngtcp2_settings_default(&settings);
		settings.initial_ts = mq_ts();
		ngtcp2_transport_params tp;
		ngtcp2_transport_params_default(&tp);
		tp.initial_max_data = 1024 * 1024;
		tp.initial_max_stream_data_bidi_local = 512 * 1024;
		tp.initial_max_stream_data_bidi_remote =
			s->initial_max_stream_data ? s->initial_max_stream_data : 512 * 1024;
		tp.initial_max_streams_bidi = 128;
		tp.initial_max_streams_uni = 10;
		tp.max_idle_timeout = 30 * NGTCP2_SECONDS;
		tp.original_dcid = (ngtcp2_cid){ .datalen = vc.dcidlen };
		memcpy(tp.original_dcid.data, vc.dcid, vc.dcidlen);
		tp.original_dcid_present = 1;

		s->ssl = SSL_new(s->ssl_ctx);
		SSL_set_accept_state(s->ssl);
		assert(ngtcp2_crypto_ossl_configure_server_session(s->ssl) == 0);
		assert(ngtcp2_crypto_ossl_ctx_new(&s->ossl_ctx, s->ssl) == 0);
		s->conn_ref.get_conn = mq_get_conn;
		s->conn_ref.user_data = s;
		SSL_set_app_data(s->ssl, &s->conn_ref);

		ngtcp2_cid dcid = { .datalen = vc.scidlen };
		memcpy(dcid.data, vc.scid, vc.scidlen);
		assert(ngtcp2_conn_server_new(&s->conn, &dcid, &scid, &path,
					      vc.version, &mq_cbs, &settings, &tp,
					      NULL, s) == 0);
		ngtcp2_conn_set_tls_native_handle(s->conn, s->ossl_ctx);
	}

	ngtcp2_pkt_info pi = {0};
	ngtcp2_conn_read_pkt(s->conn, &path, &pi, buf, (size_t)n, mq_ts());
	mq_write(s);
}

static void mq_free(struct mock_qserver *s)
{
	if (s->udp_ev) { event_del(s->udp_ev); event_free(s->udp_ev); }
	if (s->conn) ngtcp2_conn_del(s->conn);
	if (s->ssl) SSL_set_app_data(s->ssl, NULL);
	if (s->ossl_ctx) ngtcp2_crypto_ossl_ctx_del(s->ossl_ctx);
	if (s->ssl) SSL_free(s->ssl);
	if (s->ssl_ctx) SSL_CTX_free(s->ssl_ctx);
	if (s->udp_fd >= 0) close(s->udp_fd);
}

/* ========================================================================
 * 9. quic_transport.c deferred quic_ctx_free inside ngtcp2 callback
 * ======================================================================== */
struct qt_peer {
	struct event_base *base;
	struct quic_ctx *qc;
	int ready;
	int freed_in_cb;
	int done;
};

static void qt_cli_ready(void *ud)
{
	struct qt_peer *p = ud;
	p->ready++;
	const uint8_t msg[] = "ping-quic-defer";
	assert(quic_stream_write(p->qc, -1, msg, sizeof(msg)) == 0);
}

static void qt_cli_close(uint64_t err, void *ud)
{
	struct qt_peer *p = ud;
	(void)err;
	/* Free quic_ctx SYNCHRONOUSLY while inside udp_read_cb / ngtcp2! */
	if (p->qc && !p->freed_in_cb) {
		p->freed_in_cb = 1;
		quic_ctx_free(p->qc);
		p->qc = NULL;
		p->done = 1;
		event_base_loopexit(p->base, NULL);
	}
}

struct qt_retrans_peer {
	struct event_base *base;
	struct quic_ctx *qc;
	int ready_count;
	size_t rx_bytes;
	char rx_buf[64];
};

static void qt_retrans_ready(void *ud)
{
	struct qt_retrans_peer *p = ud;
	p->ready_count++;
	if (p->ready_count == 1) {
		uint8_t *b1 = malloc(16384);
		uint8_t *b2 = malloc(65536);
		assert(b1 && b2);
		memset(b1, 'Q', 16384);
		memset(b2, 'Z', 65536);
		assert(quic_stream_write(p->qc, -1, b1, 16384) == 0);
		assert(quic_stream_write(p->qc, -1, b2, 65536) == 0);
		free(b1);
		free(b2);
	}
}

static void qt_p2p_cli_ready(void *ud)
{
	struct qt_retrans_peer *p = ud;
	p->ready_count++;
	const uint8_t msg[] = "p2p-hello-quic";
	assert(quic_stream_write(p->qc, -1, msg, sizeof(msg) - 1) == 0);
}

static void qt_p2p_srv_ready(void *ud)
{
	struct qt_retrans_peer *p = ud;
	p->ready_count++;
}

static void qt_p2p_srv_recv(int64_t sid, const uint8_t *data, size_t len, void *ud)
{
	struct qt_retrans_peer *p = ud;
	if (p->rx_bytes + len < sizeof(p->rx_buf)) {
		memcpy(p->rx_buf + p->rx_bytes, data, len);
		p->rx_bytes += len;
	}
	const uint8_t reply[] = "p2p-ack-quic";
	assert(quic_stream_write(p->qc, sid, reply, sizeof(reply) - 1) == 0);
}

static void qt_p2p_cli_recv(int64_t sid, const uint8_t *data, size_t len, void *ud)
{
	(void)sid;
	struct qt_retrans_peer *p = ud;
	if (p->rx_bytes + len < sizeof(p->rx_buf)) {
		memcpy(p->rx_buf + p->rx_bytes, data, len);
		p->rx_bytes += len;
	}
	if (p->rx_bytes >= 12)
		event_base_loopexit(p->base, NULL);
}

static void test_quic_transport_deferred_free(void)
{
	struct event_base *base = event_base_new();
	assert(base != NULL);

	int srv_fd = -1, cli_fd = -1;
	struct sockaddr_in srv_sa;
	alloc_udp_port(&srv_fd, &srv_sa);
	alloc_udp_port(&cli_fd, NULL);

	struct mock_qserver srv = {
		.base = base, .udp_fd = srv_fd, .fin_seen_sid = -1,
		.send_close_on_ctrl = 1
	};
	srv.ssl_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(srv.ssl_ctx, TLS1_3_VERSION);
	SSL_CTX_set_alpn_select_cb(srv.ssl_ctx, mq_alpn_select, NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv.ssl_ctx, CERTS_DIR "/server.crt") == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv.ssl_ctx, CERTS_DIR "/server.key", SSL_FILETYPE_PEM) == 1);
	srv.udp_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, mq_udp_cb, &srv);
	event_add(srv.udp_ev, NULL);

	struct qt_peer cli = { .base = base };
	struct quic_config ccfg = {
		.alpn = "\x03frp", .max_idle_timeout_sec = 5,
		.max_streams = 8, .is_server = 0
	};
	struct quic_stream_callbacks ccbs = {
		.on_conn_ready = qt_cli_ready,
		.on_conn_close = qt_cli_close,
		.user_data = &cli
	};

	cli.qc = quic_ctx_new(base, cli_fd, &srv_sa, &ccfg, &ccbs);
	assert(cli.qc != NULL);

	struct timeval tv = { 5, 0 };
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);

	/* Run one more pass so deferred event_base_once cleanup executes */
	struct timeval tv2 = { 0, 50000 };
	event_base_loopexit(base, &tv2);
	event_base_dispatch(base);

	assert(cli.ready == 1);
	assert(cli.freed_in_cb == 1);
	assert(cli.done == 1);
	mq_free(&srv);
	close(cli_fd);

	/* 9b) Retransmission across dropped 1-RTT packet (no UAF, single ready cb) */
	srv_fd = -1;
	cli_fd = -1;
	alloc_udp_port(&srv_fd, &srv_sa);
	alloc_udp_port(&cli_fd, NULL);
	memset(&srv, 0, sizeof(srv));
	srv.base = base;
	srv.udp_fd = srv_fd;
	srv.fin_seen_sid = -1;
	srv.drop_first_1rtt = 1;
	srv.stop_ctrl_target = 16384 + 65536;
	srv.ssl_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(srv.ssl_ctx, TLS1_3_VERSION);
	SSL_CTX_set_alpn_select_cb(srv.ssl_ctx, mq_alpn_select, NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv.ssl_ctx, CERTS_DIR "/server.crt") == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv.ssl_ctx, CERTS_DIR "/server.key", SSL_FILETYPE_PEM) == 1);
	srv.udp_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, mq_udp_cb, &srv);
	event_add(srv.udp_ev, NULL);

	struct qt_retrans_peer rcli = { .base = base };
	struct quic_config rcfg = {
		.alpn = "frp", .max_idle_timeout_sec = 5,
		.max_streams = 8, .is_server = 0
	};
	struct quic_stream_callbacks rcbs = {
		.on_conn_ready = qt_retrans_ready,
		.user_data = &rcli
	};
	rcli.qc = quic_ctx_new(base, cli_fd, &srv_sa, &rcfg, &rcbs);
	assert(rcli.qc != NULL);
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);
	assert(srv.dropped_1rtt == 1);
	assert(rcli.ready_count == 1);
	assert(srv.ctrl_bytes_received == 16384 + 65536);
	assert(srv.ctrl_xor == 0); /* even counts of 'Q' and 'Z' XOR to 0 */
	quic_ctx_free(rcli.qc);
	mq_free(&srv);
	close(cli_fd);

	/* 9c) P2P XTCP server+client mode (is_server=1 <-> is_server=0, plain .alpn="frp") */
	int p_sfd = -1, p_cfd = -1;
	struct sockaddr_in p_ssa, p_csa;
	alloc_udp_port(&p_sfd, &p_ssa);
	alloc_udp_port(&p_cfd, &p_csa);
	struct qt_retrans_peer psrv = { .base = base }, pcli = { .base = base };
	struct quic_config pscfg = {
		.alpn = "frp", .max_idle_timeout_sec = 5,
		.max_streams = 8, .is_server = 1
	};
	struct quic_config pccfg = {
		.alpn = "frp", .max_idle_timeout_sec = 5,
		.max_streams = 8, .is_server = 0
	};
	struct quic_stream_callbacks pscbs = {
		.on_conn_ready = qt_p2p_srv_ready,
		.on_recv = qt_p2p_srv_recv,
		.user_data = &psrv
	};
	struct quic_stream_callbacks pccbs = {
		.on_conn_ready = qt_p2p_cli_ready,
		.on_recv = qt_p2p_cli_recv,
		.user_data = &pcli
	};
	psrv.qc = quic_ctx_new(base, p_sfd, &p_csa, &pscfg, &pscbs);
	pcli.qc = quic_ctx_new(base, p_cfd, &p_ssa, &pccfg, &pccbs);
	assert(psrv.qc != NULL && pcli.qc != NULL);
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);
	assert(psrv.ready_count == 1 && pcli.ready_count == 1);
	assert(psrv.rx_bytes == 14 && memcmp(psrv.rx_buf, "p2p-hello-quic", 14) == 0);
	assert(pcli.rx_bytes == 12 && memcmp(pcli.rx_buf, "p2p-ack-quic", 12) == 0);
	quic_ctx_free(pcli.qc);
	quic_ctx_free(psrv.qc);
	close(p_cfd);
	close(p_sfd);

	event_base_free(base);
	printf("PASS: test_quic_transport_deferred_free\n");
}

struct qc_hs_res {
	struct event_base *base;
	int called;
	struct bufferevent *bev;
};

static void qc_test_hs_cb(struct bufferevent *bev, void *arg)
{
	struct qc_hs_res *r = arg;
	r->called++;
	r->bev = bev;
	event_base_loopexit(r->base, NULL);
}

static void test_quic_client_transport_tls_and_streams(void)
{
	struct event_base *base = event_base_new();
	assert(base != NULL);

	/* Write config pointing to real certs */
	char ini[128];
	snprintf(ini, sizeof(ini), "/tmp/xfrpc_qtest_%d.ini", getpid());
	FILE *f = fopen(ini, "w");
	assert(f != NULL);
	fprintf(f, "[common]\nserver_addr = 127.0.0.1\nserver_port = 20900\n"
		   "tls_enable = true\ntls_trusted_ca_file = %s/ca.crt\n", CERTS_DIR);
	fclose(f);
	load_config(ini);
	unlink(ini);

	struct common_conf *cc = get_common_config();

	/* 1a) Empty server_addr rejected cleanly; single-sided cert without key rejected */
	assert(quic_connect_to_server(base, "", 20999, qc_test_hs_cb, NULL) == -1);
	cc->tls_cert_file = strdup(CERTS_DIR "/server.crt");
	assert(quic_connect_to_server(base, "127.0.0.1", 20999, qc_test_hs_cb, NULL) == -1);
	free(cc->tls_cert_file);

	/* 1b) Empty "" TOML default strings fall back to server_addr instead of failing */
	cc->tls_server_name = strdup("");
	cc->tls_cert_file = strdup("");
	cc->tls_key_file = strdup("");
	assert(quic_connect_to_server(base, "127.0.0.1", 20999, qc_test_hs_cb, NULL) == 0);
	quic_transport_reset();
	free(cc->tls_server_name);
	cc->tls_server_name = NULL;
	free(cc->tls_cert_file);
	cc->tls_cert_file = NULL;
	free(cc->tls_key_file);
	cc->tls_key_file = NULL;

	/* 2) Invalid CA file rejected */
	free(cc->tls_trusted_ca_file);
	cc->tls_trusted_ca_file = strdup("/tmp/nonexistent_ca_test_999.crt");
	assert(quic_connect_to_server(base, "127.0.0.1", 20999, qc_test_hs_cb, NULL) == -1);

	/* 3) Valid cert on server, WRONG CA on client -> TLS fail + no leak! */
	char wrong_dir[128], w_ca[160], w_crt[160], w_key[160];
	snprintf(wrong_dir, sizeof(wrong_dir), "/tmp/xfrpc_qwrong_%d", getpid());
	mkdir(wrong_dir, 0755);
	snprintf(w_ca, sizeof(w_ca), "%s/ca.crt", wrong_dir);
	snprintf(w_crt, sizeof(w_crt), "%s/srv.crt", wrong_dir);
	snprintf(w_key, sizeof(w_key), "%s/srv.key", wrong_dir);
	generate_test_cert(wrong_dir, w_ca, w_crt, w_key, "IP:127.0.0.1");

	free(cc->tls_trusted_ca_file);
	cc->tls_trusted_ca_file = strdup(CERTS_DIR "/ca.crt"); /* different CA from wrong_dir */

	struct sockaddr_in ssa;
	int srv_fd = -1;
	int qport = alloc_udp_port(&srv_fd, &ssa);
	struct mock_qserver srv = { .base = base, .udp_fd = srv_fd, .fin_seen_sid = -1 };
	srv.ssl_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(srv.ssl_ctx, TLS1_3_VERSION);
	SSL_CTX_set_alpn_select_cb(srv.ssl_ctx, mq_alpn_select, NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv.ssl_ctx, w_crt) == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv.ssl_ctx, w_key, SSL_FILETYPE_PEM) == 1);
	srv.udp_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, mq_udp_cb, &srv);
	event_add(srv.udp_ev, NULL);

	struct qc_hs_res res = { .base = base };
	assert(quic_connect_to_server(base, "127.0.0.1", qport, qc_test_hs_cb, &res) == 0);
	struct timeval tv = { 4, 0 };
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);
	assert(res.called == 1 && res.bev == NULL); /* Untrusted server cert rejected! */
	quic_transport_reset();
	mq_free(&srv);

	/* 3b) Even when tls_trusted_ca_file is NULL (system CA store only), untrusted self-signed cert rejected */
	qport = alloc_udp_port(&srv_fd, &ssa);
	memset(&srv, 0, sizeof(srv));
	srv.base = base;
	srv.udp_fd = srv_fd;
	srv.fin_seen_sid = -1;
	srv.ssl_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(srv.ssl_ctx, TLS1_3_VERSION);
	SSL_CTX_set_alpn_select_cb(srv.ssl_ctx, mq_alpn_select, NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv.ssl_ctx, w_crt) == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv.ssl_ctx, w_key, SSL_FILETYPE_PEM) == 1);
	srv.udp_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, mq_udp_cb, &srv);
	event_add(srv.udp_ev, NULL);

	free(cc->tls_trusted_ca_file);
	cc->tls_trusted_ca_file = NULL;
	memset(&res, 0, sizeof(res));
	res.base = base;
	assert(quic_connect_to_server(base, "127.0.0.1", qport, qc_test_hs_cb, &res) == 0);
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);
	assert(res.called == 1 && res.bev == NULL);
	quic_transport_reset();
	cc->tls_trusted_ca_file = strdup(CERTS_DIR "/ca.crt");
	mq_free(&srv);

	char rmcmd[256];
	snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s", wrong_dir);
	(void)system(rmcmd);

	/* 4) Valid CA + 127.0.0.1: SNI skipped + small initial window to exercise queuing + 70 slot reuse + FIN */
	qport = alloc_udp_port(&srv_fd, &ssa);
	memset(&srv, 0, sizeof(srv));
	srv.base = base;
	srv.udp_fd = srv_fd;
	srv.fin_seen_sid = -1;
	srv.initial_max_stream_data = 1024; /* triggers partial/blocked write queuing & wake on ACK/MAX_STREAM_DATA */
	srv.ssl_ctx = SSL_CTX_new(TLS_server_method());
	SSL_CTX_set_min_proto_version(srv.ssl_ctx, TLS1_3_VERSION);
	SSL_CTX_set_alpn_select_cb(srv.ssl_ctx, mq_alpn_select, NULL);
	assert(SSL_CTX_use_certificate_chain_file(srv.ssl_ctx, CERTS_DIR "/server.crt") == 1);
	assert(SSL_CTX_use_PrivateKey_file(srv.ssl_ctx, CERTS_DIR "/server.key", SSL_FILETYPE_PEM) == 1);
	srv.udp_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, mq_udp_cb, &srv);
	event_add(srv.udp_ev, NULL);

	memset(&res, 0, sizeof(res));
	res.base = base;
	assert(quic_connect_to_server(base, "127.0.0.1", qport, qc_test_hs_cb, &res) == 0);
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);
	assert(res.called == 1 && res.bev != NULL);
	assert(srv.saw_sni == 0); /* RFC 6066: no SNI sent for IPv4 */

	/* Open and close 70 work streams (>64 table size) + send 16KB across blocked stream + EOF */
	for (int i = 0; i < 70; i++) {
		struct bufferevent *wb = quic_open_work_stream(base);
		assert(wb != NULL);
		const char init_msg[] = "hello-work";
		assert(quic_work_stream_send_initial(init_msg, sizeof(init_msg) - 1) == 0);
		if (i == 0) {
			/* Send 16KB (>1024 initial stream window) to exercise nw<0 queuing + retry */
			uint8_t bulk[16384];
			for (size_t b = 0; b < sizeof(bulk); b++)
				bulk[b] = (uint8_t)(b & 0xff);
			bufferevent_write(wb, bulk, sizeof(bulk));
			struct timeval tv_flush = { 0, 150000 };
			event_base_loopexit(base, &tv_flush);
			event_base_dispatch(base);
		}
		/* Close socketpair side -> triggers FIN cleanly without busy spin */
		bufferevent_free(wb);
		/* Simulate peer FIN/close cleanup or drive loop briefly */
		struct timeval tv_tick = { 0, 10000 };
		event_base_loopexit(base, &tv_tick);
		event_base_dispatch(base);
		if (i < 69) {
			/* Close stream from server side on last/older streams so slots free up cleanly */
			int64_t sid = (int64_t)(4 * (i + 1));
			ngtcp2_conn_shutdown_stream(srv.conn, 0, sid, 0);
			mq_write(&srv);
			event_base_loopexit(base, &tv_tick);
			event_base_dispatch(base);
		}
	}

	assert(srv.work_bytes_received >= 70 * 10 + 16384);
	assert(srv.fin_seen_sid >= 4);

	bufferevent_free(res.bev);
	quic_transport_reset();
	mq_free(&srv);
	event_base_free(base);
	free_all_proxy_services();
	free_common_config();
	printf("PASS: test_quic_client_transport_tls_and_streams\n");
}

/* ========================================================================
 * 11. httpd & tcp_redir lifecycle reload & self-pipe stop
 * ======================================================================== */
static int tcp_connect_loopback(int port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct sockaddr_in sa = {0};
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = htons((uint16_t)port);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void *echo_backend_thread(void *arg)
{
	int lfd = *(int *)arg;
	int cfd = accept(lfd, NULL, NULL);
	if (cfd >= 0) {
		char buf[128];
		ssize_t n = recv(cfd, buf, sizeof(buf), 0);
		if (n > 0) send(cfd, buf, (size_t)n, 0);
		close(cfd);
	}
	return NULL;
}

static int connect_loopback_with_retry(int port, int max_attempts)
{
	int cfd = -1;
	for (int i = 0; i < max_attempts && cfd < 0; i++) {
		cfd = tcp_connect_loopback(port);
		if (cfd < 0)
			usleep(25000);
	}
	return cfd;
}

static void verify_tcp_redir_loopback_bind(int redir_port)
{
	/* On Linux, verify tcp_redir bound 127.0.0.1 (0100007F) rather than 0.0.0.0 */
	FILE *ptcp = fopen("/proc/net/tcp", "r");
	if (!ptcp)
		return;
	char needle_lo[32], needle_any[32], line[256];
	snprintf(needle_lo, sizeof(needle_lo), "0100007F:%04X 00000000:0000 0A",
		 (unsigned)redir_port);
	snprintf(needle_any, sizeof(needle_any), "00000000:%04X 00000000:0000 0A",
		 (unsigned)redir_port);
	int saw_lo = 0, saw_any = 0;
	while (fgets(line, sizeof(line), ptcp)) {
		if (strstr(line, needle_lo)) saw_lo = 1;
		if (strstr(line, needle_any)) saw_any = 1;
	}
	fclose(ptcp);
	assert(saw_lo == 1 && saw_any == 0);
}

static void verify_httpd_reload_cycles(void)
{
	char dir1[128];
	snprintf(dir1, sizeof(dir1), "/tmp/xfrpc_httpd_%d", getpid());
	mkdir(dir1, 0755);
	char idx[160];
	snprintf(idx, sizeof(idx), "%s/index.html", dir1);
	FILE *f = fopen(idx, "w");
	assert(f != NULL);
	fputs("ok-httpd-reload", f);
	fclose(f);

	int hport = alloc_port_af(AF_INET);
	struct proxy_service ps;
	memset(&ps, 0, sizeof(ps));
	ps.proxy_name = "h1";
	ps.plugin = "httpd";
	ps.local_ip = "127.0.0.1";
	ps.local_port = hport;
	ps.s_root_dir = "/tmp/nonexistent_docroot_test_999";
	start_httpd_service(&ps);
	usleep(100000);
	stop_httpd_service(); /* must join without hanging */

	for (int cycle = 0; cycle < 2; cycle++) {
		hport = alloc_port_af(AF_INET);
		ps.local_port = hport;
		ps.s_root_dir = dir1;
		start_httpd_service(&ps);
		int cfd = connect_loopback_with_retry(hport, 30);
		assert(cfd >= 0);
		const char *req = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
		send(cfd, req, strlen(req), 0);
		char rbuf[512] = {0};
		ssize_t rn = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
		close(cfd);
		assert(rn > 0 && strstr(rbuf, "ok-httpd-reload") != NULL);
		stop_httpd_service();
	}
	unlink(idx);
	rmdir(dir1);
}

static void verify_tcp_redir_reload_cycles(void)
{
	for (int cycle = 0; cycle < 2; cycle++) {
		int backend_port = alloc_port_af(AF_INET);
		int redir_port = alloc_port_af(AF_INET);

		int bfd = socket(AF_INET, SOCK_STREAM, 0);
		int one = 1;
		setsockopt(bfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		struct sockaddr_in bsa = {0};
		bsa.sin_family = AF_INET;
		bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bsa.sin_port = htons((uint16_t)backend_port);
		assert(bind(bfd, (struct sockaddr *)&bsa, sizeof(bsa)) == 0);
		assert(listen(bfd, 1) == 0);
		pthread_t btid;
		assert(pthread_create(&btid, NULL, echo_backend_thread, &bfd) == 0);

		char ini[160];
		snprintf(ini, sizeof(ini), "/tmp/xfrpc_redir_%d.ini", getpid());
		FILE *f = fopen(ini, "w");
		assert(f != NULL);
		fprintf(f,
			"[common]\nserver_addr = localhost\nserver_port = 20900\n"
			"[r%d]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = %d\n"
			"remote_port = %d\n",
			cycle, redir_port, backend_port);
		fclose(f);
		load_config(ini);
		unlink(ini);

		char pname[32];
		snprintf(pname, sizeof(pname), "r%d", cycle);
		struct proxy_service *rps = get_proxy_service(pname);
		assert(rps != NULL);
		start_tcp_redir_service(rps);
		int cfd = connect_loopback_with_retry(redir_port, 30);
		assert(cfd >= 0);
		verify_tcp_redir_loopback_bind(redir_port);
		send(cfd, "redir-ping", 10, 0);
		char ebuf[32] = {0};
		ssize_t en = recv(cfd, ebuf, sizeof(ebuf), 0);
		close(cfd);
		assert(en == 10 && memcmp(ebuf, "redir-ping", 10) == 0);

		pthread_join(btid, NULL);
		close(bfd);
		stop_tcp_redir_services();
		free_all_proxy_services();
		free_common_config();
	}
}

static void test_httpd_and_tcp_redir_reload(void)
{
	/* A. httpd: invalid docroot exits worker thread cleanly; valid docroot serves & stops twice */
	verify_httpd_reload_cycles();

	/* B. tcp_redir: start, echo via getaddrinfo, stop via self-pipe + join, repeat */
	verify_tcp_redir_reload_cycles();

	printf("PASS: test_httpd_and_tcp_redir_reload\n");
}

/* ========================================================================
 * 12. proxy_udp deferred deletion (schedule_del_proxy_client)
 * ======================================================================== */
static void test_udp_deferred_delete_in_cb(void)
{
	char ini[128];
	snprintf(ini, sizeof(ini), "/tmp/xfrpc_udptest_%d.ini", getpid());
	FILE *f = fopen(ini, "w");
	assert(f != NULL);
	fprintf(f,
		"[common]\nserver_addr = 127.0.0.1\nserver_port = 20900\ntcp_mux = true\n"
		"[u1]\ntype = udp\nlocal_ip = 127.0.0.1\nlocal_port = 20998\nremote_port = 20999\n");
	fclose(f);
	load_config(ini);
	unlink(ini);

	struct event_base *base = event_base_new();
	struct proxy_client *pc = new_proxy_client();
	assert(pc != NULL);
	uint32_t sid = pc->stream_id;
	pc->base = base;
	pc->ps = get_proxy_service("u1");
	pc->stream.id = sid;
	pc->stream.state = CLOSED; /* forces tmux_stream_write < 0! */

	int sp[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
	struct bufferevent *local_bev = bufferevent_socket_new(base, sp[0], BEV_OPT_CLOSE_ON_FREE);
	struct bufferevent *ctl_bev = bufferevent_socket_new(base, sp[1], BEV_OPT_CLOSE_ON_FREE);
	assert(local_bev && ctl_bev);
	pc->local_proxy_bev = local_bev;
	pc->ctl_bev = ctl_bev;

	/* Feed bytes into local_bev's input evbuffer and invoke udp_proxy_c2s_cb */
	struct evbuffer *in = bufferevent_get_input(local_bev);
	evbuffer_add(in, "udp-fail-data", 13);
	udp_proxy_c2s_cb(local_bev, pc);

	/* Client must still exist immediately after cb (deferred!) until loop runs */
	assert(get_proxy_client(sid) == pc);

	struct timeval tv = { 0, 50000 };
	event_base_loopexit(base, &tv);
	event_base_dispatch(base);

	/* Now scheduled deferred deletion MUST have freed pc cleanly without UAF */
	assert(get_proxy_client(sid) == NULL);

	bufferevent_free(ctl_bev);
	event_base_free(base);
	clear_all_proxy_client();
	free_all_proxy_services();
	free_common_config();
	printf("PASS: test_udp_deferred_delete_in_cb\n");
}

/* ========================================================================
 * 13. /12: xtcp NatHoleResp clamping without crash or OOB
 * ======================================================================== */
static void test_xtcp_nathole_clamp(void)
{
	/* Calling with invalid json or error field must safely exit without crash */
	assert(xtcp_client_handle_nat_hole_resp("{\"error\":\"test-err\",\"sid\":\"none\"}") <= 0);
	xtcp_handle_nat_hole_resp_msg("{\"error\":\"test-err\",\"sid\":\"none\"}");
	cleanup_xtcp_clients();
	cleanup_xtcp_stun_cache();
	printf("PASS: test_xtcp_nathole_clamp\n");
}

/* ========================================================================
 * 14. PBKDF2 "frp" salt KAT + compress-then-encrypt round-trip
 * ======================================================================== */
static void test_pbkdf2_frp_kat_and_compress_encrypt(void)
{
	const char *token = "secret_token_123";
	uint8_t derived[16] = {0};
	uint8_t expected_frp[16] = {0};
	uint8_t wrong_crypto[16] = {0};

	assert(crypto_derive_key(token, derived) == 0);
	assert(PKCS5_PBKDF2_HMAC_SHA1(token, (int)strlen(token),
	                              (const unsigned char *)"frp", 3,
	                              64, 16, expected_frp) == 1);
	assert(PKCS5_PBKDF2_HMAC_SHA1(token, (int)strlen(token),
	                              (const unsigned char *)"crypto", 6,
	                              64, 16, wrong_crypto) == 1);
	assert(memcmp(derived, expected_frp, 16) == 0);
	assert(memcmp(derived, wrong_crypto, 16) != 0);

	/* Compress-then-encrypt on TX, decrypt-then-decompress on RX */
	const char *plain_msg = "compress-then-encrypt-round-trip-payload-compress-then-encrypt!";
	size_t plain_len = strlen(plain_msg);
	int hdr_sent = 0;
	struct evbuffer *comp_buf = evbuffer_new();
	assert(xfrpc_snappy_frame_encode((const uint8_t *)plain_msg, plain_len, &hdr_sent, comp_buf) == 0);
	assert(hdr_sent == 1);

	size_t comp_len = evbuffer_get_length(comp_buf);
	assert(comp_len > 10);
	uint8_t *wire = malloc(16 + comp_len);
	assert(wire != NULL);

	struct crypto_ctx *wctx = crypto_ctx_new_writer(derived);
	struct crypto_ctx *rctx = crypto_ctx_new_reader(derived);
	assert(wctx != NULL && rctx != NULL);
	assert(crypto_get_iv(wctx, wire) == 0);
	evbuffer_remove(comp_buf, wire + 16, comp_len);
	assert(crypto_encrypt(wctx, wire + 16, comp_len) == 0);

	/* Decrypt wire[16..] after setting IV from wire[0..15], then Snappy decode */
	assert(crypto_set_iv(rctx, wire) == 0);
	assert(crypto_decrypt(rctx, wire + 16, comp_len) == 0);

	struct evbuffer *decomp_in = evbuffer_new();
	struct evbuffer *decomp_out = evbuffer_new();
	evbuffer_add(decomp_in, wire + 16, comp_len);
	assert(xfrpc_snappy_frame_decode(decomp_in, decomp_out) == 0);
	assert(evbuffer_get_length(decomp_out) == plain_len);
	char recovered[128] = {0};
	evbuffer_remove(decomp_out, recovered, plain_len);
	assert(memcmp(recovered, plain_msg, plain_len) == 0);

	evbuffer_free(comp_buf);
	evbuffer_free(decomp_in);
	evbuffer_free(decomp_out);
	crypto_ctx_free(wctx);
	crypto_ctx_free(rctx);
	free(wire);
	printf("PASS: test_pbkdf2_frp_kat_and_compress_encrypt\n");
}

/* ========================================================================
 * 15. tcpmux process_data freeing stream inside handle_fn without UAF
 * ======================================================================== */
static void tcpmux_free_stream_cb(uint8_t *buf, int len, void *param)
{
	(void)buf;
	(void)len;
	struct proxy_client *pc = (struct proxy_client *)param;
	assert(pc != NULL);
	uint32_t sid = pc->stream_id;
	del_stream(sid);
	del_proxy_client_by_stream_id(sid);
}

static void test_tcpmux_close_inside_data_cb(void)
{
	struct event_base *base = event_base_new();
	struct bufferevent *pair[2] = {NULL, NULL};
	assert(bufferevent_pair_new(base, BEV_OPT_CLOSE_ON_FREE, pair) == 0);
	bufferevent_enable(pair[0], EV_READ | EV_WRITE);
	bufferevent_enable(pair[1], EV_READ | EV_WRITE);

	struct proxy_client *pc = new_proxy_client();
	assert(pc != NULL);
	uint32_t sid = pc->stream_id;
	pc->stream.state = ESTABLISHED;

	assert(bufferevent_write(pair[1], "hello-fin", 9) == 0);
	int processed = process_data(pair[0], &pc->stream, 9, FIN, tcpmux_free_stream_cb, pc);
	assert(processed == 9);
	assert(get_stream_by_id(sid) == NULL);
	assert(get_proxy_client(sid) == NULL);

	bufferevent_free(pair[0]);
	bufferevent_free(pair[1]);
	event_base_free(base);
	clear_stream();
	clear_all_proxy_client();
	printf("PASS: test_tcpmux_close_inside_data_cb\n");
}

/* ========================================================================
 * 16. visitor >65536B / un-NUL control frame bounds & SUDP compressed coalesced frames
 * ======================================================================== */
static int bind_ephemeral_tcp_listener(uint16_t *out_port)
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
	assert(listen(fd, 8) == 0);
	*out_port = ntohs(sin.sin_port);
	return fd;
}

static void test_visitor_ctrl_bounds_and_sudp_coalesced(void)
{
	uint16_t mock_frps_port = 0;
	int srv_fd = bind_ephemeral_tcp_listener(&mock_frps_port);
	int vis_tcp_port = g_next_port++;
	int vis_sudp_port = g_next_port++;

	char toml_path[128];
	snprintf(toml_path, sizeof(toml_path), "/tmp/xfrpc_vis_test_%d.toml", getpid());
	FILE *f = fopen(toml_path, "w");
	assert(f != NULL);
	fprintf(f,
		"serverAddr = \"127.0.0.1\"\nserverPort = %u\n"
		"transport.tcpMux = false\n\n"
		"[[visitors]]\nname = \"v_stcp\"\ntype = \"stcp\"\n"
		"serverName = \"srv_ssh\"\nsecretKey = \"vis_sk\"\n"
		"bindAddr = \"127.0.0.1\"\nbindPort = %d\n\n"
		"[[visitors]]\nname = \"v_sudp\"\ntype = \"sudp\"\n"
		"serverName = \"srv_udp\"\nsecretKey = \"vis_sk\"\n"
		"bindAddr = \"127.0.0.1\"\nbindPort = %d\n"
		"transport.useCompression = true\n",
		mock_frps_port, vis_tcp_port, vis_sudp_port);
	fclose(f);

	load_config(toml_path);
	unlink(toml_path);

	struct event_base *base = event_base_new();
	init_visitors(base);

	/* A. Connect to STCP visitor and send oversized (>65536) NewVisitorConnResp */
	int cli_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	struct sockaddr_in vsin = {0};
	vsin.sin_family = AF_INET;
	vsin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	vsin.sin_port = htons((uint16_t)vis_tcp_port);
	(void)connect(cli_fd, (struct sockaddr *)&vsin, sizeof(vsin));

	for (int i = 0; i < 10; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
	}
	int acc_fd = accept(srv_fd, NULL, NULL);
	assert(acc_fd >= 0);
	char drain[512];
	(void)recv(acc_fd, drain, sizeof(drain), MSG_DONTWAIT);

	uint8_t oversize_hdr[sizeof(struct msg_hdr)];
	oversize_hdr[0] = TypeNewVisitorConnResp;
	uint64_t bad_len = htobe64(70000ULL);
	memcpy(oversize_hdr + 1, &bad_len, 8);
	assert(send(acc_fd, oversize_hdr, sizeof(oversize_hdr), 0) == sizeof(oversize_hdr));
	for (int i = 0; i < 5; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
	}
	close(acc_fd);
	close(cli_fd);

	/* B. SUDP visitor with useCompression = true receiving 2 coalesced Snappy frames */
	int ucli = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	assert(ucli >= 0);
	struct sockaddr_in usin = {0};
	usin.sin_family = AF_INET;
	usin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(ucli, (struct sockaddr *)&usin, sizeof(usin)) == 0);

	struct sockaddr_in vusin = {0};
	vusin.sin_family = AF_INET;
	vusin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	vusin.sin_port = htons((uint16_t)vis_sudp_port);
	assert(sendto(ucli, " trigger", 8, 0, (struct sockaddr *)&vusin, sizeof(vusin)) == 8);

	int sudp_srv = -1;
	for (int i = 0; i < 15 && sudp_srv < 0; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
		sudp_srv = accept(srv_fd, NULL, NULL);
	}
	assert(sudp_srv >= 0);
	(void)recv(sudp_srv, drain, sizeof(drain), MSG_DONTWAIT);

	struct msg_hdr *resp_msg = NULL;
	size_t resp_total = 0;
	assert(prepare_message(TypeNewVisitorConnResp, "{}", 2, &resp_msg, &resp_total) == 0);
	assert(send(sudp_srv, resp_msg, resp_total, 0) == (ssize_t)resp_total);
	free(resp_msg);

	for (int i = 0; i < 8; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
	}

	/* Build 2 Snappy-compressed TypeUDPPacket frames ("pkt-alpha" & "pkt-bravo") and send coalesced */
	const char *payloads[2] = {"pkt-alpha", "pkt-bravo"};
	struct evbuffer *coalesced = evbuffer_new();
	int snappy_hdr_sent = 0;
	for (int k = 0; k < 2; k++) {
		char b64[64] = {0};
		mg_base64_encode((const unsigned char *)payloads[k], (int)strlen(payloads[k]), b64, sizeof(b64));
		char jpkt[128];
		int jlen = snprintf(jpkt, sizeof(jpkt), "{\"c\":\"%s\"}", b64);
		struct msg_hdr *umsg = NULL;
		size_t utot = 0;
		assert(prepare_message(TypeUDPPacket, jpkt, (size_t)jlen, &umsg, &utot) == 0);
		assert(xfrpc_snappy_frame_encode((const uint8_t *)umsg, utot, &snappy_hdr_sent, coalesced) == 0);
		free(umsg);
	}
	size_t csz = evbuffer_get_length(coalesced);
	uint8_t *cbuf = malloc(csz);
	assert(cbuf != NULL);
	evbuffer_remove(coalesced, cbuf, csz);
	assert(send(sudp_srv, cbuf, csz, 0) == (ssize_t)csz);
	free(cbuf);
	evbuffer_free(coalesced);

	char got1[32] = {0}, got2[32] = {0};
	ssize_t n1 = -1, n2 = -1;
	for (int i = 0; i < 20 && (n1 < 0 || n2 < 0); i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
		if (n1 < 0) n1 = recv(ucli, got1, sizeof(got1) - 1, MSG_DONTWAIT);
		if (n1 > 0 && n2 < 0) n2 = recv(ucli, got2, sizeof(got2) - 1, MSG_DONTWAIT);
	}
	assert(n1 == 9 && strcmp(got1, "pkt-alpha") == 0);
	assert(n2 == 9 && strcmp(got2, "pkt-bravo") == 0);

	close(sudp_srv);
	close(ucli);
	close(srv_fd);
	free_all_visitor_instances();
	free_all_visitor_confs();
	event_base_free(base);
	clear_all_proxy_client();
	free_all_proxy_services();
	free_common_config();
	printf("PASS: test_visitor_ctrl_bounds_and_sudp_coalesced\n");
}

/* ========================================================================
 * 17. Encrypted UDP TypeStartWorkConn coalesced tail & EVUTIL_EAI_CANCEL UAF guard
 * ======================================================================== */
static void test_encrypted_udp_tail_and_dns_cancel(void)
{
	int echo_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	assert(echo_fd >= 0);
	struct sockaddr_in lsin = {0};
	lsin.sin_family = AF_INET;
	lsin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(echo_fd, (struct sockaddr *)&lsin, sizeof(lsin)) == 0);
	socklen_t slen = sizeof(lsin);
	assert(getsockname(echo_fd, (struct sockaddr *)&lsin, &slen) == 0);
	uint16_t local_udp_port = ntohs(lsin.sin_port);

	char ini[128];
	snprintf(ini, sizeof(ini), "/tmp/xfrpc_encudp_%d.ini", getpid());
	FILE *f = fopen(ini, "w");
	assert(f != NULL);
	fprintf(f,
		"[common]\nserver_addr = 127.0.0.1\nserver_port = 20900\n"
		"token = udp_enc_token\ntcp_mux = false\n"
		"[u_enc]\ntype = udp\nlocal_ip = 127.0.0.1\nlocal_port = %u\n"
		"remote_port = 20991\nuse_encryption = true\n"
		"[u_dns]\ntype = udp\nlocal_ip = nonexistent.example.invalid\n"
		"local_port = %u\nremote_port = 20992\n",
		local_udp_port, local_udp_port);
	fclose(f);
	load_config(ini);
	unlink(ini);

	init_main_control();
	struct control *ctl = get_main_control();
	assert(ctl != NULL && ctl->connect_base != NULL);
	control_set_logged_in_for_test(1);

	/* 1. Coalesced TypeStartWorkConn + [IV + encrypted TypeUDPPacket] */
	struct bufferevent *pair[2] = {NULL, NULL};
	assert(bufferevent_pair_new(ctl->connect_base, BEV_OPT_CLOSE_ON_FREE, pair) == 0);
	struct proxy_client *pc = new_proxy_client();
	assert(pc != NULL);
	pc->base = ctl->connect_base;
	pc->ctl_bev = pair[0];

	const char *swc_json = "{\"proxy_name\":\"u_enc\"}";
	struct msg_hdr *swc_hdr = NULL;
	size_t swc_len = 0;
	assert(prepare_message(TypeStartWorkConn, swc_json, strlen(swc_json), &swc_hdr, &swc_len) == 0);

	char b64[64] = {0};
	mg_base64_encode((const unsigned char *)"enc-tail-ok", 11, b64, sizeof(b64));
	char ujson[192];
	int ujlen = snprintf(ujson, sizeof(ujson),
		"{\"c\":\"%s\",\"l\":{\"addr\":\"127.0.0.1\",\"port\":20991},\"r\":{\"addr\":\"10.0.0.2\",\"port\":54321}}",
		b64);
	struct msg_hdr *uhdr = NULL;
	size_t ulen = 0;
	assert(prepare_message(TypeUDPPacket, ujson, (size_t)ujlen, &uhdr, &ulen) == 0);

	uint8_t key[16];
	assert(crypto_derive_key("udp_enc_token", key) == 0);
	struct crypto_ctx *wctx = crypto_ctx_new_writer(key);
	assert(wctx != NULL);
	uint8_t iv[16];
	assert(crypto_get_iv(wctx, iv) == 0);
	assert(crypto_encrypt(wctx, (uint8_t *)uhdr, ulen) == 0);
	crypto_ctx_free(wctx);

	size_t total = swc_len + 16 + ulen;
	uint8_t *coalesced = malloc(total);
	assert(coalesced != NULL);
	memcpy(coalesced, swc_hdr, swc_len);
	memcpy(coalesced + swc_len, iv, 16);
	memcpy(coalesced + swc_len + 16, uhdr, ulen);
	free(swc_hdr);
	free(uhdr);

	handle_frps_msg(coalesced, (int)total, pc);
	/* note: handle_control_work frees coalesced when ctx != NULL in v1? Check: no, handle_control_work does NOT free caller's stack/heap buf! */
	free(coalesced);

	char udp_got[32] = {0};
	ssize_t un = -1;
	for (int i = 0; i < 10 && un < 0; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(ctl->connect_base, &tv);
		event_base_dispatch(ctl->connect_base);
		un = recv(echo_fd, udp_got, sizeof(udp_got) - 1, MSG_DONTWAIT);
	}
	assert(un == 11 && strcmp(udp_got, "enc-tail-ok") == 0);

	/* 2. Async DNS cancel (EVUTIL_EAI_CANCEL) immediately after start_xfrp_tunnel */
	struct bufferevent *dpair[2] = {NULL, NULL};
	assert(bufferevent_pair_new(ctl->connect_base, BEV_OPT_CLOSE_ON_FREE, dpair) == 0);
	struct proxy_client *pc_dns = new_proxy_client();
	assert(pc_dns != NULL);
	uint32_t dns_sid = pc_dns->stream_id;
	pc_dns->base = ctl->connect_base;
	pc_dns->ctl_bev = dpair[0];
	pc_dns->ps = get_proxy_service("u_dns");
	start_xfrp_tunnel(pc_dns);
	del_proxy_client_by_stream_id(dns_sid);
	for (int i = 0; i < 5; i++) {
		struct timeval tv = {0, 10000};
		event_base_loopexit(ctl->connect_base, &tv);
		event_base_dispatch(ctl->connect_base);
	}
	bufferevent_free(dpair[0]);
	bufferevent_free(dpair[1]);

	del_proxy_client_by_stream_id(pc->stream_id);
	bufferevent_free(pair[0]);
	bufferevent_free(pair[1]);
	close(echo_fd);
	control_set_logged_in_for_test(0);
	close_main_control();
	clear_all_proxy_client();
	free_all_proxy_services();
	free_common_config();
	printf("PASS: test_encrypted_udp_tail_and_dns_cancel\n");
}

/* ========================================================================
 * 18. static_file sibling-prefix traversal, XSS escape & Wire v2 data_tail flush
 * ======================================================================== */
static void test_static_file_security_and_v2_tail(void)
{
	char pub_dir[128], sec_dir[128], ok_file[160], xss_file[160], sec_file[160];
	snprintf(pub_dir, sizeof(pub_dir), "/tmp/xfrpc_sf_%d", getpid());
	snprintf(sec_dir, sizeof(sec_dir), "/tmp/xfrpc_sf_%d_secret", getpid());
	mkdir(pub_dir, 0755);
	mkdir(sec_dir, 0755);

	snprintf(ok_file, sizeof(ok_file), "%s/ok.txt", pub_dir);
	snprintf(xss_file, sizeof(xss_file), "%s/a<script>b.txt", pub_dir);
	snprintf(sec_file, sizeof(sec_file), "%s/leak.txt", sec_dir);

	FILE *f = fopen(ok_file, "w"); assert(f); fputs("SAFE_STATIC_OK", f); fclose(f);
	f = fopen(xss_file, "w"); assert(f); fputs("x", f); fclose(f);
	f = fopen(sec_file, "w"); assert(f); fputs("TOP_SECRET_LEAK", f); fclose(f);

	char toml_path[128];
	snprintf(toml_path, sizeof(toml_path), "/tmp/xfrpc_sf_%d.toml", getpid());
	f = fopen(toml_path, "w");
	assert(f != NULL);
	fprintf(f,
		"serverAddr = \"127.0.0.1\"\nserverPort = 20900\n"
		"transport.wireProtocol = \"v2\"\ntransport.tcpMux = false\n\n"
		"[[proxies]]\nname = \"sf\"\ntype = \"tcp\"\nremotePort = 20995\n"
		"plugin.type = \"static_file\"\nplugin.localPath = \"%s\"\n",
		pub_dir);
	fclose(f);
	load_config(toml_path);
	unlink(toml_path);

	init_main_control();
	struct control *ctl = get_main_control();
	control_set_logged_in_for_test(1);

	/* A. Sibling-prefix traversal (/../xfrpc_sf_<pid>_secret/leak.txt) must be rejected */
	{
		int sp[2];
		assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
		struct bufferevent *cbev = bufferevent_socket_new(ctl->connect_base, sp[0], BEV_OPT_CLOSE_ON_FREE);
		assert(cbev != NULL);
		bufferevent_enable(cbev, EV_READ | EV_WRITE);
		struct proxy_client *pc = new_proxy_client();
		uint32_t sid = pc->stream_id;
		pc->base = ctl->connect_base;
		pc->ctl_bev = cbev;
		pc->ps = get_proxy_service("sf");
		start_xfrp_tunnel(pc);
		assert(get_proxy_client(sid) == pc);

		char req[256];
		int rlen = snprintf(req, sizeof(req),
			"GET /../xfrpc_sf_%d_secret/leak.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
			getpid());
		assert(bufferevent_write(pc->local_proxy_bev, req, (size_t)rlen) == 0);
		char resp[1024] = {0};
		size_t rtot = 0;
		for (int i = 0; i < 15 && rtot + 1 < sizeof(resp); i++) {
			struct timeval tv = {0, 5000};
			event_base_loopexit(ctl->connect_base, &tv);
			event_base_dispatch(ctl->connect_base);
			ssize_t rn = recv(sp[1], resp + rtot, sizeof(resp) - 1 - rtot, MSG_DONTWAIT);
			if (rn > 0) rtot += (size_t)rn;
			else if (rn == 0) break;
		}
		assert(strstr(resp, "TOP_SECRET_LEAK") == NULL);
		assert(strstr(resp, "403") != NULL || strstr(resp, "404") != NULL);
		if (get_proxy_client(sid) == pc)
			del_proxy_client_by_stream_id(sid);
		close(sp[1]);
	}

	/* B. Directory listing must HTML-escape '<script>' */
	{
		int sp[2];
		assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
		struct bufferevent *cbev = bufferevent_socket_new(ctl->connect_base, sp[0], BEV_OPT_CLOSE_ON_FREE);
		assert(cbev != NULL);
		bufferevent_enable(cbev, EV_READ | EV_WRITE);
		struct proxy_client *pc = new_proxy_client();
		uint32_t sid = pc->stream_id;
		pc->base = ctl->connect_base;
		pc->ctl_bev = cbev;
		pc->ps = get_proxy_service("sf");
		start_xfrp_tunnel(pc);
		assert(get_proxy_client(sid) == pc);

		const char *req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
		assert(bufferevent_write(pc->local_proxy_bev, req, strlen(req)) == 0);
		char resp[2048] = {0};
		size_t rtot = 0;
		for (int i = 0; i < 15 && rtot + 1 < sizeof(resp); i++) {
			struct timeval tv = {0, 5000};
			event_base_loopexit(ctl->connect_base, &tv);
			event_base_dispatch(ctl->connect_base);
			ssize_t rn = recv(sp[1], resp + rtot, sizeof(resp) - 1 - rtot, MSG_DONTWAIT);
			if (rn > 0) rtot += (size_t)rn;
			else if (rn == 0) break;
		}
		assert(strstr(resp, "a&lt;script&gt;b.txt") != NULL);
		assert(strstr(resp, "a<script>b.txt") == NULL);
		if (get_proxy_client(sid) == pc)
			del_proxy_client_by_stream_id(sid);
		close(sp[1]);
	}

	/* C. Wire v2 TypeStartWorkConn + coalesced HTTP GET data_tail flushed immediately to std_plugin */
	{
		int sp[2];
		assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
		struct bufferevent *cbev = bufferevent_socket_new(ctl->connect_base, sp[0], BEV_OPT_CLOSE_ON_FREE);
		assert(cbev != NULL);
		bufferevent_enable(cbev, EV_READ | EV_WRITE);
		struct proxy_client *pc = new_proxy_client();
		uint32_t sid = pc->stream_id;
		pc->base = ctl->connect_base;
		pc->ctl_bev = cbev;

		const char *swc_json = "{\"proxy_name\":\"sf\"}";
		uint8_t *v2_frame = NULL;
		size_t v2_flen = 0;
		assert(wire_v2_encode_message(TypeStartWorkConn, swc_json, strlen(swc_json),
		                              &v2_frame, &v2_flen) == 0);
		const char *http_get = "GET /ok.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
		size_t get_len = strlen(http_get);
		size_t tot = WIRE_V2_MAGIC_LEN + v2_flen + get_len;
		uint8_t *chunk = malloc(tot);
		assert(chunk != NULL);
		memcpy(chunk, WIRE_V2_MAGIC, WIRE_V2_MAGIC_LEN);
		memcpy(chunk + WIRE_V2_MAGIC_LEN, v2_frame, v2_flen);
		memcpy(chunk + WIRE_V2_MAGIC_LEN + v2_flen, http_get, get_len);
		free(v2_frame);

		handle_frps_msg(chunk, (int)tot, pc);
		free(chunk);

		char resp[1024] = {0};
		size_t rtot = 0;
		for (int i = 0; i < 15 && rtot + 1 < sizeof(resp); i++) {
			struct timeval tv = {0, 5000};
			event_base_loopexit(ctl->connect_base, &tv);
			event_base_dispatch(ctl->connect_base);
			ssize_t rn = recv(sp[1], resp + rtot, sizeof(resp) - 1 - rtot, MSG_DONTWAIT);
			if (rn > 0) rtot += (size_t)rn;
			else if (rn == 0) break;
		}
		assert(strstr(resp, "200 OK") != NULL);
		assert(strstr(resp, "SAFE_STATIC_OK") != NULL);
		if (get_proxy_client(sid) == pc)
			del_proxy_client_by_stream_id(sid);
		close(sp[1]);
	}

	wire_v2_reset();
	control_set_logged_in_for_test(0);
	close_main_control();
	clear_all_proxy_client();
	free_all_proxy_services();
	free_common_config();
	unlink(ok_file);
	unlink(xss_file);
	unlink(sec_file);
	rmdir(pub_dir);
	rmdir(sec_dir);
	printf("PASS: test_static_file_security_and_v2_tail\n");
}

/* ========================================================================
 * 19. instaloader arg whitelist / "stop" non-exit & XTCP raw UDP encryption security
 * ======================================================================== */
static void send_local_http_post(struct event_base *base, uint16_t port,
                                 const char *body, size_t body_len,
                                 char *out_resp, size_t out_sz)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	assert(fd >= 0);
	struct sockaddr_in sin = {0};
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(port);
	(void)connect(fd, (struct sockaddr *)&sin, sizeof(sin));

	for (int i = 0; i < 5; i++) {
		struct timeval tv = {0, 5000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
	}

	char hdr[256];
	int hlen = snprintf(hdr, sizeof(hdr),
		"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
		"Content-Length: %zu\r\nConnection: close\r\n\r\n", body_len);
	assert(send(fd, hdr, (size_t)hlen, 0) == hlen);
	size_t off = 0;
	while (off < body_len) {
		ssize_t w = send(fd, body + off, body_len - off, 0);
		if (w > 0) {
			off += (size_t)w;
		} else {
			struct timeval tv = {0, 5000};
			event_base_loopexit(base, &tv);
			event_base_dispatch(base);
		}
	}

	size_t rtot = 0;
	for (int i = 0; i < 15 && rtot + 1 < out_sz; i++) {
		struct timeval tv = {0, 5000};
		event_base_loopexit(base, &tv);
		event_base_dispatch(base);
		ssize_t rn = recv(fd, out_resp + rtot, out_sz - 1 - rtot, MSG_DONTWAIT);
		if (rn > 0) rtot += (size_t)rn;
		else if (rn == 0) break;
	}
	out_resp[rtot] = '\0';
	close(fd);
}

static void test_instaloader_and_xtcp_raw_udp_security(void)
{
	/* A. XTCP raw UDP encrypted chunking (>1400B), spoofed-peer drop & <=16B short-frame drop */
	assert(xtcp_client_selftest_raw_udp_relay() == 0);

	/* B. instaloader HTTP handler rejects '&', leading '-', >=4096B body, and ignores "stop" without exit() */
	struct event_base *base = event_base_new();
	struct evhttp *http = evhttp_new(base);
	assert(base && http);
	evhttp_set_cb(http, "/", instaloader_http_post_cb, NULL);
	struct evhttp_bound_socket *bs = evhttp_bind_socket_with_handle(http, "127.0.0.1", 0);
	assert(bs != NULL);
	evutil_socket_t lfd = evhttp_bound_socket_get_fd(bs);
	struct sockaddr_in bsin = {0};
	socklen_t blen = sizeof(bsin);
	assert(getsockname(lfd, (struct sockaddr *)&bsin, &blen) == 0);
	uint16_t port = ntohs(bsin.sin_port);

	char resp[1024];
	const char *bad_amp = "{\"action\":\"download\",\"profile\":\"target&id\"}";
	send_local_http_post(base, port, bad_amp, strlen(bad_amp), resp, sizeof(resp));
	assert(strstr(resp, "failed to parse command") != NULL);

	const char *bad_dash = "{\"action\":\"download\",\"profile\":\"-o/tmp/pwn\"}";
	send_local_http_post(base, port, bad_dash, strlen(bad_dash), resp, sizeof(resp));
	assert(strstr(resp, "failed to parse command") != NULL);

	char huge[4200];
	memset(huge, 'A', sizeof(huge));
	send_local_http_post(base, port, huge, sizeof(huge), resp, sizeof(resp));
	assert(strstr(resp, "data length is too long") != NULL);

	const char *stop_cmd = "{\"action\":\"stop\"}";
	send_local_http_post(base, port, stop_cmd, strlen(stop_cmd), resp, sizeof(resp));
	assert(strstr(resp, "\"status\": \"ok\"") != NULL);
	usleep(20000); /* allow detached stop worker to free(param) cleanly */

	evhttp_free(http);
	event_base_free(base);
	printf("PASS: test_instaloader_and_xtcp_raw_udp_security\n");
}

int main(void)
{
	signal(SIGPIPE, SIG_IGN);
	test_snappy_limits();
	test_crypto_per_coder();
	test_msg_json_compaction_and_clamp();
	test_config_plugin_and_socks5();
	test_https2http_strict_certs();
	test_tls_sni_and_verification();
	test_oidc_ipv6_and_ipsan();
	test_ws_transport_limits_and_cleanup();
	test_quic_transport_deferred_free();
	test_quic_client_transport_tls_and_streams();
	test_httpd_and_tcp_redir_reload();
	test_udp_deferred_delete_in_cb();
	test_xtcp_nathole_clamp();
	test_pbkdf2_frp_kat_and_compress_encrypt();
	test_tcpmux_close_inside_data_cb();
	test_visitor_ctrl_bounds_and_sudp_coalesced();
	test_encrypted_udp_tail_and_dns_cancel();
	test_static_file_security_and_v2_tail();
	test_instaloader_and_xtcp_raw_udp_security();
	printf("ALL UNIT TESTS PASSED!\n");
	return 0;
}
