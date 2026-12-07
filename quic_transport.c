// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 *
 * QUIC Transport Layer implementation using ngtcp2 + OpenSSL.
 *
 * Integrates with libevent for async I/O on the UDP socket and
 * timer management. Provides reliable, ordered, multiplexed
 * stream transport over a hole-punched UDP connection.
 */

#ifdef HAVE_NGTCP2

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <assert.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <event2/event.h>
#include <event2/bufferevent.h>
#include <event2/buffer.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#ifdef USE_NGTCP2_WOLFSSL
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/openssl/ssl.h>
#include <wolfssl/openssl/err.h>
#include <wolfssl/openssl/rand.h>
#include <ngtcp2/ngtcp2_crypto_wolfssl.h>
#else
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#endif

#include "quic_transport.h"
#include "debug.h"

/* ============================================================
 * Constants
 * ============================================================ */

#define QUIC_MAX_pktlen        1200
#define QUIC_MAX_UDP_PAYLOAD   65535
#define QUIC_MAX_STREAMS       8
#define QUIC_DEFAULT_ALPN      "frp"
#define QUIC_DEFAULT_TIMEOUT   30     /* seconds */
#define QUIC_MAX_WRITE_BUFS    16

/* Maximum buffered data before backpressure */
#define QUIC_MAX_BUFFERED      (4 * 1024 * 1024)

/* ============================================================
 * Internal structures
 * ============================================================ */

struct qt_tx_chunk {
	size_t len;
	size_t sent;
	size_t acked;
	struct qt_tx_chunk *next;
	uint8_t data[];
};

struct qt_tx_queue {
	struct qt_tx_chunk *head;
	struct qt_tx_chunk *tail;
	struct qt_tx_chunk *send_cur;
	size_t unsent_bytes;
};

static int qt_tx_append(struct qt_tx_queue *q, const uint8_t *data, size_t len)
{
	if (!q || !data || len == 0)
		return 0;
	struct qt_tx_chunk *c = malloc(sizeof(*c) + len);
	if (!c)
		return -1;
	c->len = len;
	c->sent = 0;
	c->acked = 0;
	c->next = NULL;
	memcpy(c->data, data, len);
	if (q->tail)
		q->tail->next = c;
	else
		q->head = c;
	q->tail = c;
	if (!q->send_cur)
		q->send_cur = c;
	q->unsent_bytes += len;
	return 0;
}

static int qt_tx_peek_unsent(struct qt_tx_queue *q, const uint8_t **ptr, size_t *len)
{
	while (q->send_cur && q->send_cur->sent >= q->send_cur->len)
		q->send_cur = q->send_cur->next;
	if (!q->send_cur)
		return 0;
	*ptr = q->send_cur->data + q->send_cur->sent;
	*len = q->send_cur->len - q->send_cur->sent;
	return 1;
}

static void qt_tx_advance_sent(struct qt_tx_queue *q, size_t consumed)
{
	while (consumed > 0 && q->send_cur) {
		struct qt_tx_chunk *c = q->send_cur;
		size_t rem = c->len - c->sent;
		size_t take = consumed < rem ? consumed : rem;
		c->sent += take;
		consumed -= take;
		q->unsent_bytes -= take;
		if (c->sent >= c->len)
			q->send_cur = c->next;
	}
}

static void qt_tx_ack(struct qt_tx_queue *q, size_t datalen)
{
	while (datalen > 0 && q->head) {
		struct qt_tx_chunk *c = q->head;
		size_t rem = c->len - c->acked;
		size_t take = datalen < rem ? datalen : rem;
		c->acked += take;
		datalen -= take;
		if (c->acked >= c->len) {
			if (q->send_cur == c)
				q->send_cur = c->next;
			q->head = c->next;
			if (!q->head)
				q->tail = NULL;
			free(c);
		}
	}
}

static void qt_tx_free(struct qt_tx_queue *q)
{
	struct qt_tx_chunk *c = q->head;
	while (c) {
		struct qt_tx_chunk *next = c->next;
		free(c);
		c = next;
	}
	memset(q, 0, sizeof(*q));
}

/* Per-stream state */
struct quic_stream {
	int64_t             id;
	bool                open;
	bool                fin_sent;
	/* ACK-tracked TX chunks retained until acknowledged */
	struct qt_tx_queue  txq;
};

/* QUIC context */
struct quic_ctx {
	/* libevent */
	struct event_base  *base;
	struct event       *udp_read_event;
	struct event       *timer_event;

	/* UDP socket (hole-punched, already connected) */
	int                 udp_fd;
	struct sockaddr_in  peer_addr;

	/* ngtcp2 */
	ngtcp2_conn        *conn;
	ngtcp2_path_storage path_storage;
	ngtcp2_path         path;
	ngtcp2_cid          dcid;
	ngtcp2_cid          scid;
	ngtcp2_crypto_conn_ref conn_ref;

	/* TLS */
	SSL_CTX            *ssl_ctx;
	SSL                *ssl;
#ifdef USE_NGTCP2_OSSL
	ngtcp2_crypto_ossl_ctx *ossl_ctx;
#endif

	/* Configuration */
	struct quic_config  config;

	/* Callbacks */
	struct quic_stream_callbacks cbs;

	/* Streams */
	struct quic_stream  streams[QUIC_MAX_STREAMS];
	int                 stream_count;

	/* State */
	bool                handshake_complete;
	bool                connected;
	bool                draining;
	int                 in_ngtcp2_cb;
	bool                free_pending;
	int64_t              next_stream_id;

	/* Write buffer for ngtcp2 output */
	uint8_t             write_buf[QUIC_MAX_UDP_PAYLOAD];
};

/* ============================================================
 * Helpers
 * ============================================================ */

/* Get monotonic timestamp in nanoseconds */
static ngtcp2_tstamp timestamp_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

/* Convert sockaddr_in to ngtcp2_addr (caller keeps sa alive during use) */
static void sockaddr_to_ngtcp2_addr(ngtcp2_addr *addr,
				    const struct sockaddr_in *sa)
{
	addr->addr = (ngtcp2_sockaddr *)sa;
	addr->addrlen = sizeof(*sa);
}

/* Find or create stream state */
static struct quic_stream *get_stream(struct quic_ctx *qc, int64_t stream_id)
{
	for (int i = 0; i < qc->stream_count; i++) {
		if (qc->streams[i].id == stream_id)
			return &qc->streams[i];
	}
	if (qc->stream_count < QUIC_MAX_STREAMS) {
		struct quic_stream *s = &qc->streams[qc->stream_count++];
		memset(s, 0, sizeof(*s));
		s->id = stream_id;
		s->open = true;
		return s;
	}
	return NULL;
}

static void quic_mark_ready(struct quic_ctx *qc)
{
	if (!qc || qc->handshake_complete)
		return;
	qc->handshake_complete = true;
	qc->connected = true;
	debug(LOG_INFO, "QUIC: handshake complete");
	if (qc->cbs.on_conn_ready)
		qc->cbs.on_conn_ready(qc->cbs.user_data);
}

/* ============================================================
 * ngtcp2 callbacks
 * ============================================================ */

static int client_initial_cb(ngtcp2_conn *conn, void *user_data)
{
	return ngtcp2_crypto_client_initial_cb(conn, user_data);
}

static int recv_client_initial_cb(ngtcp2_conn *conn,
				   const ngtcp2_cid *dcid,
				   void *user_data)
{
	return ngtcp2_crypto_recv_client_initial_cb(conn, dcid, user_data);
}

static int recv_crypto_data_cb(ngtcp2_conn *conn,
				ngtcp2_encryption_level level,
				uint64_t offset,
				const uint8_t *data,
				size_t datalen,
				void *user_data)
{
	struct quic_ctx *qc = user_data;
	int rv;

	rv = ngtcp2_crypto_recv_crypto_data_cb(conn, level, offset,
					       data, datalen, user_data);
	if (rv != 0) {
		debug(LOG_ERR, "QUIC: crypto handshake error: %d", rv);
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}

	if (ngtcp2_conn_get_handshake_completed(qc->conn))
		quic_mark_ready(qc);
	return 0;
}

static int handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
	(void)conn;
	quic_mark_ready((struct quic_ctx *)user_data);
	return 0;
}

static int recv_stream_data_cb(ngtcp2_conn *conn,
				uint32_t flags,
				int64_t stream_id,
				uint64_t offset,
				const uint8_t *data,
				size_t datalen,
				void *user_data,
				void *stream_user_data)
{
	struct quic_ctx *qc = user_data;
	(void)conn; (void)flags; (void)offset;
	(void)stream_user_data;

	debug(LOG_DEBUG, "QUIC: received %zu bytes on stream %ld",
	      datalen, (long)stream_id);

	if (qc->cbs.on_recv)
		qc->cbs.on_recv(stream_id, data, datalen, qc->cbs.user_data);

	return 0;
}

static int acked_stream_data_cb(ngtcp2_conn *conn,
				int64_t stream_id,
				uint64_t offset,
				uint64_t datalen,
				void *user_data,
				void *stream_user_data)
{
	struct quic_ctx *qc = user_data;
	(void)conn; (void)offset; (void)stream_user_data;
	if (!qc || datalen == 0)
		return 0;
	for (int i = 0; i < qc->stream_count; i++) {
		if (qc->streams[i].id == stream_id) {
			qt_tx_ack(&qc->streams[i].txq, (size_t)datalen);
			break;
		}
	}
	return 0;
}

static int stream_open_cb(ngtcp2_conn *conn,
			   int64_t stream_id,
			   void *user_data)
{
	struct quic_ctx *qc = user_data;
	(void)conn;

	debug(LOG_DEBUG, "QUIC: stream %ld opened", (long)stream_id);
	get_stream(qc, stream_id);
	return 0;
}

static int stream_close_cb(ngtcp2_conn *conn,
			    uint32_t flags,
			    int64_t stream_id,
			    uint64_t app_error_code,
			    void *user_data,
			    void *stream_user_data)
{
	struct quic_ctx *qc = user_data;
	(void)conn; (void)flags; (void)stream_user_data;

	debug(LOG_DEBUG, "QUIC: stream %ld closed (err=%lu)",
	      (long)stream_id, (unsigned long)app_error_code);

	if (qc->cbs.on_close)
		qc->cbs.on_close(stream_id, app_error_code, qc->cbs.user_data);

	/* Clean up stream state */
	for (int i = 0; i < qc->stream_count; i++) {
		if (qc->streams[i].id == stream_id) {
			qt_tx_free(&qc->streams[i].txq);
			qc->streams[i] = qc->streams[--qc->stream_count];
			memset(&qc->streams[qc->stream_count], 0,
			       sizeof(qc->streams[0]));
			break;
		}
	}
	return 0;
}

static int stream_reset_cb(ngtcp2_conn *conn,
			    int64_t stream_id,
			    uint64_t final_size,
			   	uint64_t app_error_code,
			    void *user_data,
			    void *stream_user_data)
{
	(void)conn; (void)stream_id; (void)final_size;
	(void)app_error_code; (void)user_data; (void)stream_user_data;
	return 0;
}

static int stream_stop_sending_cb(ngtcp2_conn *conn,
				   int64_t stream_id,
				   	uint64_t app_error_code,
				    void *user_data,
				    void *stream_user_data)
{
	(void)conn; (void)stream_id; (void)app_error_code;
	(void)user_data; (void)stream_user_data;
	return 0;
}

static void rand_cb(uint8_t *dest, size_t destlen,
		    const ngtcp2_rand_ctx *rand_ctx)
{
	(void)rand_ctx;
	/* Use OpenSSL RAND for random bytes */
	RAND_bytes(dest, (int)destlen);
}

static int get_new_connection_id_cb(ngtcp2_conn *conn,
				     ngtcp2_cid *cid,
				     uint8_t *token,
				     size_t cidlen,
				     void *user_data)
{
	(void)conn; (void)user_data;
	RAND_bytes(cid->data, (int)cidlen);
	cid->datalen = cidlen;
	RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN);
	return 0;
}

/* update_key and remove_connection_id callbacks removed in ngtcp2 v1.x */

static void delete_crypto_aead_ctx_cb(ngtcp2_conn *conn,
				      ngtcp2_crypto_aead_ctx *aead_ctx,
				      void *user_data)
{
	(void)user_data;
	ngtcp2_crypto_delete_crypto_aead_ctx_cb(conn, aead_ctx, user_data);
}

static void delete_crypto_cipher_ctx_cb(ngtcp2_conn *conn,
					ngtcp2_crypto_cipher_ctx *cipher_ctx,
					void *user_data)
{
	(void)user_data;
	ngtcp2_crypto_delete_crypto_cipher_ctx_cb(conn, cipher_ctx, user_data);
}

static int recv_stateless_reset_cb(ngtcp2_conn *conn,
				    const ngtcp2_pkt_stateless_reset *sr,
				    void *user_data)
{
	(void)conn; (void)sr; (void)user_data;
	debug(LOG_WARNING, "QUIC: received stateless reset");
	return 0;
}

/* ============================================================
 * ngtcp2 callback table
 * ============================================================ */

static ngtcp2_conn *qt_get_conn(ngtcp2_crypto_conn_ref *ref)
{
	struct quic_ctx *qc =
		(struct quic_ctx *)((char *)ref - offsetof(struct quic_ctx, conn_ref));
	return qc->conn;
}

static ngtcp2_callbacks quic_client_callbacks = {
	.client_initial           = client_initial_cb,
	.recv_client_initial      = recv_client_initial_cb,
	.recv_crypto_data         = recv_crypto_data_cb,
	.handshake_completed      = handshake_completed_cb,
	.handshake_confirmed      = handshake_completed_cb,
	.encrypt                  = ngtcp2_crypto_encrypt_cb,
	.decrypt                  = ngtcp2_crypto_decrypt_cb,
	.hp_mask                  = ngtcp2_crypto_hp_mask_cb,
	.recv_stream_data         = recv_stream_data_cb,
	.acked_stream_data_offset = acked_stream_data_cb,
	.recv_retry               = ngtcp2_crypto_recv_retry_cb,
	.update_key               = ngtcp2_crypto_update_key_cb,
	.get_path_challenge_data  = ngtcp2_crypto_get_path_challenge_data_cb,
	.stream_open              = stream_open_cb,
	.stream_close             = stream_close_cb,
	.stream_reset             = stream_reset_cb,
	.stream_stop_sending      = stream_stop_sending_cb,
	.rand                     = rand_cb,
	.get_new_connection_id    = get_new_connection_id_cb,
	.delete_crypto_aead_ctx   = delete_crypto_aead_ctx_cb,
	.delete_crypto_cipher_ctx = delete_crypto_cipher_ctx_cb,
	.recv_stateless_reset     = recv_stateless_reset_cb,
};

static ngtcp2_callbacks quic_server_callbacks = {
	.recv_client_initial      = recv_client_initial_cb,
	.recv_crypto_data         = recv_crypto_data_cb,
	.handshake_completed      = handshake_completed_cb,
	.handshake_confirmed      = handshake_completed_cb,
	.encrypt                  = ngtcp2_crypto_encrypt_cb,
	.decrypt                  = ngtcp2_crypto_decrypt_cb,
	.hp_mask                  = ngtcp2_crypto_hp_mask_cb,
	.recv_stream_data         = recv_stream_data_cb,
	.acked_stream_data_offset = acked_stream_data_cb,
	.update_key               = ngtcp2_crypto_update_key_cb,
	.get_path_challenge_data  = ngtcp2_crypto_get_path_challenge_data_cb,
	.stream_open              = stream_open_cb,
	.stream_close             = stream_close_cb,
	.stream_reset             = stream_reset_cb,
	.stream_stop_sending      = stream_stop_sending_cb,
	.rand                     = rand_cb,
	.get_new_connection_id    = get_new_connection_id_cb,
	.delete_crypto_aead_ctx   = delete_crypto_aead_ctx_cb,
	.delete_crypto_cipher_ctx = delete_crypto_cipher_ctx_cb,
	.recv_stateless_reset     = recv_stateless_reset_cb,
};

/* ============================================================
 * Flush pending ngtcp2 output to UDP socket
 * ============================================================ */

static void quic_rearm_timer(struct quic_ctx *qc)
{
	if (!qc || !qc->conn || !qc->timer_event || qc->free_pending || qc->draining)
		return;

	ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(qc->conn);
	if (expiry == UINT64_MAX)
		return;

	ngtcp2_tstamp now = timestamp_ns();
	struct timeval tv;
	if (expiry <= now) {
		tv.tv_sec = 0;
		tv.tv_usec = 1000;
	} else {
		ngtcp2_tstamp delta = expiry - now;
		tv.tv_sec = (long)(delta / NGTCP2_SECONDS);
		tv.tv_usec = (long)((delta % NGTCP2_SECONDS) / 1000);
		if (tv.tv_sec == 0 && tv.tv_usec == 0)
			tv.tv_usec = 1000;
	}
	evtimer_add(qc->timer_event, &tv);
}

static int quic_flush_write(struct quic_ctx *qc)
{
	if (!qc || !qc->conn || qc->draining || qc->free_pending)
		return -1;

	ngtcp2_pkt_info pi;
	ngtcp2_path_storage ps;

	struct sockaddr_in local_addr;
	socklen_t local_len = sizeof(local_addr);
	getsockname(qc->udp_fd, (struct sockaddr *)&local_addr, &local_len);
	ngtcp2_path_storage_init(&ps, (struct sockaddr *)&local_addr, local_len,
				 (struct sockaddr *)&qc->peer_addr,
				 sizeof(qc->peer_addr), NULL);

	for (;;) {
		ngtcp2_ssize nwritten;
		ngtcp2_ssize pdatalen = -1;
		int64_t stream_id = -1;
		uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
		ngtcp2_vec datav = {0};
		struct quic_stream *active_stream = NULL;

		/* Check if any stream has unsent data */
		for (int i = 0; i < qc->stream_count; i++) {
			struct quic_stream *s = &qc->streams[i];
			const uint8_t *send_ptr = NULL;
			size_t send_len = 0;
			if (!s->fin_sent &&
			    qt_tx_peek_unsent(&s->txq, &send_ptr, &send_len)) {
				stream_id = s->id;
				active_stream = s;
				flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
				datav.base = (uint8_t *)send_ptr;
				datav.len = send_len;
				break;
			}
		}

		memset(&pi, 0, sizeof(pi));

		if (stream_id >= 0) {
			nwritten = ngtcp2_conn_writev_stream(
				qc->conn, &ps.path, &pi,
				qc->write_buf, sizeof(qc->write_buf),
				&pdatalen,
				flags, stream_id,
				&datav, 1,
				timestamp_ns());
		} else {
			nwritten = ngtcp2_conn_writev_stream(
				qc->conn, &ps.path, &pi,
				qc->write_buf, sizeof(qc->write_buf),
				&pdatalen,
				NGTCP2_WRITE_STREAM_FLAG_NONE, -1,
				NULL, 0,
				timestamp_ns());
		}

		if (active_stream && pdatalen > 0) {
			qt_tx_advance_sent(&active_stream->txq, (size_t)pdatalen);
		}

		if (nwritten < 0) {
			if (nwritten == NGTCP2_ERR_WRITE_MORE) {
				continue;
			}
			if (nwritten == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
			    nwritten == NGTCP2_ERR_STREAM_NOT_FOUND) {
				/* Try without stream data */
				nwritten = ngtcp2_conn_writev_stream(
					qc->conn, &ps.path, &pi,
					qc->write_buf, sizeof(qc->write_buf),
					&(ngtcp2_ssize){0},
					NGTCP2_WRITE_STREAM_FLAG_NONE, -1,
					NULL, 0,
					timestamp_ns());
				if (nwritten < 0) {
					debug(LOG_ERR, "QUIC: writev_stream error: %s",
					      ngtcp2_strerror((int)nwritten));
					return -1;
				}
			} else if (nwritten == NGTCP2_ERR_DRAINING) {
				qc->draining = true;
				return -1;
			} else {
				debug(LOG_ERR, "QUIC: writev_stream error: %s",
				      ngtcp2_strerror((int)nwritten));
				return -1;
			}
		}

		if (nwritten == 0)
			break;

		/* Send UDP packet */
		ssize_t sent = sendto(qc->udp_fd, qc->write_buf, (size_t)nwritten,
				      0, (struct sockaddr *)&qc->peer_addr,
				      sizeof(qc->peer_addr));
		if (sent < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			debug(LOG_WARNING, "QUIC: sendto failed: %s", strerror(errno));
			return -1;
		}
	}

	quic_rearm_timer(qc);
	return 0;
}

/* ============================================================
 * libevent callbacks
 * ============================================================ */

static int quic_init_server_conn(struct quic_ctx *qc,
				 const struct sockaddr_in *local_addr,
				 socklen_t local_len,
				 const struct sockaddr_in *from,
				 const uint8_t *pkt,
				 size_t pkt_len)
{
	ngtcp2_version_cid vc;
	if (ngtcp2_pkt_decode_version_cid(&vc, pkt, pkt_len, 16) != 0 ||
	    vc.version == 0) {
		return -1;
	}

	qc->peer_addr = *from;
	ngtcp2_path_storage_init(&qc->path_storage,
				 (const struct sockaddr *)local_addr, local_len,
				 (const struct sockaddr *)from, sizeof(*from),
				 NULL);
	qc->path = qc->path_storage.path;

	ngtcp2_cid_init(&qc->dcid, vc.scid, vc.scidlen);
	ngtcp2_cid odcid;
	ngtcp2_cid_init(&odcid, vc.dcid, vc.dcidlen);

	ngtcp2_settings settings;
	ngtcp2_settings_default(&settings);
	settings.initial_ts = timestamp_ns();
	settings.max_tx_udp_payload_size = NGTCP2_MAX_TX_UDP_PAYLOAD_SIZE;
	settings.handshake_timeout = 10 * NGTCP2_SECONDS;

	ngtcp2_transport_params params;
	ngtcp2_transport_params_default(&params);
	params.initial_max_data = 1024 * 1024;
	params.initial_max_stream_data_bidi_local = 512 * 1024;
	params.initial_max_stream_data_bidi_remote = 512 * 1024;
	params.initial_max_stream_data_uni = 0;
	params.initial_max_streams_bidi = qc->config.max_streams;
	params.initial_max_streams_uni = 0;
	params.max_idle_timeout = (uint64_t)qc->config.max_idle_timeout_sec *
				  NGTCP2_SECONDS;
	params.original_dcid = odcid;
	params.original_dcid_present = 1;

	int rv = ngtcp2_conn_server_new(&qc->conn, &qc->dcid, &qc->scid,
					&qc->path, vc.version,
					&quic_server_callbacks,
					&settings, &params, NULL, qc);
	if (rv != 0) {
		debug(LOG_ERR, "QUIC: server conn_new failed: %s",
		      ngtcp2_strerror(rv));
		return -1;
	}

#ifdef USE_NGTCP2_WOLFSSL
	ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ssl);
#elif defined(USE_NGTCP2_OSSL)
	ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ossl_ctx);
#else
	ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ssl);
#endif
	return 0;
}

static void udp_read_cb(evutil_socket_t fd, short events, void *ctx)
{
	struct quic_ctx *qc = ctx;
	(void)events;
	if (!qc || qc->free_pending)
		return;

	uint8_t buf[QUIC_MAX_UDP_PAYLOAD];
	struct sockaddr_in from;
	socklen_t from_len = sizeof(from);

	ssize_t n = recvfrom(fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &from_len);
	if (n <= 0 || from_len < sizeof(struct sockaddr_in))
		return;

	debug(LOG_DEBUG, "QUIC: received %zd bytes UDP from %s:%d",
	      n, inet_ntoa(from.sin_addr), ntohs(from.sin_port));

	/* Get local address for ngtcp2 path */
	struct sockaddr_in local_addr;
	socklen_t local_len = sizeof(local_addr);
	getsockname(fd, (struct sockaddr *)&local_addr, &local_len);

	if (qc->config.is_server && !qc->conn) {
		if (quic_init_server_conn(qc, &local_addr, local_len, &from,
					  buf, (size_t)n) != 0) {
			return;
		}
	}
	if (!qc->conn)
		return;

	/* Feed to ngtcp2 */
	ngtcp2_path path;
	sockaddr_to_ngtcp2_addr(&path.local, &local_addr);
	path.local.addrlen = sizeof(local_addr);
	sockaddr_to_ngtcp2_addr(&path.remote, &from);

	ngtcp2_pkt_info pi;
	memset(&pi, 0, sizeof(pi));

	qc->in_ngtcp2_cb++;
	int rv = ngtcp2_conn_read_pkt(qc->conn, &path, &pi,
				      buf, (size_t)n, timestamp_ns());
	if (rv != 0) {
		if (rv == NGTCP2_ERR_DRAINING) {
			qc->draining = true;
			debug(LOG_INFO, "QUIC: connection draining");
			if (!qc->free_pending && qc->cbs.on_conn_close)
				qc->cbs.on_conn_close(0, qc->cbs.user_data);
			qc->in_ngtcp2_cb--;
			return;
		}
		debug(LOG_WARNING, "QUIC: read_pkt error: %s",
		      ngtcp2_strerror(rv));
		qc->in_ngtcp2_cb--;
		return;
	}

	if (!qc->free_pending) {
		/* Flush any pending output (ACKs, crypto, stream data) */
		quic_flush_write(qc);
		quic_rearm_timer(qc);
	}
	qc->in_ngtcp2_cb--;
}

static void timer_cb(evutil_socket_t fd, short events, void *ctx)
{
	struct quic_ctx *qc = ctx;
	(void)fd; (void)events;
	if (!qc || !qc->conn || qc->free_pending)
		return;

	qc->in_ngtcp2_cb++;
	int rv = ngtcp2_conn_handle_expiry(qc->conn, timestamp_ns());
	if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT ||
	    rv == NGTCP2_ERR_CLOSING || rv == NGTCP2_ERR_DRAINING) {
		qc->draining = true;
		if (!qc->free_pending && qc->cbs.on_conn_close)
			qc->cbs.on_conn_close(0, qc->cbs.user_data);
		qc->in_ngtcp2_cb--;
		return;
	}
	if (!qc->free_pending)
		quic_flush_write(qc);
	qc->in_ngtcp2_cb--;
	if (qc->free_pending)
		return;

	quic_rearm_timer(qc);
}

/* ============================================================
 * Setup TLS
 * ============================================================ */

static size_t quic_build_alpn_wire(const char *alpn, uint8_t *wire, size_t cap)
{
	if (!alpn || !*alpn || cap < 2)
		return 0;
	size_t len = strlen(alpn);
	if ((size_t)(uint8_t)alpn[0] == len - 1) {
		if (len > cap)
			return 0;
		memcpy(wire, alpn, len);
		return len;
	}
	if (len > 255 || len + 1 > cap)
		return 0;
	wire[0] = (uint8_t)len;
	memcpy(wire + 1, alpn, len);
	return len + 1;
}

#ifndef USE_NGTCP2_WOLFSSL
static int quic_generate_ephemeral_cert(SSL_CTX *ctx)
{
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	if (!pctx)
		return -1;
	if (EVP_PKEY_keygen_init(pctx) <= 0 ||
	    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0 ||
	    EVP_PKEY_keygen(pctx, &pkey) <= 0) {
		EVP_PKEY_CTX_free(pctx);
		return -1;
	}
	EVP_PKEY_CTX_free(pctx);

	X509 *x509 = X509_new();
	if (!x509) {
		EVP_PKEY_free(pkey);
		return -1;
	}

	ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
	X509_gmtime_adj(X509_getm_notBefore(x509), 0);
	X509_gmtime_adj(X509_getm_notAfter(x509), 86400L * 365);
	X509_set_pubkey(x509, pkey);

	X509_NAME *name = X509_NAME_new();
	if (!name ||
	    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
				       (const unsigned char *)"xfrpc-p2p-quic",
				       -1, -1, 0) != 1 ||
	    X509_set_subject_name(x509, name) != 1 ||
	    X509_set_issuer_name(x509, name) != 1) {
		if (name)
			X509_NAME_free(name);
		X509_free(x509);
		EVP_PKEY_free(pkey);
		return -1;
	}
	X509_NAME_free(name);

	if (X509_sign(x509, pkey, EVP_sha256()) <= 0) {
		X509_free(x509);
		EVP_PKEY_free(pkey);
		return -1;
	}

	int ok = (SSL_CTX_use_certificate(ctx, x509) == 1 &&
		  SSL_CTX_use_PrivateKey(ctx, pkey) == 1 &&
		  SSL_CTX_check_private_key(ctx) == 1);
	X509_free(x509);
	EVP_PKEY_free(pkey);
	return ok ? 0 : -1;
}

static int quic_alpn_select_cb(SSL *ssl, const unsigned char **out,
			       unsigned char *outlen, const unsigned char *in,
			       unsigned int inlen, void *arg)
{
	(void)ssl;
	const struct quic_config *cfg = (const struct quic_config *)arg;
	uint8_t wire[256];
	size_t wlen = quic_build_alpn_wire(
		(cfg && cfg->alpn) ? cfg->alpn : QUIC_DEFAULT_ALPN,
		wire, sizeof(wire));
	if (wlen >= 2) {
		unsigned int pos = 0;
		while (pos < inlen) {
			unsigned int plen = in[pos];
			if (pos + 1 + plen > inlen)
				break;
			if (plen == wlen - 1 &&
			    memcmp(in + pos + 1, wire + 1, plen) == 0) {
				*out = in + pos + 1;
				*outlen = (unsigned char)plen;
				return SSL_TLSEXT_ERR_OK;
			}
			pos += 1 + plen;
		}
	}
	return SSL_TLSEXT_ERR_NOACK;
}
#endif

static SSL_CTX *quic_create_ssl_ctx(struct quic_config *config)
{
#ifdef USE_NGTCP2_WOLFSSL
	SSL_CTX *ctx = SSL_CTX_new(config->is_server ?
				   wolfTLSv1_3_server_method() :
				   wolfTLSv1_3_client_method());
#else
	SSL_CTX *ctx = SSL_CTX_new(config->is_server ?
				   TLS_server_method() :
				   TLS_client_method());
#endif
	if (!ctx) {
		debug(LOG_ERR, "QUIC: SSL_CTX_new failed");
		return NULL;
	}

#ifndef USE_NGTCP2_WOLFSSL
	/* Set minimum TLS version */
	SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
	if (config->is_server) {
		if (quic_generate_ephemeral_cert(ctx) != 0) {
			debug(LOG_ERR, "QUIC: failed to generate ephemeral server cert");
			SSL_CTX_free(ctx);
			return NULL;
		}
		SSL_CTX_set_alpn_select_cb(ctx, quic_alpn_select_cb, config);
	}
#endif

	/* Set ALPN (wire format) for client */
	if (!config->is_server) {
		uint8_t wire[256];
		size_t wlen = quic_build_alpn_wire(
			config->alpn ? config->alpn : QUIC_DEFAULT_ALPN,
			wire, sizeof(wire));
		if (wlen > 0)
			SSL_CTX_set_alpn_protos(ctx, wire, (unsigned int)wlen);
		/* P2P NAT hole-punching has no CA; tunnel authentication uses frp secret_key */
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	}

#ifdef USE_NGTCP2_WOLFSSL
	/* wolfSSL: configure QUIC on the context */
	if (config->is_server) {
		if (ngtcp2_crypto_wolfssl_configure_server_context(ctx) != 0) {
			debug(LOG_ERR, "QUIC: wolfSSL configure server context failed");
			SSL_CTX_free(ctx);
			return NULL;
		}
	} else {
		if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) {
			debug(LOG_ERR, "QUIC: wolfSSL configure client context failed");
			SSL_CTX_free(ctx);
			return NULL;
		}
	}
#endif

	return ctx;
}

static SSL *quic_create_ssl(SSL_CTX *ctx, const struct quic_config *config)
{
	SSL *ssl = SSL_new(ctx);
	if (!ssl)
		return NULL;

	/* Set transport as QUIC */
#ifdef USE_NGTCP2_OSSL
	int cfg_rv = config->is_server ?
		ngtcp2_crypto_ossl_configure_server_session(ssl) :
		ngtcp2_crypto_ossl_configure_client_session(ssl);
	if (cfg_rv != 0) {
		SSL_free(ssl);
		return NULL;
	}
#endif

	if (!config->is_server) {
		SSL_set_connect_state(ssl);
		uint8_t wire[256];
		size_t wlen = quic_build_alpn_wire(
			config->alpn ? config->alpn : QUIC_DEFAULT_ALPN,
			wire, sizeof(wire));
		if (wlen > 0)
			SSL_set_alpn_protos(ssl, wire, (unsigned int)wlen);
	} else {
		SSL_set_accept_state(ssl);
	}

	return ssl;
}

/* ============================================================
 * Public API
 * ============================================================ */

struct quic_ctx *quic_ctx_new(struct event_base *base,
			      int udp_fd,
			      const struct sockaddr_in *peer_addr,
			      const struct quic_config *config,
			      const struct quic_stream_callbacks *cbs)
{
	if (!base || udp_fd < 0 || !peer_addr || !config || !cbs)
		return NULL;

	struct quic_ctx *qc = calloc(1, sizeof(struct quic_ctx));
	if (!qc)
		return NULL;

	qc->base = base;
	qc->udp_fd = udp_fd;
	qc->peer_addr = *peer_addr;
	qc->config = *config;
	qc->cbs = *cbs;
	qc->next_stream_id = config->is_server ? 1 : 0;

	/* Create TLS context and SSL (pass &qc->config so server ALPN cb arg outlives stack) */
	qc->ssl_ctx = quic_create_ssl_ctx(&qc->config);
	if (!qc->ssl_ctx) {
		free(qc);
		return NULL;
	}

	qc->ssl = quic_create_ssl(qc->ssl_ctx, &qc->config);
	if (!qc->ssl) {
		SSL_CTX_free(qc->ssl_ctx);
		free(qc);
		return NULL;
	}

	/* Set TLS user data for ngtcp2 crypto callbacks */
	qc->conn_ref.get_conn = qt_get_conn;
	qc->conn_ref.user_data = qc;
#ifdef USE_NGTCP2_WOLFSSL
	wolfSSL_set_app_data(qc->ssl, &qc->conn_ref);
#elif defined(USE_NGTCP2_OSSL)
	if (ngtcp2_crypto_ossl_ctx_new(&qc->ossl_ctx, qc->ssl) != 0) {
		quic_ctx_free(qc);
		return NULL;
	}
	SSL_set_app_data(qc->ssl, &qc->conn_ref);
#endif

	/* Setup ngtcp2 path */
	struct sockaddr_storage local_addr;
	socklen_t addrlen = sizeof(local_addr);
	getsockname(udp_fd, (struct sockaddr *)&local_addr, &addrlen);

	ngtcp2_path_storage_init(&qc->path_storage,
				 (struct sockaddr *)&local_addr, addrlen,
				 (struct sockaddr *)peer_addr, sizeof(*peer_addr),
				 NULL);
	qc->path = qc->path_storage.path;

	/* Generate random CIDs */
	RAND_bytes(qc->scid.data, 16);
	qc->scid.datalen = 16;
	RAND_bytes(qc->dcid.data, 16);
	qc->dcid.datalen = 16;

	/* For client, create ngtcp2 connection immediately; server creates lazily
	 * upon receiving the client's Initial packet so original_dcid matches. */
	if (!config->is_server) {
		ngtcp2_settings settings;
		ngtcp2_settings_default(&settings);
		settings.initial_ts = timestamp_ns();
		settings.max_tx_udp_payload_size = NGTCP2_MAX_TX_UDP_PAYLOAD_SIZE;
		settings.handshake_timeout = 10 * NGTCP2_SECONDS;

		ngtcp2_transport_params params;
		ngtcp2_transport_params_default(&params);
		params.initial_max_data = 1024 * 1024;  /* 1MB */
		params.initial_max_stream_data_bidi_local = 512 * 1024;
		params.initial_max_stream_data_bidi_remote = 512 * 1024;
		params.initial_max_stream_data_uni = 0;
		params.initial_max_streams_bidi = config->max_streams;
		params.initial_max_streams_uni = 0;
		params.max_idle_timeout = (uint64_t)config->max_idle_timeout_sec *
					  NGTCP2_SECONDS;

		int rv = ngtcp2_conn_client_new(
			&qc->conn, &qc->dcid, &qc->scid,
			&qc->path, NGTCP2_PROTO_VER_V1,
			&quic_client_callbacks,
			&settings, &params, NULL, qc);
		if (rv != 0) {
			debug(LOG_ERR, "QUIC: ngtcp2_conn_client_new failed: %s",
			      ngtcp2_strerror(rv));
			quic_ctx_free(qc);
			return NULL;
		}
#ifdef USE_NGTCP2_WOLFSSL
		ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ssl);
#elif defined(USE_NGTCP2_OSSL)
		ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ossl_ctx);
#else
		ngtcp2_conn_set_tls_native_handle(qc->conn, qc->ssl);
#endif
	}

	/* Set non-blocking */
	evutil_make_socket_nonblocking(udp_fd);

	/* Register libevent UDP read event */
	qc->udp_read_event = event_new(base, udp_fd,
				       EV_READ | EV_PERSIST,
				       udp_read_cb, qc);
	if (!qc->udp_read_event) {
		quic_ctx_free(qc);
		return NULL;
	}
	event_add(qc->udp_read_event, NULL);

	/* Register timer event */
	qc->timer_event = evtimer_new(base, timer_cb, qc);
	if (!qc->timer_event) {
		quic_ctx_free(qc);
		return NULL;
	}

	debug(LOG_INFO, "QUIC: context created (%s, fd=%d, peer=%s:%d)",
	      config->is_server ? "server" : "client",
	      udp_fd, inet_ntoa(peer_addr->sin_addr), ntohs(peer_addr->sin_port));

	/* For client, trigger initial packet and arm timer */
	if (!config->is_server) {
		quic_flush_write(qc);
		quic_rearm_timer(qc);
	}

	return qc;
}

int quic_stream_write(struct quic_ctx *qc, int64_t stream_id,
		      const uint8_t *data, size_t datalen)
{
	if (!qc || !qc->conn || !data || datalen == 0)
		return -1;

	if (!qc->connected || qc->draining)
		return -1;

	/* Use default stream if not specified */
	if (stream_id < 0) {
		/* Auto-open a stream on first write */
		if (qc->stream_count == 0) {
			int rv = ngtcp2_conn_open_bidi_stream(
				qc->conn, &qc->next_stream_id, NULL);
			if (rv != 0) {
				debug(LOG_ERR, "QUIC: open_bidi_stream failed: %d", rv);
				return -1;
			}
			get_stream(qc, qc->next_stream_id);
			stream_id = qc->next_stream_id;
			qc->next_stream_id += 4; /* next bidi stream */
		} else {
			stream_id = qc->streams[0].id;
		}
	}

	struct quic_stream *s = get_stream(qc, stream_id);
	if (!s) {
		debug(LOG_ERR, "QUIC: stream %ld not found", (long)stream_id);
		return -1;
	}

	if (qt_tx_append(&s->txq, data, datalen) < 0)
		return -1;

	/* Try to flush */
	quic_flush_write(qc);

	return 0;
}

ssize_t quic_stream_write_evbuf(struct quic_ctx *qc, int64_t stream_id,
				struct evbuffer *buf)
{
	if (!qc || !qc->conn || !buf)
		return -1;

	size_t len = evbuffer_get_length(buf);
	if (len == 0)
		return 0;

	if (!qc->connected || qc->draining)
		return -1;

	if (stream_id < 0) {
		if (qc->stream_count == 0) {
			int rv = ngtcp2_conn_open_bidi_stream(
				qc->conn, &qc->next_stream_id, NULL);
			if (rv != 0) return -1;
			get_stream(qc, qc->next_stream_id);
			stream_id = qc->next_stream_id;
			qc->next_stream_id += 4;
		} else {
			stream_id = qc->streams[0].id;
		}
	}

	struct quic_stream *s = get_stream(qc, stream_id);
	if (!s)
		return -1;

	unsigned char *linear = evbuffer_pullup(buf, -1);
	if (!linear || qt_tx_append(&s->txq, linear, len) < 0)
		return -1;
	evbuffer_drain(buf, len);

	quic_flush_write(qc);
	return (ssize_t)len;
}

int quic_stream_close(struct quic_ctx *qc, int64_t stream_id,
		      uint64_t app_error)
{
	if (!qc || !qc->conn)
		return -1;

	int rv = ngtcp2_conn_shutdown_stream(qc->conn, 0, stream_id, app_error);
	if (rv != 0) {
		debug(LOG_WARNING, "QUIC: shutdown_stream %ld failed: %s",
		      (long)stream_id, ngtcp2_strerror(rv));
		return -1;
	}

	quic_flush_write(qc);
	return 0;
}

static void quic_deferred_free_cb(evutil_socket_t fd, short events, void *ctx)
{
	(void)fd; (void)events;
	quic_ctx_free((struct quic_ctx *)ctx);
}

static void quic_ctx_schedule_deferred_free(struct quic_ctx *qc)
{
	if (qc->free_pending)
		return;
	debug(LOG_INFO, "QUIC: deferring context destruction");
	qc->free_pending = true;
	qc->draining = true;
	memset(&qc->cbs, 0, sizeof(qc->cbs));
	if (qc->timer_event)
		evtimer_del(qc->timer_event);
	if (qc->udp_read_event)
		event_del(qc->udp_read_event);
	if (qc->base) {
		struct timeval tv = { 0, 0 };
		event_base_once(qc->base, -1, EV_TIMEOUT,
				quic_deferred_free_cb, qc, &tv);
	}
}

static void quic_ctx_send_close(struct quic_ctx *qc)
{
	if (!qc->conn || qc->draining)
		return;
	ngtcp2_ccerr ccerr;
	ngtcp2_ccerr_default(&ccerr);
	ngtcp2_ccerr_set_application_error(&ccerr, NGTCP2_NO_ERROR, NULL, 0);
	ngtcp2_ssize nwritten = ngtcp2_conn_write_connection_close(
		qc->conn, NULL, NULL, qc->write_buf, sizeof(qc->write_buf),
		&ccerr, timestamp_ns());
	/* Best-effort send */
	if (nwritten > 0) {
		sendto(qc->udp_fd, qc->write_buf,
		       (size_t)nwritten, 0,
		       (struct sockaddr *)&qc->peer_addr,
		       sizeof(qc->peer_addr));
	}
}

static void quic_ctx_free_tls(struct quic_ctx *qc)
{
#ifdef USE_NGTCP2_OSSL
	if (qc->ssl)
		SSL_set_app_data(qc->ssl, NULL);
	if (qc->ossl_ctx) {
		ngtcp2_crypto_ossl_ctx_del(qc->ossl_ctx);
		qc->ossl_ctx = NULL;
	}
#endif
	if (qc->ssl)
		SSL_free(qc->ssl);
	if (qc->ssl_ctx)
		SSL_CTX_free(qc->ssl_ctx);
}

void quic_ctx_free(struct quic_ctx *qc)
{
	if (!qc)
		return;

	if (qc->in_ngtcp2_cb > 0) {
		quic_ctx_schedule_deferred_free(qc);
		return;
	}

	debug(LOG_INFO, "QUIC: destroying context");
	quic_ctx_send_close(qc);

	if (qc->timer_event) {
		evtimer_del(qc->timer_event);
		event_free(qc->timer_event);
	}
	if (qc->udp_read_event) {
		event_del(qc->udp_read_event);
		event_free(qc->udp_read_event);
	}

	/* Delete ngtcp2 connection BEFORE freeing stream TX chunk queues */
	if (qc->conn)
		ngtcp2_conn_del(qc->conn);

	for (int i = 0; i < qc->stream_count; i++) {
		qt_tx_free(&qc->streams[i].txq);
	}

	quic_ctx_free_tls(qc);
	free(qc);
}

bool quic_ctx_is_ready(const struct quic_ctx *qc)
{
	return qc && qc->connected && !qc->draining;
}

#endif /* HAVE_NGTCP2 */
