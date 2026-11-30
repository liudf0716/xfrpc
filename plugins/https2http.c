// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2026 Dengfeng Liu <liudf0716@gmail.com>
 *
 * https2http plugin support for xfrpc
 * Terminates HTTPS/TLS on client and forwards plain HTTP to local service.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <poll.h>
#include <errno.h>

#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/buffer.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "https2http.h"
#include "../client.h"
#include "../config.h"
#include "../control.h"
#include "../debug.h"
#include "../tcpmux.h"
#include "../proxy.h"

static int generate_self_signed_cert(SSL_CTX *ctx)
{
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	if (!pctx) return -1;
	if (EVP_PKEY_keygen_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
	if (EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
	if (EVP_PKEY_keygen(pctx, &pkey) <= 0) { EVP_PKEY_CTX_free(pctx); return -1; }
	EVP_PKEY_CTX_free(pctx);

	X509 *x509 = X509_new();
	if (!x509) { EVP_PKEY_free(pkey); return -1; }

	ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
	X509_gmtime_adj(X509_get_notBefore(x509), 0);
	X509_gmtime_adj(X509_get_notAfter(x509), 315360000L); /* 10 years */
	X509_set_pubkey(x509, pkey);

	X509_NAME *name = X509_NAME_new();
	if (!name ||
	    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"xfrpc-https2http", -1, -1, 0) != 1 ||
	    X509_set_subject_name(x509, name) != 1 ||
	    X509_set_issuer_name(x509, name) != 1) {
		if (name) X509_NAME_free(name);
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

	int ret1 = SSL_CTX_use_certificate(ctx, x509);
	int ret2 = SSL_CTX_use_PrivateKey(ctx, pkey);
	int ret3 = SSL_CTX_check_private_key(ctx);

	X509_free(x509);
	EVP_PKEY_free(pkey);

	return (ret1 > 0 && ret2 > 0 && ret3 == 1) ? 0 : -1;
}

int https2http_init_service(struct proxy_service *ps)
{
	if (!ps || !is_https2http_proxy(ps)) return 0;
	if (ps->ssl_ctx) return 0;

	SSL_library_init();
	SSL_load_error_strings();
	OpenSSL_add_all_algorithms();

	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
	if (!ctx) {
		debug(LOG_ERR, "https2http: [%s] Failed to create SSL_CTX", ps->proxy_name);
		return -1;
	}

#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
	SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif

	int loaded = 0;
	if (ps->plugin_crt_path || ps->plugin_key_path) {
		if (!ps->plugin_crt_path || !ps->plugin_key_path) {
			debug(LOG_ERR, "https2http: [%s] Both crtPath and keyPath must be specified",
			      ps->proxy_name);
			SSL_CTX_free(ctx);
			return -1;
		}
		if (SSL_CTX_use_certificate_file(ctx, ps->plugin_crt_path, SSL_FILETYPE_PEM) > 0 &&
		    SSL_CTX_use_PrivateKey_file(ctx, ps->plugin_key_path, SSL_FILETYPE_PEM) > 0 &&
		    SSL_CTX_check_private_key(ctx) == 1) {
			debug(LOG_INFO, "https2http: [%s] Successfully loaded cert [%s] and key [%s]",
			      ps->proxy_name, ps->plugin_crt_path, ps->plugin_key_path);
			loaded = 1;
		} else {
			char err_buf[256];
			ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf));
			debug(LOG_ERR, "https2http: [%s] Failed to load/verify cert [%s] or key [%s]: %s",
			      ps->proxy_name, ps->plugin_crt_path, ps->plugin_key_path, err_buf);
			ERR_clear_error();
			SSL_CTX_free(ctx);
			return -1;
		}
	}

	if (!loaded) {
		debug(LOG_INFO, "https2http: [%s] Generating self-signed RSA certificate", ps->proxy_name);
		if (generate_self_signed_cert(ctx) < 0) {
			debug(LOG_ERR, "https2http: [%s] Failed to generate self-signed cert", ps->proxy_name);
			SSL_CTX_free(ctx);
			return -1;
		}
	}

	ps->ssl_ctx = ctx;
	return 0;
}

void https2http_free_service(struct proxy_service *ps)
{
	if (!ps) return;
	if (ps->ssl_ctx) {
		SSL_CTX_free(ps->ssl_ctx);
		ps->ssl_ctx = NULL;
	}
}

void https2http_drain_bridge(struct proxy_client *client)
{
	if (!client) return;

	/* 1. Flush any pending ciphertext in bridge_bev to bridge_fd (sp[1]) */
	if (client->bridge_bev) {
		int bridge_fd = bufferevent_getfd(client->bridge_bev);
		struct evbuffer *out = bufferevent_get_output(client->bridge_bev);
		if (bridge_fd >= 0 && out) {
			while (evbuffer_get_length(out) > 0) {
				int n = evbuffer_write(out, bridge_fd);
				if (n <= 0) {
					if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
						struct pollfd pfd = { .fd = bridge_fd, .events = POLLOUT };
						if (poll(&pfd, 1, 50) > 0) continue;
					}
					break;
				}
			}
		}
	}

	/* 2. Read and decrypt ciphertext from sp[0] using OpenSSL */
	if (client->ssl_bev) {
		SSL *ssl = bufferevent_openssl_get_ssl(client->ssl_bev);
		if (ssl) {
			struct evbuffer *in = bufferevent_get_input(client->ssl_bev);
			char buf[4096];
			int n;
			while ((n = SSL_read(ssl, buf, sizeof(buf))) > 0) {
				if (in) {
					evbuffer_add(in, buf, n);
				}
			}
		}

		/* 3. Process plaintext and rewrite Host header */
		https2http_ssl_read_cb(client->ssl_bev, client);

		/* 4. If headers were incomplete or header_rewritten still 0, drain remaining input */
		struct evbuffer *in = bufferevent_get_input(client->ssl_bev);
		if (in && evbuffer_get_length(in) > 0) {
			client->header_rewritten = 1;
			if (client->local_proxy_bev) {
				struct evbuffer *dst = bufferevent_get_output(client->local_proxy_bev);
				if (dst) {
					evbuffer_add_buffer(dst, in);
				}
			}
		}
	}

	/* 5. Flush decrypted plaintext to local backend */
	if (client->local_proxy_bev) {
		SSL *local_ssl = bufferevent_openssl_get_ssl(client->local_proxy_bev);
		if (local_ssl) {
			bufferevent_flush(client->local_proxy_bev, EV_WRITE, BEV_FLUSH);
		} else {
			int local_fd = bufferevent_getfd(client->local_proxy_bev);
			struct evbuffer *out = bufferevent_get_output(client->local_proxy_bev);
			if (local_fd >= 0 && out) {
				while (evbuffer_get_length(out) > 0) {
					int n = evbuffer_write(out, local_fd);
					if (n <= 0) {
						if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
							struct pollfd pfd = { .fd = local_fd, .events = POLLOUT };
							if (poll(&pfd, 1, 50) > 0) continue;
						}
						break;
					}
				}
			}
		}
	}
}

void https2http_client_cleanup(struct proxy_client *client)
{
	if (!client) return;

	/* Drain and decrypt any pending payload before freeing bufferevents */
	https2http_drain_bridge(client);

	if (client->bridge_bev) {
		bufferevent_free(client->bridge_bev);
		client->bridge_bev = NULL;
	}
	if (client->ssl_bev) {
		bufferevent_free(client->ssl_bev);
		client->ssl_bev = NULL;
	}
	if (client->bridge_fd >= 0) {
		close(client->bridge_fd);
		client->bridge_fd = -1;
	}
	if (client->enc_pending && evbuffer_get_length(client->enc_pending) == 0) {
		evbuffer_free(client->enc_pending);
		client->enc_pending = NULL;
	}
}

static const char *find_http_header_end(const char *req, size_t req_len)
{
	for (size_t i = 0; i + 4 <= req_len; i++) {
		if (req[i] == '\0')
			return NULL;
		if (memcmp(req + i, "\r\n\r\n", 4) == 0)
			return req + i;
	}
	return NULL;
}

static int is_nonempty_upgrade_header(const char *line, const char *line_end)
{
	if (strncasecmp(line, "Upgrade:", 8) != 0)
		return 0;
	const char *uv = line + 8;
	while (uv < line_end && (*uv == ' ' || *uv == '\t'))
		uv++;
	return uv < line_end;
}

static int append_host_header(char **out, const char *buf_end, const char *new_host)
{
	size_t rem = (size_t)(buf_end - *out);
	int n = snprintf(*out, rem, "Host: %s\r\n", new_host);
	if (n < 0 || (size_t)n >= rem)
		return -1;
	*out += n;
	return 0;
}

static int process_http_header_line(const char *p, const char *line_end,
				    const char *new_host, char **out,
				    const char *buf_end, int *host_replaced,
				    int *has_upgrade)
{
	if (strncasecmp(p, "Host:", 5) == 0) {
		if (*host_replaced)
			return 0;
		*host_replaced = 1;
		return append_host_header(out, buf_end, new_host);
	}
	if (strncasecmp(p, "Connection:", 11) == 0)
		return 0;
	if (is_nonempty_upgrade_header(p, line_end))
		*has_upgrade = 1;

	size_t line_len = (size_t)(line_end - p) + 2;
	if ((size_t)(buf_end - *out) < line_len)
		return -1;
	memcpy(*out, p, line_len);
	*out += line_len;
	return 0;
}

static int copy_rewritten_headers(const char *req, const char *hdr_end,
				  const char *new_host, char **out,
				  const char *buf_end)
{
	const char *p = req;
	int host_replaced = 0;
	int has_upgrade = 0;

	while (p < hdr_end) {
		const char *line_end = strstr(p, "\r\n");
		if (!line_end || line_end > hdr_end)
			break;
		if (process_http_header_line(p, line_end, new_host, out, buf_end,
					     &host_replaced, &has_upgrade) != 0)
			return -1;
		p = line_end + 2;
	}

	if (!host_replaced && append_host_header(out, buf_end, new_host) != 0)
		return -1;

	const char *conn_hdr = has_upgrade ? "Connection: Upgrade\r\n\r\n" : "Connection: close\r\n\r\n";
	size_t conn_len = strlen(conn_hdr);
	if ((size_t)(buf_end - *out) < conn_len)
		return -1;
	memcpy(*out, conn_hdr, conn_len);
	*out += conn_len;
	return 0;
}

static char *rewrite_http_host(const char *req, size_t req_len, const char *new_host, size_t *out_len)
{
	if (!req || !new_host || !*new_host || !out_len)
		return NULL;
	const char *hdr_end = find_http_header_end(req, req_len);
	if (!hdr_end)
		return NULL;

	size_t hdr_len = (size_t)(hdr_end - req) + 4;
	size_t max_buf_len = req_len + strlen(new_host) + 128;
	char *buf = malloc(max_buf_len);
	if (!buf)
		return NULL;

	char *out = buf;
	const char *buf_end = buf + max_buf_len;
	if (copy_rewritten_headers(req, hdr_end, new_host, &out, buf_end) != 0) {
		free(buf);
		return NULL;
	}

	size_t body_len = req_len - hdr_len;
	if (body_len > 0) {
		memcpy(out, hdr_end + 4, body_len);
		out += body_len;
	}

	*out_len = (size_t)(out - buf);
	return buf;
}

void https2http_ssl_read_cb(struct bufferevent *bev, void *ctx)
{
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client || !client->local_proxy_bev) return;

	struct evbuffer *src = bufferevent_get_input(bev);
	size_t len = evbuffer_get_length(src);
	if (len == 0) return;

	int is_tls2raw = (client->ps && client->ps->plugin &&
	                  strcmp(client->ps->plugin, "tls2raw") == 0);
	const char *new_host = client->ps->plugin_host_header_rewrite ?
	                       client->ps->plugin_host_header_rewrite : client->ps->host_header_rewrite;

	if (!is_tls2raw && !client->header_rewritten && new_host && *new_host) {
		struct evbuffer_ptr pos = evbuffer_search(src, "\r\n\r\n", 4, NULL);
		if (pos.pos < 0) {
			/* Wait until complete HTTP headers arrive, unless buffer exceeds 64KB */
			if (len < 65536) {
				return;
			}
			static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
			bufferevent_write(bev, bad, sizeof(bad) - 1);
			evbuffer_drain(src, len);
			client->header_rewritten = 1;
			return;
		} else {
			char *raw = malloc(len + 1);
			if (!raw) return;
			evbuffer_copyout(src, raw, len);
			raw[len] = '\0';

			size_t rewritten_len = 0;
			char *rewritten = rewrite_http_host(raw, len, new_host, &rewritten_len);
			free(raw);

			if (rewritten) {
				evbuffer_drain(src, len);
				bufferevent_write(client->local_proxy_bev, rewritten, rewritten_len);
				free(rewritten);
				client->header_rewritten = 1;
				debug(LOG_DEBUG, "https2http: HTTP Host rewritten to [%s]", new_host);
				return;
			}
			/* Malformed header (e.g. embedded NUL) - reject instead of forwarding unrewritten */
			static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
			bufferevent_write(bev, bad, sizeof(bad) - 1);
			evbuffer_drain(src, len);
			client->header_rewritten = 1;
			return;
		}
	}

	struct evbuffer *dst = bufferevent_get_output(client->local_proxy_bev);
	evbuffer_add_buffer(dst, src);
}

void https2http_local_read_cb(struct bufferevent *bev, void *ctx)
{
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client || !client->ssl_bev) return;

	struct evbuffer *src = bufferevent_get_input(bev);
	bufferevent_write_buffer(client->ssl_bev, src);

	/* Watermark backpressure: if ssl_bev output buffer exceeds 64KB, stop reading from local HTTP */
	if (evbuffer_get_length(bufferevent_get_output(client->ssl_bev)) >= 65536) {
		bufferevent_disable(bev, EV_READ);
	}
}

void https2http_trigger_shutdown(struct proxy_client *client)
{
	if (!client || !client->ssl_bev) return;

	struct evbuffer *ssl_out = bufferevent_get_output(client->ssl_bev);
	if (!ssl_out || evbuffer_get_length(ssl_out) == 0) {
		SSL *ssl = bufferevent_openssl_get_ssl(client->ssl_bev);
		if (ssl) {
			SSL_shutdown(ssl);
		}
		evutil_socket_t fd = bufferevent_getfd(client->ssl_bev);
		if (fd >= 0) {
			shutdown(fd, SHUT_WR);
		}
	}
}

static void https2http_ssl_write_cb(struct bufferevent *bev, void *ctx)
{
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client) return;

	if (client->pending_close) {
		struct evbuffer *out = bufferevent_get_output(bev);
		if (!out || evbuffer_get_length(out) == 0) {
			https2http_trigger_shutdown(client);
		}
		return;
	}

	if (!client->local_proxy_bev) return;

	struct common_conf *c_conf = get_common_config();
	int has_window = (!c_conf->tcp_mux) || (client->stream.send_window > 0);

	if (has_window) {
		struct evbuffer *out = bufferevent_get_output(bev);
		if (evbuffer_get_length(out) <= 16384) {
			bufferevent_enable(client->local_proxy_bev, EV_READ);
		}
	}
}

void https2http_ssl_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client) return;

	int is_eof = (what & BEV_EVENT_EOF);
	unsigned long ossl_err = 0;
	if (what & BEV_EVENT_ERROR) {
		ossl_err = bufferevent_get_openssl_error(bev);
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
		if (ERR_GET_REASON(ossl_err) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
			is_eof = 1;
		}
#endif
	}

	if (what & BEV_EVENT_CONNECTED) {
		debug(LOG_DEBUG, "https2http: TLS handshake accepted for client stream %u", client->stream_id);
	} else if (is_eof) {
		debug(LOG_DEBUG, "https2http: TLS session EOF for stream %u", client->stream_id);
		https2http_ssl_read_cb(bev, ctx);
		struct evbuffer *src = bufferevent_get_input(bev);
		if (!client->header_rewritten && src && evbuffer_get_length(src) > 0) {
			client->header_rewritten = 1;
			if (client->local_proxy_bev) {
				struct evbuffer *dst = bufferevent_get_output(client->local_proxy_bev);
				if (dst) {
					evbuffer_add_buffer(dst, src);
				}
			}
		}
		if (client->local_proxy_bev) {
			SSL *local_ssl = bufferevent_openssl_get_ssl(client->local_proxy_bev);
			int local_fd = bufferevent_getfd(client->local_proxy_bev);
			struct evbuffer *out = bufferevent_get_output(client->local_proxy_bev);
			if (local_ssl) {
				bufferevent_flush(client->local_proxy_bev, EV_WRITE, BEV_FLUSH);
				if (out && evbuffer_get_length(out) > 0) {
					debug(LOG_INFO, "Stream %u: https2https EOF, %zu bytes pending in local TLS out buffer, deferring close",
					      client->stream_id, evbuffer_get_length(out));
					client->pending_shutdown_wr = 1;
				} else {
					if (SSL_is_init_finished(local_ssl)) {
						SSL_shutdown(local_ssl);
					}
					if (local_fd >= 0) {
						shutdown(local_fd, SHUT_WR);
					}
					client->pending_shutdown_wr = 0;
				}
			} else if (local_fd >= 0) {
				if (out) {
					while (evbuffer_get_length(out) > 0) {
						int n = evbuffer_write(out, local_fd);
						if (n <= 0) {
							if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
								struct pollfd pfd = { .fd = local_fd, .events = POLLOUT };
								if (poll(&pfd, 1, 50) > 0) continue;
							}
							break;
						}
					}
				}
				if (out && evbuffer_get_length(out) > 0) {
					debug(LOG_INFO, "Stream %u: https2http EOF, %zu bytes pending in local out buffer, deferring shutdown",
					      client->stream_id, evbuffer_get_length(out));
					client->pending_shutdown_wr = 1;
				} else {
					debug(LOG_INFO, "Stream %u: https2http EOF, shutting down local write (fd=%d)",
					      client->stream_id, local_fd);
					shutdown(local_fd, SHUT_WR);
					client->pending_shutdown_wr = 0;
				}
			}
		} else if (client->pending_close) {
			https2http_try_finish_close(client);
		}
	} else if (what & BEV_EVENT_ERROR) {
		char err_buf[256];
		ERR_error_string_n(ossl_err, err_buf, sizeof(err_buf));
		debug(LOG_DEBUG, "https2http: TLS session error (what=0x%x, ossl_err=%lu: %s)", what, ossl_err, err_buf);
		if (client->local_proxy_bev) {
			bufferevent_free(client->local_proxy_bev);
			client->local_proxy_bev = NULL;
		}
		del_proxy_client_by_stream_id(client->stream_id);
	}
}

int https2http_bridge_drain(struct proxy_client *client)
{
	if (!client || !client->ctl_bev) return 0;

	struct common_conf *c_conf = get_common_config();
	struct evbuffer *bridge_in = client->bridge_bev ? bufferevent_get_input(client->bridge_bev) : NULL;

	/* Apply encryption/compression if enabled */
	if (client->use_encryption || client->use_compression) {
		/* Flush any previously-encrypted data stashed due to window exhaustion */
		if (client->enc_pending && evbuffer_get_length(client->enc_pending) > 0) {
			if (!c_conf->tcp_mux) {
				struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
				evbuffer_add_buffer(dst, client->enc_pending);
			} else {
				while (evbuffer_get_length(client->enc_pending) > 0) {
					int written = tmux_stream_write(client->ctl_bev, client->enc_pending, &client->stream);
					if (written < 0) {
						return written;
					}
					if (written == 0) {
						if (client->bridge_bev)
							bufferevent_disable(client->bridge_bev, EV_READ);
						if (client->local_proxy_bev)
							bufferevent_disable(client->local_proxy_bev, EV_READ);
						return 1;
					}
				}
			}
		}

		if (!bridge_in || evbuffer_get_length(bridge_in) == 0)
			return 0;

		struct evbuffer *processed = evbuffer_new();
		if (!processed) return -1;
		proxy_crypto_encode_evbuffer(client, bridge_in, processed);

		if (!c_conf->tcp_mux) {
			struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
			evbuffer_add_buffer(dst, processed);
			evbuffer_free(processed);
			return 0;
		}

		while (evbuffer_get_length(processed) > 0) {
			int written = tmux_stream_write(client->ctl_bev, processed, &client->stream);
			if (written < 0) {
				evbuffer_free(processed);
				return written;
			}
			if (written == 0) {
				if (!client->enc_pending)
					client->enc_pending = evbuffer_new();
				if (client->enc_pending) {
					evbuffer_add_buffer(client->enc_pending, processed);
				}
				evbuffer_free(processed);
				if (client->bridge_bev)
					bufferevent_disable(client->bridge_bev, EV_READ);
				if (client->local_proxy_bev)
					bufferevent_disable(client->local_proxy_bev, EV_READ);
				return 1;
			}
		}
		evbuffer_free(processed);
		return 0;
	}

	/* Plain path (no frp crypto/compression) */
	if (!c_conf->tcp_mux) {
		if (bridge_in && evbuffer_get_length(bridge_in) > 0) {
			struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
			evbuffer_add_buffer(dst, bridge_in);
		}
		return 0;
	}

	if (bridge_in) {
		while (evbuffer_get_length(bridge_in) > 0) {
			int written = tmux_stream_write(client->ctl_bev, bridge_in, &client->stream);
			if (written < 0) {
				return written;
			}
			if (written == 0) {
				if (client->bridge_bev)
					bufferevent_disable(client->bridge_bev, EV_READ);
				if (client->local_proxy_bev)
					bufferevent_disable(client->local_proxy_bev, EV_READ);
				return 1;
			}
		}
	}

	return 0;
}

int https2http_try_finish_close(struct proxy_client *client)
{
	if (!client || !client->ctl_bev) return 0;
	if (!client->bridge_eof) return 0;

	if (https2http_bridge_drain(client) < 0) {
		del_proxy_client_by_stream_id(client->stream.id ? client->stream.id : client->stream_id);
		return -1;
	}

	int has_pending = 0;
	if (client->enc_pending && evbuffer_get_length(client->enc_pending) > 0)
		has_pending = 1;
	if (client->bridge_bev && evbuffer_get_length(bufferevent_get_input(client->bridge_bev)) > 0)
		has_pending = 1;

	if (has_pending) {
		return 0;
	}

	struct common_conf *c_conf = get_common_config();
	if (c_conf->tcp_mux) {
		if (client->stream.send_window == 0) {
			return 0;
		}
		debug(LOG_INFO, "Stream %u: TLS bridge fully EOF drained, sending FIN", client->stream_id);
		client->pending_close = 0;
		tmux_stream_close(client->ctl_bev, &client->stream);
	} else {
		client->pending_close = 0;
		if (client->ctl_bev) {
			struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
			int ctl_fd = bufferevent_getfd(client->ctl_bev);
			if (ctl_fd >= 0 && dst) {
				while (evbuffer_get_length(dst) > 0) {
					int n = evbuffer_write(dst, ctl_fd);
					if (n <= 0) break;
				}
			}
			bufferevent_free(client->ctl_bev);
			client->ctl_bev = NULL;
		}
		del_proxy_client_by_stream_id(client->stream.id ? client->stream.id : client->stream_id);
	}

	return 1;
}

void https2http_bridge_write_cb(struct bufferevent *bev, void *ctx)
{
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client) return;

	if (client->pending_shutdown_bridge) {
		struct evbuffer *out = bufferevent_get_output(bev);
		if (!out || evbuffer_get_length(out) == 0) {
			int bridge_fd = bufferevent_getfd(bev);
			if (bridge_fd >= 0) {
				debug(LOG_INFO, "Stream %u: bridge output drained, shutting down bridge write (fd=%d)",
				      client->stream_id, bridge_fd);
				shutdown(bridge_fd, SHUT_WR);
			}
			client->pending_shutdown_bridge = 0;
		}
	}
}

void https2http_bridge_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	(void)bev;
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client) return;

	if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
		client->bridge_eof = 1;
		https2http_try_finish_close(client);
	}
}

void https2http_bridge_read_cb(struct bufferevent *bev, void *ctx)
{
	(void)bev;
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client) return;

	int ret = https2http_bridge_drain(client);
	if (ret < 0) {
		del_proxy_client_by_stream_id(client->stream.id ? client->stream.id : client->stream_id);
		return;
	}

	if (client->bridge_eof) {
		https2http_try_finish_close(client);
	}
}

int https2http_setup(struct proxy_client *client)
{
	if (!client || !client->ps || !client->base) return -1;

	if (!client->ps->ssl_ctx) {
		if (https2http_init_service(client->ps) < 0 || !client->ps->ssl_ctx) {
			debug(LOG_ERR, "https2http: Failed to get SSL_CTX for service %s", client->ps->proxy_name);
			return -1;
		}
	}

	int sp[2];
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) < 0) {
		debug(LOG_ERR, "https2http: socketpair failed: %s", strerror(errno));
		return -1;
	}

	SSL *ssl = SSL_new(client->ps->ssl_ctx);
	if (!ssl) {
		close(sp[0]);
		close(sp[1]);
		return -1;
	}

	client->ssl_bev = bufferevent_openssl_socket_new(
		client->base, sp[0], ssl,
		BUFFEREVENT_SSL_ACCEPTING,
		BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS
	);
	if (!client->ssl_bev) {
		SSL_free(ssl);
		close(sp[0]);
		close(sp[1]);
		return -1;
	}

	bufferevent_openssl_set_allow_dirty_shutdown(client->ssl_bev, 1);
	bufferevent_setcb(client->ssl_bev, https2http_ssl_read_cb, https2http_ssl_write_cb, https2http_ssl_event_cb, client);
	bufferevent_setwatermark(client->ssl_bev, EV_WRITE, 16384, 0);
	bufferevent_enable(client->ssl_bev, EV_READ | EV_WRITE);

	client->bridge_bev = bufferevent_socket_new(client->base, sp[1], BEV_OPT_CLOSE_ON_FREE);
	if (!client->bridge_bev) {
		debug(LOG_ERR, "https2http: Failed to create bridge bufferevent");
		close(sp[1]);
		client->bridge_fd = -1;
		bufferevent_free(client->ssl_bev);
		client->ssl_bev = NULL;
		return -1;
	}

	/* Ownership of sp[1] is now transferred to bridge_bev */
	client->bridge_fd = -1;

	bufferevent_setcb(client->bridge_bev, https2http_bridge_read_cb, https2http_bridge_write_cb, https2http_bridge_event_cb, client);
	bufferevent_enable(client->bridge_bev, EV_READ | EV_WRITE);

	client->header_rewritten = 0;
	debug(LOG_DEBUG, "https2http: Successfully setup TLS termination bridge for stream %u", client->stream_id);
	return 0;
}
