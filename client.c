// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <assert.h>
#include <sys/socket.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <syslog.h>
#include <zlib.h>
#include <event2/dns.h>
#include <event2/bufferevent_ssl.h>
#include <openssl/ssl.h>


#include "debug.h"
#include "client.h"
#include "uthash.h"
#include "control.h"
#include "config.h"
#include "zip.h"
#include "common.h"
#include "proxy.h"
#include "utils.h"
#include "tcpmux.h"
#include "plugins/https2http.h"
#include "plugins/std_plugins.h"
#include <openssl/ssl.h>
#include <event2/bufferevent_ssl.h>
#include "crypto_stream.h"

static struct proxy_client 	*all_pc = NULL;

static void xfrp_worker_drain_input(struct bufferevent *bev, struct proxy_client *client) {
	if (!client->local_proxy_bev)
		return;
	struct evbuffer *in = bufferevent_get_input(bev);
	if (!in || evbuffer_get_length(in) == 0)
		return;
	if (!client->use_encryption && !client->use_compression) {
		bufferevent_write_buffer(client->local_proxy_bev, in);
		return;
	}
	struct evbuffer *processed = evbuffer_new();
	if (!processed)
		return;
	proxy_crypto_decode_evbuffer(client, in, processed);
	bufferevent_write_buffer(client->local_proxy_bev, processed);
	evbuffer_free(processed);
}

static void xfrp_worker_flush_local(struct bufferevent *local_bev) {
	if (!local_bev)
		return;
	if (bufferevent_openssl_get_ssl(local_bev)) {
		bufferevent_flush(local_bev, EV_WRITE, BEV_FLUSH);
		return;
	}
	struct evbuffer *out = bufferevent_get_output(local_bev);
	int local_fd = bufferevent_getfd(local_bev);
	if (local_fd < 0 || !out)
		return;
	evbuffer_unfreeze(out, 1);
	while (evbuffer_get_length(out) > 0) {
		if (evbuffer_write(out, local_fd) <= 0)
			break;
	}
	evbuffer_freeze(out, 1);
}

/**
 * @brief Event callback for worker connection events
 */
static void xfrp_worker_event_cb(struct bufferevent *bev, short what, void *ctx) {
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!(what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)))
		return;

	debug(LOG_DEBUG, "Working connection closed");
	if (!client) {
		bufferevent_free(bev);
		return;
	}

	uint32_t sid = client->stream_id;
	xfrp_worker_drain_input(bev, client);
	xfrp_worker_flush_local(client->local_proxy_bev);
	if (client->ctl_bev == bev)
		client->ctl_bev = NULL;
	bufferevent_free(bev);
	del_proxy_client_by_stream_id(sid);
}

/**
 * @brief Handles post-connection data sending for proxy clients
 *
 * After the local connection is established, flush any buffered parser data
 * and transition the protocol FSM to the established/forwarding state.
 */
static int handle_post_connection_data(struct proxy_client *client) {
	if (!client) return -1;

	struct common_conf *c_conf = get_common_config();

	if (is_socks5_proxy(client->ps)) {
		/* Flush any remaining SOCKS5 parser buffer to local proxy */
		if (client->socks5_buf && client->socks5_buf_len > 0 && client->local_proxy_bev) {
			bufferevent_write(client->local_proxy_bev,
				client->socks5_buf, client->socks5_buf_len);
			client->socks5_buf_len = 0;
		}

		/* Send SOCKS5 connect success reply: VER(05) REP(00) RSV(00) ATYP(01) ADDR(00000000) PORT(0000) */
		uint8_t success_reply[] = {0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
		if (!c_conf->tcp_mux) {
			bufferevent_write(client->ctl_bev, success_reply, sizeof(success_reply));
		} else {
			struct evbuffer *tmp = evbuffer_new();
			if (tmp) {
				evbuffer_add(tmp, success_reply, sizeof(success_reply));
				tmux_stream_write(client->ctl_bev, tmp, &client->stream);
				evbuffer_free(tmp);
			}
		}
		bufferevent_flush(client->ctl_bev, EV_WRITE, BEV_FLUSH);

		client->state = SOCKS5_ESTABLISHED;
		return 0;
	}

	/* Non-SOCKS5, non-XDPI: send any initial data from control message */
	if (!is_udp_proxy(client->ps) && client->data_tail_size > 0) {
		debug(LOG_DEBUG, "Sending pending client data (%zu bytes)", client->data_tail_size);
		return send_client_data_tail(client);
	}

	return 0;
}

/**
 * @brief Handles proxy client disconnection
 *
 * Flushes remaining data from the local proxy bufferevent into the MUX stream
 * before closing. Loops to handle partial sends when send_window is smaller
 * than remaining data.
 */
static void handle_proxy_disconnect(struct proxy_client *client, 
								  struct bufferevent *bev, 
								  const char *error_msg) {
	if (!client || !client->ps) return;

	debug(LOG_INFO, "Proxy close connection %s - stream_id %d: %s",
		  error_msg, client->stream_id, strerror(errno));

	if (is_https2http_proxy(client->ps)) {
		/* For https2http, leftover local HTTP bytes must be fed through TLS, not raw to MUX */
		if (bev) {
			evutil_socket_t local_fd = bufferevent_getfd(bev);
			struct evbuffer *src = bufferevent_get_input(bev);
			if (local_fd >= 0 && src) {
				while (evbuffer_read(src, local_fd, 65536) > 0) {
				}
			}
			if (client->ssl_bev && src && evbuffer_get_length(src) > 0) {
				bufferevent_write_buffer(client->ssl_bev, src);
			}
			bufferevent_free(bev);
			client->local_proxy_bev = NULL;
		}

		client->pending_close = 1;
		https2http_trigger_shutdown(client);
		struct common_conf *c_conf = get_common_config();
		int has_window = (!c_conf->tcp_mux) || (client->stream.send_window > 0);
		if (has_window && client->bridge_bev) {
			bufferevent_enable(client->bridge_bev, EV_READ);
			https2http_bridge_drain(client);
			https2http_try_finish_close(client);
		}
		return;
	} else if (bev && client->ctl_bev) {
		/* Flush remaining data from the local proxy bufferevent into MUX stream */
		evutil_socket_t local_fd = bufferevent_getfd(bev);
		struct evbuffer *src = bufferevent_get_input(bev);
		if (local_fd >= 0 && src) {
			while (evbuffer_read(src, local_fd, 65536) > 0) {
			}
		}
		struct common_conf *c_conf = get_common_config();
		struct evbuffer *out_src = src;
		struct evbuffer *encoded = NULL;
		if (client->use_encryption || client->use_compression) {
			encoded = evbuffer_new();
			if (encoded) {
				if (client->enc_pending && evbuffer_get_length(client->enc_pending) > 0) {
					evbuffer_add_buffer(encoded, client->enc_pending);
				}
				if (src && evbuffer_get_length(src) > 0) {
					proxy_crypto_encode_evbuffer(client, src, encoded);
				}
				out_src = encoded;
			}
		} else if (client->enc_pending && evbuffer_get_length(client->enc_pending) > 0) {
			if (src && evbuffer_get_length(src) > 0) {
				evbuffer_add_buffer(client->enc_pending, src);
			}
			out_src = client->enc_pending;
		}

		if (!c_conf->tcp_mux) {
			if (out_src && evbuffer_get_length(out_src) > 0) {
				struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
				evbuffer_add_buffer(dst, out_src);
			}
		} else if (out_src) {
			while (evbuffer_get_length(out_src) > 0) {
				int written = tmux_stream_write(client->ctl_bev, out_src, &client->stream);
				if (written < 0) {
					debug(LOG_INFO, "Stream %d: tmux_stream_write error %d during flush, aborting",
						  client->stream.id, written);
					break;
				}
				if (written == 0) {
					/* send_window == 0: stash remainder until WINDOW_UPDATE */
					debug(LOG_INFO, "%zu bytes unsent, send_window exhausted",
						  evbuffer_get_length(out_src));
					if (out_src != client->enc_pending) {
						if (!client->enc_pending)
							client->enc_pending = evbuffer_new();
						if (client->enc_pending)
							evbuffer_add_buffer(client->enc_pending, out_src);
					}
					break;
				}
			}
		}
		if (encoded) {
			evbuffer_free(encoded);
		}
	}

	// Close the local proxy bufferevent
	if (bev) {
		bufferevent_free(bev);
		client->local_proxy_bev = NULL;
	}

	struct common_conf *c_conf = get_common_config();
	if (!c_conf->tcp_mux) {
		if (client->ctl_bev) {
			struct evbuffer *dst = bufferevent_get_output(client->ctl_bev);
			int ctl_fd = bufferevent_getfd(client->ctl_bev);
			if (ctl_fd >= 0 && dst) {
				evbuffer_unfreeze(dst, 1);
				while (evbuffer_get_length(dst) > 0) {
					int n = evbuffer_write(dst, ctl_fd);
					if (n <= 0) break;
				}
				evbuffer_freeze(dst, 1);
			}
			bufferevent_free(client->ctl_bev);
			client->ctl_bev = NULL;
		}
		del_proxy_client_by_stream_id(client->stream_id);
		return;
	}

	// If send_window is exhausted or stashed bytes remain, defer FIN until WINDOW_UPDATE
	if (client->stream.send_window == 0 ||
	    (client->enc_pending && evbuffer_get_length(client->enc_pending) > 0)) {
		debug(LOG_INFO, "Stream %d: deferring close until pending bytes / window drain",
			  client->stream.id);
		client->pending_close = 1;
		return;
	}

	// send_window available, close the stream immediately
	tmux_stream_close(client->ctl_bev, &client->stream);
}

/**
 * @brief Event callback for proxy connection events
 */
void xfrp_proxy_event_cb(struct bufferevent *bev, short what, void *ctx) {
	struct proxy_client *client = ctx;
	if (!client) {
		debug(LOG_ERR, "Invalid proxy client context");
		return;
	}

	if (what & (BEV_EVENT_EOF|BEV_EVENT_ERROR)) {
		/* UDP sockets are connectionless: libevent often reports
		 * BEV_EVENT_ERROR on them. Closing the workConn on that
		 * signal makes frps see EOF after the first datagram. */
		if (is_udp_proxy(client->ps)) {
			debug(LOG_DEBUG, "Ignoring UDP local bev event 0x%x", what);
			return;
		}
		const char *error_msg;
		if (is_socks5_proxy(client->ps)) {
			error_msg = "socks5 proxy";
		} else {
			error_msg = "server";
		}
		handle_proxy_disconnect(client, bev, error_msg);
	} else if (what & BEV_EVENT_CONNECTED) {
		debug(LOG_DEBUG, "Client %d connected", client->stream_id);
		/* Set TCP_NODELAY on local proxy socket to reduce latency for
		 * interactive protocols (SOCKS5, SSH, RDP) and small-packet
		 * HTTP traffic.  Nagle's algorithm adds up to 40ms delay. */
		int fd = bufferevent_getfd(bev);
		if (fd >= 0 && !is_udp_proxy(client->ps)) {
			int one = 1;
			setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		}
		handle_post_connection_data(client);
		if (fd >= 0 && !is_udp_proxy(client->ps) && !is_https2http_proxy(client->ps)) {
			if (client->stream.state == REMOTE_CLOSE) {
				struct evbuffer *out = bufferevent_get_output(bev);
				if (!out || evbuffer_get_length(out) == 0) {
					debug(LOG_INFO, "Stream %u: already in REMOTE_CLOSE at connect, shutting down local write (fd=%d)",
					      client->stream_id, fd);
					shutdown(fd, SHUT_WR);
				} else {
					client->pending_shutdown_wr = 1;
				}
			}
		}
	}
}

/**
 * @brief Write callback for local proxy connection; drains deferred half-close.
 */
static void xfrp_local_write_cb(struct bufferevent *bev, void *ctx) {
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client || !bev) return;

	if (client->pending_shutdown_wr) {
		struct evbuffer *out = bufferevent_get_output(bev);
		if (!out || evbuffer_get_length(out) == 0) {
			SSL *local_ssl = bufferevent_openssl_get_ssl(bev);
			if (local_ssl && SSL_is_init_finished(local_ssl)) {
				SSL_shutdown(local_ssl);
			}
			int fd = bufferevent_getfd(bev);
			if (fd >= 0) {
				debug(LOG_INFO, "Stream %u: local output drained, shutting down local write (fd=%d)",
				      client->stream_id, fd);
				shutdown(fd, SHUT_WR);
			}
			client->pending_shutdown_wr = 0;
		}
	}
}

/**
 * @brief Check if proxy service is of a specific type
 */
static int is_proxy_type(const struct proxy_service *ps, const char *type, int extra_check) {
	if (!ps || !ps->proxy_type) {
		return 0;
	}
	return (strcmp(ps->proxy_type, type) == 0) && extra_check;
}

/**
 * @brief Check if proxy service is SOCKS5 type
 */
int is_socks5_proxy(const struct proxy_service *ps) {
	return is_proxy_type(ps, "socks5", 1) ||
	       (ps && ps->plugin && strcmp(ps->plugin, "socks5") == 0);
}

/**
 * @brief Check if proxy service has XDPI service type configured
 */
int has_service_type(const struct proxy_service *ps) {
	if (!ps) return 0;

	return ps->service_type != NO_XDPI;
}

/**
 * @brief Check if proxy service is UDP type
 */
int is_udp_proxy(const struct proxy_service *ps) {
	return is_proxy_type(ps, "udp", 1) || is_proxy_type(ps, "sudp", 1);
}

/**
 * @brief Check if proxy service is TCPMux type
 */
int is_tcpmux_proxy(const struct proxy_service *ps) {
	return is_proxy_type(ps, "tcpmux", 1);
}

/**
 * Check if proxy service is STCP type
 */
int is_stcp_proxy(const struct proxy_service *ps) {
	return is_proxy_type(ps, "stcp", 1);
}

/**
 * Check if proxy service uses Unix Domain Socket plugin
 */
int is_uds_proxy(const struct proxy_service *ps) {
	return (ps && ps->plugin && strcmp(ps->plugin, "unix_domain_socket") == 0 &&
		ps->plugin_unix_path != NULL);
}

/**
 * Check if proxy service uses https2http plugin
 */
int is_https2http_proxy(const struct proxy_service *ps) {
	return (ps && ps->plugin &&
	        (strcmp(ps->plugin, "https2http") == 0 ||
	         strcmp(ps->plugin, "https2https") == 0 ||
	         strcmp(ps->plugin, "tls2raw") == 0));
}

/**
 * Sets up callback functions for a proxy client
 */
static void setup_proxy_callbacks(struct proxy_client *client, 
								bufferevent_data_cb *proxy_c2s_recv,
								bufferevent_data_cb *proxy_s2c_recv) 
{
	struct proxy_service *ps = client->ps;
	
	if (is_udp_proxy(ps)) {
		*proxy_c2s_recv = udp_proxy_c2s_cb;
		*proxy_s2c_recv = udp_proxy_s2c_cb;
	} else if (is_socks5_proxy(ps)) {
		*proxy_c2s_recv = tcp_proxy_c2s_cb;
		*proxy_s2c_recv = socks5_proxy_s2c_cb;
	} else if (has_service_type(ps)) {
		*proxy_c2s_recv = tcp_proxy_c2s_cb;
		*proxy_s2c_recv = xdpi_proxy_s2c_cb;
	} else if (is_https2http_proxy(ps)) {
		*proxy_c2s_recv = https2http_local_read_cb;
		*proxy_s2c_recv = tcp_proxy_s2c_cb;
	} else {
		*proxy_c2s_recv = tcp_proxy_c2s_cb;
		*proxy_s2c_recv = tcp_proxy_s2c_cb;
	}
}

/**
 * @brief Connect to a local Unix Domain Socket
 *
 * Creates a non-blocking connection to a Unix domain socket at the given path.
 * Returns a bufferevent connected to the socket, or NULL on failure.
 */
static struct bufferevent *connect_unix_server(struct event_base *base, const char *unix_path)
{
	if (!base || !unix_path) {
		debug(LOG_ERR, "Invalid parameters for Unix socket connection");
		return NULL;
	}

	/* Create Unix socket */
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		debug(LOG_ERR, "Failed to create Unix socket: %s", strerror(errno));
		return NULL;
	}

	/* Set non-blocking */
	evutil_make_socket_nonblocking(fd);

	/* Connect to Unix socket */
	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strncpy(sun.sun_path, unix_path, sizeof(sun.sun_path) - 1);

	int ret = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
	if (ret < 0 && errno != EINPROGRESS) {
		debug(LOG_ERR, "Failed to connect to Unix socket %s: %s", unix_path, strerror(errno));
		close(fd);
		return NULL;
	}

	/* Create bufferevent */
	struct bufferevent *bev = bufferevent_socket_new(base, fd, BEV_OPT_CLOSE_ON_FREE);
	if (!bev) {
		debug(LOG_ERR, "Failed to create bufferevent for Unix socket");
		close(fd);
		return NULL;
	}

	/* For non-blocking connect, the BEV_EVENT_CONNECTED callback will fire */
	if (ret == 0) {
		/* Connected immediately */
		debug(LOG_DEBUG, "Connected to Unix socket: %s", unix_path);
	} else {
		/* EINPROGRESS — will connect asynchronously */
		debug(LOG_DEBUG, "Connecting to Unix socket: %s", unix_path);
	}

	return bev;
}

struct udp_dns_ctx {
	uint32_t stream_id;
	int cancelled;
};

static void udp_local_dns_cb(int errcode, struct addrinfo *addr, void *ptr)
{
	struct udp_dns_ctx *dctx = (struct udp_dns_ctx *)ptr;
	if (!dctx) {
		if (addr) evutil_freeaddrinfo(addr);
		return;
	}
	int cancelled = dctx->cancelled;
	uint32_t sid = dctx->stream_id;
	free(dctx);

	if (cancelled || errcode == EVUTIL_EAI_CANCEL) {
		if (addr) evutil_freeaddrinfo(addr);
		return;
	}

	struct proxy_client *client = get_proxy_client(sid);
	if (!client) {
		if (addr) evutil_freeaddrinfo(addr);
		return;
	}
	client->udp_dns_req = NULL;
	client->udp_dns_ctx = NULL;
	if (errcode != 0 || !addr) {
		debug(LOG_ERR, "Async DNS resolution failed for %s: %s",
		      (client->ps && client->ps->local_ip) ? client->ps->local_ip : "unknown",
		      evutil_gai_strerror(errcode));
		clear_udp_dns_pending(client);
		if (addr) evutil_freeaddrinfo(addr);
		return;
	}
	for (struct addrinfo *ai = addr; ai; ai = ai->ai_next) {
		if (ai->ai_family == AF_INET && ai->ai_addr) {
			struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
			client->udp_local_addr.sin_addr = sin->sin_addr;
			client->udp_local_addr_valid = 1;
			if (client->local_proxy_bev) {
				evutil_socket_t fd = bufferevent_getfd(client->local_proxy_bev);
				if (connect(fd, (struct sockaddr *)&client->udp_local_addr, sizeof(client->udp_local_addr)) < 0) {
					debug(LOG_ERR, "UDP connect to %s:%d failed: %s",
					      client->ps->local_ip, client->ps->local_port, strerror(errno));
				}
			}
			flush_udp_dns_pending(client);
			break;
		}
	}
	if (!client->udp_local_addr_valid) {
		clear_udp_dns_pending(client);
	}
	evutil_freeaddrinfo(addr);
}

/**
 * @brief Sets up a local connection for the proxy client
 */
static int setup_local_connection(struct proxy_client *client) 
{
	struct proxy_service *ps = client->ps;
	
	if (is_udp_proxy(ps)) {
		client->local_proxy_bev = connect_udp_server(client->base);
		client->udp_local_addr_valid = 0;
		if (ps->local_ip && ps->local_port > 0) {
			memset(&client->udp_local_addr, 0, sizeof(client->udp_local_addr));
			client->udp_local_addr.sin_family = AF_INET;
			client->udp_local_addr.sin_port = htons((uint16_t)ps->local_port);
			if (resolve_local_addr(ps->local_ip, &client->udp_local_addr) == 0) {
				client->udp_local_addr_valid = 1;
				if (client->local_proxy_bev) {
					evutil_socket_t fd = bufferevent_getfd(client->local_proxy_bev);
					if (connect(fd, (struct sockaddr *)&client->udp_local_addr, sizeof(client->udp_local_addr)) < 0) {
						debug(LOG_ERR, "UDP connect to %s:%d failed: %s",
						      ps->local_ip, ps->local_port, strerror(errno));
					}
				}
			} else {
				struct control *ctl = get_main_control();
				if (ctl && ctl->dnsbase) {
					struct addrinfo hints;
					memset(&hints, 0, sizeof(hints));
					hints.ai_family = AF_INET;
					hints.ai_socktype = SOCK_DGRAM;
					struct udp_dns_ctx *dctx = calloc(1, sizeof(*dctx));
					if (dctx) {
						dctx->stream_id = client->stream_id;
						dctx->cancelled = 0;
						client->udp_dns_ctx = dctx;
						struct evdns_getaddrinfo_request *req =
							evdns_getaddrinfo(ctl->dnsbase, ps->local_ip, NULL,
									  &hints, udp_local_dns_cb, dctx);
						if (req) {
							client->udp_dns_req = req;
						} else if (client->udp_dns_ctx == dctx) {
							free(dctx);
							client->udp_dns_ctx = NULL;
						}
					}
				} else {
					debug(LOG_ERR, "Failed to resolve UDP local IP/host: %s", ps->local_ip);
				}
			}
		}
	} else if (is_std_plugin_proxy(ps)) {
		if (std_plugin_setup(client) < 0) {
			del_proxy_client_by_stream_id(client->stream_id);
			return -1;
		}
		return 1;
	} else if (is_uds_proxy(ps)) {
		client->local_proxy_bev = connect_unix_server(client->base, ps->plugin_unix_path);
	} else if (!is_socks5_proxy(ps) && !has_service_type(ps)) {
		client->local_proxy_bev = connect_server(client->base, ps->local_ip, ps->local_port);
		if (client->local_proxy_bev && ps->plugin &&
		    (strcmp(ps->plugin, "http2https") == 0 || strcmp(ps->plugin, "https2https") == 0)) {
			evutil_socket_t lfd = bufferevent_getfd(client->local_proxy_bev);
			SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
			if (cctx && lfd >= 0) {
				SSL *cssl = SSL_new(cctx);
				if (cssl) {
					bufferevent_setfd(client->local_proxy_bev, -1);
					bufferevent_free(client->local_proxy_bev);
					client->local_proxy_bev = bufferevent_openssl_socket_new(
						client->base, lfd, cssl, BUFFEREVENT_SSL_CONNECTING, BEV_OPT_CLOSE_ON_FREE);
				}
				SSL_CTX_free(cctx);
			} else if (cctx) {
				SSL_CTX_free(cctx);
			}
		}
	} else {
		debug(LOG_INFO, "socks5 proxy client or xdpi proxy client: connection deferred ...");
		return 0;
	}

	if (!client->local_proxy_bev) {
		debug(LOG_ERR, "frpc tunnel connect local proxy port [%d] failed!", ps->local_port);
		del_proxy_client_by_stream_id(client->stream_id);
		return -1;
	}

	return 1;
}

/**
 * Initiates and establishes a xfrp tunnel for the specified proxy client.
 */
void start_xfrp_tunnel(struct proxy_client *client)
{
	if (!client || !client->ctl_bev || !client->base || !client->ps ||
		    (!client->ps->local_port && !is_uds_proxy(client->ps) &&
		     !is_socks5_proxy(client->ps) && !is_std_plugin_proxy(client->ps))) {
		debug(LOG_ERR, "Invalid client configuration");
		return;
	}

	/* Initialize encryption/compression from proxy_service config */
	struct common_conf *c_conf = get_common_config();
	struct proxy_service *ps = client->ps;
	client->use_encryption = ps->use_encryption;
	client->use_compression = ps->use_compression;

	if (client->use_encryption) {
		const char *token = c_conf->auth_token ? c_conf->auth_token : "";
		uint8_t key[16];
		if (crypto_derive_key(token, key) == 0) {
			client->encrypt_ctx = crypto_ctx_new_writer(key);
			client->decrypt_ctx = crypto_ctx_new_reader(key);
			if (!client->encrypt_ctx || !client->decrypt_ctx) {
				debug(LOG_ERR, "Failed to create crypto contexts for proxy [%s], disabling encryption",
				      ps->proxy_name);
				client->use_encryption = 0;
				if (client->encrypt_ctx) { crypto_ctx_free(client->encrypt_ctx); client->encrypt_ctx = NULL; }
				if (client->decrypt_ctx) { crypto_ctx_free(client->decrypt_ctx); client->decrypt_ctx = NULL; }
			} else {
				debug(LOG_INFO, "Proxy [%s] encryption enabled (AES-128-CFB)", ps->proxy_name);
			}
		} else {
			debug(LOG_ERR, "Failed to derive crypto key for proxy [%s], disabling encryption", ps->proxy_name);
			client->use_encryption = 0;
		}
	}
	if (client->use_compression) {
		debug(LOG_INFO, "Proxy [%s] compression enabled (snappy)", ps->proxy_name);
	}

	int conn_ret = setup_local_connection(client);
	if (conn_ret < 0) {
		return;
	}

	debug(LOG_DEBUG, "proxy server [%s:%d] <---> client [%s:%d]", 
		  c_conf->server_addr, ps->remote_port,
		  ps->local_ip ? ps->local_ip : "127.0.0.1", ps->local_port);

	bufferevent_data_cb proxy_s2c_recv, proxy_c2s_recv;
	setup_proxy_callbacks(client, &proxy_c2s_recv, &proxy_s2c_recv);

	if (!c_conf->tcp_mux) {
		bufferevent_setcb(client->ctl_bev, proxy_s2c_recv, NULL, 
						 xfrp_worker_event_cb, client);
		bufferevent_enable(client->ctl_bev, EV_READ|EV_WRITE);
	}

	/* Deferred-connect proxies (SOCKS5 / XDPI) bind local_proxy_bev on first protocol message */
	if (conn_ret == 0 || !client->local_proxy_bev) {
		return;
	}

	bufferevent_setwatermark(client->local_proxy_bev, EV_READ, 0, 0);

	if (ps->bandwidth_limit_bps > 0 &&
	    (!ps->bandwidth_limit_mode || strcmp(ps->bandwidth_limit_mode, "client") == 0)) {
		size_t rate = (size_t)ps->bandwidth_limit_bps;
		size_t burst = rate * 2;
		if (burst < rate) burst = rate;
		client->rate_cfg = ev_token_bucket_cfg_new(rate, burst, rate, burst, NULL);
		if (client->rate_cfg) {
			bufferevent_set_rate_limit(client->local_proxy_bev, client->rate_cfg);
			debug(LOG_INFO, "Proxy [%s] client-side bandwidth limit: %llu B/s",
			      ps->proxy_name, (unsigned long long)ps->bandwidth_limit_bps);
		}
	}

	bufferevent_setcb(client->local_proxy_bev, proxy_c2s_recv, xfrp_local_write_cb,
					 xfrp_proxy_event_cb, client);
	bufferevent_enable(client->local_proxy_bev, EV_READ|EV_WRITE);

	/* Pre-queue Proxy Protocol v1/v2 header before any incoming stream data */
	if (!is_udp_proxy(client->ps) && client->pp_header && client->pp_header_len > 0) {
		bufferevent_write(client->local_proxy_bev, client->pp_header, client->pp_header_len);
		SAFE_FREE(client->pp_header);
		client->pp_header_len = 0;
	}

	if (is_std_plugin_proxy(client->ps) && client->data_tail_size > 0) {
		send_client_data_tail(client);
	}

	if (is_https2http_proxy(client->ps)) {
		if (https2http_setup(client) < 0) {
			debug(LOG_ERR, "Failed to initialize https2http for stream %u", client->stream_id);
			del_proxy_client_by_stream_id(client->stream_id);
			return;
		}
	}

	if (is_udp_proxy(client->ps)) {
		init_udp_clean_timer(client);
	}
}

/**
 * @brief Sends any remaining data in the client's data tail buffer
 */
int send_client_data_tail(struct proxy_client *client)
{
	if (!client) {
		debug(LOG_ERR, "Invalid proxy client pointer");
		return -1;
	}

	if (is_udp_proxy(client->ps)) {
		debug(LOG_WARNING, "Attempted to send data tail on UDP proxy client");
		return 0;
	}

	if (!client->data_tail || client->data_tail_size == 0) {
		debug(LOG_DEBUG, "No data tail to send");
		return 0;
	}

	struct bufferevent *target_bev = (is_https2http_proxy(client->ps) && client->bridge_bev) ?
	                                 client->bridge_bev : client->local_proxy_bev;

	if (!target_bev) {
		debug(LOG_ERR, "Invalid target bufferevent for data tail");
		return -1;
	}

	int bytes_written = 0;
	if (client->use_encryption || client->use_compression) {
		struct evbuffer *src = evbuffer_new();
		struct evbuffer *plain = evbuffer_new();
		if (!src || !plain) {
			if (src) evbuffer_free(src);
			if (plain) evbuffer_free(plain);
			free(client->data_tail);
			client->data_tail = NULL;
			client->data_tail_size = 0;
			return -1;
		}
		evbuffer_add(src, client->data_tail, client->data_tail_size);
		proxy_crypto_decode_evbuffer(client, src, plain);
		bytes_written = (int)evbuffer_get_length(plain);
		evbuffer_add_buffer(bufferevent_get_output(target_bev), plain);
		evbuffer_free(src);
		evbuffer_free(plain);
	} else {
		bytes_written = bufferevent_write(target_bev,
						client->data_tail,
						client->data_tail_size);
	}

	free(client->data_tail);
	client->data_tail = NULL;
	client->data_tail_size = 0;

	return bytes_written;
}

/**
 * @brief Frees resources associated with a proxy client
 */
static void 
free_proxy_client(struct proxy_client *client)
{
	if (!client) {
		debug(LOG_DEBUG, "Attempted to free NULL proxy client");
		return;
	}

	debug(LOG_DEBUG, "Freeing proxy client with stream ID: %d", client->stream_id);

	if (is_https2http_proxy(client->ps)) {
		https2http_client_cleanup(client);
	}
	if (is_std_plugin_proxy(client->ps)) {
		std_plugin_cleanup(client);
	}

	/* Clean up visitor session if this is a visitor client.
	 * NULL out visitor_ctx to prevent dangling pointer.
	 * The session's user_bev is the same as local_proxy_bev,
	 * which is freed below. We just free the session shell. */
	if (client->visitor_ctx) {
		free(client->visitor_ctx);
		client->visitor_ctx = NULL;
	}

	if (client->local_proxy_bev) {
		SSL *local_ssl = bufferevent_openssl_get_ssl(client->local_proxy_bev);
		if (local_ssl) {
			bufferevent_flush(client->local_proxy_bev, EV_WRITE, BEV_FLUSH);
			if (SSL_is_init_finished(local_ssl)) {
				SSL_shutdown(local_ssl);
			}
		} else {
			int fd = bufferevent_getfd(client->local_proxy_bev);
			struct evbuffer *out = bufferevent_get_output(client->local_proxy_bev);
			if (fd >= 0 && out) {
				while (evbuffer_get_length(out) > 0) {
					int n = evbuffer_write(out, fd);
					if (n <= 0) {
						if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
							struct pollfd pfd = { .fd = fd, .events = POLLOUT };
							if (poll(&pfd, 1, 50) > 0) continue;
						}
						break;
					}
				}
			}
		}
		bufferevent_free(client->local_proxy_bev);
		client->local_proxy_bev = NULL;
	}

	/* Free stashed encrypted data */
	if (client->enc_pending) {
		evbuffer_free(client->enc_pending);
		client->enc_pending = NULL;
	}

	/* Free data tail */
	if (client->data_tail) {
		free(client->data_tail);
		client->data_tail = NULL;
		client->data_tail_size = 0;
	}

	/* Free per-client parser buffers */
	if (client->socks5_buf) {
		free(client->socks5_buf);
		client->socks5_buf = NULL;
	}
	if (client->xdpi_buf) {
		free(client->xdpi_buf);
		client->xdpi_buf = NULL;
	}

	SAFE_FREE(client->udp_laddr);
	SAFE_FREE(client->udp_lzone);
	SAFE_FREE(client->udp_raddr);
	SAFE_FREE(client->udp_rzone);
	clear_udp_sessions(client);
	if (client->udp_rx_buf) {
		evbuffer_free(client->udp_rx_buf);
		client->udp_rx_buf = NULL;
	}
	if (client->udp_enc_rx_buf) {
		evbuffer_free(client->udp_enc_rx_buf);
		client->udp_enc_rx_buf = NULL;
	}
	clear_udp_dns_pending(client);
	if (client->decomp_buf) {
		evbuffer_free(client->decomp_buf);
		client->decomp_buf = NULL;
	}
	if (client->udp_dns_ctx) {
		((struct udp_dns_ctx *)client->udp_dns_ctx)->cancelled = 1;
		client->udp_dns_ctx = NULL;
	}
	if (client->udp_dns_req) {
		evdns_getaddrinfo_cancel(client->udp_dns_req);
		client->udp_dns_req = NULL;
	}
	if (client->udp_clean_timer) {
		evtimer_del(client->udp_clean_timer);
		event_free(client->udp_clean_timer);
		client->udp_clean_timer = NULL;
	}

	/* Free encryption contexts */
	if (client->encrypt_ctx) {
		crypto_ctx_free(client->encrypt_ctx);
		client->encrypt_ctx = NULL;
	}
	if (client->decrypt_ctx) {
		crypto_ctx_free(client->decrypt_ctx);
		client->decrypt_ctx = NULL;
	}

	SAFE_FREE(client->pp_header);
	client->pp_header_len = 0;
	if (client->rate_cfg) {
		ev_token_bucket_cfg_free(client->rate_cfg);
		client->rate_cfg = NULL;
	}

	tmux_stream_release(&client->stream);

	free(client);
}

/**
 * @brief Removes a proxy client from the global hash table and frees its resources
 */
static int
del_proxy_client(struct proxy_client *client)
{
	if (!client) {
		debug(LOG_INFO, "Cannot delete NULL proxy client");
		return -1;
	}
	
	if (!all_pc) {
		debug(LOG_INFO, "Global proxy client table is NULL");
		return -1;
	}

	debug(LOG_DEBUG, "Deleting proxy client with stream ID: %d", client->stream_id);
	
	HASH_DEL(all_pc, client);
	free_proxy_client(client);
	
	return 0;
}

/**
 * @brief Deletes a proxy client and its associated stream based on the stream ID
 */
void del_proxy_client_by_stream_id(uint32_t sid) {
	if (sid == 0) {
		debug(LOG_DEBUG, "Invalid stream ID: 0");
		return;
	}

	del_stream(sid);

	struct proxy_client *pc = get_proxy_client(sid);
	if (pc) {
		del_proxy_client(pc);
	} else {
		debug(LOG_DEBUG, "No proxy client found to delete for stream ID: %d", sid);
	}
}

/**
 * @brief Retrieves a proxy client by its stream ID
 */
struct proxy_client *get_proxy_client(uint32_t sid)
{
	struct proxy_client *pc = NULL;
	
	if (sid == 0) {
		debug(LOG_DEBUG, "Invalid stream ID: 0");
		return NULL;
	}
	
	HASH_FIND_INT(all_pc, &sid, pc);
	
	if (!pc) {
		debug(LOG_DEBUG, "No proxy client found for stream ID: %d", sid);
	}
	
	return pc;
}

/**
 * @brief Creates and initializes a new proxy client
 */
struct proxy_client *new_proxy_client() 
{
	struct proxy_client *client = NULL;
	
	client = calloc(1, sizeof(struct proxy_client));
	if (!client) {
		debug(LOG_ERR, "Failed to allocate memory for proxy client");
		return NULL;
	}

	client->bridge_fd = -1;
	client->stream_id = get_next_session_id();
	
	init_tmux_stream(&client->stream, client->stream_id, INIT);

	HASH_ADD_INT(all_pc, stream_id, client);
	debug(LOG_DEBUG, "Created new proxy client with stream ID: %d", client->stream_id);
	
	return client;
}


/**
 * @brief Clears and releases all proxy client resources
 */
void clear_all_proxy_client()
{
	clear_stream();

	if (!all_pc) {
		debug(LOG_DEBUG, "No proxy clients to clear");
		return;
	}

	struct proxy_client *current = NULL;
	struct proxy_client *temp = NULL;

	HASH_ITER(hh, all_pc, current, temp) {
		if (current) {
			HASH_DEL(all_pc, current);
			free_proxy_client(current);
		}
	}

	all_pc = NULL;

	debug(LOG_DEBUG, "All proxy clients cleared successfully");
}

int xdpi_engine(struct proxy_client *client, const unsigned char *data, size_t len)
{
	if (!client || !data || len == 0) {
		return -1;
	}

	struct proxy_service *ps = client->ps;
	if (!ps) {
		return -1;
	}

	if (client->xdpi_state == XDPI_BLOCKED) {
		return -1;
	}

	if (client->xdpi_state == XDPI_VERIFIED) {
		return 0;
	}

	switch (ps->service_type) {
		case SERVICE_SSH:
			/* Verify SSH banner format per RFC 4253: SSH-protoversion-softwareversion
			 * Must start with "SSH-2.0-" and banner length <= 255 bytes */
			if (len >= 8 && len <= 255 &&
			    data[0] == 'S' && data[1] == 'S' && data[2] == 'H' &&
			    data[3] == '-' && data[4] == '2' && data[5] == '.' &&
			    data[6] == '0' && data[7] == '-') {
				client->xdpi_state = XDPI_VERIFIED;
				debug(LOG_INFO, "XDPI engine verified SSH-2.0 banner (%zu bytes)", len);
				return 0;
			}
			break;

		case SERVICE_HTTP:
			/* Check for HTTP request methods and verify HTTP/ prefix exists */
			if (len >= 8 &&
				((data[0] == 'G' && data[1] == 'E' && data[2] == 'T' && data[3] == ' ') ||
				 (data[0] == 'P' && data[1] == 'O' && data[2] == 'S' && data[3] == 'T') ||
				 (data[0] == 'H' && data[1] == 'E' && data[2] == 'A' && data[3] == 'D') ||
				 (data[0] == 'P' && data[1] == 'U' && data[2] == 'T' && data[3] == ' ') ||
				 (data[0] == 'D' && data[1] == 'E' && data[2] == 'L' && data[3] == 'E'))) {
				/* Search for " HTTP/" in the request line to validate format */
				for (size_t i = 4; i + 5 < len; i++) {
					if (data[i] == ' ' && data[i+1] == 'H' && data[i+2] == 'T' &&
					    data[i+3] == 'T' && data[i+4] == 'P' && data[i+5] == '/') {
						client->xdpi_state = XDPI_VERIFIED;
						return 0;
					}
				}
			}
			break;

		case SERVICE_HTTPS:
			if (len >= 3 && data[0] == 0x16 && data[1] == 0x03) {
				client->xdpi_state = XDPI_VERIFIED;
				return 0;
			}
			break;

		case SERVICE_MSTSC:
		case SERVICE_RDP:
			/* RDP Connection Request: TPKT header (0x03, 0x00) + length >= 19 */
			if (len >= 19 && data[0] == 0x03 && data[1] == 0x00 && data[2] == 0x00) {
				client->xdpi_state = XDPI_VERIFIED;
				debug(LOG_INFO, "XDPI engine verified RDP protocol (%zu bytes)", len);
				return 0;
			}
			break;

		case SERVICE_VNC:
			if (len >= 4 && data[0] == 'R' && data[1] == 'F' && data[2] == 'B' && data[3] == ' ') {
				client->xdpi_state = XDPI_VERIFIED;
				return 0;
			}
			break;

		case SERVICE_TELNET:
			if (len >= 3 && data[0] == 0xFF && data[1] == 0xFB) {
				client->xdpi_state = XDPI_VERIFIED;
				return 0;
			}
			break;

		case NO_XDPI:
			client->xdpi_state = XDPI_VERIFIED;
			return 0;

		default:
			break;
	}

	client->xdpi_state = XDPI_BLOCKED;
	return -1;
}
