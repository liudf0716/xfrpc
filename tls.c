// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 *
 * TLS/SSL support for xfrpc using OpenSSL + libevent.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <arpa/inet.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <event2/bufferevent_ssl.h>

#include "tls.h"
#include "ssl_compat.h"
#include "config.h"
#include "debug.h"

/* Global SSL context */
static SSL_CTX *g_ssl_ctx = NULL;

/**
 * Print accumulated OpenSSL error stack to debug log.
 */
void tls_log_errors(const char *context)
{
	unsigned long err;
	while ((err = ERR_get_error()) != 0) {
		char buf[256];
		ERR_error_string_n(err, buf, sizeof(buf));
		debug(LOG_ERR, "[TLS] %s: %s", context, buf);
	}
}

/**
 * Check if TLS is enabled in the current configuration.
 */
int tls_is_enabled(void)
{
	struct common_conf *conf = get_common_config();
	return (conf && conf->tls_enable);
}

/**
 * Get the CA file path from config. Used by QUIC transport.
 */
char *tls_get_ca_file(void)
{
	struct common_conf *conf = get_common_config();
	return conf ? conf->tls_trusted_ca_file : NULL;
}

/**
 * Get the client cert file path from config. Used by QUIC transport.
 */
char *tls_get_cert_file(void)
{
	struct common_conf *conf = get_common_config();
	return conf ? conf->tls_cert_file : NULL;
}

/**
 * Get the client key file path from config. Used by QUIC transport.
 */
char *tls_get_key_file(void)
{
	struct common_conf *conf = get_common_config();
	return conf ? conf->tls_key_file : NULL;
}

/**
 * Get the TLS server_name from config. Used by QUIC transport.
 */
char *tls_get_server_name(void)
{
	struct common_conf *conf = get_common_config();
	return conf ? conf->tls_server_name : NULL;
}

/**
 * Verify callback for SSL certificate chain.
 * Returns 1 to accept, 0 to reject.
 */
static int tls_verify_callback(int preverify_ok, X509_STORE_CTX *ctx)
{
	if (!preverify_ok) {
		int err = X509_STORE_CTX_get_error(ctx);
		int depth = X509_STORE_CTX_get_error_depth(ctx);
		debug(LOG_ERR, "[TLS] Certificate verification failed at depth %d: %s",
			  depth, X509_verify_cert_error_string(err));
	}
	return preverify_ok;
}

/**
 * Initialize the global SSL_CTX from common_conf settings.
 *
 * @return 0 on success, -1 on failure
 */
int tls_init(void)
{
	struct common_conf *conf = get_common_config();
	if (!conf || !conf->tls_enable) {
		debug(LOG_DEBUG, "[TLS] TLS is disabled");
		return 0;
	}

	/* Create TLS 1.2+ client context */
	g_ssl_ctx = SSL_CTX_new(TLS_client_method());
	if (!g_ssl_ctx) {
		tls_log_errors("SSL_CTX_new");
		return -1;
	}

	/* Set minimum TLS version to 1.2 */
	SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION);

	/* Load system default CA store first, and optionally combine with custom CA file (frp v0.72.0) */
	int default_ca_ok = (SSL_CTX_set_default_verify_paths(g_ssl_ctx) == 1);
	int has_ca = (conf->tls_trusted_ca_file && conf->tls_trusted_ca_file[0] != '\0');
	int has_cert = (conf->tls_cert_file && conf->tls_cert_file[0] != '\0');
	int has_key = (conf->tls_key_file && conf->tls_key_file[0] != '\0');

	if (has_cert != has_key) {
		debug(LOG_ERR, "[TLS] Both tls_cert_file and tls_key_file must be configured together");
		SSL_CTX_free(g_ssl_ctx);
		g_ssl_ctx = NULL;
		return -1;
	}

	if (has_ca) {
		if (SSL_CTX_load_verify_locations(g_ssl_ctx, conf->tls_trusted_ca_file, NULL) != 1) {
			debug(LOG_ERR, "[TLS] Failed to load CA file: %s", conf->tls_trusted_ca_file);
			tls_log_errors("SSL_CTX_load_verify_locations");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_PEER, tls_verify_callback);
		debug(LOG_DEBUG, "[TLS] CA file loaded (combined with system CAs): %s", conf->tls_trusted_ca_file);
	} else {
		if (!default_ca_ok) {
			debug(LOG_ERR, "[TLS] Failed to load system default CA store");
			tls_log_errors("SSL_CTX_set_default_verify_paths");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		SSL_CTX_set_verify(g_ssl_ctx, SSL_VERIFY_PEER, tls_verify_callback);
		debug(LOG_DEBUG, "[TLS] Using system default CA store");
	}

	/* Load client certificate + key (optional, for mutual TLS) */
	if (has_cert) {
		if (SSL_CTX_use_certificate_chain_file(g_ssl_ctx, conf->tls_cert_file) != 1) {
			debug(LOG_ERR, "[TLS] Failed to load client cert: %s", conf->tls_cert_file);
			tls_log_errors("SSL_CTX_use_certificate_chain_file");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		debug(LOG_DEBUG, "[TLS] Client certificate loaded: %s", conf->tls_cert_file);
	}

	if (has_key) {
		if (SSL_CTX_use_PrivateKey_file(g_ssl_ctx, conf->tls_key_file, SSL_FILETYPE_PEM) != 1) {
			debug(LOG_ERR, "[TLS] Failed to load private key: %s", conf->tls_key_file);
			tls_log_errors("SSL_CTX_use_PrivateKey_file");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}

		/* Verify private key matches certificate */
		if (SSL_CTX_check_private_key(g_ssl_ctx) != 1) {
			debug(LOG_ERR, "[TLS] Private key does not match certificate");
			tls_log_errors("SSL_CTX_check_private_key");
			SSL_CTX_free(g_ssl_ctx);
			g_ssl_ctx = NULL;
			return -1;
		}
		debug(LOG_DEBUG, "[TLS] Private key loaded: %s", conf->tls_key_file);
	}

	debug(LOG_INFO, "[TLS] SSL context initialized (TLS 1.2+)");
	return 0;
}

/**
 * Wrap a raw TCP bufferevent with TLS.
 *
 * Creates an SSL object, sets SNI hostname, and wraps the socket fd
 * in a new bufferevent_ssl.  The original bev is consumed.
 *
 * @param base  Event base
 * @param bev   Raw TCP bufferevent (consumed)
 * @return      TLS-wrapped bufferevent, or NULL on error
 */
struct bufferevent *tls_wrap_bev(struct event_base *base, struct bufferevent *bev)
{
	if (!bev) {
		debug(LOG_ERR, "[TLS] NULL bufferevent to wrap");
		return NULL;
	}

	if (!g_ssl_ctx) {
		debug(LOG_ERR, "[TLS] SSL context not initialized");
		bufferevent_free(bev);
		return NULL;
	}

	/* Get the raw fd before freeing the plain bev */
	evutil_socket_t fd = bufferevent_getfd(bev);
	if (fd < 0) {
		debug(LOG_ERR, "[TLS] Cannot get fd from bufferevent");
		bufferevent_free(bev);
		return NULL;
	}

	/* Detach fd from the plain bev so it survives bev_free */
	debug(LOG_DEBUG, "[TLS] Wrapping fd %d with TLS", (int)fd);
	bufferevent_setfd(bev, -1);
	bufferevent_free(bev);

	/* Create SSL object */
	SSL *ssl = SSL_new(g_ssl_ctx);
	if (!ssl) {
		tls_log_errors("SSL_new");
		evutil_closesocket(fd);
		return NULL;
	}

	/* Set SNI hostname and verify target for server certificate verification.
	 * Empty tls_server_name ("") is treated as unset and falls back to server_addr. */
	struct common_conf *conf = get_common_config();
	if (!conf) {
		debug(LOG_ERR, "[TLS] missing common configuration");
		SSL_free(ssl);
		evutil_closesocket(fd);
		return NULL;
	}

	const char *sni_host = (conf->tls_server_name && conf->tls_server_name[0] != '\0') ?
			       conf->tls_server_name : conf->server_addr;
	if (!sni_host || sni_host[0] == '\0') {
		debug(LOG_ERR, "[TLS] missing server address/SNI for verification");
		SSL_free(ssl);
		evutil_closesocket(fd);
		return NULL;
	}

	struct in_addr addr4;
	struct in6_addr addr6;
	int is_ip = (inet_pton(AF_INET, sni_host, &addr4) == 1 ||
		     inet_pton(AF_INET6, sni_host, &addr6) == 1);
	if (!is_ip) {
		if (SSL_set_tlsext_host_name(ssl, sni_host) != 1) {
			debug(LOG_ERR, "[TLS] SSL_set_tlsext_host_name failed for '%s'", sni_host);
			SSL_free(ssl);
			evutil_closesocket(fd);
			return NULL;
		}
		debug(LOG_DEBUG, "[TLS] SNI set to: %s", sni_host);
		SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
		if (xfrpc_ssl_set1_host(ssl, sni_host) != 1) {
			debug(LOG_ERR, "[TLS] failed to set host verify for '%s'", sni_host);
			SSL_free(ssl);
			evutil_closesocket(fd);
			return NULL;
		}
	} else {
		X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
		if (!param || X509_VERIFY_PARAM_set1_ip_asc(param, sni_host) != 1) {
			debug(LOG_ERR, "[TLS] failed to set IP verify for '%s'", sni_host);
			SSL_free(ssl);
			evutil_closesocket(fd);
			return NULL;
		}
	}

	/* Create SSL-wrapped bufferevent */
	if (conf && !conf->tls_disable_custom_first_byte) {
		/* Legacy frp (< 0.50) custom TLS first byte 0x17 */
		struct bufferevent *plain_bev = bufferevent_socket_new(base, fd, BEV_OPT_CLOSE_ON_FREE);
		if (!plain_bev) {
			SSL_free(ssl);
			evutil_closesocket(fd);
			return NULL;
		}
		static const uint8_t custom_byte = 0x17;
		bufferevent_write(plain_bev, &custom_byte, 1);
		struct bufferevent *ssl_bev = bufferevent_openssl_filter_new(
			base, plain_bev, ssl, BUFFEREVENT_SSL_CONNECTING, BEV_OPT_CLOSE_ON_FREE);
		if (!ssl_bev) {
			tls_log_errors("bufferevent_openssl_filter_new");
			SSL_free(ssl);
			bufferevent_free(plain_bev);
			return NULL;
		}
		return ssl_bev;
	}

	int sock_err = 0;
	socklen_t err_len = sizeof(sock_err);
	getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_err, &err_len);
	debug(LOG_DEBUG, "tls_wrap_bev: fd=%d, sock_error=%d (%s)", (int)fd, sock_err, strerror(sock_err));
	struct bufferevent *ssl_bev = bufferevent_openssl_socket_new(
		base, fd, ssl,
		BUFFEREVENT_SSL_CONNECTING,
		BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS
	);

	if (!ssl_bev) {
		tls_log_errors("bufferevent_openssl_socket_new");
		SSL_free(ssl);
		evutil_closesocket(fd);
		return NULL;
	}

	/* Allow dirty shutdown to avoid log noise on reconnect */
	bufferevent_openssl_set_allow_dirty_shutdown(ssl_bev, 1);

	debug(LOG_INFO, "[TLS] Connection wrapped with TLS");
	return ssl_bev;
}

/**
 * Clean up the global SSL context.
 */
void tls_cleanup(void)
{
	if (g_ssl_ctx) {
		SSL_CTX_free(g_ssl_ctx);
		g_ssl_ctx = NULL;
		debug(LOG_DEBUG, "[TLS] SSL context freed");
	}
}

/**
 * Load TLS certificates from config into an external SSL_CTX.
 * This is used by the QUIC transport which creates its own SSL_CTX.
 * Uses void* to avoid type conflicts between OpenSSL and wolfSSL.
 *
 * @param ctx  The SSL_CTX to configure with certs from common_conf (as void*)
 * @return 0 on success, -1 on fatal failure
 */
int tls_load_certs_to_ctx(void *vctx)
{
	SSL_CTX *ctx = (SSL_CTX *)vctx;
	if (!ctx) return -1;

	struct common_conf *conf = get_common_config();
	if (!conf) return 0; /* no config, nothing to load */

	int has_ca = (conf->tls_trusted_ca_file && conf->tls_trusted_ca_file[0] != '\0');
	int has_cert = (conf->tls_cert_file && conf->tls_cert_file[0] != '\0');
	int has_key = (conf->tls_key_file && conf->tls_key_file[0] != '\0');
	if (has_cert != has_key) {
		debug(LOG_ERR, "[TLS/QUIC] Both tls_cert_file and tls_key_file must be configured together");
		return -1;
	}

	/* Load CA for server verification */
	int default_ca_ok = (SSL_CTX_set_default_verify_paths(ctx) == 1);
	if (has_ca) {
		if (SSL_CTX_load_verify_locations(ctx,
				conf->tls_trusted_ca_file, NULL) != 1) {
			debug(LOG_ERR, "[TLS/QUIC] Failed to load CA: %s",
			      conf->tls_trusted_ca_file);
			tls_log_errors("QUIC CA load");
			return -1;
		}
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
		debug(LOG_INFO, "[TLS/QUIC] CA loaded: %s",
		      conf->tls_trusted_ca_file);
	} else {
		/* No CA file: still verify the peer against system defaults
		 * instead of silently running unverified. */
		if (!default_ca_ok) {
			debug(LOG_ERR, "[TLS/QUIC] Failed to load system default CA store");
			return -1;
		}
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, tls_verify_callback);
		debug(LOG_INFO, "[TLS/QUIC] Using system default CA store");
	}

	/* Load client certificate (for mTLS) */
	if (has_cert) {
		if (SSL_CTX_use_certificate_chain_file(ctx,
				conf->tls_cert_file) != 1) {
			debug(LOG_ERR, "[TLS/QUIC] Failed to load cert: %s",
			      conf->tls_cert_file);
			tls_log_errors("QUIC cert load");
			return -1;
		}
		debug(LOG_INFO, "[TLS/QUIC] Client cert loaded: %s",
		      conf->tls_cert_file);
	}

	/* Load client private key */
	if (has_key) {
		if (SSL_CTX_use_PrivateKey_file(ctx,
				conf->tls_key_file, SSL_FILETYPE_PEM) != 1 ||
		    SSL_CTX_check_private_key(ctx) != 1) {
			debug(LOG_ERR, "[TLS/QUIC] Failed to load/verify key: %s",
			      conf->tls_key_file);
			tls_log_errors("QUIC key load");
			return -1;
		}
		debug(LOG_INFO, "[TLS/QUIC] Private key loaded: %s",
		      conf->tls_key_file);
	}

	return 0;
}
