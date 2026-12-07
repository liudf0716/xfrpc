// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#ifndef XFRPC_CLIENT_H
#define XFRPC_CLIENT_H

#include <stdint.h>
#include "uthash.h"
#include "common.h"
#include "tcpmux.h"

/* Forward declarations for crypto stream types */
struct crypto_ctx;
struct snappy_ctx;

/* Constants */
#define SOCKS5_ADDRES_LEN 256

/* Per-client parser buffer initial capacity */
#define SOCKS5_BUF_INIT_CAP  256
#define XDPI_BUF_INIT_CAP    4096

enum xdpi_service_type {
	NO_XDPI,
	SERVICE_MSTSC,
	SERVICE_RDP,
	SERVICE_VNC,
	SERVICE_SSH,
	SERVICE_TELNET,
	SERVICE_HTTP,
	SERVICE_HTTPS,
};

/* Data Structures */
struct socks5_addr {
	uint8_t     addr[SOCKS5_ADDRES_LEN];
	uint16_t    port;
	uint8_t     type;
	uint8_t     reserve;
};

enum socks5_state {
	SOCKS5_INIT,
	SOCKS5_AUTH,
	SOCKS5_HANDSHAKE,
	SOCKS5_CONNECT,
	SOCKS5_ESTABLISHED,
	SOCKS5_CLOSED,
};

enum xdpi_state {
	XDPI_INIT,      /* Initial state, waiting for first data */
	XDPI_VERIFIED,  /* Protocol verified successfully */
	XDPI_BLOCKED,   /* Protocol verification failed, connection blocked */
};

struct udp_session {
	char                key[64];        /* "raddr:rport" */
	char               *raddr;
	int                 rport;
	char               *rzone;
	char               *laddr;
	int                 lport;
	char               *lzone;
	struct bufferevent *bev;
	struct proxy_client*client;
	time_t              last_active;
	UT_hash_handle      hh;
};

struct proxy_client {
	/* Event handling */
	struct event_base    *base;
	struct bufferevent   *ctl_bev;      /* xfrpc proxy <---> frps */
	struct bufferevent   *local_proxy_bev; /* xfrpc proxy <---> local service */
	
	/* Configuration */
	struct base_conf     *bconf;
	struct proxy_service *ps;
	void                 *visitor_ctx;  /* visitor_session backpointer */
	
	/* Stream handling */
	struct tmux_stream   stream;
	uint32_t            stream_id;
	
	/* State flags */
	int                 connected;
	int                 work_started;
	int                 pending_close;   /* local proxy closed, waiting for WUP to send FIN */
	int                 pending_shutdown_wr; /* remote FIN received, defer shutdown(SHUT_WR) until output drained */
	int                 pending_shutdown_bridge; /* remote FIN on https2http, defer shutdown(SHUT_WR) on bridge */
	enum xdpi_state     xdpi_state;     /* XDPI verification state */
	
	/* SOCKS5 specific */
	struct socks5_addr  remote_addr;
	enum socks5_state   state;

	/* Initial payload from control message (TypeStartWorkConn) */
	unsigned char       *data_tail;
	size_t              data_tail_size;

	/* Proxy Protocol v1/v2 header (sent before data_tail on local connect) */
	uint8_t            *pp_header;
	size_t              pp_header_len;

	/* Bandwidth rate limiting (client-side token bucket) */
	struct ev_token_bucket_cfg *rate_cfg;

	/* Encrypted-but-unsent data when the mux window is exhausted; kept
	 * separately so it is never re-encrypted on the next read callback */
	struct evbuffer    *enc_pending;

	/* Per-client receive buffers (replace rx_ring for protocol parsing) */
	uint8_t            *socks5_buf;     /* SOCKS5 parser staging buffer */
	size_t              socks5_buf_len;
	size_t              socks5_buf_cap;

	uint8_t            *xdpi_buf;       /* XDPI pre-connect staging buffer */
	size_t              xdpi_buf_len;
	size_t              xdpi_buf_cap;

	/* https2http plugin support */
	struct bufferevent *ssl_bev;        /* SSL server filter/socket bufferevent */
	struct bufferevent *bridge_bev;     /* Mux bridge bufferevent */
	int                 bridge_fd;      /* Bridge socket fd */
	int                 header_rewritten; /* Flag if HTTP Host header rewrite completed */
	int                 bridge_eof;       /* Bridge received EOF from ssl_bev */

	/* Hash handling */
	UT_hash_handle      hh;

	/* Encryption state (populated from proxy_service) */
	int                 use_encryption;
	int                 use_compression;
	int                 comp_header_sent;/* 1 after Snappy stream identifier written */
	struct crypto_ctx   *encrypt_ctx;   /* AES-128-CFB writer context */
	struct crypto_ctx   *decrypt_ctx;   /* AES-128-CFB reader context */

	/* Last UDP peer addresses from TypeUDPPacket (needed for replies) */
	char                *udp_laddr;
	int                  udp_lport;
	char                *udp_lzone;
	char                *udp_raddr;
	int                  udp_rport;
	char                *udp_rzone;
	struct udp_session  *udp_sessions;  /* UDP sessions indexed by raddr:rport */
	struct evbuffer     *udp_rx_buf;    /* Framing buffer for incoming TypeUDPPacket stream */
	struct evbuffer     *udp_enc_rx_buf;/* Staging buffer for encrypted/compressed UDP input */
	struct evbuffer     *decomp_buf;    /* Staging buffer for decompression */
	struct event        *udp_clean_timer;/* Periodic timer for sweeping idle UDP sessions */
	struct evdns_getaddrinfo_request *udp_dns_req; /* Pending async DNS request */
	void                *udp_dns_ctx;    /* Context for async DNS cancellation */
	struct sockaddr_in   udp_local_addr; /* Pre-resolved local service address */
	int                  udp_local_addr_valid;
	struct udp_packet   *udp_dns_pending[32]; /* Packets queued during async DNS */
	int                  udp_dns_pending_count;
};

struct proxy_service {
	/* Basic configuration */
	char    *proxy_name;
	char    *proxy_type;
	int     use_encryption;
	int     use_compression;
	char    *bandwidth_limit;      /* e.g. "1MB", "500KB" */
	uint64_t bandwidth_limit_bps;  /* parsed bytes per second (0 = unlimited) */
	char    *bandwidth_limit_mode; /* "client" (default) or "server" */
	char    *proxy_protocol_version; /* "v1", "v2", or NULL */
	char    *metadatas;            /* comma-separated key=value pairs */
	char    *annotations;          /* comma-separated key=value pairs */
	int     disable_assisted_addrs;/* natTraversal.disableAssistedAddrs */

	/* Network configuration */
	char    *local_ip;
	char	*bind_addr;
	int     remote_port;
	int     remote_data_port;
	int     local_port;

	/* Time control */
	int     start_time;    /* Start time (0-23) */
	int     end_time;      /* End time (0-23) */

	/* XDPI service type */
	enum xdpi_service_type service_type;

	/* HTTP/HTTPS specific */
	char    *custom_domains;
	char    *subdomain;
	char    *locations;
	char    *host_header_rewrite;
	char    *http_user;
	char    *http_pwd;
	char    *request_headers;   /* comma-separated key=value pairs */
	char    *response_headers;  /* comma-separated key=value pairs */

	char    *s_root_dir;

	/* Load balancing */
	char    *group;
	char    *group_key;

	/* Plugin configuration */
	char    *plugin;
	char    *plugin_user;
	char    *plugin_pwd;
	char    *plugin_crt_path;
	char    *plugin_key_path;
	char    *plugin_host_header_rewrite;
	char    *plugin_strip_prefix;
	char    *plugin_local_addr;
	char    *plugin_request_headers;
	struct ssl_ctx_st *ssl_ctx;  /* Per-service SSL context for https2http/https2https/tls2raw */

	/* TCPMux specific */
	char    *multiplexer;        /* Multiplexer type (e.g. "httpconnect") */
	char    *route_by_http_user; /* Route by HTTP user for tcpmux */

	/* STCP/XTCP/SUDP specific */
	char    *sk;                 /* Secret key for stcp/xtcp/sudp */
	char    *allow_users;        /* Comma-separated list of allowed visitor users */

	/* Unix Domain Socket plugin specific */
	char    *plugin_unix_path;   /* Unix socket path for unix_domain_socket plugin */

	/* Health check configuration */
	char    *health_check_type;    /* "tcp" or "http" (NULL = disabled) */
	char    *health_check_url;     /* URL path for HTTP health check (default "/") */
	int     health_check_interval; /* Seconds between checks (default 10) */
	int     health_check_timeout;  /* Per-check timeout in seconds (default 3) */
	int     health_check_max_failed; /* Consecutive failures before marking down (default 1) */

	/* Hash handling */
	UT_hash_handle hh;
};

/* Function prototypes */
void start_xfrp_tunnel(struct proxy_client *client);
void del_proxy_client_by_stream_id(uint32_t sid);
struct proxy_client *get_proxy_client(uint32_t sid);
int send_client_data_tail(struct proxy_client *client);
int is_socks5_proxy(const struct proxy_service *ps);
int is_udp_proxy(const struct proxy_service *ps);
int is_tcpmux_proxy(const struct proxy_service *ps);
int is_stcp_proxy(const struct proxy_service *ps);
int is_uds_proxy(const struct proxy_service *ps);
int is_https2http_proxy(const struct proxy_service *ps);
int has_service_type(const struct proxy_service *ps);
struct proxy_client *new_proxy_client(void);
void clear_all_proxy_client(void);
void clear_udp_sessions(struct proxy_client *client);
void xfrp_proxy_event_cb(struct bufferevent *bev, short what, void *ctx);
int xdpi_engine(struct proxy_client *client, const unsigned char *data, size_t len);

#endif // XFRPC_CLIENT_H
