// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <assert.h>
#include <limits.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <json-c/json.h>
#include <syslog.h>
#include <unistd.h>
#include <time.h>
#include <stdbool.h>
#include <netdb.h>

#include "debug.h"
#include "client.h"
#include "uthash.h"
#include "config.h"
#include "visitor.h"
#include "msg.h"
#include "xtcp_visitor.h"
#include "xtcp_client.h"
#include "control.h"
#include "crypto.h"
#include "utils.h"
#include "common.h"
#include "login.h"
#include "tcpmux.h"
#include "proxy.h"
#include "tls.h"
#include "ws_transport.h"
#include "commandline.h"
#include "health_check.h"
#include "quic_client_transport.h"
#include "wire_v2.h"
#include "aead_stream.h"
#include "plugins/std_plugins.h"
#include "metrics.h"

static struct control *main_ctl;
static bool xfrpc_status;
static int is_login;
static time_t pong_time;
static volatile int g_reconnect_requested;

static uint8_t *v2_ch_json;
static size_t v2_ch_json_len;
static int v2_got_hello;
static int v2_aead_ready;
static struct aead_writer v2_aw;
static struct aead_reader v2_ar;

static void new_work_connection(struct bufferevent *bev, struct tmux_stream *stream);
static void recv_cb(struct bufferevent *bev, void *ctx);
static void clear_main_control(void);
static void start_base_connect(void);
static void keep_control_alive(void);
static void client_start_event_cb(struct bufferevent *bev, short what, void *ctx);
static void reload_check_timer_cb(evutil_socket_t fd, short what, void *ctx);
static void start_proxy_services(void);
static int prepare_login_message(char **msg_out, int *len_out);
static void handle_control_work(const uint8_t *buf, int len, void *ctx);
static int handle_login_response(const uint8_t *buf, int len);
static void health_check_result_cb(struct proxy_service *ps, int healthy, void *ctx);
static void reconnect_timer_cb(evutil_socket_t fd, short what, void *ctx);
static void handle_connection_failure(struct common_conf *c_conf);
static void trigger_reconnect(void);
static void v2_session_reset(void);
static int g_retry_times = 0;

static int connect_via_proxy(const char *proxy_url, const char *target,
				  int target_port)
{
	if (!proxy_url || !target)
		return -1;

	int socks5 = 0;
	const char *p;
	int default_port;
	if (strncmp(proxy_url, "http://", 7) == 0) {
		p = proxy_url + 7;
		default_port = 8080;
	} else if (strncmp(proxy_url, "socks5://", 9) == 0 ||
		   strncmp(proxy_url, "socks5h://", 10) == 0) {
		socks5 = 1;
		p = proxy_url + (proxy_url[6] == 'h' ? 10 : 9);
		default_port = 1080;
	} else {
		return -1;
	}
	const char *slash = strchr(p, '/');
	size_t host_len = slash ? (size_t)(slash - p) : strlen(p);
	if (host_len == 0 || host_len >= 256)
		return -1;
	char hostport[256];
	memcpy(hostport, p, host_len);
	hostport[host_len] = '\0';
	if (strchr(hostport, '@'))
		return -1; /* Credentials require an explicit auth implementation. */
	char *colon = strrchr(hostport, ':');
	int proxy_port = default_port;
	if (colon) {
		*colon++ = '\0';
		proxy_port = atoi(colon);
	}
	if (proxy_port <= 0 || proxy_port > 65535 || !*hostport)
		return -1;

	char portbuf[16];
	snprintf(portbuf, sizeof(portbuf), "%d", proxy_port);
	struct addrinfo hints = {0}, *res = NULL;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_family = AF_UNSPEC;
	if (getaddrinfo(hostport, portbuf, &hints, &res) != 0 || !res)
		return -1;

	int fd = -1;
	for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0)
			continue;
		struct timeval tv = {.tv_sec = 10, .tv_usec = 0};
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	if (socks5) {
		unsigned char hello[] = {5, 1, 0};
		unsigned char reply[4];
		unsigned char tail[256];
		if (send(fd, hello, sizeof(hello), 0) != (ssize_t)sizeof(hello) ||
		    recv(fd, reply, 2, MSG_WAITALL) != 2 ||
		    reply[0] != 5 || reply[1] != 0) {
			close(fd);
			return -1;
		}
		unsigned char request[4 + 255 + 2];
		size_t target_len = strlen(target);
		if (target_len == 0 || target_len > 255) {
			close(fd);
			return -1;
		}
		request[0] = 5;
		request[1] = 1;
		request[2] = 0;
		request[3] = 3;
		request[4] = (unsigned char)target_len;
		memcpy(request + 5, target, target_len);
		request[5 + target_len] = (unsigned char)(target_port >> 8);
		request[6 + target_len] = (unsigned char)target_port;
		if (send(fd, request, 7 + target_len, 0) != (ssize_t)(7 + target_len) ||
		    recv(fd, reply, 4, MSG_WAITALL) != 4 || reply[0] != 5 ||
		    reply[1] != 0) {
			close(fd);
			return -1;
		}
		size_t addr_len = reply[3] == 1 ? 4 : reply[3] == 4 ? 16 :
			(reply[3] == 3 ? 1 : 0);
		if (addr_len == 0)
			goto socks5_fail;
		if (reply[3] == 3) {
			if (recv(fd, tail, 1, MSG_WAITALL) != 1)
				goto socks5_fail;
			addr_len = tail[0];
		}
		if (addr_len > sizeof(tail) ||
		    recv(fd, tail, addr_len, MSG_WAITALL) != (ssize_t)addr_len ||
		    recv(fd, tail, 2, MSG_WAITALL) != 2) {
	socks5_fail:
			close(fd);
			return -1;
		}
		evutil_make_socket_nonblocking(fd);
		return fd;
	}

	char request[1024];
	int request_len = snprintf(request, sizeof(request),
		"CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n"
		"Proxy-Connection: Keep-Alive\r\n\r\n",
		target, target_port, target, target_port);
	if (request_len < 0 || (size_t)request_len >= sizeof(request) ||
	    send(fd, request, (size_t)request_len, 0) != request_len) {
		close(fd);
		return -1;
	}

	char response[16384];
	size_t used = 0;
	while (used + 1 < sizeof(response)) {
		ssize_t n = recv(fd, response + used, sizeof(response) - used - 1, 0);
		if (n <= 0) {
			close(fd);
			return -1;
		}
		used += (size_t)n;
		response[used] = '\0';
		if (strstr(response, "\r\n\r\n"))
			break;
	}
	int status = 0;
	if (sscanf(response, "HTTP/%*u.%*u %d", &status) != 1 ||
	    status != 200) {
		debug(LOG_ERR, "HTTP proxy CONNECT failed with status %d", status);
		close(fd);
		return -1;
	}
	evutil_make_socket_nonblocking(fd);
	return fd;
}

/**
 * Check if xfrpc client is connected to server
 *
 * @return true if connected, false otherwise
 */
static bool is_xfrpc_connected(void)
{
	return xfrpc_status;
}

int get_xfrpc_status(void)
{
	return xfrpc_status ? 1 : 0;
}

/**
 * Updates the global connection status flag for xfrpc.
 * 
 * @param is_connected Boolean flag indicating whether xfrpc is connected (true) or disconnected (false)
 * 
 * Sets the global xfrpc_status variable and logs the new connection state at debug level.
 */
static void set_xfrpc_status(bool is_connected)
{
	// Set global connection status flag 
	xfrpc_status = is_connected;
}

/**
 * Sets the work status of a proxy client.
 * 
 * @param client The proxy client structure to modify
 * @param is_start_work Non-zero value to start work, zero to stop
 * @return Returns 1 if client is set to work, 0 if client is set to stop or if invalid parameters
 *
 * This function updates the work_started flag of a proxy client. It performs validation
 * to ensure the client and its proxy service exist before modifying the status.
 */
static int set_client_work_start(struct proxy_client *client, int is_start_work)
{
	if (!client || !client->ps) {
		debug(LOG_ERR, "Invalid client or proxy service");
		return 0;
	}

	client->work_started = (is_start_work != 0);
	return client->work_started;
}

/**
 * @brief Handles errors for proxy client connections
 *
 * This function handles errors that occur on the control connection to the server.
 * It performs cleanup by:
 * 1. Verifying and freeing mismatched control bufferevents
 * 2. Logging the connection error details
 * 3. Freeing the bufferevent
 * 4. Removing the proxy client from tracking
 *
 * @param client The proxy client structure containing connection state
 * @param bev The bufferevent that encountered an error
 * @param c_conf Common configuration containing server connection details
 */
static void handle_client_error(struct proxy_client *client, struct bufferevent *bev, 
				   const struct common_conf *c_conf)
{
	// Verify control bufferevent matches
	if (client->ctl_bev != bev) {
		debug(LOG_ERR, "Bufferevent mismatch - freeing existing control bufferevent");
		bufferevent_free(client->ctl_bev);
		client->ctl_bev = NULL;
	}

	debug(LOG_ERR, "Connection error to server [%s:%d]: %s", 
		  c_conf->server_addr, c_conf->server_port, strerror(errno));

	// Cleanup
	bufferevent_free(bev);
	del_proxy_client_by_stream_id(client->stream_id);
}

/**
 * @brief Handles the setup of a newly connected proxy client
 *
 * This function configures the bufferevent callbacks and initializes 
 * the work connection for a newly connected proxy client. It:
 * - Sets up read/write event callbacks for the bufferevent
 * - Initializes a new work connection with the given bufferevent
 * - Enables the proxy service status
 *
 * @param client Pointer to the proxy client structure
 * @param bev Pointer to the bufferevent structure for this connection
 */
static void handle_client_connected(struct proxy_client *client, struct bufferevent *bev)
{
	// Setup callbacks and enable events
	bufferevent_setcb(bev, recv_cb, NULL, client_start_event_cb, client);
	bufferevent_enable(bev, EV_READ|EV_WRITE);

	struct common_conf *c_conf = get_common_config();

	// Initialize work connection — use raw framing when tcp_mux is off
	if (c_conf && c_conf->tcp_mux) {
		new_work_connection(bev, &main_ctl->stream);
	} else {
		new_work_connection(bev, &client->stream);
	}
	set_xfrpc_status(true);

	debug(LOG_INFO, "Proxy service started successfully");
}

/**
 * @brief Callback function for handling client connection events
 * 
 * This callback is triggered for connection-related events of a bufferevent. It handles:
 * - Connection errors
 * - EOF (End of File) conditions
 * - Successful connections
 * 
 * The function performs validation of input parameters and retrieves common configuration
 * before processing any events. If errors occur, appropriate error handling is performed.
 *
 * @param bev Pointer to the bufferevent structure that triggered the callback
 * @param what Bit mask of events that triggered the callback (BEV_EVENT_*)
 * @param ctx Context pointer containing the proxy client structure
 * 
 * @note The context (ctx) is expected to be a pointer to proxy_client structure
 */
static void client_start_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	// Validate input parameters
	if (!bev || !ctx) {
		debug(LOG_ERR, "Invalid parameters: bev=%p, ctx=%p", bev, ctx);
		return;
	}

	struct proxy_client *client = (struct proxy_client *)ctx;
	struct common_conf *c_conf = get_common_config();
	if (!c_conf) {
		debug(LOG_ERR, "Failed to get common config");
		return;
	}

	// Handle connection errors and EOF
	if (what & (BEV_EVENT_EOF|BEV_EVENT_ERROR)) {
		if (tls_is_enabled()) {
			tls_log_errors("TLS work connection");
		}
		handle_client_error(client, bev, c_conf);
		return;
	}

	// Handle successful connection
	if (what & BEV_EVENT_CONNECTED) {
		handle_client_connected(client, bev);
	}
}

/**
 * @brief Initializes a TCP multiplexing client connection
 *
 * This function sets up a new TCP multiplexing client by:
 * 1. Validating the client and control buffer event
 * 2. Sending initial window update
 * 3. Creating a new work connection
 *
 * @param client Pointer to the proxy client structure containing connection details
 * @return 0 on success, -1 on failure
 *
 * @note Client must have valid proxy_client structure with initialized ctl_bev
 */
static int init_tcp_mux_client(struct proxy_client *client) {
	if (!client || !client->ctl_bev) {
		debug(LOG_ERR, "Invalid client for TCP mux initialization");
		return -1;
	}

	debug(LOG_DEBUG, "New client through TCP mux: stream_id=%d", client->stream_id);
	send_window_update(client->ctl_bev, &client->stream, 0);
	new_work_connection(client->ctl_bev, &client->stream);
	return 0;
}

/**
 * @brief Initializes a direct client connection to a server
 * 
 * This function establishes a direct connection to a specified server using the
 * provided address and port. It creates a bufferevent for the connection and
 * sets up the necessary callbacks.
 *
 * @param client Pointer to the proxy client structure
 * @param server_addr Server address to connect to
 * @param server_port Server port to connect to
 *
 * @return 0 on success, -1 on failure
 *
 * @note The function will log debug messages for both successful and failed
 * connection attempts
 */
static int init_direct_client(struct proxy_client *client, 
							const char *server_addr, 
							int server_port) {
	struct bufferevent *bev = connect_server(client->base, server_addr, server_port);
	if (!bev) {
		debug(LOG_ERR, "Failed to connect to server [%s:%d]", 
			  server_addr, server_port);
		return -1;
	}

	debug(LOG_INFO, "Work connection: connecting to server [%s:%d]...", 
		  server_addr, server_port);

	client->ctl_bev = bev;
	bufferevent_enable(bev, EV_WRITE);

	/* For QUIC transport, connect_server() returns an already-connected
	 * bufferevent (handshake done synchronously). BEV_EVENT_CONNECTED will
	 * NOT fire, so we must handle the connected state immediately. */
	struct common_conf *c_conf = get_common_config();
	if (c_conf && c_conf->protocol && strcmp(c_conf->protocol, "quic") == 0) {
		debug(LOG_INFO, "Work conn via QUIC — already connected");
		handle_client_connected(client, bev);
		return 0;
	}

	bufferevent_setcb(bev, NULL, NULL, client_start_event_cb, client);
	if (c_conf && c_conf->proxy_url && *c_conf->proxy_url &&
	    !tls_is_enabled()) {
		client_start_event_cb(bev, BEV_EVENT_CONNECTED, client);
	}
	
	return 0;
}

/**
 * @brief Creates and initializes a new proxy client connection
 * 
 * This function handles the creation of a new proxy client and establishes
 * its connection. It performs the following steps:
 * 1. Creates a new proxy client instance
 * 2. Retrieves and validates common configuration
 * 3. Initializes the client's event base
 * 4. Sets up the connection based on TCP multiplexing configuration:
 *    - If TCP mux is enabled, initializes multiplexed client
 *    - If TCP mux is disabled, initializes direct client connection
 * 
 * The function includes proper error handling and cleanup for failed operations.
 * 
 * @note This function assumes the existence of a global main_ctl structure
 * @note Memory is properly freed in case of initialization failures
 */
static void new_client_connect()
{
	// Create new proxy client
	struct proxy_client *client = new_proxy_client();
	if (!client) {
		debug(LOG_ERR, "Failed to create new proxy client");
		return;
	}

	// Get and validate common config
	struct common_conf *c_conf = get_common_config();
	if (!c_conf) {
		debug(LOG_ERR, "Failed to get common config");
		del_proxy_client_by_stream_id(client->stream_id);
		return;
	}

	// Initialize client base
	client->base = main_ctl->connect_base;
	if (!client->base) {
		debug(LOG_ERR, "Invalid event base");
		del_proxy_client_by_stream_id(client->stream_id);
		return;
	}

	// Handle connection based on mux configuration
	if (c_conf->tcp_mux) {
		client->ctl_bev = main_ctl->connect_bev;
		if (init_tcp_mux_client(client) != 0) {
			del_proxy_client_by_stream_id(client->stream_id);
			return;
		}
	} else {
		if (init_direct_client(client, c_conf->server_addr, c_conf->server_port) != 0) {
			del_proxy_client_by_stream_id(client->stream_id);
			return;
		}
	}
}

/**
 * @brief Initializes and starts all configured proxy services
 *
 * This function retrieves all configured proxy services and initiates them by:
 * 1. Getting the list of all configured proxy services
 * 2. Iterating through each service
 * 3. Validating each service
 * 4. Skipping MSTSC type proxies
 * 5. Sending new proxy requests for valid services
 *
 * If no proxy services are configured, the function logs a message and returns.
 * Invalid proxy services encountered during iteration are logged and skipped.
 *
 * @note MSTSC proxy types are explicitly skipped during processing
 */
static void start_proxy_services() 
{
	/* Start visitor listeners first — visitors work independently of proxy services */
	init_visitors(get_main_control()->connect_base);

	// Get configured proxy services
	struct proxy_service *all_ps = get_all_proxy_services();
	if (!all_ps) {
		debug(LOG_INFO, "No proxy services configured");
		return;
	}

	debug(LOG_INFO, "Starting xfrp proxy services...");

	// Iterate through all proxy services
	struct proxy_service *ps = NULL, *tmp = NULL;
	HASH_ITER(hh, all_ps, ps, tmp) {
		// Validate proxy service
		if (!ps) {
			debug(LOG_ERR, "Invalid proxy service encountered");
			continue;
		}

		// Skip MSTSC proxy type
		if (ps->proxy_type && strcmp(ps->proxy_type, "mstsc") == 0) {
			debug(LOG_DEBUG, "Skipping MSTSC service");
			continue;
		}

		// Skip unhealthy proxies (health check configured but failing)
		if (ps->health_check_type && !health_check_is_healthy(ps->proxy_name)) {
			debug(LOG_INFO, "Skipping unhealthy proxy: %s", ps->proxy_name);
			continue;
		}

		// Send new proxy request
		debug(LOG_DEBUG, "Sending proxy service: %s", ps->proxy_name);
		send_new_proxy(ps);
	}

	/* Start health checks for proxy services that have it configured */
	struct event_base *base = get_main_control()->connect_base;
	if (base) {
		health_check_start_all(base, health_check_result_cb, NULL);
	}
}

/**
 * @brief Sends a ping message to the FRP server to maintain connection
 *
 * This function validates the bufferevent connection and sends an empty JSON
 * ping message to the FRP server. The ping message helps keep the connection
 * alive and verify connectivity.
 *
 * The message is encrypted before sending using the stream encryption context
 * stored in main_ctl.
 *
 * @note Requires valid main_ctl and connect_bev to be initialized
 */
static void ping(void)
{
	// Validate bufferevent
	if (!main_ctl || !main_ctl->connect_bev) {
		debug(LOG_ERR, "Invalid bufferevent for ping"); 
		return;
	}

	struct common_conf *c_conf = get_common_config();
	char ping_buf[256];
	const char *ping_msg = "{}";
	if (c_conf && c_conf->auth_additional_scopes &&
	    strstr(c_conf->auth_additional_scopes, "HeartBeats") != NULL &&
	    c_conf->auth_token) {
		time_t ts = time(NULL);
		char *pkey = get_auth_key(c_conf->auth_token, &ts);
		if (pkey) {
			snprintf(ping_buf, sizeof(ping_buf),
				 "{\"privilege_key\":\"%s\",\"timestamp\":%lld}",
				 pkey, (long long)ts);
			ping_msg = ping_buf;
			free(pkey);
		}
	}

	send_enc_msg_frp_server(main_ctl->connect_bev, 
						   TypePing, 
						   ping_msg, 
						   strlen(ping_msg), 
						   &main_ctl->stream);

	debug(LOG_DEBUG, "Sent ping message");
}

/**
 * @brief Creates and sends a new work connection request to the FRP server
 *
 * This function handles the creation of a new work connection by:
 * 1. Creating a new work connection structure
 * 2. Retrieving the run ID
 * 3. Marshalling the work connection request
 * 4. Sending the request to the FRP server
 *
 * @param bev The bufferevent structure for connection to the FRP server
 * @param stream The tmux stream structure containing stream information
 *
 * @note This function performs cleanup of allocated resources before returning
 * @note The run ID must be initialized during login before calling this function
 *
 * Error conditions:
 * - Invalid bufferevent parameter
 * - Failed work connection creation
 * - Missing run ID
 * - Failed message marshalling
 */
static void new_work_connection(struct bufferevent *bev, struct tmux_stream *stream)
{
	// Validate input parameters
	if (!bev) {
		debug(LOG_ERR, "Invalid bufferevent parameter");
		return;
	}

	// Create new work connection
	struct work_conn *work_c = new_work_conn();
	if (!work_c) {
		debug(LOG_ERR, "Failed to create new work connection");
		return;
	}

	// Get and validate run ID
	work_c->run_id = get_run_id();
	if (!work_c->run_id) {
		debug(LOG_ERR, "Run ID not found - must be initialized during login");
		SAFE_FREE(work_c);
		return;
	}

	// Marshal work connection request
	char *work_conn_msg = NULL;
	int msg_len = new_work_conn_marshal(work_c, &work_conn_msg);
	if (msg_len <= 0 || !work_conn_msg) {
		debug(LOG_ERR, "Failed to marshal work connection request");
		SAFE_FREE(work_c);
		return;
	}

	// Send work connection request
	debug(LOG_DEBUG, "Sending new work connection request: length=%d", msg_len);

	/* For QUIC work streams, send the initial NewWorkConn synchronously
	 * on the QUIC wire so frps sees data before it can FIN the stream.
	 * The bev/socketpair path is used for subsequent data relay. */
#ifdef HAVE_NGTCP2
        {
                struct common_conf *qconf = get_common_config();
                if (qconf && qconf->protocol && strcmp(qconf->protocol, "quic") == 0
                    && bev != main_ctl->connect_bev) {
                        struct msg_hdr *qmsg = NULL;
                        size_t qtotal = 0;
                        if (prepare_message(TypeNewWorkConn, work_conn_msg, msg_len,
                                            &qmsg, &qtotal) == 0) {
                                if (quic_work_stream_send_initial(qmsg, qtotal) < 0)
                                        debug(LOG_ERR, "QUIC initial work conn send failed");
                                free(qmsg);
                                goto work_conn_cleanup;
                        }
                }
        }
#endif
        send_msg_frp_server(bev, TypeNewWorkConn, work_conn_msg, msg_len, stream);

#ifdef HAVE_NGTCP2
	work_conn_cleanup:
#endif
        SAFE_FREE(work_conn_msg);
        SAFE_FREE(work_c);
}

/**
 * Establishes a connection to a server using libevent bufferevent
 *
 * This function creates a bufferevent socket and connects it to a server specified
 * by name and port. It handles both direct IP connections and hostname-based
 * connections requiring DNS resolution.
 *
 * @param base      The event_base to be used for the connection
 * @param name      The server address (IP or hostname)
 * @param port      The port number to connect to
 *
 * @return         A pointer to the connected bufferevent structure on success,
 *                NULL on failure
 *
 * The function will:
 * - Validate input parameters
 * - Create a new bufferevent socket
 * - For IP addresses: Connect directly using the IP
 * - For hostnames: Use DNS resolution if available
 *
 * @note Requires main_ctl->dnsbase to be initialized for hostname resolution
 * @note The returned bufferevent must be freed by the caller when no longer needed
 */
struct bufferevent *connect_server(struct event_base *base, const char *name, const int port) 
{
	// Validate input parameters
	if (!base || !name || port <= 0) {
		debug(LOG_ERR, "Invalid connection parameters: base=%p, name=%s, port=%d",
			  base, name ? name : "NULL", port);
		return NULL;
	}

	// If QUIC protocol and target is frps, use QUIC for work connections
	struct common_conf *c_conf = get_common_config();
	if (c_conf && c_conf->protocol && strcmp(c_conf->protocol, "quic") == 0 &&
	    strcmp(name, c_conf->server_addr) == 0 && port == c_conf->server_port) {
		debug(LOG_INFO, "Work conn via QUIC stream to %s:%d", name, port);
		return quic_open_work_stream(base);
	}

	/* transport.proxyURL uses an HTTP CONNECT tunnel for TCP/TLS transports.
	 * QUIC is intentionally excluded above because HTTP proxies cannot carry
	 * the datagram transport used by frp. */
	int proxied = c_conf && c_conf->proxy_url && *c_conf->proxy_url &&
		c_conf->protocol && strcmp(c_conf->protocol, "quic") != 0 &&
		strcmp(name, c_conf->server_addr) == 0 && port == c_conf->server_port;
	evutil_socket_t proxy_fd = -1;
	if (proxied) {
		proxy_fd = connect_via_proxy(c_conf->proxy_url, name, port);
		if (proxy_fd < 0) {
			debug(LOG_ERR, "Failed to connect to %s:%d through HTTP proxy",
			      name, port);
			return NULL;
		}
	}

	// Create new bufferevent socket (optionally bound to connect_server_local_ip)
	evutil_socket_t pre_fd = -1;
	if (!proxied && c_conf && c_conf->connect_server_local_ip &&
	    *c_conf->connect_server_local_ip &&
	    strcmp(name, c_conf->server_addr) == 0 && port == c_conf->server_port) {
		pre_fd = socket(AF_INET, SOCK_STREAM, 0);
		if (pre_fd >= 0) {
			evutil_make_socket_nonblocking(pre_fd);
			struct sockaddr_in lsin;
			memset(&lsin, 0, sizeof(lsin));
			lsin.sin_family = AF_INET;
			if (inet_pton(AF_INET, c_conf->connect_server_local_ip, &lsin.sin_addr) == 1) {
				if (bind(pre_fd, (struct sockaddr *)&lsin, sizeof(lsin)) < 0) {
					debug(LOG_WARNING, "Failed to bind local IP %s: %s",
					      c_conf->connect_server_local_ip, strerror(errno));
				}
			}
		}
	}

	struct bufferevent *bev = bufferevent_socket_new(base,
		proxied ? proxy_fd : pre_fd, BEV_OPT_CLOSE_ON_FREE);
	if (!bev) {
		if (pre_fd >= 0) evutil_closesocket(pre_fd);
		debug(LOG_ERR, "Failed to create new bufferevent socket");
		return NULL;
	}

	int is_srv_target = (c_conf && strcmp(name, c_conf->server_addr) == 0 &&
		port == c_conf->server_port);

	// Wrap with TLS if enabled AND target is the frps server
	{
		int _tls_on = tls_is_enabled();
		debug(LOG_DEBUG, "TLS check: tls_is_enabled=%d, name=%s, port=%d", _tls_on, name, port);
	}

	if (tls_is_enabled() && is_srv_target) {
		debug(LOG_DEBUG, "TLS wrapping connection to %s:%d", name, port);
		struct bufferevent *ssl_bev = tls_wrap_bev(base, bev);
		if (!ssl_bev) {
			debug(LOG_ERR, "Failed to wrap connection with TLS");
			/* bev was consumed/freed by tls_wrap_bev on failure */
			return NULL;
		}
		bev = ssl_bev;
	}

	if (is_srv_target && c_conf->dial_server_timeout > 0) {
		struct timeval tv = { .tv_sec = c_conf->dial_server_timeout, .tv_usec = 0 };
		bufferevent_set_timeouts(bev, NULL, &tv);
	}

	if (proxied) {
		int fd = bufferevent_getfd(bev);
		int one = 1;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		return bev;
	}

	/* Dial through the underlying socket when using a TLS filter */
	struct bufferevent *tcp_bev = bufferevent_get_underlying(bev);
	if (tcp_bev == NULL) tcp_bev = bev;

	// For IP addresses, connect directly without DNS
	if (is_valid_ip_address(name)) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_addr.s_addr = inet_addr(name);
		sin.sin_port = htons(port);

		if (bufferevent_socket_connect(tcp_bev, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
			debug(LOG_ERR, "Direct IP connection failed to %s:%d", name, port);
			bufferevent_free(bev);
			return NULL;
		}
	}
	// Otherwise use DNS resolution
	else if (main_ctl && main_ctl->dnsbase) {
		if (bufferevent_socket_connect_hostname(tcp_bev, main_ctl->dnsbase,
											  AF_INET, name, port) < 0) {
			debug(LOG_ERR, "DNS hostname connection failed to %s:%d", name, port);
			bufferevent_free(bev);
			return NULL;
		}
	}
	else {
		debug(LOG_ERR, "No DNS base available for hostname resolution");
		bufferevent_free(bev);
		return NULL;
	}

	// Disable Nagle's algorithm and configure TCP keepalive
	int fd = bufferevent_getfd(tcp_bev);
	if (fd >= 0) {
		int one = 1;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		if (c_conf && c_conf->dial_server_keepalive > 0 &&
		    strcmp(name, c_conf->server_addr) == 0 && port == c_conf->server_port) {
			setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
			int idle = c_conf->dial_server_keepalive;
			setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
		}
	}

	if (c_conf && c_conf->protocol &&
	    (strcmp(c_conf->protocol, "wss") == 0 || strcmp(c_conf->protocol, "websocket") == 0) &&
	    strcmp(name, c_conf->server_addr) == 0 && port == c_conf->server_port) {
		const char *ws_host = (c_conf->tls_server_name && *c_conf->tls_server_name)
			? c_conf->tls_server_name : name;
		return ws_wrap_bev(base, bev, ws_host, port, strcmp(c_conf->protocol, "wss") == 0);
	}

	return bev;
}

/**
 * @brief Creates and initializes a UDP server connection using libevent
 *
 * This function sets up a UDP socket and creates a bufferevent for it with the following steps:
 * 1. Creates a UDP socket
 * 2. Makes the socket non-blocking
 * 3. Creates a bufferevent for the socket with close-on-free option
 *
 * @param base Pointer to the event_base to be used for the bufferevent
 * @return struct bufferevent* Pointer to the created bufferevent on success, NULL on failure
 *
 * @note The returned bufferevent must be freed by the caller when no longer needed
 * @note The socket will be automatically closed when the bufferevent is freed
 */
struct bufferevent *connect_udp_server(struct event_base *base)
{
	// Validate input parameter
	if (!base) {
		debug(LOG_ERR, "Invalid event base parameter");
		return NULL;
	}

	// Create UDP socket
	evutil_socket_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (fd < 0) {
		debug(LOG_ERR, "Failed to create UDP socket: %s", strerror(errno));
		return NULL;
	}

	// Make socket non-blocking
	if (evutil_make_socket_nonblocking(fd) < 0) {
		debug(LOG_ERR, "Failed to make UDP socket non-blocking: %s", strerror(errno));
		evutil_closesocket(fd);
		return NULL;
	}

	// Create bufferevent for UDP socket
	struct bufferevent *bev = bufferevent_socket_new(base, fd, 
													BEV_OPT_CLOSE_ON_FREE);
	if (!bev) {
		debug(LOG_ERR, "Failed to create UDP bufferevent: %s", strerror(errno));
		evutil_closesocket(fd);
		return NULL;
	}

	debug(LOG_DEBUG, "UDP server connection initialized successfully");
	return bev;
}

/**
 * @brief Schedules a heartbeat timer event
 *
 * This function schedules a periodic heartbeat timer using the heartbeat interval
 * specified in the common configuration. The timer is used to send periodic
 * heartbeat messages to maintain the connection.
 *
 * @param timeout Pointer to the event structure to be scheduled
 * 
 * @note The heartbeat interval is read from the common configuration
 * @note The function will log errors if the timer or config is invalid
 * @note The timer is scheduled with microseconds set to 0
 */
static void schedule_heartbeat_timer(struct event *timeout) {
	if (!timeout) {
		debug(LOG_ERR, "Invalid timer event");
		return;
	}

	struct common_conf *conf = get_common_config();
	if (!conf) {
		debug(LOG_ERR, "Failed to get common config");
		return;
	}

	struct timeval tv = {
		.tv_sec = conf->heartbeat_interval,
		.tv_usec = 0
	};

	if (event_add(timeout, &tv) < 0) {
		debug(LOG_ERR, "Failed to schedule heartbeat timer");
	}
}

/**
 * Checks if the server connection has timed out based on the last pong response time.
 * If a timeout is detected, it resets the session and restarts the control process.
 *
 * The function compares the time elapsed since the last pong response against the
 * heartbeat timeout value from the common configuration. If the elapsed time exceeds
 * the timeout threshold, it triggers a reconnection sequence.
 *
 * @param current_time The current system time to check against
 * 
 * @note Requires pong_time to be set by the pong handler
 * @note Requires valid common configuration with heartbeat_timeout value
 */
static void check_server_timeout(time_t current_time) {
	struct common_conf *conf = get_common_config();
	if (!conf) {
		debug(LOG_ERR, "Failed to get common config");
		return;
	}

	if (!pong_time) {
		return;
	}

	int elapsed = current_time - pong_time;
	if (elapsed > conf->heartbeat_timeout) {
		debug(LOG_INFO, "Server timeout detected: elapsed=%d seconds, timeout=%d seconds", 
			  elapsed, conf->heartbeat_timeout);

		reset_session_id();
		clear_main_control();
		g_reconnect_requested = 1;
		if (main_ctl && main_ctl->connect_base)
			event_base_loopbreak(main_ctl->connect_base);
	}
}

/**
 * @brief Timer callback handler for heartbeat operations
 *
 * This function handles periodic heartbeat operations:
 * 1. Sends ping to server if client is connected
 * 2. Reschedules the next heartbeat timer
 * 3. Checks for server timeout condition
 *
 * @param fd Socket file descriptor (unused)
 * @param event Event type that triggered callback (unused) 
 * @param arg User-provided callback argument (unused)
 *
 * @note The function uses global state to track connection status and timing
 * @note If getting current time fails, the function returns early without timeout check
 */
static void heartbeat_handler(evutil_socket_t fd, short event, void *arg) {
	// Send ping if client is connected
	if (is_xfrpc_connected()) {
		debug(LOG_INFO, "Sending heartbeat ping to server");
		ping();
	}

	// Reschedule next heartbeat
	schedule_heartbeat_timer(main_ctl->ticker_ping);

	// Check for server timeout
	time_t current_time = time(NULL);
	if (current_time == (time_t)-1) {
		debug(LOG_ERR, "Failed to get current time");
		return;
	}

	check_server_timeout(current_time);
}

/**
 * @brief Processes the raw response for a proxy service
 *
 * @param npr Pointer to the new proxy response structure
 * @return int Returns status code:
 *             0 on success
 *             negative value on failure
 */
static int proxy_service_resp_raw(struct new_proxy_response *npr)
{
	// Validate input parameter
	if (!npr) {
		debug(LOG_ERR, "Invalid new proxy response parameter");
		return 1;
	}

	// Check for error response
	if (npr->error && strlen(npr->error) > 2) {
		debug(LOG_ERR, "New proxy response error: %s", npr->error);
		return 1;
	}
	
	// Validate proxy name
	if (!npr->proxy_name || strlen(npr->proxy_name) == 0) {
		debug(LOG_ERR, "Invalid or empty proxy name in response");
		return 1;
	}

	// Get proxy service
	struct proxy_service *ps = get_proxy_service(npr->proxy_name);
	if (!ps) {
		debug(LOG_ERR, "Proxy service '%s' not found", npr->proxy_name);
		return 1;
	}

	if (!ps->proxy_type) {
		debug(LOG_ERR, "Proxy type is NULL for service '%s'", npr->proxy_name);
		return 1;
	}

	return 0;
}

/**
 * @brief Handles encrypted message and decrypts it
 *
 * @param enc_msg Pointer to the encrypted message buffer
 * @param ilen Length of the input encrypted message
 * @param out Double pointer to store the decrypted output message
 *
 * @return int Returns status code indicating success or failure of decryption
 */
static int handle_enc_msg(const uint8_t *enc_msg, int ilen, uint8_t **out)
{
	// Validate input parameters
	if (!enc_msg || !out || ilen <= 0) {
		debug(LOG_ERR, "Invalid input parameters: msg=%p, out=%p, length=%d", 
			  enc_msg, out, ilen);
		return -1;
	}

	// Initialize decoder if needed
	const uint8_t *buf = enc_msg;
	int remaining_len = ilen;

	if (!is_decoder_inited()) {
		int block_size = get_block_size();
		if (remaining_len < block_size) {
			debug(LOG_ERR, "Insufficient data for decoder initialization: need %d, got %d",
				  block_size, remaining_len);
			return -1;
		}

		if (!init_main_decoder(buf)) {
			debug(LOG_ERR, "Failed to initialize decoder");
			return -1;
		}

		buf += block_size;
		remaining_len -= block_size;

		// Check if we only received initialization vector
		if (remaining_len == 0) {
			debug(LOG_DEBUG, "Received only initialization vector data");
			*out = NULL;
			return 0;
		}
	}

	// Decrypt the message
	uint8_t *dec_msg = NULL;
	size_t dec_len = decrypt_data(buf, remaining_len, get_main_decoder(), &dec_msg);
	
	if (dec_len <= 0 || !dec_msg) {
		debug(LOG_ERR, "Decryption failed: dec_len=%zu, dec_msg=%p", dec_len, dec_msg);
		return -1;
	}

	*out = dec_msg;
	return dec_len;
}

/**
 * @brief Handles the request for a work connection type
 * 
 * This function processes requests related to work connection types in the xfrpc
 * system. It is intended to be used as a callback for handling specific connection
 * type requests.
 * 
 * @param ctx Pointer to the context data for the work connection request
 * 
 * @note This function is static and only accessible within the current compilation unit
 */
static void handle_type_req_work_conn(void *ctx)
{
	debug(LOG_DEBUG, "[REQ_WORK_CONN] Received TypeReqWorkConn, is_xfrpc_connected=%d",
	      is_xfrpc_connected());
	if (!is_xfrpc_connected()) {
		start_proxy_services();
		set_xfrpc_status(true);
	}
	new_client_connect();
}

/**
 * @brief Handles the response message for a new proxy setup
 *
 * This function processes the response received after requesting a new proxy setup.
 * It interprets the message header containing proxy setup response information.
 *
 * @param msg Pointer to the message header structure containing response data
 *
 * @note This function is for internal use within the control module
 */
static void handle_type_new_proxy_resp(struct msg_hdr *msg)
{
	int data_len = (int)msg_hton(msg->length);
	char *json_str = malloc(data_len + 1);
	if (!json_str) return;
	memcpy(json_str, msg->data, data_len);
	json_str[data_len] = '\0';

	struct new_proxy_response *npr = new_proxy_resp_unmarshal(json_str);
	free(json_str);
	if (!npr) {
		debug(LOG_ERR, "Failed to unmarshal new proxy response");
		return;
	}

	proxy_service_resp_raw(npr);
	new_proxy_resp_free(npr); /* deep-free: releases run_id, proxy_name, error */
}

/**
 * @brief Check if a proxy service is available based on time settings
 * 
 * @param ps The proxy service structure to check
 * @return int Returns 1 if service is available, 0 if not
 */
static int is_service_available(struct proxy_service *ps)
{
    if (!ps) {
        return 0;
    }

    // If both start_hour and end_hour are 0, service is always available
    if (ps->start_time == 0 && ps->end_time == 0) {
        return 1;
    }

    time_t now = time(NULL);
    struct tm *tm_now = localtime(&now);
    int current_hour = tm_now->tm_hour;

    // Handle case where service period crosses midnight
    if (ps->end_time < ps->start_time) {
        return (current_hour >= ps->start_time || current_hour < ps->end_time);
    }

    // Normal case: service period within same day
    return (current_hour >= ps->start_time && current_hour < ps->end_time);
}

/**
 * @brief Handles the start work connection message type
 *
 * @param msg Pointer to the message header structure
 * @param len Length of the message
 * @param ctx Pointer to context data
 *
 * This function processes messages of type 'start work connection'
 * received from the frp server.
 */
static void handle_type_start_work_conn(struct msg_hdr *msg, int len, void *ctx)
{
    debug(LOG_DEBUG, "[START_WORK_CONN] Received TypeStartWorkConn, data_len=%d",
          msg_hton(msg->length));

int data_len = (int)msg_hton(msg->length);
	debug(LOG_DEBUG, "[START_WORK_CONN] Raw data: %.*s",
          data_len, msg->data);

	/* null-terminate before passing to json_tokener_parse (same fix as login) */
	char *json_str = malloc(data_len + 1);
	if (!json_str) return;
	memcpy(json_str, msg->data, data_len);
	json_str[data_len] = '\0';

	struct start_work_conn_resp *sr = start_work_conn_resp_unmarshal(json_str);
	free(json_str);
    if (!sr) {
        debug(LOG_ERR, "Failed to unmarshal TypeStartWorkConn");
        return;
    }

    struct proxy_service *ps = get_proxy_service(sr->proxy_name);
    if (!ps) {
        debug(LOG_ERR, "Proxy service [%s] not found for TypeStartWorkConn", sr->proxy_name);
        start_work_conn_resp_free(sr);
        return;
    }

    // Check if service is available at current time
    if (!is_service_available(ps)) {
        debug(LOG_INFO, "Proxy service [%s] is not available at current time", sr->proxy_name);
        start_work_conn_resp_free(sr);
        return;
    }

    if (!ctx) {
        debug(LOG_ERR, "NULL context in TypeStartWorkConn");
        start_work_conn_resp_free(sr);
        return;
    }
    struct proxy_client *client = (struct proxy_client *)ctx;
    client->ps = ps;

    /* Build HAProxy Proxy Protocol v1/v2 header if configured */
    if (ps->proxy_protocol_version && sr->src_addr && sr->dst_addr) {
        SAFE_FREE(client->pp_header);
        client->pp_header_len = 0;
        if (strcmp(ps->proxy_protocol_version, "v1") == 0) {
            struct in6_addr v6;
            const char *proto = (inet_pton(AF_INET6, sr->src_addr, &v6) == 1) ? "TCP6" : "TCP4";
            char ppbuf[256];
            int n = snprintf(ppbuf, sizeof(ppbuf), "PROXY %s %s %s %u %u\r\n",
                             proto, sr->src_addr, sr->dst_addr,
                             sr->src_port, sr->dst_port);
            if (n > 0 && n < (int)sizeof(ppbuf)) {
                client->pp_header = malloc((size_t)n);
                if (client->pp_header) {
                    memcpy(client->pp_header, ppbuf, (size_t)n);
                    client->pp_header_len = (size_t)n;
                }
            }
        } else if (strcmp(ps->proxy_protocol_version, "v2") == 0) {
            static const uint8_t sig[12] = {
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
            };
            struct in_addr src4, dst4;
            struct in6_addr src6, dst6;
            if (inet_pton(AF_INET, sr->src_addr, &src4) == 1 &&
                inet_pton(AF_INET, sr->dst_addr, &dst4) == 1) {
                uint8_t *buf = malloc(28);
                if (buf) {
                    memcpy(buf, sig, 12);
                    buf[12] = 0x21; /* v2 | PROXY */
                    buf[13] = 0x11; /* AF_INET | STREAM */
                    buf[14] = 0x00;
                    buf[15] = 12;
                    memcpy(buf + 16, &src4.s_addr, 4);
                    memcpy(buf + 20, &dst4.s_addr, 4);
                    uint16_t sp = htons(sr->src_port);
                    uint16_t dp = htons(sr->dst_port);
                    memcpy(buf + 24, &sp, 2);
                    memcpy(buf + 26, &dp, 2);
                    client->pp_header = buf;
                    client->pp_header_len = 28;
                }
            } else if (inet_pton(AF_INET6, sr->src_addr, &src6) == 1 &&
                       inet_pton(AF_INET6, sr->dst_addr, &dst6) == 1) {
                uint8_t *buf = malloc(52);
                if (buf) {
                    memcpy(buf, sig, 12);
                    buf[12] = 0x21; /* v2 | PROXY */
                    buf[13] = 0x21; /* AF_INET6 | STREAM */
                    buf[14] = 0x00;
                    buf[15] = 36;
                    memcpy(buf + 16, &src6, 16);
                    memcpy(buf + 32, &dst6, 16);
                    uint16_t sp = htons(sr->src_port);
                    uint16_t dp = htons(sr->dst_port);
                    memcpy(buf + 48, &sp, 2);
                    memcpy(buf + 50, &dp, 2);
                    client->pp_header = buf;
                    client->pp_header_len = 52;
                }
            }
        }
    }

    int remaining_len = len - sizeof(struct msg_hdr) - msg_hton(msg->length);
    debug(LOG_DEBUG, "Proxy service [%s] [%s:%d] starting work connection. Remaining data length %d",
          sr->proxy_name, ps->local_ip, ps->local_port, remaining_len);

    if (remaining_len > 0 && !is_udp_proxy(client->ps)) {
        SAFE_FREE(client->data_tail);
        uint8_t *tail = malloc(remaining_len);
        if (!tail) {
            debug(LOG_ERR, "Failed to allocate data tail buffer");
            start_work_conn_resp_free(sr);
            return;
        }
        memcpy(tail, msg->data + msg_hton(msg->length), remaining_len);
        client->data_tail = tail;
        client->data_tail_size = remaining_len;
        debug(LOG_DEBUG, "Data tail copied (%d bytes)", remaining_len);
    }

    /* Route XTCP proxies to dedicated NAT hole-punch handler */
    if (ps->proxy_type && strcmp(ps->proxy_type, "xtcp") == 0) {
        debug(LOG_INFO, "[START_WORK_CONN] XTCP proxy '%s' detected, starting NAT hole-punch",
              sr->proxy_name);
        xtcp_client_run(client->base, client);
        start_work_conn_resp_free(sr);
        return;
    }

    uint32_t sid = client->stream_id;
    start_xfrp_tunnel(client);
    /* start_xfrp_tunnel may delete & free client on setup failure */
    if (get_proxy_client(sid) != client) {
        start_work_conn_resp_free(sr);
        return;
    }
    set_client_work_start(client, 1);
    if (remaining_len > 0 && is_udp_proxy(client->ps)) {
        udp_deliver_tail_bytes(client, (const uint8_t *)(msg->data + msg_hton(msg->length)),
                               (size_t)remaining_len);
    }
    if (is_udp_proxy(client->ps) && client->udp_rx_buf &&
        evbuffer_get_length(client->udp_rx_buf) > 0) {
        process_udp_rx_buf(client);
    }
    if (is_udp_proxy(client->ps) && client->udp_enc_rx_buf &&
        evbuffer_get_length(client->udp_enc_rx_buf) > 0 &&
        (client->use_encryption || client->use_compression)) {
        if (!client->udp_rx_buf)
            client->udp_rx_buf = evbuffer_new();
        if (client->udp_rx_buf) {
            proxy_crypto_decode_evbuffer(client, client->udp_enc_rx_buf, client->udp_rx_buf);
            process_udp_rx_buf(client);
        }
    }
    start_work_conn_resp_free(sr);
}

/**
 * @brief Handles UDP packet types in message processing
 *
 * @param msg Pointer to the message header structure containing packet information
 * @param ctx Pointer to context data needed for packet processing
 *
 * This function processes UDP type packets received in the message header.
 * It performs the necessary handling and routing of UDP packets based on
 * the message contents and context provided.
 */
void handle_type_udp_packet(struct msg_hdr *msg, void *ctx)
{
	int data_len = (int)msg_hton(msg->length);
	char *json_str = malloc(data_len + 1);
	if (!json_str) return;
	memcpy(json_str, msg->data, data_len);
	json_str[data_len] = '\0';

	struct udp_packet *udp = udp_packet_unmarshal(json_str);
	free(json_str);
	if (!udp) {
		debug(LOG_ERR, "Failed to unmarshal TypeUDPPacket");
		return;
	}

	debug(LOG_DEBUG, "Received UDP packet from server, content: %s", udp->content);
	if (!ctx) {
		debug(LOG_ERR, "NULL context in TypeUDPPacket");
		udp_packet_free(udp);
		return;
	}
	struct proxy_client *client = (struct proxy_client *)ctx;
	if (!client->ps) {
		debug(LOG_ERR, "NULL proxy service in TypeUDPPacket");
		udp_packet_free(udp);
		return;
	}

	handle_udp_packet(udp, client);
	udp_packet_free(udp); /* deep-free: releases content, laddr, raddr */
}

/**
 * @brief Creates a null-terminated copy of msg->data for JSON parsing.
 *
 * msg->data points into an evbuffer (or decrypted buffer) and is NOT
 * null-terminated.  json_tokener_parse requires a C string.
 * The caller must free() the returned pointer.
 */
static char *msg_data_to_json(const struct msg_hdr *msg)
{
	int data_len = (int)msg_hton(msg->length);
	char *json_str = malloc(data_len + 1);
	if (!json_str) return NULL;
	memcpy(json_str, msg->data, data_len);
	json_str[data_len] = '\0';
	return json_str;
}

/**
 * @brief Handles the control work based on received buffer data
 *
 * Processes control messages received in the buffer and performs
 * corresponding control operations based on the message content.
 *
 * @param buf Pointer to the received data buffer
 * @param len Length of the received data in bytes
 * @param ctx Context pointer for additional data
 */
static void handle_control_work(const uint8_t *buf, int len, void *ctx)
{
	uint8_t *frps_cmd = NULL;
	int flen = 0;

	if (!ctx && !wire_protocol_is_v2()) {
		int dlen = handle_enc_msg(buf, len, &frps_cmd);
		if (dlen <= 0 || !frps_cmd) {
			return;
		}
		flen = dlen;
	} else {
		frps_cmd = (uint8_t *)buf;
		flen = len;
	}

	struct msg_hdr *msg = (struct msg_hdr *)frps_cmd;

	/* The length field is server-controlled: never let it drive a
	 * memcpy() past the received buffer. */
	if (flen < (int)sizeof(struct msg_hdr)) {
		debug(LOG_ERR, "Buffer too short for message header (%d bytes)", flen);
		if (!ctx && !wire_protocol_is_v2())
			free(frps_cmd);
		return;
	}

	uint64_t msg_len = msg_hton(msg->length);
	if (msg_len > (uint64_t)(flen - (int)sizeof(struct msg_hdr))) {
		debug(LOG_ERR, "Invalid message length %llu (buffer %d), dropping",
		      (unsigned long long)msg_len, flen);
		if (!ctx && !wire_protocol_is_v2())
			free(frps_cmd);
		return;
	}

	uint8_t cmd_type = msg->type;

	switch (cmd_type) {
	case TypeReqWorkConn:
		handle_type_req_work_conn(ctx);
		break;
	case TypeNewProxyResp:
		handle_type_new_proxy_resp(msg);
		break;
	case TypeStartWorkConn:
		/* flen is the decrypted buffer size (or the plaintext size when
		 * unencrypted); the header/length arithmetic inside must use it. */
		handle_type_start_work_conn(msg, flen, ctx);
		break;
	case TypeUDPPacket:
		handle_type_udp_packet(msg, ctx);
		break;
	case TypeNewVisitorConnResp: {
		char *json = msg_data_to_json(msg);
		if (json) {
			handle_visitor_conn_resp(json, (struct proxy_client *)ctx);
			free(json);
		}
		break;
	}
	case TypeNatHoleResp: {
		/* Handle XTCP NAT hole-punch response (visitor or client) */
		debug(LOG_DEBUG, "[CTRL_WORK] NatHoleResp received");
		char *json = msg_data_to_json(msg);
		if (json) {
			if (!xtcp_client_handle_nat_hole_resp(json)) {
				xtcp_handle_nat_hole_resp_msg(json);
			}
			free(json);
		}
		break;
	}
	case TypeNatHoleReport:
		/* NatHoleReport acknowledgment - no action needed */
		debug(LOG_DEBUG, "[CTRL_WORK] NatHoleReport ack received");
		break;
	case TypePong:
		pong_time = time(NULL);
		break;
	default:
		debug(LOG_INFO, "Unsupported command type %d; ctx is %s", cmd_type, ctx ? "not NULL" : "NULL");
		break;
	}

	if (!ctx && !wire_protocol_is_v2())
		free(frps_cmd);
}

static int validate_login_msg(const struct msg_hdr *mhdr) {
	if (!mhdr || mhdr->type != TypeLoginResp) {
		debug(LOG_ERR, "Invalid message type: expected %d, got %d", 
			  TypeLoginResp, mhdr ? mhdr->type : -1);
		return 0;
	}
	return 1;
}

/**
 * Processes the login response message from the server
 * 
 * @param mhdr Pointer to the message header structure containing login response
 * @return Returns status code: 0 on success, negative value on failure
 */
static int process_login_response(const struct msg_hdr *mhdr, int len) {
	/* mhdr->data points into an evbuffer and is NOT null-terminated.
	 * json_tokener_parse requires a C string, so we must copy and
	 * null-terminate before passing it. */
	if (len < (int)sizeof(struct msg_hdr)) {
		debug(LOG_ERR, "Login response buffer too short (%d bytes)", len);
		return 0;
	}

	uint64_t raw_len = msg_hton(mhdr->length);
	uint64_t max_payload = (uint64_t)(len - (int)sizeof(struct msg_hdr));
	if (raw_len > max_payload || raw_len > (uint64_t)(INT_MAX - 1)) {
		debug(LOG_ERR, "Invalid login response length %llu (buffer %d)",
		      (unsigned long long)raw_len, len);
		return 0;
	}

	size_t data_len = (size_t)raw_len;
	char *json_str = malloc(data_len + 1);
	if (!json_str) {
		debug(LOG_ERR, "Failed to allocate login response buffer");
		return 0;
	}
	memcpy(json_str, mhdr->data, data_len);
	json_str[data_len] = '\0';

	struct login_resp *lres = login_resp_unmarshal(json_str);
	free(json_str);
	if (!lres) {
		debug(LOG_ERR, "Failed to unmarshal login response");
		return 0;
	}

	int success = login_resp_check(lres);
	login_resp_free(lres); /* deep-free: releases version, run_id, error */

	if (!success) {
		debug(LOG_ERR, "Login validation failed");
		struct common_conf *c_conf = get_common_config();
		if (c_conf && c_conf->login_fail_exit) {
			debug(LOG_ERR, "loginFailExit is enabled, exiting");
			exit(1);
		}
		return 0;
	}

	return 1;
}

/**
 * @brief Handles the response received after a login attempt
 *
 * @param buf Pointer to the buffer containing the login response data
 * @param len Length of the response buffer in bytes
 *
 * @return Returns the result of processing the login response
 *         (specific return values should be documented based on implementation)
 *
 * @note This function processes the server's response to a login request
 *       in the xfrpc protocol
 */
static int handle_login_response(const uint8_t *buf, int len)
{
	if (!buf || len < (int)sizeof(struct msg_hdr)) {
		debug(LOG_ERR, "Invalid login response buffer (%d bytes)", len);
		return 0;
	}

	struct msg_hdr *mhdr = (struct msg_hdr *)buf;
	if (!validate_login_msg(mhdr)) {
		return 0;
	}

	if (!process_login_response(mhdr, len)) {
		return 0;
	}

	is_login = 1;
	
	int login_len = msg_hton(mhdr->length);
	int consumed = login_len + sizeof(struct msg_hdr);
	int remaining_len = len - consumed;
	
	debug(LOG_INFO, "Login successful - message length: %d, total length: %d, consumed: %d, remaining: %d", 
		  login_len, len, consumed, remaining_len);

	/* Don't process remaining bytes here — they belong to the encrypted
	 * control channel (IV + encrypted ReqWorkConn etc.) that frps starts
	 * writing immediately after LoginResp.  Leave them in the evbuffer
	 * so the next recv_cb picks them up through the normal
	 * handle_control_work -> handle_enc_msg path. */
	if (remaining_len > 0) {
		debug(LOG_DEBUG, "[LOGIN] %d remaining bytes left in buffer for encrypted channel",
		      remaining_len);
	}

	/* Return only the bytes consumed (LoginResp portion).
	 * The caller (handle_non_mux) will drain only this many bytes
	 * from the evbuffer, preserving any trailing encrypted data. */
	return consumed;
}

/**
 * @brief Handles messages received from frps server
 *
 * @param buf Pointer to buffer containing the message
 * @param len Length of the message in bytes
 * @param ctx Context pointer for additional data
 * 
 * @details This function processes incoming messages from the frps (frp server)
 *          and performs appropriate handling based on the message content
 */
static int v2_buf_append(uint8_t **buf, size_t *len, size_t *cap,
			 const uint8_t *p, size_t n)
{
	if (*len + n > *cap) {
		size_t capn = *cap ? *cap * 2 : 4096;
		while (capn < *len + n)
			capn *= 2;
		uint8_t *nb = realloc(*buf, capn);
		if (!nb)
			return -1;
		*buf = nb;
		*cap = capn;
	}
	memcpy(*buf + *len, p, n);
	*len += n;
	return 0;
}

static int v2_init_aead_from_hello(const uint8_t *sh_json, size_t sh_len)
{
	char alg[64] = {0};
	char err[256] = {0};
	if (wire_v2_parse_server_hello_json(sh_json, sh_len, alg, sizeof(alg),
					    err, sizeof(err)) != 0) {
		debug(LOG_ERR, "v2 ServerHello rejected: %s", err[0] ? err : "parse error");
		return -1;
	}
	uint8_t transcript[32];
	wire_v2_hash_transcript(v2_ch_json, v2_ch_json_len, sh_json, sh_len, transcript);

	struct common_conf *c = get_common_config();
	const char *token = c->auth_token ? c->auth_token : "";
	uint8_t c2s[AEAD_KEY_SIZE], s2c[AEAD_KEY_SIZE];
	if (derive_v2_control_keys((const uint8_t *)token, strlen(token),
				   transcript, alg, c2s, s2c) != 0)
		return -1;
	if (aead_writer_init(&v2_aw, c2s) != 0)
		return -1;
	if (aead_reader_init(&v2_ar, s2c) != 0)
		return -1;
	v2_got_hello = 1;
	debug(LOG_INFO, "Wire v2 ServerHello ok, AEAD %s", alg);
	return 0;
}

static void v2_dispatch_v1_buf(uint8_t *v1, size_t v1_len, void *ctx)
{
	if (!is_login) {
		handle_login_response(v1, (int)v1_len);
		free(v1);
	} else {
		handle_control_work(v1, (int)v1_len, ctx);
		/* In wire v2, handle_control_work never frees buf regardless of ctx */
		free(v1);
	}
}

static void trigger_reconnect(void)
{
	struct common_conf *c_conf = get_common_config();
	if (main_ctl && main_ctl->connect_bev) {
		/* Disable event buffer to prevent callback re-entry on broken session */
		bufferevent_disable(main_ctl->connect_bev, EV_READ | EV_WRITE);
	}
	v2_session_reset();
	if (c_conf) {
		handle_connection_failure(c_conf);
	}
}

static void v2_consume_plain_frames(struct tmux_stream *st, void *ctx)
{
	while (st->v2_rx_len >= 8) {
		uint16_t type = 0;
		const uint8_t *pl = NULL;
		uint32_t plen = 0;
		int n = wire_v2_parse_frame(st->v2_rx, st->v2_rx_len, &type, &pl, &plen);
		if (n == 0)
			return;
		if (n < 0) {
			st->v2_rx_len = 0;
			if (!ctx) {
				debug(LOG_ERR, "v2 invalid frame header, triggering reconnect");
				trigger_reconnect();
			}
			return;
		}
		if (!v2_got_hello && !ctx) {
			if (type != WIRE_V2_FRAME_SERVER_HELLO) {
				debug(LOG_ERR, "v2 expected ServerHello, got type %u, reconnecting", type);
				memmove(st->v2_rx, st->v2_rx + n, st->v2_rx_len - (size_t)n);
				st->v2_rx_len -= (size_t)n;
				trigger_reconnect();
				return;
			}
			int hello_rc = v2_init_aead_from_hello(pl, plen);
			memmove(st->v2_rx, st->v2_rx + n, st->v2_rx_len - (size_t)n);
			st->v2_rx_len -= (size_t)n;
			if (hello_rc != 0) {
				debug(LOG_ERR, "v2 failed to process ServerHello, reconnecting");
				trigger_reconnect();
				return;
			}
		} else if (type == WIRE_V2_FRAME_MESSAGE) {
			uint8_t *v1 = NULL;
			size_t v1_len = 0;
			int is_start_work = 0;
			uint32_t sid = ctx ? ((struct proxy_client *)ctx)->stream_id : 0;
			if (wire_v2_payload_to_v1(pl, plen, &v1, &v1_len) == 0) {
				if (v1 && v1_len >= sizeof(struct msg_hdr)) {
					struct msg_hdr *mh = (struct msg_hdr *)v1;
					if (mh->type == TypeStartWorkConn)
						is_start_work = 1;
				}
				v2_dispatch_v1_buf(v1, v1_len, ctx);
			}
			/* Dispatch may free client/stream (e.g. failed StartWorkConn) */
			if (ctx && get_proxy_client(sid) != (struct proxy_client *)ctx)
				return;

			memmove(st->v2_rx, st->v2_rx + n, st->v2_rx_len - (size_t)n);
			st->v2_rx_len -= (size_t)n;

			if (is_start_work && ctx) {
				struct proxy_client *client = (struct proxy_client *)ctx;
				if (st->v2_rx_len > 0) {
					if (is_udp_proxy(client->ps)) {
						udp_deliver_tail_bytes(client, st->v2_rx, st->v2_rx_len);
						st->v2_rx_len = 0;
						if (client->udp_rx_buf && evbuffer_get_length(client->udp_rx_buf) > 0)
							process_udp_rx_buf(client);
					} else {
						SAFE_FREE(client->data_tail);
						uint8_t *tail = malloc(st->v2_rx_len);
						if (tail) {
							memcpy(tail, st->v2_rx, st->v2_rx_len);
							client->data_tail = tail;
							client->data_tail_size = (int)st->v2_rx_len;
							debug(LOG_DEBUG, "v2 StartWorkConn: preserved %zu bytes data tail",
							      st->v2_rx_len);
							st->v2_rx_len = 0;
							if (is_std_plugin_proxy(client->ps)) {
								send_client_data_tail(client);
							}
						} else {
							debug(LOG_ERR, "Failed to allocate memory for v2 data tail (%zu bytes)",
							      st->v2_rx_len);
						}
					}
				}
				return;
			}
		} else {
			debug(LOG_ERR, "v2 unexpected frame type %u", type);
			memmove(st->v2_rx, st->v2_rx + n, st->v2_rx_len - (size_t)n);
			st->v2_rx_len -= (size_t)n;
		}

		if (!ctx && is_login && v2_got_hello && !v2_aead_ready) {
			v2_aead_ready = 1;
			if (st->v2_rx_len) {
				if (aead_reader_feed(&v2_ar, st->v2_rx, st->v2_rx_len) != 0) {
					debug(LOG_ERR, "v2 initial AEAD decryption failed, triggering reconnect");
					st->v2_rx_len = 0;
					trigger_reconnect();
					return;
				}
				st->v2_rx_len = 0;
				if (v2_ar.pt_len > 0) {
					size_t pt_len = v2_ar.pt_len;
					uint8_t *pt = malloc(pt_len);
					if (pt) {
						memcpy(pt, v2_ar.pt_buf, pt_len);
						v2_ar.pt_len = 0;
						if (v2_buf_append(&st->v2_rx, &st->v2_rx_len, &st->v2_rx_cap,
								  pt, pt_len) == 0) {
							free(pt);
							v2_consume_plain_frames(st, ctx);
							return;
						}
						free(pt);
					}
				}
			}
			return;
		}
	}
}

static void v2_handle_bytes(uint8_t *buf, int len, void *ctx)
{
	struct tmux_stream *st = ctx ? &((struct proxy_client *)ctx)->stream
				     : &main_ctl->stream;
	if (!st)
		return;

	const uint8_t *p = buf;
	int left = len;

	if (!st->v2_magic_seen) {
		if (v2_buf_append(&st->v2_rx, &st->v2_rx_len, &st->v2_rx_cap, p, (size_t)left) != 0)
			return;
		if (st->v2_rx_len < WIRE_V2_MAGIC_LEN)
			return;
		if (memcmp(st->v2_rx, WIRE_V2_MAGIC, WIRE_V2_MAGIC_LEN) == 0) {
			memmove(st->v2_rx, st->v2_rx + WIRE_V2_MAGIC_LEN,
				st->v2_rx_len - WIRE_V2_MAGIC_LEN);
			st->v2_rx_len -= WIRE_V2_MAGIC_LEN;
		}
		st->v2_magic_seen = 1;
		v2_consume_plain_frames(st, ctx);
		return;
	}

	if (v2_aead_ready && !ctx) {
		if (aead_reader_feed(&v2_ar, p, (size_t)left) != 0) {
			debug(LOG_ERR, "v2 AEAD decryption failed, triggering reconnect");
			trigger_reconnect();
			return;
		}
		if (v2_ar.pt_len) {
			if (v2_buf_append(&st->v2_rx, &st->v2_rx_len, &st->v2_rx_cap,
					  v2_ar.pt_buf, v2_ar.pt_len) != 0)
				return;
			v2_ar.pt_len = 0;
			v2_consume_plain_frames(st, ctx);
		}
		return;
	}

	if (v2_buf_append(&st->v2_rx, &st->v2_rx_len, &st->v2_rx_cap, p, (size_t)left) != 0)
		return;
	v2_consume_plain_frames(st, ctx);
}

void handle_frps_msg(uint8_t *buf, int len, void *ctx) 
{
	if (!buf || len <= 0) {
		debug(LOG_ERR, "Invalid message buffer or length");
		return;
	}

	if (wire_protocol_is_v2()) {
		v2_handle_bytes(buf, len, ctx);
		return;
	}

	if (!is_login) {
		if (!handle_login_response(buf, len)) {
			debug(LOG_ERR, "Login response handling failed");
			return;
		}
	} else {
		handle_control_work(buf, len, ctx);
	}
}

static struct tmux_stream abandon_stream;

/**
 * @brief Handles TCP multiplexing communication
 *
 * This function processes TCP multiplexing data received from the bufferevent.
 *
 * @param bev The bufferevent structure containing the TCP connection
 * @param len Length of the data to be handled
 * @param ctx Context pointer for additional data (can be NULL)
 *
 * @details This function is called when TCP multiplexing data needs to be 
 * processed. It manages the communication between the client and server 
 * in a multiplexed TCP connection.
 */
static void handle_tcp_mux(struct bufferevent *bev, int len, void *ctx)
{
	static struct tcp_mux_header tmux_hdr;
	static uint32_t stream_len = 0;
	static uint8_t partial_header = 0;  /* bytes of header accumulated so far */

	/* Allow explicit reset by passing NULL bev */
	if (!bev) {
		memset(&tmux_hdr, 0, sizeof(tmux_hdr));
		stream_len = 0;
		partial_header = 0;
		set_cur_stream(NULL);
		return;
	}

	while (len > 0) {
		struct tmux_stream *cur = get_cur_stream();
		size_t nr = 0;

		if (!cur) {
			/* ---- Header accumulation ---- */
			if (partial_header > 0) {
				/* Continue reading partial header */
				nr = bufferevent_read(bev, ((uint8_t *)&tmux_hdr) + partial_header,
					                  sizeof(tmux_hdr) - partial_header);
				partial_header += nr;
				len -= nr;
				if (partial_header < sizeof(tmux_hdr)) {
					break; /* still incomplete */
				}
				partial_header = 0;
			} else {
				memset(&tmux_hdr, 0, sizeof(tmux_hdr));

				if (len < (int)sizeof(tmux_hdr)) {
					/* Read what we can, save partial header */
					nr = bufferevent_read(bev, (uint8_t *)&tmux_hdr, len);
					partial_header = nr;
					len -= nr;
					break;
				}

				nr = bufferevent_read(bev, (uint8_t *)&tmux_hdr, sizeof(tmux_hdr));
				if (nr != sizeof(tmux_hdr)) {
					debug(LOG_ERR, "Failed to read complete TCP mux header: got %zu, expected %zu",
						  nr, sizeof(tmux_hdr));
					break;
				}
				len -= nr;
			}

			if (validate_tcp_mux_protocol(&tmux_hdr) <= 0) {
				debug(LOG_ERR, "Invalid TCP mux protocol header (version=%d, type=%d)",
					  tmux_hdr.version, tmux_hdr.type);
				break;
			}

			if (tmux_hdr.type == TMUX_DATA) {
				uint32_t stream_id = ntohl(tmux_hdr.stream_id);
				stream_len = ntohl(tmux_hdr.length);
				debug(LOG_DEBUG, "[TMUX] TMUX_DATA frame: stream=%u, payload=%u, buf_remain=%d",
				      stream_id, stream_len, len);
				if (stream_len > MAX_STREAM_WINDOW_SIZE) {
					debug(LOG_ERR, "Stream %u: TMUX_DATA length %u exceeds maximum %u, aborting",
					      stream_id, stream_len, MAX_STREAM_WINDOW_SIZE);
					break;
				}
				cur = get_stream_by_id(stream_id);
				if (!cur) {
					debug(LOG_INFO, "cur is NULL stream_id is %d, stream_len is %d len is %d",
						  stream_id, stream_len, len);
					if (stream_len > 0)
						cur = &abandon_stream;
					else
						continue;
				}

				if (len == 0 && stream_len > 0) {
					set_cur_stream(cur);
					break;
				}
			}
		}

		/* ---- Payload consumption (TMUX_DATA type only) ---- */
		if (tmux_hdr.type == TMUX_DATA) {
			if (stream_len == 0) {
				uint16_t flags = ntohs(tmux_hdr.flags);
				struct proxy_client *pc = cur ? get_proxy_client(cur->id) : NULL;
				debug(LOG_DEBUG, "[TMUX] Dispatching zero-len stream=%u, flags=0x%x, pc=%p",
				      cur ? cur->id : 0, flags, (void *)pc);
				if (cur) {
					process_data(bev, cur, 0, flags, handle_frps_msg, (void *)pc);
				}
			} else {
				uint32_t to_read = (uint32_t)len < stream_len ? (uint32_t)len : stream_len;

				if (cur == &abandon_stream) {
					/* Discard payload for unknown streams */
					evbuffer_drain(bufferevent_get_input(bev), to_read);
					len -= to_read;
					stream_len -= to_read;
					if (stream_len == 0) {
						memset(cur, 0, sizeof(abandon_stream));
						set_cur_stream(NULL);
					}
					continue;
				}

				/* Partial frame: wait for more data */
				if (to_read < stream_len) {
					debug(LOG_DEBUG, "Stream %u: partial frame %u/%u, waiting",
					      cur->id, to_read, stream_len);
					set_cur_stream(cur);
					break;
				}

				/* Full frame available: read payload and dispatch */
				uint16_t flags = ntohs(tmux_hdr.flags);
				struct proxy_client *pc = get_proxy_client(cur->id);
				debug(LOG_DEBUG, "[TMUX] Dispatching stream=%u, len=%u, flags=0x%x, pc=%p",
				      cur->id, stream_len, flags, (void *)pc);
				process_data(bev, cur, stream_len, flags, handle_frps_msg, (void *)pc);
				len -= stream_len;
				stream_len = 0;
			}
		} else if (tmux_hdr.type == WINDOW_UPDATE) {
			debug(LOG_DEBUG, "[TMUX] WINDOW_UPDATE: stream=%u",
			      ntohl(tmux_hdr.stream_id));
			handle_tcp_mux_stream(&tmux_hdr, handle_frps_msg);
		} else if (tmux_hdr.type == PING) {
			handle_tcp_mux_ping(&tmux_hdr);
		} else if (tmux_hdr.type == GO_AWAY) {
			handle_tcp_mux_go_away(&tmux_hdr);
		} else {
			debug(LOG_ERR, "Unexpected tmux_hdr.type %d", tmux_hdr.type);
			break;
		}

		set_cur_stream(NULL);
	}
}

/**
 * @brief Handles non-multiplexed data received from a buffered event
 *
 * @param bev The bufferevent structure containing the connection
 * @param input The evbuffer containing the received data
 * @param len Length of the data in the input buffer
 * @param ctx Context pointer for additional data (can be NULL)
 * 
 * @details This function processes data received on a non-multiplexed connection.
 *          It is called when data is available to be read from the bufferevent.
 */
static void handle_non_mux(struct bufferevent *bev, struct evbuffer *input, int len, void *ctx)
{
	/* Use evbuffer_peek for zero-copy access to the input data.
	 * handle_frps_msg -> handle_control_work takes const buf, so the
	 * data is read-only and safe to reference directly from the evbuffer. */
	struct evbuffer_iovec iov;
	int n = evbuffer_peek(input, len, NULL, &iov, 1);
	if (n >= 1 && (int)iov.iov_len >= len) {
		/* Before login, the buffer may contain LoginResp followed by
		 * encrypted control-channel data (IV + ReqWorkConn).  The
		 * LoginResp is sent unencrypted by frps through the original
		 * connection, while subsequent data flows through the crypto
		 * wrapper.  We must only drain the LoginResp bytes so the
		 * encrypted tail stays in the evbuffer for the next recv_cb,
		 * where it will be handled through handle_enc_msg. */
		int drain_len = len;
		if (!is_login && len > (int)sizeof(struct msg_hdr)) {
			struct msg_hdr *mhdr = (struct msg_hdr *)iov.iov_base;
			if (mhdr->type == TypeLoginResp) {
				int msg_data_len = (int)msg_hton(mhdr->length);
				int login_total = msg_data_len + (int)sizeof(struct msg_hdr);
				if (login_total > 0 && login_total <= len) {
					drain_len = login_total;
					debug(LOG_DEBUG, "[NON_MUX] LoginResp: draining %d of %d bytes, "
					      "leaving %d for encrypted channel",
					      drain_len, len, len - drain_len);
				}
			}
		}
		handle_frps_msg((uint8_t *)iov.iov_base, len, ctx);
		evbuffer_drain(input, drain_len);
	} else {
		/* Fallback: data spans multiple chunks, copy to contiguous buffer */
		uint8_t *buf = malloc(len);
		if (!buf) {
			debug(LOG_ERR, "Failed to allocate %d bytes for non-mux message", len);
			return;
		}
		evbuffer_remove(input, buf, len);

		int drain_len = len;
		if (!is_login && len > (int)sizeof(struct msg_hdr)) {
			struct msg_hdr *mhdr = (struct msg_hdr *)buf;
			if (mhdr->type == TypeLoginResp) {
				int msg_data_len = (int)msg_hton(mhdr->length);
				int login_total = msg_data_len + (int)sizeof(struct msg_hdr);
				if (login_total > 0 && login_total <= len) {
					drain_len = login_total;
					debug(LOG_DEBUG, "[NON_MUX] LoginResp fallback: draining %d of %d bytes",
					      drain_len, len);
				}
			}
		}
		handle_frps_msg(buf, len, ctx);

		if (drain_len < len) {
			/* Put back unconsumed encrypted bytes */
			evbuffer_prepend(input, buf + drain_len, len - drain_len);
		}
		free(buf);
	}
}

/*
 * NOTE: After LoginResp is consumed, subsequent encrypted control data
 * (IV + AES-CFB ciphertext) may arrive in the same recv_cb.  In QUIC mode
 * the frps Writer sends IV(16) + ciphertext in two writes that the QUIC
 * stream may coalesce.  The ciphertext may span multiple QUIC STREAM
 * frames, so handle_enc_msg may only get a partial message on the first
 * pass.  The recv_cb loop re-invokes handle_non_mux once after login
 * succeeds so the buffered IV+data is picked up; if the message is still
 * incomplete the data stays in the evbuffer (decoder state is preserved)
 * and the next recv_cb continues decryption.
 */

/**
 * @brief Callback function for handling received data from a bufferevent
 *
 * @param bev The bufferevent structure that received the data
 * @param ctx User-defined context pointer passed to the callback
 *
 * This function is called when data is received on the bufferevent.
 * It processes incoming data and performs necessary handling operations.
 */
static void recv_cb(struct bufferevent *bev, void *ctx)
{
	struct common_conf *c_conf = get_common_config();

	if (c_conf->tcp_mux) {
		struct evbuffer *input = bufferevent_get_input(bev);
		int len = evbuffer_get_length(input);
		if (len > 0)
			handle_tcp_mux(bev, len, ctx);
	} else {
		/* Loop to handle the transition from LoginResp to encrypted
		 * control channel: after draining LoginResp, remaining bytes
		 * (IV + encrypted ReqWorkConn) must be processed in the same
		 * event-loop iteration so the proxy startup is not deferred
		 * until the next network event. */
		int prev_login;
		do {
			prev_login = is_login;
			struct evbuffer *input = bufferevent_get_input(bev);
			int len = evbuffer_get_length(input);
			if (len <= 0) break;
			handle_non_mux(bev, input, len, ctx);
		} while (!prev_login && is_login &&
		         evbuffer_get_length(bufferevent_get_input(bev)) > 0);
	}
}

/**
 * @brief Timer callback for deferred reconnection after connection failure.
 *
 * This callback runs outside the bufferevent callback stack, avoiding
 * use-after-free issues from destroying a bufferevent inside its own callback.
 */
static void reconnect_timer_cb(evutil_socket_t fd, short what, void *ctx)
{
	(void)fd; (void)what; (void)ctx;
	debug(LOG_INFO, "Reconnecting after delay...");
	if (main_ctl && main_ctl->reconnect_timer) {
		event_free(main_ctl->reconnect_timer);
		main_ctl->reconnect_timer = NULL;
	}
	reset_session_id();
	clear_main_control();
	/* Break the current event loop instead of calling run_control()
	 * reentrantly — run_control() will re-enter event_base_dispatch
	 * after the loop exits. */
	g_reconnect_requested = 1;
	if (main_ctl && main_ctl->connect_base)
		event_base_loopbreak(main_ctl->connect_base);
}

/**
 * @brief Handles connection failures for the xfrpc client
 *
 * This function implements the connection failure handling logic, including
 * retry mechanisms and connection state management.
 *
 * @param c_conf Pointer to the common configuration structure
 */
static void handle_connection_failure(struct common_conf *c_conf) {
	if (!main_ctl) return;
	if (main_ctl->reconnect_timer) {
		debug(LOG_DEBUG, "Reconnect timer already pending, skipping redundant failure trigger");
		return;
	}

	debug(LOG_ERR, "Connection to server [%s:%d] failed: %s", 
		  c_conf->server_addr, 
		  c_conf->server_port,
		  strerror(errno));

	g_retry_times++;
	if (g_retry_times >= MAX_RETRY_TIMES) {
		debug(LOG_INFO, "Maximum retry attempts (%d) reached", MAX_RETRY_TIMES);
	}

	/* Use an async timer instead of blocking sleep().
	 * This keeps the event loop responsive during the delay and avoids
	 * destroying the current bufferevent from within its own callback. */
	main_ctl->reconnect_timer = evtimer_new(main_ctl->connect_base,
			reconnect_timer_cb, NULL);
	if (main_ctl->reconnect_timer) {
		struct timeval tv = {RETRY_DELAY_SECONDS, 0};
		evtimer_add(main_ctl->reconnect_timer, &tv);
	} else {
		debug(LOG_ERR, "Failed to create reconnect timer, falling back to immediate retry");
		reset_session_id();
		clear_main_control();
		g_reconnect_requested = 1;
		if (main_ctl && main_ctl->connect_base)
			event_base_loopbreak(main_ctl->connect_base);
	}
}

/**
 * @brief Handles successful connection events
 *
 * This function processes events when a connection has been successfully established
 *
 * @param bev Pointer to the buffer event structure representing the connection
 * 
 * @note This function is called internally by the event handling system
 */
static void handle_connection_success(struct bufferevent *bev) {
	g_retry_times = 0;
	bufferevent_set_timeouts(bev, NULL, NULL);
	debug(LOG_INFO, "Successfully connected to xfrp server");
	struct common_conf *c_conf = get_common_config();
	debug(LOG_DEBUG, "handle_connection_success: tcp_mux=%d", c_conf->tcp_mux);
	
	// Initialize window and login
	if (c_conf->tcp_mux) {
		send_window_update(bev, &main_ctl->stream, 0);
	}
	login();
	
	// Flush TLS output buffer
	if (tls_is_enabled()) {
		bufferevent_flush(bev, EV_WRITE, BEV_FLUSH);
	}
	
	// Setup keepalive mechanism
	keep_control_alive();
}

/**
 * @brief Callback function for connection events in bufferevent
 *
 * This function handles connection events from a bufferevent socket. It is called
 * when connection state changes occur, such as connect, disconnect, or error conditions.
 *
 * @param bev The bufferevent structure that triggered the event
 * @param what Bitmask of the events that occurred (BEV_EVENT_* flags)
 * @param ctx User-provided context data pointer
 *
 * @note This function is meant to be used as a callback with bufferevent_setcb()
 */
static void connect_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	struct common_conf *c_conf = get_common_config();
	debug(LOG_DEBUG, "connect_event_cb: what=0x%x", what);
	
	if (!c_conf) {
		debug(LOG_ERR, "Failed to get common config");
		return;
	}

	if (what & (BEV_EVENT_EOF|BEV_EVENT_ERROR)) {
		debug(LOG_DEBUG, "connect_event_cb error: what=0x%x, tls=%d", what, tls_is_enabled());
		if (tls_is_enabled()) {
			tls_log_errors("TLS connection");
		}
		unsigned long ssl_err;
		while ((ssl_err = ERR_get_error()) != 0) {
			char buf[256];
			ERR_error_string_n(ssl_err, buf, sizeof(buf));
			debug(LOG_DEBUG, "SSL error: %s", buf);
		}
		debug(LOG_ERR, "connect_event_cb disconnect event: what=0x%x", what);
		handle_connection_failure(c_conf);
	} 
	else if (what & BEV_EVENT_CONNECTED) {
		g_retry_times = 0;
		handle_connection_success(bev);
	}
}

/**
 * Initializes the ping ticker for the control structure.
 * The ping ticker is responsible for managing periodic ping operations
 * to maintain connection health.
 *
 * @param ctl Pointer to the control structure
 * @return 0 on success, negative value on failure
 */
static int init_ping_ticker(struct control *ctl) {
	if (!ctl || !ctl->connect_base) {
		debug(LOG_ERR, "Invalid control structure or event base");
		return -1;
	}

	struct event *ticker = evtimer_new(ctl->connect_base, heartbeat_handler, NULL);
	if (!ticker) {
		debug(LOG_ERR, "Failed to create ping ticker event");
		return -1;
	}

	ctl->ticker_ping = ticker;
	return 0;
}

/**
 * @brief Maintains the control connection to the server alive
 * 
 * This function is responsible for keeping the control connection 
 * to the server active and preventing timeouts. It handles the 
 * periodic sending of heartbeat messages to ensure the connection
 * remains established.
 */
static void keep_control_alive() 
{
	debug(LOG_DEBUG, "Initializing control keepalive");

	// Initialize ping ticker
	if (init_ping_ticker(main_ctl) != 0) {
		debug(LOG_ERR, "Failed to initialize control keepalive");
		return;
	}

	// Set initial pong time
	pong_time = time(NULL);
	if (pong_time == (time_t)-1) {
		debug(LOG_ERR, "Failed to get current time");
		event_free(main_ctl->ticker_ping);
		main_ctl->ticker_ping = NULL;
		return;
	}

	/* Schedule the first heartbeat after a short delay (1 second) instead
	 * of the full heartbeat_interval (30s).  This ensures the server sees
	 * activity promptly after login, preventing QUIC interop issues between
	 * ngtcp2 and quic-go where the server may close the connection if no
	 * application-level heartbeat arrives within the first 30 seconds.
	 * The heartbeat_handler callback will reschedule at the normal interval. */
	struct timeval tv = { 1, 0 };  /* 1 second initial delay */
	if (event_add(main_ctl->ticker_ping, &tv) < 0) {
		debug(LOG_ERR, "Failed to schedule initial heartbeat timer");
	}
	debug(LOG_DEBUG, "Control keepalive initialized (first heartbeat in 1s)");
}

/* Forward declaration — defined after init_server_connection */
static void quic_connect_done_cb(struct bufferevent *bev, void *arg);

/**
 * @brief Initializes a server connection and sets up the bufferevent
 * @param[out] bev_out Double pointer to bufferevent structure to be initialized
 * @return int Returns 0 on success, negative value on failure
 */
static int init_server_connection(struct bufferevent **bev_out, 
								struct event_base *base,
								const char *server_addr, 
								int server_port) 
{
	if (!bev_out || !base || !server_addr) {
		debug(LOG_ERR, "Invalid parameters for server connection");
		return -1;
	}

	// Free existing connection if any
	if (*bev_out) {
		bufferevent_free(*bev_out);
		*bev_out = NULL;
	}

	struct common_conf *c_conf = get_common_config();

	// QUIC transport — async handshake, bev delivered via callback
	if (c_conf && c_conf->protocol && strcmp(c_conf->protocol, "quic") == 0) {
		int quic_port = c_conf->quic_bind_port > 0 ?
				c_conf->quic_bind_port : server_port;
		debug(LOG_INFO, "Connecting to server [%s:%d] via QUIC...",
		      server_addr, quic_port);
		int rv = quic_connect_to_server(base, server_addr, quic_port,
						quic_connect_done_cb, bev_out);
		if (rv != 0) {
			debug(LOG_ERR, "QUIC connection to [%s:%d] failed",
			      server_addr, quic_port);
			return -1;
		}
		/* bev_out will be populated by quic_connect_done_cb when handshake
		 * completes.  Setup callbacks after it fires (in start_base_connect).
		 * For now return success — the caller must defer callback setup. */
		return 0;
	}

	// TCP/TLS transport (default)
	*bev_out = connect_server(base, server_addr, server_port);
	if (!*bev_out) {
		debug(LOG_ERR, "Failed to connect to server [%s:%d]: [%d: %s]",
			  server_addr, server_port, errno, strerror(errno));
		return -1;
	}

	debug(LOG_INFO, "Connecting to server [%s:%d]...", server_addr, server_port);
	return 0;
}

/**
 * @brief Sets up callbacks for the server bufferevent
 *
 * This function configures the event callbacks for a server bufferevent structure.
 * These callbacks handle reading, writing, and error events for the server connection.
 *
 * @param bev Pointer to the bufferevent structure to configure
 * @return Returns 0 on success, -1 on failure
 */
static int setup_server_callbacks(struct bufferevent *bev)
{
	if (!bev) {
		debug(LOG_ERR, "Invalid bufferevent for callback setup");
		return -1;
	}

	bufferevent_enable(bev, EV_WRITE|EV_READ);
	bufferevent_setcb(bev, recv_cb, NULL, connect_event_cb, NULL);
	return 0;
}

/**
 * @brief Initiates the base connection for the xfrpc client
 * 
 * Establishes initial connection setup required for the xfrpc (Fast Reverse Proxy Client)
 * to operate. This function is called during startup phase to create necessary
 * communication channels.
 * 
 * @note This function is static and can only be called from within the control.c file
 */
/* QUIC handshake completion callback — called from qc_handshake_timer_cb
 * when the QUIC handshake finishes (or fails).  Populates bev_out and
 * sets up server callbacks + triggers login. */

static void quic_connect_done_cb(struct bufferevent *bev, void *arg)
{
	struct bufferevent **bev_out = arg;

	if (!bev) {
		debug(LOG_ERR, "QUIC handshake failed");
		/* Schedule a reconnect */
		struct common_conf *c_conf = get_common_config();
		if (c_conf) {
			handle_connection_failure(c_conf);
		}
		return;
	}

	*bev_out = bev;
	main_ctl->connect_bev = bev;

	/* Setup read/write/event callbacks on the new bev */
	if (setup_server_callbacks(bev) != 0) {
		debug(LOG_ERR, "QUIC: failed to setup server callbacks");
		bufferevent_free(bev);
		return;
	}

	/* BEV_EVENT_CONNECTED won't fire for a socketpair-backed bev,
	 * so trigger login immediately. */
	debug(LOG_INFO, "QUIC handshake complete, triggering login");
	handle_connection_success(bev);
}

static void start_base_connect()
{
	struct common_conf *c_conf = get_common_config();
	if (!c_conf) {
		debug(LOG_ERR, "Failed to get common config");
		exit(1);
	}

	// Initialize server connection
	if (init_server_connection(&main_ctl->connect_bev,
							 main_ctl->connect_base,
							 c_conf->server_addr,
							 c_conf->server_port) != 0) {
		exit(1);
	}

	/* For QUIC transport, init_server_connection starts an async handshake.
	 * The bev and callbacks are set up in quic_connect_done_cb when the
	 * handshake completes.  For non-QUIC, set up immediately. */
	if (c_conf->protocol && strcmp(c_conf->protocol, "quic") == 0) {
		debug(LOG_INFO, "QUIC handshake started (async)");
		/* connect_bev will be populated by quic_connect_done_cb */
		return;
	}

	// Setup callbacks for the connection
	if (setup_server_callbacks(main_ctl->connect_bev) != 0) {
		bufferevent_free(main_ctl->connect_bev);
		exit(1);
	}

	/* Proxy handshakes return an already-connected socket, so libevent does
	 * not emit BEV_EVENT_CONNECTED for the control connection. */
	if (c_conf->proxy_url && *c_conf->proxy_url && !tls_is_enabled()) {
		connect_event_cb(main_ctl->connect_bev, BEV_EVENT_CONNECTED, NULL);
	}
}

/**
 * Prepares the login message for the frp protocol handshake.
 * 
 * This function constructs a login message that will be sent to the frp server
 * during the initial connection handshake.
 * 
 * @param msg_out Pointer to a char pointer that will store the constructed message
 * @param len_out Pointer to an integer that will store the length of the message
 * 
 * @return Returns 0 on success, negative value on failure
 */
static int prepare_login_message(char **msg_out, int *len_out) {
	if (!msg_out || !len_out) {
		debug(LOG_ERR, "Invalid output parameters");
		return -1;
	}

	int msg_len = login_request_marshal(msg_out);
	if (msg_len <= 0 || !*msg_out) {
		debug(LOG_ERR, "Failed to marshal login request");
		return -1;
	}

	*len_out = msg_len;
	return 0;
}

/**
 * @brief Handles the user login process in xfrpc
 *
 * This function manages the authentication process for users connecting
 * to the xfrp client. It establishes a connection and performs the
 * necessary login handshake with the server.
 *
 * @note This function does not take any parameters and does not return a value
 */
static int v2_write_bytes(struct bufferevent *bev, struct tmux_stream *stream,
			  const uint8_t *data, size_t len)
{
	struct common_conf *c_conf = get_common_config();
	if (!bev)
		bev = main_ctl->connect_bev;
	if (!bev || !data || !len)
		return -1;
	if (c_conf->tcp_mux && stream) {
		struct evbuffer *tmp = evbuffer_new();
		if (!tmp)
			return -1;
		evbuffer_add(tmp, data, len);
		int w = tmux_stream_write(bev, tmp, stream);
		evbuffer_free(tmp);
		bufferevent_flush(bev, EV_WRITE, BEV_FLUSH);
		return w < 0 ? -1 : 0;
	}
	if (bufferevent_write(bev, data, len) < 0)
		return -1;
	bufferevent_flush(bev, EV_WRITE, BEV_FLUSH);
	return 0;
}

static void v2_session_reset(void)
{
	SAFE_FREE(v2_ch_json);
	v2_ch_json_len = 0;
	v2_got_hello = 0;
	v2_aead_ready = 0;
	aead_writer_free(&v2_aw);
	aead_reader_free(&v2_ar);
	if (main_ctl) {
		tmux_stream_release(&main_ctl->stream);
		main_ctl->stream.v2_magic_sent = 0;
		main_ctl->stream.v2_magic_seen = 0;
	}
}

static int v2_send_login_handshake(void)
{
	struct common_conf *c_conf = get_common_config();
	struct bufferevent *bev = main_ctl->connect_bev;
	struct tmux_stream *st = &main_ctl->stream;
	const char *proto = c_conf->protocol ? c_conf->protocol : "tcp";

	uint8_t *hello_json = NULL;
	size_t hj = 0;
	if (wire_v2_build_client_hello_json(proto, c_conf->tls_enable,
					    c_conf->tcp_mux, &hello_json, &hj) != 0) {
		debug(LOG_ERR, "Failed to build v2 ClientHello");
		return -1;
	}
	uint8_t *hello_frame = NULL;
	size_t hf = 0;
	if (wire_v2_encode_frame(WIRE_V2_FRAME_CLIENT_HELLO, hello_json,
				 (uint32_t)hj, &hello_frame, &hf) != 0) {
		free(hello_json);
		return -1;
	}
	v2_ch_json = hello_json;
	v2_ch_json_len = hj;

	char *login_msg = NULL;
	int msg_len = 0;
	if (prepare_login_message(&login_msg, &msg_len) != 0) {
		free(hello_frame);
		return -1;
	}
	uint8_t *login_frame = NULL;
	size_t lf = 0;
	if (wire_v2_encode_message(TypeLogin, login_msg, (size_t)msg_len,
				   &login_frame, &lf) != 0) {
		SAFE_FREE(login_msg);
		free(hello_frame);
		return -1;
	}
	SAFE_FREE(login_msg);

	size_t total = WIRE_V2_MAGIC_LEN + hf + lf;
	uint8_t *blob = malloc(total);
	if (!blob) {
		free(hello_frame);
		free(login_frame);
		return -1;
	}
	memcpy(blob, WIRE_V2_MAGIC, WIRE_V2_MAGIC_LEN);
	memcpy(blob + WIRE_V2_MAGIC_LEN, hello_frame, hf);
	memcpy(blob + WIRE_V2_MAGIC_LEN + hf, login_frame, lf);
	int rc = v2_write_bytes(bev, st, blob, total);
	if (st)
		st->v2_magic_sent = 1;
	free(hello_frame);
	free(login_frame);
	free(blob);
	debug(LOG_INFO, "Sent wire protocol v2 ClientHello + Login (%zu bytes)", total);
	return rc;
}

void login(void) {
	char *login_msg = NULL;
	int msg_len = 0;

	if (wire_protocol_is_v2()) {
		if (v2_send_login_handshake() != 0) {
			debug(LOG_ERR, "Failed to send v2 login handshake");
			exit(1);
		}
		return;
	}

	if (prepare_login_message(&login_msg, &msg_len) != 0) {
		debug(LOG_ERR, "Failed to prepare login message");
		exit(1);
	}

	send_msg_frp_server(NULL, TypeLogin, login_msg, msg_len, &main_ctl->stream);

	SAFE_FREE(login_msg);
}

/**
 * @brief Prepares a message of the specified type for communication
 *
 * @param type The type of message to be prepared
 * @return int Returns 0 on success, negative value on failure
 */
int prepare_message(const enum msg_type type,
						 const char *msg,
						 const size_t msg_len,
						 struct msg_hdr **msg_out,
						 size_t *total_len)
{
	// Validate inputs
	if (!msg || !msg_out || !total_len) {
		debug(LOG_ERR, "Invalid input parameters");
		return -1;
	}

	// Calculate total message length and allocate memory
	*total_len = msg_len + sizeof(struct msg_hdr);
	struct msg_hdr *req_msg = calloc(*total_len, 1);
	if (!req_msg) {
		debug(LOG_ERR, "Failed to allocate memory for message");
		return -1;
	}

	// Prepare message header and content 
	req_msg->type = type;
	req_msg->length = msg_hton((uint64_t)msg_len);
	memcpy(req_msg->data, msg, msg_len);

	*msg_out = req_msg;
	return 0;
}

/**
 * Sends a message to the FRP server through a buffered event.
 * 
 * @param bev Pointer to the bufferevent structure that represents the connection
 *            to the FRP server for message transmission
 */
void send_msg_frp_server(struct bufferevent *bev,
						const enum msg_type type,
						const char *msg,
						const size_t msg_len,
						struct tmux_stream *stream)
{
	// Get output bufferevent
	struct bufferevent *bout = bev ? bev : main_ctl->connect_bev;
	if (!bout) {
		debug(LOG_ERR, "No valid bufferevent");
		return;
	}

	// Prepare message
	struct msg_hdr *req_msg = NULL;
	size_t total_len = 0;
	if (prepare_message(type, msg, msg_len, &req_msg, &total_len) != 0) {
		return;
	}

	if (wire_protocol_is_v2()) {
		uint8_t *frame = NULL;
		size_t flen = 0;
		if (wire_v2_encode_message(type, msg, msg_len, &frame, &flen) != 0) {
			free(req_msg);
			return;
		}
		size_t extra = 0;
		if (stream && !stream->v2_magic_sent) {
			extra = WIRE_V2_MAGIC_LEN;
		}
		uint8_t *blob = frame;
		size_t blen = flen;
		if (extra) {
			blob = malloc(extra + flen);
			if (!blob) {
				free(frame);
				free(req_msg);
				return;
			}
			memcpy(blob, WIRE_V2_MAGIC, extra);
			memcpy(blob + extra, frame, flen);
			free(frame);
			blen = extra + flen;
			stream->v2_magic_sent = 1;
		}
		v2_write_bytes(bout, stream, blob, blen);
		if (extra)
			free(blob);
		else
			free(frame);
		free(req_msg);
		return;
	}

	// Send message based on mux configuration
	struct common_conf *c_conf = get_common_config();
	if (c_conf->tcp_mux) {
		struct evbuffer *tmp = evbuffer_new();
		if (tmp) {
			evbuffer_add(tmp, (uint8_t *)req_msg, total_len);
			if (tmux_stream_write(bout, tmp, stream) < 0) {
				debug(LOG_ERR, "Failed to write message through TCP mux");
			}
			bufferevent_flush(bout, EV_WRITE, BEV_FLUSH);
			evbuffer_free(tmp);
		}
	} else {
		/* For QUIC work streams the bev is backed by a socketpair whose
		 * read end is serviced by the QUIC transport event callback.
		 * bufferevent_flush only moves data into the socketpair buffer;
		 * the QUIC transport won't pick it up until the next event-loop
		 * iteration — by which time frps may have already sent FIN on
		 * the stream (it accepted the stream but saw no data).  Writing
		 * directly to the fd ensures the bytes land in the socketpair
		 * immediately; the QUIC transport's sp_read_cb will fire in the
		 * same event-loop pass as the incoming QUIC packets. */
		struct common_conf *conf = get_common_config();
		if (conf && conf->protocol && strcmp(conf->protocol, "quic") == 0
		    && bev != main_ctl->connect_bev) {
			evutil_socket_t fd = bufferevent_getfd(bout);
			if (fd >= 0) {
				ssize_t w = write(fd, req_msg, total_len);
				if (w < 0)
					debug(LOG_ERR, "QUIC work stream write: %s", strerror(errno));
			}
		} else {
			if (bufferevent_write(bout, (uint8_t *)req_msg, total_len) < 0) {
				debug(LOG_ERR, "Failed to write message directly");
			} else {
				bufferevent_flush(bout, EV_WRITE, BEV_FLUSH);
			}
		}
	}

	free(req_msg);
}

/**
 * @brief Prepares an encrypted message of specified type
 * 
 * @param type The type of message to be encrypted
 * 
 * @return int Returns 0 on success, negative value on error
 */
static int prepare_encrypted_message(const enum msg_type type,
								   const char *msg,
								   const size_t msg_len,
								   uint8_t **enc_msg_out,
								   size_t *enc_len_out)
{
	// Validate inputs
	if (!msg || !enc_msg_out || !enc_len_out) {
		debug(LOG_ERR, "Invalid input parameters");
		return -1;
	}

	// Prepare message header and content
	size_t total_len = msg_len + sizeof(struct msg_hdr);
	struct msg_hdr *req_msg = calloc(total_len, 1);
	if (!req_msg) {
		debug(LOG_ERR, "Failed to allocate memory for message");
		return -1;
	}

	req_msg->type = type;
	req_msg->length = msg_hton((uint64_t)msg_len);
	memcpy(req_msg->data, msg, msg_len);

	// Encrypt message
	uint8_t *enc_msg = NULL;
	size_t enc_len = encrypt_data((uint8_t *)req_msg, total_len, 
								 get_main_encoder(), &enc_msg);
	free(req_msg);

	if (enc_len <= 0 || !enc_msg) {
		debug(LOG_ERR, "Encryption failed");
		return -1;
	}

	*enc_msg_out = enc_msg;
	*enc_len_out = enc_len;
	return 0;
}

/**
 * @brief Initializes the encoder for stream processing.
 * 
 * This function sets up the encoder for handling data stream encoding
 * within the tmux stream context using a buffered event.
 * 
 * @param bout The buffered event output used for encoding.
 * @param stream Pointer to the tmux stream structure to be initialized.
 * 
 * @return Returns an integer indicating the success (0) or failure (non-zero)
 *         of the encoder initialization.
 */
static int initialize_encoder(struct bufferevent *bout, struct tmux_stream *stream)
{
	struct frp_coder *coder = init_main_encoder();
	if (!coder) {
		debug(LOG_ERR, "Failed to initialize encoder");
		return -1;
	}

	struct common_conf *c_conf = get_common_config();
	if (c_conf->tcp_mux) {
		struct evbuffer *tmp = evbuffer_new();
		if (tmp) {
			evbuffer_add(tmp, coder->iv, 16);
			if (tmux_stream_write(bout, tmp, stream) < 0) {
				debug(LOG_ERR, "Failed to write IV through TCP mux");
				evbuffer_free(tmp);
				return -1;
			}
			bufferevent_flush(bout, EV_WRITE, BEV_FLUSH);
			evbuffer_free(tmp);
		}
	} else {
		/* IV will be sent together with encrypted data in send_enc_msg_frp_server */
	}
	return 0;
}

/**
 * @brief Sends an encrypted message to the FRP server
 *
 * @param bev Pointer to the bufferevent structure used for network I/O
 *
 * This function handles the encryption and transmission of messages
 * to the FRP (Fast Reverse Proxy) server through the provided bufferevent.
 */
void send_enc_msg_frp_server(struct bufferevent *bev,
							const enum msg_type type,
							const char *msg,
							const size_t msg_len,
							struct tmux_stream *stream)
{
	// Get output bufferevent
	struct bufferevent *bout = bev ? bev : main_ctl->connect_bev;
	if (!bout) {
		debug(LOG_ERR, "No valid bufferevent");
		return;
	}

	if (wire_protocol_is_v2()) {
		uint8_t *frame = NULL;
		size_t flen = 0;
		if (wire_v2_encode_message(type, msg, msg_len, &frame, &flen) != 0)
			return;
		uint8_t *sealed = NULL;
		size_t slen = 0;
		if (!v2_got_hello || aead_writer_seal(&v2_aw, frame, flen, &sealed, &slen) != 0) {
			debug(LOG_ERR, "v2 AEAD seal failed");
			free(frame);
			return;
		}
		free(frame);
		v2_write_bytes(bout, stream, sealed, slen);
		free(sealed);
		return;
	}

	// Initialize encoder if needed
	if (!get_main_encoder() && initialize_encoder(bout, stream) != 0) {
		return;
	}

	// Prepare and encrypt message
	uint8_t *enc_msg = NULL;
	size_t enc_len = 0;
	if (prepare_encrypted_message(type, msg, msg_len, &enc_msg, &enc_len) != 0) {
		return;
	}

	// Send encrypted message
	struct common_conf *c_conf = get_common_config();
	if (c_conf->tcp_mux) {
		struct evbuffer *tmp = evbuffer_new();
		if (tmp) {
			evbuffer_add(tmp, enc_msg, enc_len);
			if (tmux_stream_write(bout, tmp, stream) < 0) {
				debug(LOG_ERR, "Failed to write encrypted message through TCP mux");
			}
			bufferevent_flush(bout, EV_WRITE, BEV_FLUSH);
			evbuffer_free(tmp);
		}
	} else {
		/* Write IV (first message only) + encrypted data atomically via bufferevent.
		 * The frps golib Reader only reads the IV once — sending it with every message
		 * causes frps to treat the extra IV bytes as ciphertext. */
		struct evbuffer *tmp = evbuffer_new();
		if (tmp) {
			struct frp_coder *enc = get_main_encoder();
			if (!enc->iv_sent) {
				evbuffer_add(tmp, enc->iv, 16);
				enc->iv_sent = 1;
			}
			evbuffer_add(tmp, enc_msg, enc_len);
			bufferevent_write_buffer(bout, tmp);
			evbuffer_free(tmp);
		}
	}

	free(enc_msg);
}

struct control *
get_main_control() 
{
	return main_ctl;
}

/**
 * Initializes a new FRP connection using libevent.
 *
 * @param bev_out Double pointer to the bufferevent structure that will be initialized
 * @param base Pointer to the event_base structure used for event handling
 *
 * @return Returns an integer indicating success (0) or failure (non-zero)
 */
static int init_frp_connection(struct bufferevent **bev_out, struct event_base *base) {
	struct common_conf *c_conf = get_common_config();
	if (!c_conf) {
		debug(LOG_ERR, "Failed to get common config");
		return -1;
	}

	struct bufferevent *bev = connect_server(base, c_conf->server_addr, c_conf->server_port);
	if (!bev) {
		debug(LOG_ERR, "Failed to connect to server [%s:%d]", 
			  c_conf->server_addr, c_conf->server_port);
		return -1;
	}

	*bev_out = bev;
	return 0;
}

/**
 * @brief Initiates the login process to the FRP server
 *
 * This function starts the process of connecting and logging into the FRP (Fast Reverse Proxy) server.
 * It sets up the necessary event handling in the libevent base for managing the connection.
 *
 * @param base Pointer to the event_base structure that handles event processing
 *
 * @note The event_base must be properly initialized before calling this function
 */
void start_login_frp_server(struct event_base *base) 
{
	struct bufferevent *bev = NULL;
	if (init_frp_connection(&bev, base) != 0) {
		return;
	}

	struct common_conf *c_conf = get_common_config();
	debug(LOG_INFO, "Xfrpc login: connecting to server [%s:%d]...", 
		  c_conf->server_addr, c_conf->server_port);

	bufferevent_enable(bev, EV_WRITE|EV_READ);
	bufferevent_setcb(bev, NULL, NULL, connect_event_cb, NULL);
	if (c_conf && c_conf->proxy_url && *c_conf->proxy_url &&
	    !tls_is_enabled()) {
		connect_event_cb(bev, BEV_EVENT_CONNECTED, NULL);
	}
}

/**
 * @brief Logs an error message related to a proxy
 *
 * @param msg The error message to be logged
 * @param proxy_name The name of the proxy where the error occurred
 */
static void log_proxy_error(const char *msg, const char *proxy_name) {
	debug(LOG_ERR, "%s%s%s", msg, 
		  proxy_name ? ": " : "", 
		  proxy_name ? proxy_name : "");
}

/**
 * Marshals a proxy service structure into a string message format.
 * 
 * @param ps The proxy service structure to be marshaled
 * @param msg_out Pointer to a char pointer where the resulting message will be stored
 * @return Integer value indicating success (0) or failure (non-zero)
 * 
 * This function takes a proxy service structure and converts it into a string format
 * suitable for transmission or storage. The resulting message is dynamically allocated
 * and stored in the location pointed to by msg_out. The caller is responsible for
 * freeing the allocated memory.
 */
static int marshal_proxy_service(struct proxy_service *ps, char **msg_out) {
	if (!ps || !msg_out) {
		log_proxy_error("Invalid proxy service or output buffer", NULL);
		return -1;
	}

	int len = new_proxy_service_marshal(ps, msg_out);
	if (len <= 0 || !*msg_out) {
		log_proxy_error("Failed to marshal proxy service", ps->proxy_name);
		return -1;
	}

	return len;
}

/**
 * @brief Sends a new proxy service configuration to the frpc server
 *
 * @param ps Pointer to the proxy service structure containing configuration details
 *           to be sent to the frpc server
 *
 * This function is responsible for sending newly created or updated proxy service
 * configurations to the frpc server. The proxy service structure contains all
 * necessary parameters and settings for the proxy configuration.
 */
void send_new_proxy(struct proxy_service *ps) {
	if (!ps) {
		log_proxy_error("Invalid proxy service", NULL);
		return;
	}

	char *new_proxy_msg = NULL;
	int msg_len = marshal_proxy_service(ps, &new_proxy_msg);
	if (msg_len < 0) {
		return;
	}

	debug(LOG_DEBUG, "Sending new proxy request: type=%d, name=%s, length=%d", 
		  TypeNewProxy, ps->proxy_name, msg_len);

	send_enc_msg_frp_server(NULL, TypeNewProxy, new_proxy_msg, msg_len, 
						   &main_ctl->stream);

	SAFE_FREE(new_proxy_msg);
}

/**
 * Initializes the event base for the control structure.
 *
 * @param ctl Pointer to control structure to be initialized
 * @return Returns 0 on success, or a negative error code on failure 
 */
static int init_event_base(struct control *ctl)
{
	struct event_base *base = event_base_new();
	if (!base) {
		debug(LOG_ERR, "Failed to create event base");
		return -1;
	}
	ctl->connect_base = base;
	return 0;
}

/**
 * @brief Initializes the DNS base for the control structure
 * 
 * @param ctl Pointer to the control structure
 * @return int Returns 0 on success, -1 on failure
 */
static int init_dns_base(struct control *ctl)
{
	struct evdns_base *dnsbase = evdns_base_new(ctl->connect_base, 0);
	if (!dnsbase) {
		debug(LOG_ERR, "Failed to create DNS base");
		return -1;
	}

	// Configure DNS options
	evdns_base_set_option(dnsbase, "timeout", "1.0");
	evdns_base_set_option(dnsbase, "randomize-case:", "0"); // Disable DNS-0x20 encoding

	// Try system DNS from multiple locations
	// OpenWrt stores upstream DNS in /tmp/resolv.conf.d/resolv.conf.auto,
	// while standard Linux uses /etc/resolv.conf. Try both.
	static const char *resolv_paths[] = {
		"/tmp/resolv.conf.d/resolv.conf.auto",  /* OpenWrt upstream DNS */
		"/tmp/resolv.conf",                       /* OpenWrt alternative */
		"/etc/resolv.conf",                       /* Standard Linux */
	};

	int dns_loaded = 0;
	for (size_t i = 0; i < sizeof(resolv_paths)/sizeof(resolv_paths[0]); i++) {
		if (access(resolv_paths[i], R_OK) == 0) {
			if (evdns_base_resolv_conf_parse(dnsbase, DNS_OPTION_NAMESERVERS,
			                                 resolv_paths[i]) >= 0 &&
			    evdns_base_count_nameservers(dnsbase) > 0) {
				debug(LOG_INFO, "Loaded DNS from %s", resolv_paths[i]);
				dns_loaded = 1;
				break;
			}
		}
	}

	// Filter out loopback nameservers (127.0.0.x) which point to local
	// dnsmasq and may not resolve reliably for direct connections.
	if (dns_loaded) {
		// libevent does not expose a way to remove individual nameservers,
		// but evdns_base_resolv_conf_parse skips 127.x automatically.
		// If only loopback nameservers were found, treat as not loaded.
		int count = evdns_base_count_nameservers(dnsbase);
		if (count <= 0) {
			dns_loaded = 0;
		}
	}

	// Fallback to public DNS if system DNS unavailable
	if (!dns_loaded) {
		debug(LOG_INFO, "System DNS unavailable, using fallback DNS servers");
		const char *fallback_dns[] = {
			"223.5.5.5",       // AliDNS
			"114.114.114.114", // 114DNS
			"180.76.76.76",    // Baidu DNS
		};

		for (size_t i = 0; i < sizeof(fallback_dns)/sizeof(fallback_dns[0]); i++) {
			evdns_base_nameserver_ip_add(dnsbase, fallback_dns[i]);
		}
	}

	ctl->dnsbase = dnsbase;
	return 0;
}

/**
 * @brief Initializes the main control module of xfrpc
 *
 * This function sets up the primary control structures and resources
 * required for xfrpc operation. It should be called once during
 * program initialization before any other control operations.
 *
 * @return void
 */
void init_main_control()
{
	// Clean up existing control if present
	if (main_ctl) {
		close_main_control();
	}

	// Allocate and initialize new control structure
	main_ctl = calloc(1, sizeof(struct control));
	if (!main_ctl) {
		debug(LOG_ERR, "Failed to allocate main control");
		exit(1);
	}

	// Initialize event base
	if (init_event_base(main_ctl) != 0) {
		free(main_ctl);
		main_ctl = NULL;
		exit(1);
	}

	/* Schedule periodic SIGHUP reload checker (500ms interval) */
	main_ctl->reload_timer = evtimer_new(main_ctl->connect_base,
			reload_check_timer_cb, NULL);
	if (main_ctl->reload_timer) {
		struct timeval tv = {0, 500 * 1000}; /* 500ms */
		evtimer_add(main_ctl->reload_timer, &tv);
	} else {
		debug(LOG_ERR, "Failed to create reload timer");
	}

	// Initialize TCP multiplexing if enabled
	struct common_conf *c_conf = get_common_config();
	if (c_conf->tcp_mux) {
		init_tmux_stream(&main_ctl->stream, get_next_session_id(), INIT);
	}

	// Initialize TLS if enabled (must be before any connection attempts)
	if (c_conf->tls_enable) {
		if (tls_init() != 0) {
			debug(LOG_ERR, "Failed to initialize TLS");
			event_base_free(main_ctl->connect_base);
			free(main_ctl);
			main_ctl = NULL;
			exit(1);
		}
	}

	// Skip DNS initialization if server address is IP
	if (is_valid_ip_address(c_conf->server_addr)) {
		return;
	}

	// Initialize DNS base
	if (init_dns_base(main_ctl) != 0) {
		event_base_free(main_ctl->connect_base);
		free(main_ctl);
		main_ctl = NULL;
		exit(1);
	}
}

/**
 * @brief Frees resources associated with the main control structure
 *
 * This function handles cleanup of the main control resources.
 * It should be called when shutting down the application to prevent memory leaks.
 */
static void free_main_control()
{
	if (main_ctl) {
		free(main_ctl);
		main_ctl = NULL;
	}
}

/**
 * @brief Clears the main control data structure and resets associated resources
 * 
 * This function frees and resets the main control structure, cleaning up any
 * allocated resources and returning the control state to its initial state.
 */
static void clear_main_control()
{
	// Validate main control exists
	if (!main_ctl) {
		debug(LOG_ERR, "Cannot clear NULL main control");
		return;
	}

	// Clear event timers
	if (main_ctl->ticker_ping) {
		evtimer_del(main_ctl->ticker_ping);
		event_free(main_ctl->ticker_ping);
		main_ctl->ticker_ping = NULL;
	}

	if (main_ctl->tcp_mux_ping_event) {
		evtimer_del(main_ctl->tcp_mux_ping_event);
		event_free(main_ctl->tcp_mux_ping_event);
		main_ctl->tcp_mux_ping_event = NULL;
	}

	if (main_ctl->reload_timer) {
		evtimer_del(main_ctl->reload_timer);
		event_free(main_ctl->reload_timer);
		main_ctl->reload_timer = NULL;
	}

	if (main_ctl->reconnect_timer) {
		evtimer_del(main_ctl->reconnect_timer);
		event_free(main_ctl->reconnect_timer);
		main_ctl->reconnect_timer = NULL;
	}

	// Reset connection state
	set_xfrpc_status(false);
	is_login = 0;
	pong_time = 0;
	v2_session_reset();

	// Reset TCP mux parser state (static variables in handle_tcp_mux)
	handle_tcp_mux(NULL, 0, NULL);

	// Clean up resources
	health_check_stop_all();
	clear_all_proxy_client();
	free_crypto_resources();

        // Free QUIC/TCP connection bufferevent
        if (main_ctl->connect_bev) {
                bufferevent_free(main_ctl->connect_bev);
                main_ctl->connect_bev = NULL;
        }

        // Reset QUIC connection state for clean reconnect
#ifdef HAVE_NGTCP2
        extern void quic_transport_reset(void);
        quic_transport_reset();
#endif

        // Reinitialize TCP multiplexing if enabled
        struct common_conf *conf = get_common_config();
        if (conf && conf->tcp_mux) {
                uint32_t session_id = get_next_session_id();
                init_tmux_stream(&main_ctl->stream, session_id, INIT);
                debug(LOG_DEBUG, "Reinitialized TCP mux stream with session ID %u", session_id);
        }
}

/**
 * @brief Closes the main control of xfrpc
 *
 * This function is responsible for shutting down the main control functionality
 * and cleaning up any associated resources.
 *
 * @return void
 */
/**
 * @brief Hot-reload configuration on SIGHUP.
 *
 * This function is called from the event loop when a SIGHUP signal is received.
 * It performs a graceful reload:
 *  1. Stops all active visitor listeners and proxy tunnels
 *  2. Frees old proxy service and visitor configurations
 *  3. Reloads configuration from the same file
 *  4. Re-registers new proxies with frps over the existing control connection
 *  5. Restarts visitor listeners
 *
 * The control connection to frps is preserved — only proxy tunnels are recycled.
 */
/**
 * @brief Callback for health check state transitions.
 *
 * When a proxy recovers from unhealthy to healthy, re-register it with frps.
 */
static void health_check_result_cb(struct proxy_service *ps, int healthy, void *ctx)
{
	(void)ctx;

	if (!ps)
		return;

	if (healthy) {
		/* Proxy recovered - re-register with frps */
		if (is_xfrpc_connected()) {
			debug(LOG_INFO, "Proxy [%s] recovered, re-registering with server", ps->proxy_name);
			send_new_proxy(ps);
		}
	}
}

void reload_xfrpc_config(void)
{
	const char *config_file = get_config_file();
	if (!config_file) {
		debug(LOG_ERR, "Hot-reload failed: no config file path");
		return;
	}

	debug(LOG_INFO, "=== SIGHUP received, reloading config from '%s' ===", config_file);

	/* 1. Stop health checks, visitors, and proxy tunnels */
	health_check_stop_all();
	free_all_visitor_instances();
	free_all_visitor_confs();
	clear_all_proxy_client();

	/* 2. Free old config structures */
	free_all_proxy_services();
	free_common_config();

	/* 3. Reload config from file */
	load_config(config_file);
	metrics_server_stop();
	if (metrics_server_start(main_ctl ? main_ctl->connect_base : NULL) < 0)
		debug(LOG_ERR, "Failed to restart metricsServer after reload");

	/* 4. Reconnect cleanly with updated config (rebuilds mux streams & proxies) */
	trigger_reconnect();

	debug(LOG_INFO, "=== Hot-reload complete ===");
}

/**
 * @brief Periodic timer callback that checks for pending SIGHUP reload.
 *
 * Runs every 500ms to minimize signal-to-reload latency while keeping
 * overhead negligible.
 */
static void reload_check_timer_cb(evutil_socket_t fd, short what, void *ctx)
{
	(void)fd; (void)what;

	if (check_reload_flag()) {
		clear_reload_flag();
		reload_xfrpc_config();
	}

	/* Re-arm the timer for the next check */
	if (main_ctl && main_ctl->reload_timer) {
		struct timeval tv = {0, 500 * 1000}; /* 500ms */
		evtimer_add(main_ctl->reload_timer, &tv);
	}
}

void close_main_control()
{
	if (!main_ctl) {
		debug(LOG_ERR, "main_ctl is NULL");
		return;
	}

	// Clean up resources and state
	clear_main_control();

	// Free event bases
	if (main_ctl->connect_base) {
		if (main_ctl->dnsbase) {
			evdns_base_free(main_ctl->dnsbase, 0);
			main_ctl->dnsbase = NULL;
		}

		event_base_free(main_ctl->connect_base);
		main_ctl->connect_base = NULL;
	}

	// Cleanup TLS context
	tls_cleanup();

	// Free the main control structure
	free_main_control();
}

void run_control() 
{
	/* Reconnect loop: when reconnect_timer_cb fires, it sets
	 * g_reconnect_requested and breaks the event loop.  We then
	 * re-enter start_base_connect + event_base_dispatch. */
	do {
		g_reconnect_requested = 0;
		start_base_connect();

		/* Run the event loop — blocks until event_base_loopbreak() */
		if (main_ctl && main_ctl->connect_base) {
			event_base_dispatch(main_ctl->connect_base);
		}
	} while (g_reconnect_requested);
}

