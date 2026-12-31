// SPDX-License-Identifier: GPL-3.0-only
#include "metrics.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <event2/http.h>
#include <event2/buffer.h>

#include "config.h"
#include "control.h"
#include "debug.h"

static struct evhttp *metrics_http;
static uint64_t bytes_tx;
static uint64_t bytes_rx;
static uint64_t active_clients;

static void metrics_reply(struct evhttp_request *req, void *arg)
{
	(void)arg;
	struct common_conf *conf = get_common_config();
	struct evbuffer *body = evbuffer_new();
	if (!body) {
		evhttp_send_error(req, HTTP_SERVUNAVAIL, "metrics unavailable");
		return;
	}

	evbuffer_add_printf(body,
		"# TYPE xfrpc_up gauge\n"
		"xfrpc_up %d\n"
		"# TYPE xfrpc_active_clients gauge\n"
		"xfrpc_active_clients %" PRIu64 "\n"
		"# TYPE xfrpc_bytes_sent_total counter\n"
		"xfrpc_bytes_sent_total %" PRIu64 "\n"
		"# TYPE xfrpc_bytes_received_total counter\n"
		"xfrpc_bytes_received_total %" PRIu64 "\n"
		"# TYPE xfrpc_wire_protocol gauge\n"
		"xfrpc_wire_protocol{version=\"%s\"} 1\n",
		get_xfrpc_status() ? 1 : 0, active_clients, bytes_tx, bytes_rx,
		(conf && conf->wire_protocol) ? conf->wire_protocol : "v1");
	evhttp_add_header(evhttp_request_get_output_headers(req),
			  "Content-Type", "text/plain; version=0.0.4");
	evhttp_send_reply(req, HTTP_OK, "OK", body);
	evbuffer_free(body);
}

static void health_reply(struct evhttp_request *req, void *arg)
{
	(void)arg;
	if (!get_xfrpc_status()) {
		evhttp_send_error(req, HTTP_SERVUNAVAIL, "not connected");
		return;
	}
	struct evbuffer *body = evbuffer_new();
	if (!body) {
		evhttp_send_error(req, HTTP_SERVUNAVAIL, "health unavailable");
		return;
	}
	evbuffer_add_printf(body, "ok\n");
	evhttp_send_reply(req, HTTP_OK, "OK", body);
	evbuffer_free(body);
}

int metrics_server_start(struct event_base *base)
{
	struct common_conf *conf = get_common_config();
	if (!base || !conf || conf->metrics_server_port <= 0)
		return 0;

	metrics_http = evhttp_new(base);
	if (!metrics_http) {
		debug(LOG_ERR, "metricsServer: failed to create HTTP server");
		return -1;
	}
	evhttp_set_cb(metrics_http, "/metrics", metrics_reply, NULL);
	evhttp_set_cb(metrics_http, "/healthz", health_reply, NULL);
	const char *addr = (conf->metrics_server_addr && *conf->metrics_server_addr) ?
		conf->metrics_server_addr : "127.0.0.1";
	if (evhttp_bind_socket(metrics_http, addr, conf->metrics_server_port) != 0) {
		debug(LOG_ERR, "metricsServer: failed to bind %s:%d", addr,
		      conf->metrics_server_port);
		evhttp_free(metrics_http);
		metrics_http = NULL;
		return -1;
	}
	debug(LOG_INFO, "metricsServer listening on %s:%d", addr,
	      conf->metrics_server_port);
	return 0;
}

void metrics_server_stop(void)
{
	if (metrics_http) {
		evhttp_free(metrics_http);
		metrics_http = NULL;
	}
}

void metrics_record_client_tx(size_t bytes) { bytes_tx += bytes; }
void metrics_record_client_rx(size_t bytes) { bytes_rx += bytes; }
void metrics_client_opened(void) { active_clients++; }
void metrics_client_closed(void) { if (active_clients > 0) active_clients--; }
uint64_t metrics_bytes_tx(void) { return bytes_tx; }
uint64_t metrics_bytes_rx(void) { return bytes_rx; }
uint64_t metrics_active_clients(void) { return active_clients; }
