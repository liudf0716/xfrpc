
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <assert.h>

#include <syslog.h>

#include <event2/event.h>

#include "commandline.h"
#include "client.h"
#include "config.h"
#include "uthash.h"
#include "control.h"
#include "debug.h"
#include "xfrpc.h"
#include "crypto.h"
#include "msg.h"
#include "utils.h"
#include "tcp_redir.h"

#include "plugins/youtubedl.h"
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
#include "plugins/telnetd.h"
#endif
#include "plugins/instaloader.h"
#include "plugins/httpd.h"

/**
 * @brief Starts local services based on proxy service configurations
 * 
 * Iterates through all configured proxy services and starts the corresponding
 * local services based on their plugin types:
 * - telnetd: Starts a simple telnet daemon
 * - instaloader: Starts Instagram downloader service
 * - youtubedl: Starts YouTube downloader service
 * - instaloader_redir: Starts TCP redirection service
 * - httpd: Starts HTTP daemon service
 */
static void start_xfrpc_local_service(void)
{
	struct proxy_service *ps, *ps_tmp;
	struct proxy_service *all_ps = get_all_proxy_services();

	HASH_ITER(hh, all_ps, ps, ps_tmp) {
		if (!ps->plugin)
			continue;

		if (strcmp(ps->plugin, "telnetd") == 0) {
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
			simple_telnetd_start_addr(ps->local_ip, ps->local_port);
#else
			debug(LOG_ERR, "plugin 'telnetd' is disabled at build time; rebuild with -DENABLE_UNSAFE_PLUGINS=ON");
#endif
		} else if (strcmp(ps->plugin, "instaloader") == 0) {
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
			start_instaloader_service(ps->local_port);
#else
			debug(LOG_ERR, "plugin 'instaloader' is disabled at build time; rebuild with -DENABLE_UNSAFE_PLUGINS=ON");
#endif
		} else if (strcmp(ps->plugin, "youtubedl") == 0) {
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
			start_youtubedl_service(ps->local_port);
#else
			debug(LOG_ERR, "plugin 'youtubedl' is disabled at build time; rebuild with -DENABLE_UNSAFE_PLUGINS=ON");
#endif
		} else if (strcmp(ps->plugin, "instaloader_redir") == 0) {
			start_tcp_redir_service(ps);
		} else if (strcmp(ps->plugin, "httpd") == 0) {
			start_httpd_service(ps);
		} else if (strcmp(ps->plugin, "unix_domain_socket") == 0) {
			/* UDS connections are handled dynamically on demand */
			continue;
		} else if (strcmp(ps->plugin, "https2http") == 0) {
			/* https2http terminates TLS per work connection on demand */
			continue;
		} else {
			debug(LOG_ERR, "start_xfrpc_local_service: unknown plugin %s", ps->plugin);
		}
	}
}

void stop_reloadable_local_services(void)
{
	stop_tcp_redir_services();
	stop_httpd_service();
}

void start_reloadable_local_services(void)
{
	struct proxy_service *ps, *ps_tmp;
	struct proxy_service *all_ps = get_all_proxy_services();

	HASH_ITER(hh, all_ps, ps, ps_tmp) {
		if (!ps->plugin)
			continue;
		if (strcmp(ps->plugin, "instaloader_redir") == 0) {
			start_tcp_redir_service(ps);
		} else if (strcmp(ps->plugin, "httpd") == 0) {
			start_httpd_service(ps);
		}
	}
}

/**
 * @brief Main event loop for xfrpc
 * 
 * Initializes and runs the main control loop:
 * 1. Starts all configured local services
 * 2. Initializes main control
 * 3. Runs the control loop
 * 4. Cleans up on exit
 */
void xfrpc_loop(void)
{
	start_xfrpc_local_service();
	init_main_control();
	run_control();
	stop_reloadable_local_services();
	close_main_control();
	free_all_proxy_services(); /* Clean up all proxy service configurations */
	free_common_config();      /* Clean up common configuration */
}
