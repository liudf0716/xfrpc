// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/types.h>
#include <pwd.h>
#include <glob.h>
#include <libgen.h>

#include "ini.h"
#include "toml_parser.h"
#include "uthash.h"
#include "config.h"
#include "visitor.h"
#include "client.h"
#include "debug.h"
#include "msg.h"
#include "utils.h"
#include "version.h"
#include "plugins/https2http.h"

/**
 * @brief Array of valid proxy service types supported by the application
 */
static const char *valid_types[] = {
	"tcp",
	"udp", 
	"socks5",
	"http",
	"https",
	"tcpmux",
	"stcp",
	"xtcp",
	"sudp",
	NULL
};

/**
 * @brief Global configuration structures
 */
static struct common_conf    *c_conf;    /* Common configuration settings */
static struct proxy_service *all_ps;     /* Hash table of all proxy services */

/**
 * @brief Gets the common configuration settings
 * @return struct common_conf* Pointer to common configuration structure
 */
struct common_conf *get_common_config(void)
{
	return c_conf;
}

/**
 * @brief Frees memory used by common configuration
 *
 * Deallocates memory for:
 * - Server address
 * - Authentication token
 */
void free_common_config(void)
{
	if (!c_conf)
		return;
	SAFE_FREE(c_conf->server_addr);
	SAFE_FREE(c_conf->auth_token);
	SAFE_FREE(c_conf->auth_method);
	SAFE_FREE(c_conf->oidc_client_id);
	SAFE_FREE(c_conf->oidc_client_secret);
	SAFE_FREE(c_conf->oidc_audience);
	SAFE_FREE(c_conf->oidc_scope);
	SAFE_FREE(c_conf->oidc_token_endpoint_url);
	SAFE_FREE(c_conf->oidc_trusted_ca_file);
	SAFE_FREE(c_conf->oidc_proxy_url);
	SAFE_FREE(c_conf->tls_cert_file);
	SAFE_FREE(c_conf->tls_key_file);
	SAFE_FREE(c_conf->tls_trusted_ca_file);
	SAFE_FREE(c_conf->tls_server_name);
	SAFE_FREE(c_conf->user);
	SAFE_FREE(c_conf->start_proxies);
	SAFE_FREE(c_conf->nat_hole_stun_server);
	SAFE_FREE(c_conf->connect_server_local_ip);
	SAFE_FREE(c_conf->proxy_url);
	SAFE_FREE(c_conf->auth_additional_scopes);
	SAFE_FREE(c_conf->log_to);
	SAFE_FREE(c_conf->log_level);
	SAFE_FREE(c_conf->protocol);
	SAFE_FREE(c_conf->wire_protocol);
	SAFE_FREE(c_conf);
}

static int is_true(const char *val)
{
	return (val && (strcmp(val, "true") == 0 || strcmp(val, "1") == 0));
}

static void dup_set_string(char **field, const char *value, int require_nonnull)
{
	SAFE_FREE(*field);
	*field = strdup(value);
	if (require_nonnull)
		assert(*field);
}

struct str_field_map {
	const char *key;
	size_t offset;
	int require_nonnull;
};

struct int_field_map {
	const char *key;
	size_t offset;
};

static int apply_str_map_kv(void *base, const struct str_field_map *map, size_t n,
                            const char *key, const char *val)
{
	for (size_t i = 0; i < n; i++) {
		if (strcmp(key, map[i].key) == 0) {
			dup_set_string((char **)((char *)base + map[i].offset), val, map[i].require_nonnull);
			return 1;
		}
	}
	return 0;
}

static int apply_int_map_kv(void *base, const struct int_field_map *map, size_t n,
                            const char *key, const char *val)
{
	for (size_t i = 0; i < n; i++) {
		if (strcmp(key, map[i].key) == 0) {
			*(int *)((char *)base + map[i].offset) = atoi(val);
			return 1;
		}
	}
	return 0;
}

static char *trim_ws_inplace(char *s)
{
	while (*s == ' ' || *s == '\t')
		s++;
	size_t len = strlen(s);
	while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
		s[--len] = '\0';
	return s;
}

static void disable_tcp_mux_for_quic(void)
{
	if (c_conf->protocol && strcmp(c_conf->protocol, "quic") == 0 && c_conf->tcp_mux) {
		debug(LOG_INFO, "QUIC protocol: disabling tcp_mux (QUIC provides native mux)");
		c_conf->tcp_mux = 0;
	}
}

/**
 * @brief Validates if a proxy type string is supported
 *
 * @param val Type string to validate
 * @return const char* Returns the valid type string or NULL if invalid
 */
static const char *get_valid_type(const char *val)
{
	if (!val) {
		return NULL;
	}

	for (int i = 0; valid_types[i]; i++) {
		if (strcmp(val, valid_types[i]) == 0) {
			return valid_types[i];
		}
	}

	return NULL;
}

/**
 * @brief Dumps the common configuration settings to debug log
 * 
 * Outputs the following common configuration parameters:
 * - Server address
 * - Server port
 * - Authentication token
 * - Heartbeat interval
 * - Heartbeat timeout
 *
 * @note Does nothing if c_conf is NULL
 */
static void dump_common_conf(void)
{
	if (!c_conf) {
		debug(LOG_ERR, "Error: c_conf is NULL");
		return;
	}

	debug(LOG_DEBUG, "Section[common]: {server_addr:%s, server_port:%d, auth_token:%s, interval:%d, timeout:%d, tls:%d}",
		c_conf->server_addr, 
		c_conf->server_port, 
		c_conf->auth_token, 
		c_conf->heartbeat_interval, 
		c_conf->heartbeat_timeout,
		c_conf->tls_enable);

	if (c_conf->tls_enable) {
		debug(LOG_DEBUG, "  TLS: {ca:%s, cert:%s, key:%s, server_name:%s}",
			c_conf->tls_trusted_ca_file ? c_conf->tls_trusted_ca_file : "(default)",
			c_conf->tls_cert_file ? c_conf->tls_cert_file : "(none)",
			c_conf->tls_key_file ? c_conf->tls_key_file : "(none)",
			c_conf->tls_server_name ? c_conf->tls_server_name : "(auto)");
	}
}

/**
 * @brief Dumps configuration details for a single proxy service
 *
 * @param index Index number of the proxy service being dumped
 * @param ps Pointer to proxy service structure to dump
 *
 * This function:
 * 1. Sets default proxy type to "tcp" if none specified
 * 2. Creates data proxy service if type is "ftp"
 * 3. Validates proxy configuration
 * 4. Logs proxy service details including:
 *    - Name, port, type
 *    - Encryption/compression settings
 *    - Domain configurations
 *    - HTTP settings
 *
 * @note Exits program if proxy validation fails
 */
static void dump_proxy_service(const int index, struct proxy_service *ps)
{
	if (!ps)
		return;
	
	// Set default type
	if (!ps->proxy_type) {
		ps->proxy_type = strdup("tcp");
		assert(ps->proxy_type);
	}

	// Validate configuration
	if (!validate_proxy(ps)) {
		debug(LOG_ERR, "Error: validate_proxy failed");
		exit(-1);
	}

	// Log proxy service details
	debug(LOG_DEBUG, 
		"Proxy service %d: {name:%s, local_port:%d, type:%s, use_encryption:%d, "
		"use_compression:%d, custom_domains:%s, subdomain:%s, locations:%s, "
		"host_header_rewrite:%s, http_user:%s, http_pwd:%s}",
		index,
		ps->proxy_name,
		ps->local_port,
		ps->proxy_type,
		ps->use_encryption,
		ps->use_compression,
		ps->custom_domains,
		ps->subdomain,
		ps->locations,
		ps->host_header_rewrite,
		ps->http_user,
		ps->http_pwd);

	// Log tcpmux-specific fields
	if (ps->proxy_type && strcmp(ps->proxy_type, "tcpmux") == 0) {
		debug(LOG_DEBUG,
			"  TCPMux: {multiplexer:%s, route_by_http_user:%s}",
			ps->multiplexer ? ps->multiplexer : "httpconnect (default)",
			ps->route_by_http_user ? ps->route_by_http_user : "(none)");
	}

	// Log stcp/xtcp/sudp-specific fields
	if (ps->proxy_type && (strcmp(ps->proxy_type, "stcp") == 0 ||
			strcmp(ps->proxy_type, "xtcp") == 0 ||
			strcmp(ps->proxy_type, "sudp") == 0)) {
		debug(LOG_DEBUG,
			"  STCP: {sk:%s, allow_users:%s}",
			ps->sk ? "****" : "(none)",
			ps->allow_users ? ps->allow_users : "(any)");
	}

	// Log health check configuration
	if (ps->health_check_type) {
		debug(LOG_DEBUG,
			"  HealthCheck: {type:%s, url:%s, interval:%ds, timeout:%ds, max_failed:%d}",
			ps->health_check_type,
			ps->health_check_url ? ps->health_check_url : "/",
			ps->health_check_interval,
			ps->health_check_timeout,
			ps->health_check_max_failed);
	}
}

/**
 * @brief Dumps debug information for all configured proxy services
 *
 * Iterates through all configured proxy services and prints their configuration
 * details to the debug log. Each proxy service is numbered sequentially starting
 * from 0.
 *
 * Uses the HASH_ITER macro from uthash to safely iterate through the hash table
 * of proxy services. For each service, calls dump_proxy_service() to output its
 * configuration details.
 *
 * @note Requires the all_ps global variable to be properly initialized
 * @see dump_proxy_service() for details on what information is logged
 */
static void dump_all_ps(void)
{
	struct proxy_service *ps = NULL;
	struct proxy_service *tmp = NULL;
	int index = 0;
	
	HASH_ITER(hh, all_ps, ps, tmp) {
		dump_proxy_service(index++, ps);
	}
}

/**
 * @brief Creates and initializes a new proxy service structure
 *
 * @param name The name of the proxy service to create
 * @return struct proxy_service* Pointer to newly created proxy service, NULL if name is invalid
 *
 * This function:
 * 1. Allocates memory for a new proxy service structure
 * 2. Initializes all fields to NULL or 0
 * 3. Sets the proxy name to the provided name parameter
 *
 * Fields initialized include:
 * - Basic proxy settings (name, type, ports)
 * - HTTP/HTTPS specific settings (domains, auth)
 * - Group settings
 * - Plugin settings
 *
 * @note Uses assert() to verify memory allocations
 * @note Caller is responsible for freeing returned structure
 */
static struct proxy_service *new_proxy_service(const char *name)
{
	if (!name) {
		return NULL;
	}

	// Allocate and verify memory (calloc zeros all fields)
	struct proxy_service *ps = calloc(1, sizeof(struct proxy_service));
	assert(ps);
	assert(c_conf);

	// Initialize required fields
	ps->proxy_name = strdup(name);
	assert(ps->proxy_name);

	// Set non-zero defaults
	ps->service_type = NO_XDPI;
	ps->health_check_interval = 10;
	ps->health_check_timeout = 3;
	ps->health_check_max_failed = 1;

	return ps;
}

// create a new proxy service with suffix "_ftp_data_proxy"
/**
 * @brief Validates proxy service configuration parameters
 *
 * @param ps Pointer to proxy service structure to validate
 * @return int Returns 1 if validation passes, 0 if validation fails
 *
 * Validates proxy configuration based on service type:
 * - Common checks: proxy name and type must exist
 * - Socks5: requires remote port
 * - TCP/UDP: requires local port and IP
 * - HTTP/HTTPS: requires local port, IP, and either custom domains or subdomain
 *
 * Error messages are logged for any validation failures.
 */
static int parse_local_addr(const char *addr, char **out_ip, int *out_port)
{
	if (!addr || !*addr) return -1;

	char *ip = NULL;
	int port = 0;

	if (addr[0] == '[') {
		/* Bracketed IPv6 address, e.g. [::1]:80 */
		const char *end_bracket = strchr(addr, ']');
		if (!end_bracket) return -1;
		ip = strndup(addr + 1, end_bracket - (addr + 1));
		if (*(end_bracket + 1) == ':') {
			const char *port_str = end_bracket + 2;
			for (const char *p = port_str; *p; p++) {
				if (!isdigit((unsigned char)*p)) {
					SAFE_FREE(ip);
					return -1;
				}
			}
			port = atoi(port_str);
		}
	} else {
		/* IPv4, hostname, or bare port */
		const char *colon = strrchr(addr, ':');
		if (colon) {
			if (colon > addr) {
				ip = strndup(addr, colon - addr);
			}
			const char *port_str = colon + 1;
			for (const char *p = port_str; *p; p++) {
				if (!isdigit((unsigned char)*p)) {
					SAFE_FREE(ip);
					return -1;
				}
			}
			port = atoi(port_str);
		} else {
			for (const char *p = addr; *p; p++) {
				if (!isdigit((unsigned char)*p)) {
					return -1;
				}
			}
			port = atoi(addr);
		}
	}

	if (port <= 0 || port > 65535) {
		SAFE_FREE(ip);
		return -1;
	}

	if (ip && out_ip) {
		SAFE_FREE(*out_ip);
		*out_ip = ip;
	} else {
		SAFE_FREE(ip);
	}

	if (out_port) {
		*out_port = port;
	}

	return 0;
}

static void process_plugin_conf(struct proxy_service *ps);

static int str_in_list(const char *val, const char *const *list)
{
	if (!val)
		return 0;
	for (size_t i = 0; list[i] != NULL; i++) {
		if (strcmp(val, list[i]) == 0)
			return 1;
	}
	return 0;
}

static int is_valid_host_header_rewrite(const char *hr)
{
	if (!hr)
		return 1;
	for (const char *p = hr; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= ' ' || c >= 127)
			return 0;
	}
	return 1;
}

static int validate_https2http_proxy(struct proxy_service *ps)
{
	if (ps->local_port == 0) {
		debug(LOG_ERR, "Proxy [%s] error: Plugin https2http requires local_port (or plugin_local_addr)", ps->proxy_name);
		return 0;
	}
	const char *hr = ps->plugin_host_header_rewrite ? ps->plugin_host_header_rewrite : ps->host_header_rewrite;
	if (!is_valid_host_header_rewrite(hr)) {
		debug(LOG_ERR, "Proxy [%s] error: Invalid character in hostHeaderRewrite [%s]", ps->proxy_name, hr);
		return 0;
	}
	if (https2http_init_service(ps) < 0) {
		debug(LOG_ERR, "Proxy [%s] error: Failed to initialize https2http SSL context", ps->proxy_name);
		return 0;
	}
	return 1;
}

static int is_supported_plugin_name(const char *plugin)
{
	static const char *const supported_plugins[] = {
		"http_proxy",
		"socks5",
		"static_file",
		"unix_domain_socket",
		"https2http",
		"https2https",
		"http2https",
		"tls2raw",
		"httpd",
		"instaloader_redir",
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
		"telnetd",
		"instaloader",
		"instaloader_client",
		"youtubedl",
#endif
		NULL
	};
	return str_in_list(plugin, supported_plugins);
}

static int validate_proxy_plugin(struct proxy_service *ps)
{
	if (ps->plugin && !is_supported_plugin_name(ps->plugin)) {
		debug(LOG_ERR, "Proxy [%s] error: Unsupported or disabled plugin [%s]",
		      ps->proxy_name, ps->plugin);
		return 0;
	}
	if (ps->plugin && strcmp(ps->plugin, "unix_domain_socket") == 0 && !ps->plugin_unix_path) {
		debug(LOG_ERR, "Proxy [%s] error: Plugin unix_domain_socket requires plugin_unix_path", ps->proxy_name);
		return 0;
	}
	if (ps->plugin && strcmp(ps->plugin, "static_file") == 0 && !ps->s_root_dir) {
		debug(LOG_ERR, "Proxy [%s] error: Plugin static_file requires plugin.localPath", ps->proxy_name);
		return 0;
	}
	if (is_https2http_proxy(ps))
		return validate_https2http_proxy(ps);
	return 1;
}

static int proxy_needs_local_endpoint(const struct proxy_service *ps)
{
	static const char *const no_endpoint_plugins[] = {
		"socks5", "http_proxy", "static_file", "telnetd",
		"httpd", "instaloader", "youtubedl", NULL
	};
	static const char *const endpoint_types[] = {
		"tcp", "udp", "http", "https", "tcpmux", "stcp", "xtcp", "sudp", NULL
	};

	if (is_uds_proxy(ps) || str_in_list(ps->plugin, no_endpoint_plugins))
		return 0;
	return str_in_list(ps->proxy_type, endpoint_types);
}

static int validate_proxy_domains(const struct proxy_service *ps, int is_tcpmux)
{
	if (ps->custom_domains && ps->subdomain) {
		debug(LOG_ERR, "Proxy [%s] error: custom_domains and subdomain cannot be set simultaneously",
			  ps->proxy_name);
		return 0;
	}
	if (!ps->custom_domains && !ps->subdomain) {
		debug(LOG_ERR, "Proxy [%s] error: either custom_domains or subdomain must be set%s",
			  ps->proxy_name, is_tcpmux ? " for tcpmux" : "");
		return 0;
	}
	return 1;
}

static int validate_proxy_type_rules(const struct proxy_service *ps)
{
	static const char *const domain_types[] = {"http", "https", NULL};
	static const char *const sk_types[] = {"stcp", "xtcp", "sudp", NULL};
	static const char *const basic_types[] = {"tcp", "udp", NULL};

	if (strcmp(ps->proxy_type, "socks5") == 0) {
		if (ps->remote_port == 0) {
			debug(LOG_ERR, "Proxy [%s] error: remote_port not found", ps->proxy_name);
			return 0;
		}
		return 1;
	}
	if (str_in_list(ps->proxy_type, domain_types))
		return validate_proxy_domains(ps, 0);
	if (strcmp(ps->proxy_type, "tcpmux") == 0)
		return validate_proxy_domains(ps, 1);
	if (str_in_list(ps->proxy_type, sk_types)) {
		if (!ps->sk) {
			debug(LOG_ERR, "Proxy [%s] error: sk (secret_key) must be set for %s",
				  ps->proxy_name, ps->proxy_type);
			return 0;
		}
		return 1;
	}
	if (!str_in_list(ps->proxy_type, basic_types)) {
		debug(LOG_ERR, "Proxy [%s] error: invalid proxy_type", ps->proxy_name);
		return 0;
	}
	return 1;
}

int validate_proxy(struct proxy_service *ps)
{
	if (!ps || !ps->proxy_name || !ps->proxy_type) {
		return 0;
	}

	if (strcmp(ps->proxy_type, "tcp") == 0) {
		process_plugin_conf(ps);
	} else if (strcmp(ps->proxy_type, "socks5") == 0 && ps->remote_port == 0) {
		ps->remote_port = DEFAULT_SOCKS5_PORT;
	}

	if (!validate_proxy_plugin(ps)) {
		return 0;
	}

	if (proxy_needs_local_endpoint(ps) && (ps->local_port == 0 || ps->local_ip == NULL)) {
		debug(LOG_ERR, "Proxy [%s] error: local_port or local_ip not found",
			  ps->proxy_name);
		return 0;
	}

	return validate_proxy_type_rules(ps);
}

/**
 * @brief Add a new system user and set their password
 *
 * @param username The username to create
 * @param password The password to set for the user
 * @return int Returns 0 on success, -1 on failure
 *
 * This function:
 * 1. Checks if the user already exists
 * 2. Creates a new user with home directory and bash shell
 * 3. Sets the user's password
 * 4. Adds the user to the sudo group
 *
 * @note Requires sudo privileges to execute commands
 * @warning Input parameters should be properly sanitized before calling
 */
static int add_user_and_set_password(const char *username, const char *password) 
{
	if (!username || !password) {
		debug(LOG_ERR, "Invalid username or password");
		return -1;
	}

	// Validate password: reject unsafe characters and enforce length limit
	size_t pwd_len = strlen(password);
	if (pwd_len > 128) {
		debug(LOG_ERR, "Password too long (max 128 characters)");
		return -1;
	}
	for (const char *p = password; *p; p++) {
		if (*p == '\n' || *p == '\r' || *p == ':' || *p == '\0') {
			debug(LOG_ERR, "Password contains unsafe characters");
			return -1;
		}
	}

	// Reject usernames or passwords containing shell-unsafe characters to
	// prevent command injection when they are embedded in shell commands.
	for (const char *p = username; *p; p++) {
		if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') {
			debug(LOG_ERR, "Username contains unsafe characters");
			return -1;
		}
	}

	// Verify user doesn't exist
	if (getpwnam(username) != NULL) {
		debug(LOG_ERR, "User %s already exists", username);
		return -1;
	}

	char cmd[256];
	int ret;

	/* On embedded systems (OpenWrt, etc.) the process typically runs as
	 * root directly and sudo is not installed.  Only prefix commands with
	 * "sudo" when we are *not* already root. */
	const char *sudo = (getuid() == 0) ? "" : "sudo ";

	// Create user
	snprintf(cmd, sizeof(cmd), "%suseradd -m -s /bin/bash %s", sudo, username);
	if ((ret = system(cmd)) != 0) {
		debug(LOG_ERR, "Failed to create user %s", username);
		return -1;
	}

	// Set password by piping "username:password\n" directly to chpasswd via
	// popen, avoiding any shell interpretation of the password string.
	char chpasswd_cmd[128];
	snprintf(chpasswd_cmd, sizeof(chpasswd_cmd), "%schpasswd", sudo);
	FILE *fp = popen(chpasswd_cmd, "w");
	if (!fp) {
		debug(LOG_ERR, "Failed to open chpasswd pipe for user %s", username);
		return -1;
	}
	fprintf(fp, "%s:%s\n", username, password);
	ret = pclose(fp);
	if (ret != 0) {
		debug(LOG_ERR, "Failed to set password for user %s", username);
		return -1;
	}

	// Add to sudo group (skip if already root — no group to add to)
	if (getuid() != 0) {
		snprintf(cmd, sizeof(cmd), "%susermod -aG sudo %s", sudo, username);
		if ((ret = system(cmd)) != 0) {
			debug(LOG_ERR, "Failed to add user %s to sudo group", username);
			return -1;
		}
	}

	debug(LOG_DEBUG, "User %s added successfully", username);
	return 0;
}

// Common defaults structure
static struct plugin_defaults {
	const char *name;
	int local_port;
	int remote_port;
	const char *local_ip;
} plugins[] = {
#ifdef XFRPC_ENABLE_UNSAFE_PLUGINS
	{"telnetd", XFRPC_PLUGIN_TELNETD_PORT, 0, "127.0.0.1"},
	{"instaloader", XFRPC_PLUGIN_INSTALOADER_PORT, XFRPC_PLUGIN_INSTALOADER_REMOTE_PORT, "127.0.0.1"},
	{"instaloader_client", XFRPC_PLUGIN_INSTALOADER_PORT, XFRPC_PLUGIN_INSTALOADER_REMOTE_PORT, "0.0.0.0"},
	{"youtubedl", XFRPC_PLUGIN_YOUTUBEDL_PORT, XFRPC_PLUGIN_YOUTUBEDL_REMOTE_PORT, "127.0.0.1"},
#endif
	{"httpd", XFRPC_PLUGIN_HTTPD_PORT, XFRPC_PLUGIN_HTTPD_REMOTE_PORT, "127.0.0.1"},
	{"unix_domain_socket", 0, 0, "127.0.0.1"},
	{"https2http", 80, 0, "127.0.0.1"},
	{NULL, 0, 0, NULL}
};

/**
 * @brief Process plugin-specific configuration settings
 *
 * @param ps Pointer to proxy service structure containing plugin configuration
 * 
 * This function handles configuration for supported plugins:
 * - telnetd: Telnet daemon plugin
 * - instaloader: Instagram downloader service
 * - instaloader_client: Instagram downloader client
 * - youtubedl: YouTube downloader service
 * - httpd: HTTP server plugin
 *
 * For each plugin it sets default values for:
 * - Local port
 * - Remote port (if applicable) 
 * - Local IP address
 * - Additional plugin-specific settings
 *
 * @note Will exit early if ps is NULL or no plugin is specified
 */
static void process_plugin_conf(struct proxy_service *ps) 
{
	if (!ps || !ps->plugin)
		return;

	// Find matching plugin configuration
	for (int i = 0; plugins[i].name != NULL; i++) {
		if (strcmp(ps->plugin, plugins[i].name) == 0) {
			if (ps->local_port == 0)
				ps->local_port = plugins[i].local_port;
			if (ps->local_ip == NULL)
				ps->local_ip = strdup(plugins[i].local_ip);
			if (plugins[i].remote_port && ps->remote_port == 0)
				ps->remote_port = plugins[i].remote_port;

			// Plugin-specific additional configuration
			if (strcmp(plugins[i].name, "unix_domain_socket") == 0) {
				/* UDS plugin: no local_port needed, uses plugin_unix_path */
				if (!ps->plugin_unix_path) {
					/* May not be parsed yet if 'plugin' appears before 'plugin_unix_path' */
					debug(LOG_DEBUG, "Plugin unix_domain_socket pending plugin_unix_path");
				}
			} else if (strcmp(plugins[i].name, "telnetd") == 0) {
				if (ps->plugin_user && ps->plugin_pwd) {
					add_user_and_set_password(ps->plugin_user, ps->plugin_pwd);
				}
			} else if (strcmp(plugins[i].name, "httpd") == 0) {
				if (ps->s_root_dir == NULL)
					ps->s_root_dir = strdup("/var/www/html");
			} else if (strcmp(plugins[i].name, "https2http") == 0) {
				/* plugin_host_header_rewrite can default to host_header_rewrite if unset */
				if (!ps->plugin_host_header_rewrite && ps->host_header_rewrite) {
					ps->plugin_host_header_rewrite = strdup(ps->host_header_rewrite);
				}
			}
			return;
		}
	}

	if (!is_supported_plugin_name(ps->plugin))
		debug(LOG_INFO, "plugin %s is not supported", ps->plugin);
}

static enum xdpi_service_type convert_service_type(const char *value)
{
	if (strcmp(value, "ssh") == 0) {
		return SERVICE_SSH;
	}
	else if (strcmp(value, "rdp") == 0) {
		return SERVICE_RDP;
	}
	else if (strcmp(value, "vnc") == 0) {
		return SERVICE_VNC;
	}
	else if (strcmp(value, "telnet") == 0) {
		return SERVICE_TELNET;
	}
	else if (strcmp(value, "http") == 0) {
		return SERVICE_HTTP;
	}
	else if (strcmp(value, "https") == 0) {
		return SERVICE_HTTPS;
	}
	else if (strcmp(value, "mstsc") == 0) {
		return SERVICE_MSTSC;
	}
	
	return NO_XDPI;
}

/**
 * @brief Handles parsing of proxy service configuration sections
 *
 * @param user User data pointer (unused)
 * @param sect Section name from config file
 * @param nm Parameter name
 * @param value Parameter value
 * @return int Returns 1 if parameter was handled, 0 otherwise
 *
 * This function processes configuration parameters for proxy services including:
 * - Basic settings (type, ports, encryption)
 * - HTTP/HTTPS specific settings (domains, auth)
 * - Plugin configurations
 * - Group settings
 */
static int proxy_service_handler(void *user, const char *sect, const char *nm, const char *value)
{
	// Skip common section
	if (strcmp(sect, "common") == 0) {
		return 0;
	}

	// Route visitor sections (must match parse_visitor_section naming: *visitor*:name)
	const char *colon = strchr(sect, ':');
	const char *vmarker = strstr(sect, "visitor");
	if (colon && vmarker && vmarker < colon) {
		return parse_visitor_section(sect, nm, value);
	}

	// Strip "proxy:" prefix if present (e.g., [proxy:stcp_ssh] -> stcp_ssh)
	const char *proxy_name = sect;
	if (strncmp(sect, "proxy:", 6) == 0) {
		proxy_name = sect + 6;
		if (*proxy_name == '\0') {
			debug(LOG_ERR, "Empty proxy name after 'proxy:' prefix");
			return 0;
		}
	}

	// Find or create proxy service
	struct proxy_service *ps = NULL;
	HASH_FIND_STR(all_ps, proxy_name, ps);
	if (!ps) {
		ps = new_proxy_service(proxy_name);
		if (!ps) {
			debug(LOG_ERR, "Failed to create proxy service");
			exit(EXIT_FAILURE);
		}
		HASH_ADD_KEYPTR(hh, all_ps, ps->proxy_name, strlen(ps->proxy_name), ps);
	}

	static const struct str_field_map ini_ps_str_map[] = {
		{"local_ip", offsetof(struct proxy_service, local_ip), 1},
		{"bind_addr", offsetof(struct proxy_service, bind_addr), 1},
		{"http_user", offsetof(struct proxy_service, http_user), 1},
		{"http_pwd", offsetof(struct proxy_service, http_pwd), 1},
		{"request_headers", offsetof(struct proxy_service, request_headers), 1},
		{"response_headers", offsetof(struct proxy_service, response_headers), 1},
		{"subdomain", offsetof(struct proxy_service, subdomain), 1},
		{"custom_domains", offsetof(struct proxy_service, custom_domains), 1},
		{"locations", offsetof(struct proxy_service, locations), 1},
		{"host_header_rewrite", offsetof(struct proxy_service, host_header_rewrite), 1},
		{"group", offsetof(struct proxy_service, group), 1},
		{"group_key", offsetof(struct proxy_service, group_key), 1},
		{"plugin", offsetof(struct proxy_service, plugin), 1},
		{"plugin_user", offsetof(struct proxy_service, plugin_user), 1},
		{"plugin_pwd", offsetof(struct proxy_service, plugin_pwd), 1},
		{"plugin_unix_path", offsetof(struct proxy_service, plugin_unix_path), 1},
		{"plugin_crt_path", offsetof(struct proxy_service, plugin_crt_path), 1},
		{"plugin_key_path", offsetof(struct proxy_service, plugin_key_path), 1},
		{"plugin_host_header_rewrite", offsetof(struct proxy_service, plugin_host_header_rewrite), 1},
		{"root_dir", offsetof(struct proxy_service, s_root_dir), 1},
		{"multiplexer", offsetof(struct proxy_service, multiplexer), 1},
		{"route_by_http_user", offsetof(struct proxy_service, route_by_http_user), 1},
		{"sk", offsetof(struct proxy_service, sk), 1},
		{"allow_users", offsetof(struct proxy_service, allow_users), 1},
		{"health_check_type", offsetof(struct proxy_service, health_check_type), 1},
		{"health_check_url", offsetof(struct proxy_service, health_check_url), 1},
	};
	static const struct int_field_map ini_ps_int_map[] = {
		{"local_port", offsetof(struct proxy_service, local_port)},
		{"remote_port", offsetof(struct proxy_service, remote_port)},
		{"health_check_interval", offsetof(struct proxy_service, health_check_interval)},
		{"health_check_timeout", offsetof(struct proxy_service, health_check_timeout)},
		{"health_check_max_failed", offsetof(struct proxy_service, health_check_max_failed)},
	};

	if (strcmp(nm, "type") == 0) {
		if (!get_valid_type(value)) {
			debug(LOG_ERR, "Unsupported proxy type: %s", value);
			exit(EXIT_FAILURE);
		}
		dup_set_string(&ps->proxy_type, value, 1);
	} else if (apply_str_map_kv(ps, ini_ps_str_map, sizeof(ini_ps_str_map)/sizeof(ini_ps_str_map[0]), nm, value)) {
		return 1;
	} else if (apply_int_map_kv(ps, ini_ps_int_map, sizeof(ini_ps_int_map)/sizeof(ini_ps_int_map[0]), nm, value)) {
		return 1;
	} else if (strcmp(nm, "use_encryption") == 0) {
		ps->use_encryption = is_true(value);
	} else if (strcmp(nm, "use_compression") == 0) {
		ps->use_compression = is_true(value);
	} else if (strcmp(nm, "plugin_local_addr") == 0) {
		if (parse_local_addr(value, &ps->local_ip, &ps->local_port) < 0) {
			debug(LOG_ERR, "Proxy [%s] error: Invalid plugin_local_addr [%s]", ps->proxy_name, value);
		}
	} else if (strcmp(nm, "service_type") == 0) {
		ps->service_type = convert_service_type(value);
	} else if (strcmp(nm, "start_time") == 0 || strcmp(nm, "end_time") == 0) {
		int hour = atoi(value);
		if (hour < 0 || hour > 23) {
			debug(LOG_ERR, "Invalid %s value: %s", nm, value);
			exit(EXIT_FAILURE);
		}
		if (nm[0] == 's') ps->start_time = hour;
		else ps->end_time = hour;
	} else {
		debug(LOG_ERR, "Unknown option %s in section %s", nm, sect);
		return 0;
	}

	return 1;
}

static int common_handler(void *user, const char *section, const char *name, const char *value)
{
	struct common_conf *config = (struct common_conf *)user;
	if (strcmp(section, "common") != 0)
		return 1;

	static const struct str_field_map ini_common_str_map[] = {
		{"server_addr", offsetof(struct common_conf, server_addr), 1},
		{"token", offsetof(struct common_conf, auth_token), 1},
		{"protocol", offsetof(struct common_conf, protocol), 0},
		{"tls_cert_file", offsetof(struct common_conf, tls_cert_file), 0},
		{"tls_key_file", offsetof(struct common_conf, tls_key_file), 0},
		{"tls_trusted_ca_file", offsetof(struct common_conf, tls_trusted_ca_file), 0},
		{"tls_server_name", offsetof(struct common_conf, tls_server_name), 0},
		{"user", offsetof(struct common_conf, user), 0},
		{"auth_method", offsetof(struct common_conf, auth_method), 0},
		{"oidc_client_id", offsetof(struct common_conf, oidc_client_id), 0},
		{"oidc_client_secret", offsetof(struct common_conf, oidc_client_secret), 0},
		{"oidc_audience", offsetof(struct common_conf, oidc_audience), 0},
		{"oidc_scope", offsetof(struct common_conf, oidc_scope), 0},
		{"oidc_token_endpoint_url", offsetof(struct common_conf, oidc_token_endpoint_url), 0},
		{"oidc_trusted_ca_file", offsetof(struct common_conf, oidc_trusted_ca_file), 0},
	};
	static const struct int_field_map ini_common_int_map[] = {
		{"server_port", offsetof(struct common_conf, server_port)},
		{"heartbeat_interval", offsetof(struct common_conf, heartbeat_interval)},
		{"heartbeat_timeout", offsetof(struct common_conf, heartbeat_timeout)},
		{"quic_bind_port", offsetof(struct common_conf, quic_bind_port)},
	};

	if (apply_str_map_kv(config, ini_common_str_map, sizeof(ini_common_str_map)/sizeof(ini_common_str_map[0]), name, value)) {
		return 1;
	}
	if (apply_int_map_kv(config, ini_common_int_map, sizeof(ini_common_int_map)/sizeof(ini_common_int_map[0]), name, value)) {
		return 1;
	}
	if (strcmp(name, "wire_protocol") == 0) {
		dup_set_string(&config->wire_protocol, value, 0);
		if (strcmp(value, "v1") != 0 && strcmp(value, "v2") != 0) {
			debug(LOG_ERR, "INI: common.wire_protocol must be v1 or v2 (got %s)", value);
			exit(1);
		}
	} else if (strcmp(name, "tcp_mux") == 0) {
		config->tcp_mux = is_true(value);
	} else if (strcmp(name, "tls_enable") == 0) {
		config->tls_enable = is_true(value);
	} else if (strcmp(name, "disable_custom_tls_first_byte") == 0) {
		config->tls_disable_custom_first_byte = is_true(value);
	} else if (strcmp(name, "oidc_insecure_skip_verify") == 0) {
		config->oidc_insecure_skip_verify = is_true(value);
	}

	return 1;
}

/**
 * @brief Initializes common configuration with default values
 *
 * @param config Pointer to common_conf structure to initialize
 *
 * Default values set:
 * - server_addr: "0.0.0.0"
 * - server_port: 7000 
 * - heartbeat_interval: 30 seconds
 * - heartbeat_timeout: 90 seconds
 * - tcp_mux: enabled (1)
 * - is_router: disabled (0)
 *
 * @note Exits program if memory allocation fails (via assert)
 * @note Does nothing if config pointer is NULL
 */
static void init_common_conf(struct common_conf *config) {
	if (!config) {
		return;
	}

	// Set default values
	config->server_addr = strdup("127.0.0.1");
	assert(config->server_addr);
	
	config->server_port = 7000;
	config->heartbeat_interval = 30;
	config->heartbeat_timeout = 90;
	config->tcp_mux = 1;
	config->tls_enable = 0;
	config->protocol = strdup("tcp");
	config->wire_protocol = strdup("v1");
	config->quic_bind_port = 0;
	config->tls_cert_file = NULL;
	config->tls_key_file = NULL;
	config->tls_trusted_ca_file = NULL;
	config->tls_server_name = NULL;
	config->login_fail_exit = 0; /* INI default: stay alive on login failure; TOML sets 1 */
	config->start_proxies = NULL;
	config->nat_hole_stun_server = strdup("stun.easyvoip.com:3478");
	config->pool_count = 1;
	config->dial_server_timeout = 10;
	config->dial_server_keepalive = 7200;
	config->connect_server_local_ip = NULL;
	config->proxy_url = NULL;
	config->tls_disable_custom_first_byte = 1;
	config->auth_additional_scopes = NULL;
	config->udp_packet_size = 1500;
	config->log_to = NULL;
	config->log_level = NULL;
	config->log_max_days = 3;
	config->is_router = 0;
}

/**
 * @brief Parse frp bandwidth limit string (e.g. "1MB", "500KB", "1024B") to bytes/sec.
 */
static uint64_t parse_bandwidth_limit(const char *str)
{
	if (!str || !*str)
		return 0;
	char *end = NULL;
	double val = strtod(str, &end);
	if (val <= 0 || end == str)
		return 0;
	while (*end == ' ' || *end == '\t')
		end++;
	if (*end == '\0' || strcasecmp(end, "B") == 0)
		return (uint64_t)val;
	if (strcasecmp(end, "KB") == 0 || strcasecmp(end, "K") == 0)
		return (uint64_t)(val * 1024.0);
	if (strcasecmp(end, "MB") == 0 || strcasecmp(end, "M") == 0)
		return (uint64_t)(val * 1024.0 * 1024.0);
	if (strcasecmp(end, "GB") == 0 || strcasecmp(end, "G") == 0)
		return (uint64_t)(val * 1024.0 * 1024.0 * 1024.0);
	return 0;
}

/**
 * @brief Check if proxy/visitor name is allowed by c_conf->start_proxies (if set).
 */
static int is_name_in_start_list(const char *name)
{
	if (!c_conf || !c_conf->start_proxies || !*c_conf->start_proxies)
		return 1;
	if (!name)
		return 0;
	char *copy = strdup(c_conf->start_proxies);
	if (!copy)
		return 1;
	int found = 0;
	char *saveptr = NULL;
	for (char *tok = strtok_r(copy, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
		tok = trim_ws_inplace(tok);
		if (strcmp(tok, name) == 0) {
			found = 1;
			break;
		}
	}
	free(copy);
	return found;
}

/**
 * @brief Apply log.level / log.to settings to debugconf.
 */
static void apply_log_config(void)
{
	if (!c_conf)
		return;
	if (c_conf->log_level && !debugconf.cli_debuglevel_set) {
		if (strcasecmp(c_conf->log_level, "trace") == 0 ||
		    strcasecmp(c_conf->log_level, "debug") == 0) {
			debugconf.debuglevel = LOG_DEBUG;
		} else if (strcasecmp(c_conf->log_level, "info") == 0) {
			debugconf.debuglevel = LOG_INFO;
		} else if (strcasecmp(c_conf->log_level, "warn") == 0 ||
		           strcasecmp(c_conf->log_level, "warning") == 0) {
			debugconf.debuglevel = LOG_WARNING;
		} else if (strcasecmp(c_conf->log_level, "error") == 0) {
			debugconf.debuglevel = LOG_ERR;
		}
	}
	if (c_conf->log_to && strcmp(c_conf->log_to, "console") == 0) {
		debugconf.log_stderr = 1;
	}
}

/**
 * @brief Validates heartbeat configuration parameters
 *
 * Ensures heartbeat interval is positive and timeout is greater than interval.
 * Exits the program if validation fails.
 */
static void validate_heartbeat_config(void) {
	if (c_conf->heartbeat_interval <= 0) {
		debug(LOG_ERR, "Error: heartbeat_interval must be positive");
		exit(EXIT_FAILURE);
	}

	if (c_conf->heartbeat_timeout < c_conf->heartbeat_interval) {
		debug(LOG_ERR, "Error: heartbeat_timeout must be greater than heartbeat_interval");
		exit(EXIT_FAILURE);
	}
}

/**
 * @brief Checks if a file path has a .toml extension
 */
static int is_toml_file(const char *path)
{
	if (!path)
		return 0;
	const char *ext = strrchr(path, '.');
	return ext && strcmp(ext, ".toml") == 0;
}

/**
 * @brief Set a string field on a proxy_service, freeing any previous value
 */
static void load_toml_str_fields(void *sec, void *dst,
                                 const struct str_field_map *map, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		const char *v = toml_get(sec, map[i].key);
		if (v) {
			dup_set_string((char **)((char *)dst + map[i].offset), v, map[i].require_nonnull);
		}
	}
}

static void load_toml_int_fields(void *sec, void *dst,
                                 const struct int_field_map *map, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		const char *v = toml_get(sec, map[i].key);
		if (v) {
			*(int *)((char *)dst + map[i].offset) = atoi(v);
		}
	}
}

static void load_toml_common(struct toml_doc *doc)
{
	void *root = toml_find_array_section(doc, "", -1);
	if (!root) {
		debug(LOG_ERR, "TOML: no root section found");
		return;
	}

	static const struct str_field_map toml_common_str_map[] = {
		{"serverAddr", offsetof(struct common_conf, server_addr), 1},
		{"user", offsetof(struct common_conf, user), 0},
		{"start", offsetof(struct common_conf, start_proxies), 0},
		{"natHoleSTUNServer", offsetof(struct common_conf, nat_hole_stun_server), 0},
		{"auth.token", offsetof(struct common_conf, auth_token), 1},
		{"auth.additionalScopes", offsetof(struct common_conf, auth_additional_scopes), 0},
		{"auth.method", offsetof(struct common_conf, auth_method), 0},
		{"auth.oidc.clientID", offsetof(struct common_conf, oidc_client_id), 0},
		{"auth.oidc.clientSecret", offsetof(struct common_conf, oidc_client_secret), 0},
		{"auth.oidc.audience", offsetof(struct common_conf, oidc_audience), 0},
		{"auth.oidc.scope", offsetof(struct common_conf, oidc_scope), 0},
		{"auth.oidc.tokenEndpointURL", offsetof(struct common_conf, oidc_token_endpoint_url), 0},
		{"auth.oidc.trustedCaFile", offsetof(struct common_conf, oidc_trusted_ca_file), 0},
		{"transport.protocol", offsetof(struct common_conf, protocol), 0},
		{"transport.connectServerLocalIP", offsetof(struct common_conf, connect_server_local_ip), 0},
		{"transport.tls.certFile", offsetof(struct common_conf, tls_cert_file), 0},
		{"transport.tls.keyFile", offsetof(struct common_conf, tls_key_file), 0},
		{"transport.tls.trustedCaFile", offsetof(struct common_conf, tls_trusted_ca_file), 0},
		{"transport.tls.serverName", offsetof(struct common_conf, tls_server_name), 0},
		{"log.to", offsetof(struct common_conf, log_to), 0},
		{"log.level", offsetof(struct common_conf, log_level), 0},
	};
	static const struct int_field_map toml_common_int_map[] = {
		{"serverPort", offsetof(struct common_conf, server_port)},
		{"udpPacketSize", offsetof(struct common_conf, udp_packet_size)},
		{"transport.dialServerTimeout", offsetof(struct common_conf, dial_server_timeout)},
		{"transport.dialServerKeepalive", offsetof(struct common_conf, dial_server_keepalive)},
		{"transport.heartbeatInterval", offsetof(struct common_conf, heartbeat_interval)},
		{"transport.heartbeatTimeout", offsetof(struct common_conf, heartbeat_timeout)},
		{"quicBindPort", offsetof(struct common_conf, quic_bind_port)},
		{"log.maxDays", offsetof(struct common_conf, log_max_days)},
	};

	const char *v;
	c_conf->login_fail_exit = 1; /* frp TOML default is true */
	load_toml_str_fields(root, c_conf, toml_common_str_map,
	                     sizeof(toml_common_str_map) / sizeof(toml_common_str_map[0]));
	load_toml_int_fields(root, c_conf, toml_common_int_map,
	                     sizeof(toml_common_int_map) / sizeof(toml_common_int_map[0]));

	if ((v = toml_get(root, "loginFailExit")))
		c_conf->login_fail_exit = is_true(v);
	if ((v = toml_get(root, "auth.oidc.insecureSkipVerify")))
		c_conf->oidc_insecure_skip_verify = is_true(v);
	if (toml_get(root, "auth.oidc.proxyURL"))
		debug(LOG_INFO, "OIDC proxyURL is not yet supported, ignoring");

	if ((v = toml_get(root, "transport.wireProtocol"))) {
		dup_set_string(&c_conf->wire_protocol, v, 0);
		if (strcmp(v, "v1") != 0 && strcmp(v, "v2") != 0) {
			debug(LOG_ERR, "TOML: transport.wireProtocol must be v1 or v2 (got %s)", v);
			exit(1);
		}
	}
	if ((v = toml_get(root, "transport.tcpMux")))
		c_conf->tcp_mux = is_true(v);
	if ((v = toml_get(root, "transport.poolCount"))) {
		c_conf->pool_count = atoi(v);
		if (c_conf->pool_count < 0)
			c_conf->pool_count = 1;
	}
	if ((v = toml_get(root, "transport.proxyURL"))) {
		dup_set_string(&c_conf->proxy_url, v, 0);
		debug(LOG_WARNING, "transport.proxyURL (%s) is not yet supported for dialing frps, ignoring", v);
	} else if (getenv("http_proxy") && *getenv("http_proxy")) {
		dup_set_string(&c_conf->proxy_url, getenv("http_proxy"), 0);
	}
	if ((v = toml_get(root, "transport.tls.enable")))
		c_conf->tls_enable = is_true(v);
	if ((v = toml_get(root, "transport.tls.disableCustomTLSFirstByte")))
		c_conf->tls_disable_custom_first_byte = is_true(v);
	apply_log_config();
}

static void load_toml_proxies(struct toml_doc *doc)
{
	static const struct str_field_map toml_ps_str_map[] = {
		{"type", offsetof(struct proxy_service, proxy_type), 1},
		{"localIP", offsetof(struct proxy_service, local_ip), 1},
		{"bindAddr", offsetof(struct proxy_service, bind_addr), 1},
		{"transport.bandwidthLimitMode", offsetof(struct proxy_service, bandwidth_limit_mode), 1},
		{"transport.proxyProtocolVersion", offsetof(struct proxy_service, proxy_protocol_version), 1},
		{"customDomains", offsetof(struct proxy_service, custom_domains), 1},
		{"subdomain", offsetof(struct proxy_service, subdomain), 1},
		{"locations", offsetof(struct proxy_service, locations), 1},
		{"hostHeaderRewrite", offsetof(struct proxy_service, host_header_rewrite), 1},
		{"httpUser", offsetof(struct proxy_service, http_user), 1},
		{"httpPassword", offsetof(struct proxy_service, http_pwd), 1},
		{"loadBalancer.group", offsetof(struct proxy_service, group), 1},
		{"loadBalancer.groupKey", offsetof(struct proxy_service, group_key), 1},
		{"plugin.type", offsetof(struct proxy_service, plugin), 1},
		{"plugin.unixPath", offsetof(struct proxy_service, plugin_unix_path), 1},
		{"plugin.crtPath", offsetof(struct proxy_service, plugin_crt_path), 1},
		{"plugin.keyPath", offsetof(struct proxy_service, plugin_key_path), 1},
		{"plugin.hostHeaderRewrite", offsetof(struct proxy_service, plugin_host_header_rewrite), 1},
		{"plugin.stripPrefix", offsetof(struct proxy_service, plugin_strip_prefix), 1},
		{"plugin.localPath", offsetof(struct proxy_service, s_root_dir), 1},
		{"multiplexer", offsetof(struct proxy_service, multiplexer), 1},
		{"routeByHTTPUser", offsetof(struct proxy_service, route_by_http_user), 1},
		{"secretKey", offsetof(struct proxy_service, sk), 1},
		{"allowUsers", offsetof(struct proxy_service, allow_users), 1},
		{"healthCheck.type", offsetof(struct proxy_service, health_check_type), 1},
		{"healthCheck.path", offsetof(struct proxy_service, health_check_url), 1},
	};
	static const struct int_field_map toml_ps_int_map[] = {
		{"localPort", offsetof(struct proxy_service, local_port)},
		{"remotePort", offsetof(struct proxy_service, remote_port)},
		{"healthCheck.intervalSeconds", offsetof(struct proxy_service, health_check_interval)},
		{"healthCheck.timeoutSeconds", offsetof(struct proxy_service, health_check_timeout)},
		{"healthCheck.maxFailed", offsetof(struct proxy_service, health_check_max_failed)},
	};
	static const struct {
		const char *table_key;
		size_t offset;
	} toml_ps_table_map[] = {
		{"metadatas", offsetof(struct proxy_service, metadatas)},
		{"annotations", offsetof(struct proxy_service, annotations)},
		{"requestHeaders.set", offsetof(struct proxy_service, request_headers)},
		{"responseHeaders.set", offsetof(struct proxy_service, response_headers)},
		{"plugin.requestHeaders.set", offsetof(struct proxy_service, plugin_request_headers)},
	};

	int count = toml_count_array_sections(doc, "proxies");

	for (int i = 0; i < count; i++) {
		void *sec = toml_find_array_section(doc, "proxies", i);
		if (!sec)
			continue;

		const char *name = toml_get(sec, "name");
		if (!name) {
			debug(LOG_ERR, "TOML: proxies[%d] has no name", i);
			continue;
		}

		struct proxy_service *ps = new_proxy_service(name);
		if (!ps) {
			debug(LOG_ERR, "Failed to create proxy service for %s", name);
			continue;
		}

		const char *v;
		load_toml_str_fields(sec, ps, toml_ps_str_map,
		                     sizeof(toml_ps_str_map) / sizeof(toml_ps_str_map[0]));
		load_toml_int_fields(sec, ps, toml_ps_int_map,
		                     sizeof(toml_ps_int_map) / sizeof(toml_ps_int_map[0]));

		for (size_t t = 0; t < sizeof(toml_ps_table_map) / sizeof(toml_ps_table_map[0]); t++) {
			const char *pairs = xfrpc_toml_get_table_pairs(sec, toml_ps_table_map[t].table_key);
			if (pairs)
				dup_set_string((char **)((char *)ps + toml_ps_table_map[t].offset), pairs, 1);
		}

		if ((v = toml_get(sec, "serviceType")))
			ps->service_type = convert_service_type(v);
		if ((v = toml_get(sec, "startTime"))) {
			int hour = atoi(v);
			if (hour >= 0 && hour <= 23) ps->start_time = hour;
		}
		if ((v = toml_get(sec, "endTime"))) {
			int hour = atoi(v);
			if (hour >= 0 && hour <= 23) ps->end_time = hour;
		}
		if ((v = toml_get(sec, "transport.useEncryption")))
			ps->use_encryption = is_true(v);
		if ((v = toml_get(sec, "transport.useCompression")))
			ps->use_compression = is_true(v);
		if ((v = toml_get(sec, "transport.bandwidthLimit"))) {
			dup_set_string(&ps->bandwidth_limit, v, 1);
			ps->bandwidth_limit_bps = parse_bandwidth_limit(v);
		}
		if ((v = toml_get(sec, "natTraversal.disableAssistedAddrs")))
			ps->disable_assisted_addrs = is_true(v);

		if ((v = toml_get(sec, "plugin.httpUser")) || (v = toml_get(sec, "plugin.username")))
			dup_set_string(&ps->plugin_user, v, 1);
		if ((v = toml_get(sec, "plugin.httpPassword")) || (v = toml_get(sec, "plugin.password")))
			dup_set_string(&ps->plugin_pwd, v, 1);
		if ((v = toml_get(sec, "plugin.localAddr"))) {
			dup_set_string(&ps->plugin_local_addr, v, 1);
			if (parse_local_addr(v, &ps->local_ip, &ps->local_port) < 0) {
				debug(LOG_ERR, "Proxy [%s] error: Invalid plugin.localAddr [%s]", name, v);
			}
		}

		/* Enabled flag (frp uses 'enabled' to disable proxies) */
		if ((v = toml_get(sec, "enabled")) && !is_true(v)) {
			debug(LOG_DEBUG, "Proxy [%s] is disabled, skipping", name);
			free_proxy_service(ps);
			continue;
		}
		if (!is_name_in_start_list(name)) {
			debug(LOG_DEBUG, "Proxy [%s] not in 'start' list, skipping", name);
			free_proxy_service(ps);
			continue;
		}

		/* Add to hash table */
		HASH_ADD_KEYPTR(hh, all_ps, ps->proxy_name, strlen(ps->proxy_name), ps);
	}
}

/**
 * @brief Load visitor configurations from a parsed TOML document
 *
 * Maps [[visitors]] entries to visitor_conf structures.
 * Uses parse_visitor_section() from visitor.c for the actual storage.
 */
static void load_toml_visitors(struct toml_doc *doc)
{
	int count = toml_count_array_sections(doc, "visitors");

	for (int i = 0; i < count; i++) {
		void *sec = toml_find_array_section(doc, "visitors", i);
		if (!sec)
			continue;

		const char *name = toml_get(sec, "name");
		if (!name) {
			debug(LOG_ERR, "TOML: visitors[%d] has no name", i);
			continue;
		}

		/* Build INI-style section name: "stcp_visitor:name" */
		const char *vtype = toml_get(sec, "type");
		if (!vtype) {
			debug(LOG_ERR, "TOML: visitor [%s] has no type", name);
			continue;
		}

		char sect_name[256];
		snprintf(sect_name, sizeof(sect_name), "%s_visitor:%s", vtype, name);

		const char *v;

		/* Enabled check before registering visitor */
		if ((v = toml_get(sec, "enabled")) && !is_true(v)) {
			debug(LOG_DEBUG, "Visitor [%s] is disabled, skipping", name);
			continue;
		}
		if (!is_name_in_start_list(name)) {
			debug(LOG_DEBUG, "Visitor [%s] not in 'start' list, skipping", name);
			continue;
		}

		static const struct {
			const char *toml_key;
			const char *ini_key;
		} visitor_fields[] = {
			{"type", "type"},
			{"serverName", "server_name"},
			{"secretKey", "secret_key"},
			{"bindAddr", "bind_addr"},
			{"bindPort", "bind_port"},
			{"transport.useEncryption", "use_encryption"},
			{"transport.useCompression", "use_compression"},
			{"fallbackTo", "fallback_to"},
		};
		for (size_t k = 0; k < sizeof(visitor_fields) / sizeof(visitor_fields[0]); k++) {
			if ((v = toml_get(sec, visitor_fields[k].toml_key)))
				parse_visitor_section(sect_name, visitor_fields[k].ini_key, v);
		}

		debug(LOG_DEBUG, "TOML: loaded visitor [%s] type=%s", name, vtype);
	}
}

/**
 * @brief Load and parse a TOML configuration file (frp-compatible format)
 *
 * This function parses a TOML config file with frp-compatible structure and
 * populates the common_conf and proxy_service/visitor_conf structures.
 *
 * Supported TOML features:
 * - Top-level key-value pairs
 * - Dotted keys (auth.token, transport.tls.enable, etc.)
 * - [[proxies]] array of tables
 * - [[visitors]] array of tables
 * - Inline arrays (customDomains = ["a", "b"])
 * - String, integer, and boolean values
 */
static void apply_user_proxy_prefix(void)
{
	if (!c_conf || !c_conf->user || c_conf->user[0] == '\0')
		return;

	size_t ulen = strlen(c_conf->user);
	struct proxy_service *cur = NULL, *tmp = NULL;
	struct proxy_service *renamed_list = NULL;
	HASH_ITER(hh, all_ps, cur, tmp) {
		if (strncmp(cur->proxy_name, c_conf->user, ulen) == 0 &&
		    cur->proxy_name[ulen] == '.') {
			continue;
		}
		HASH_DEL(all_ps, cur);
		size_t nlen = strlen(cur->proxy_name);
		char *prefixed = malloc(ulen + 1 + nlen + 1);
		assert(prefixed);
		snprintf(prefixed, ulen + 1 + nlen + 1, "%s.%s", c_conf->user, cur->proxy_name);
		free(cur->proxy_name);
		cur->proxy_name = prefixed;
		HASH_ADD_KEYPTR(hh, renamed_list, cur->proxy_name, strlen(cur->proxy_name), cur);
	}
	HASH_ITER(hh, renamed_list, cur, tmp) {
		HASH_DEL(renamed_list, cur);
		HASH_ADD_KEYPTR(hh, all_ps, cur->proxy_name, strlen(cur->proxy_name), cur);
	}
}

static void load_toml_config(const char *confile)
{
	struct toml_doc *doc = NULL;

	debug(LOG_DEBUG, "Loading TOML config from '%s'", confile);

	if (toml_parse_file(confile, &doc) < 0) {
		debug(LOG_ERR, "Failed to parse TOML config file: %s", confile);
		exit(EXIT_FAILURE);
	}

	/* Load common settings */
	load_toml_common(doc);

	/* QUIC protocol already provides stream multiplexing */
	disable_tcp_mux_for_quic();
	/* WSS protocol always enables TLS without custom 0x17 first byte */
	if (c_conf->protocol && strcmp(c_conf->protocol, "wss") == 0) {
		c_conf->tls_enable = 1;
		c_conf->tls_disable_custom_first_byte = 1;
	}

	dump_common_conf();
	validate_heartbeat_config();

	/* Load proxy services */
	load_toml_proxies(doc);

	/* Load visitors */
	load_toml_visitors(doc);

	/* Load included TOML files (includes) */
	{
		void *root = toml_find_array_section(doc, "", -1);
		const char *inc_list = root ? toml_get(root, "includes") : NULL;
		if (inc_list && *inc_list) {
			char *confile_copy = strdup(confile);
			char *base_dir = confile_copy ? dirname(confile_copy) : ".";
			char *copy = strdup(inc_list);
			char *saveptr = NULL;
			for (char *pat = strtok_r(copy, ",", &saveptr); pat; pat = strtok_r(NULL, ",", &saveptr)) {
				pat = trim_ws_inplace(pat);
				if (!*pat) continue;
				char full_pat[1024];
				if (pat[0] == '/') {
					snprintf(full_pat, sizeof(full_pat), "%s", pat);
				} else {
					snprintf(full_pat, sizeof(full_pat), "%s/%s", base_dir, pat);
				}
				glob_t gl;
				if (glob(full_pat, GLOB_TILDE, NULL, &gl) == 0) {
					for (size_t gi = 0; gi < gl.gl_pathc; gi++) {
						struct toml_doc *inc_doc = NULL;
						if (toml_parse_file(gl.gl_pathv[gi], &inc_doc) == 0 && inc_doc) {
							debug(LOG_DEBUG, "Loading included TOML file: %s", gl.gl_pathv[gi]);
							load_toml_proxies(inc_doc);
							load_toml_visitors(inc_doc);
							toml_doc_free(inc_doc);
						} else {
							debug(LOG_ERR, "Failed to parse included TOML file: %s", gl.gl_pathv[gi]);
							exit(EXIT_FAILURE);
						}
					}
					globfree(&gl);
				}
			}
			free(copy);
			free(confile_copy);
		}
	}

	apply_user_proxy_prefix();
	dump_all_ps();

	toml_doc_free(doc);
}

/**
 * @brief Loads and parses the configuration file for the xfrpc client
 *
 * @param confile Path to the configuration file to be loaded
 *
 * This function:
 * 1. Initializes the common configuration structure
 * 2. Parses the common section of the config file
 * 3. Validates heartbeat settings
 * 4. Parses the proxy service sections
 * 5. Dumps the configuration for debugging
 *
 * @note Exits the program if configuration parsing fails or validation errors occur
 */
void load_config(const char *confile) {
	// Initialize common configuration
	c_conf = (struct common_conf *)calloc(1, sizeof(struct common_conf));
	assert(c_conf);
	init_common_conf(c_conf);

	debug(LOG_DEBUG, "Reading configuration file '%s'", confile);

	if (is_toml_file(confile)) {
		/* TOML format (frp-compatible) */
		load_toml_config(confile);
		return;
	}

	/* INI format (legacy xfrpc format) */

	// Parse common section
	if (ini_parse(confile, common_handler, c_conf) < 0) {
		debug(LOG_ERR, "Config file parse failed");
		exit(EXIT_FAILURE);
	}

	/* QUIC protocol already provides stream multiplexing, so tcp_mux
	 * is not needed and would cause protocol mismatch with frps. */
	disable_tcp_mux_for_quic();

	dump_common_conf();

	// Validate heartbeat settings
	validate_heartbeat_config();

	// Parse proxy services
	ini_parse(confile, proxy_service_handler, NULL);

	apply_user_proxy_prefix();
	dump_all_ps();
}

/**
 * @brief Retrieves a proxy service by its name
 *
 * @param proxy_name The name of the proxy service to search for
 * @return struct proxy_service* Pointer to the found proxy service, or NULL if not found
 *
 * @note This function searches through the internal proxy service list
 * @warning The returned pointer should not be freed by the caller
 */
struct proxy_service *get_proxy_service(const char *proxy_name)
{
	if (!proxy_name)
		return NULL;
		
	struct proxy_service *ps = NULL;
	HASH_FIND_STR(all_ps, proxy_name, ps);
	return ps;
}

/**
 * @brief Returns an array of all proxy services configured in the application
 *
 * @return struct proxy_service* Pointer to an array of proxy service structures
 *                              Returns NULL if no services are configured
 *
 * This function retrieves all configured proxy services from the application's
 * configuration. The returned array contains the complete proxy service configurations
 * including ports, protocols, and other service-specific settings.
 */
struct proxy_service *get_all_proxy_services()
{
	return all_ps;
}

/**
 * @brief Frees memory used by a proxy_service structure
 *
 * Deallocates memory for dynamically allocated strings within the proxy_service
 * structure and the structure itself.
 *
 * @param ps Pointer to the proxy_service structure to free
 */
void free_proxy_service(struct proxy_service *ps)
{
	if (!ps) {
		return;
	}

	SAFE_FREE(ps->proxy_name);
	SAFE_FREE(ps->proxy_type);
	SAFE_FREE(ps->bandwidth_limit);
	SAFE_FREE(ps->bandwidth_limit_mode);
	SAFE_FREE(ps->proxy_protocol_version);
	SAFE_FREE(ps->metadatas);
	SAFE_FREE(ps->annotations);
	SAFE_FREE(ps->local_ip);
	SAFE_FREE(ps->custom_domains);
	SAFE_FREE(ps->subdomain);
	SAFE_FREE(ps->locations);
	SAFE_FREE(ps->host_header_rewrite);
	SAFE_FREE(ps->http_user);
	SAFE_FREE(ps->http_pwd);
	SAFE_FREE(ps->request_headers);
	SAFE_FREE(ps->response_headers);
	SAFE_FREE(ps->group);
	SAFE_FREE(ps->group_key);
	SAFE_FREE(ps->plugin);
	SAFE_FREE(ps->plugin_user);
	SAFE_FREE(ps->plugin_pwd);
	SAFE_FREE(ps->plugin_unix_path);
	SAFE_FREE(ps->plugin_crt_path);
	SAFE_FREE(ps->plugin_key_path);
	SAFE_FREE(ps->plugin_host_header_rewrite);
	SAFE_FREE(ps->plugin_strip_prefix);
	SAFE_FREE(ps->plugin_local_addr);
	SAFE_FREE(ps->plugin_request_headers);
	SAFE_FREE(ps->s_root_dir);
	SAFE_FREE(ps->bind_addr);
	SAFE_FREE(ps->multiplexer);
	SAFE_FREE(ps->route_by_http_user);
	SAFE_FREE(ps->sk);
	SAFE_FREE(ps->allow_users);
	SAFE_FREE(ps->health_check_type);
	SAFE_FREE(ps->health_check_url);
	if (ps->ssl_ctx) {
		https2http_free_service(ps);
	}
	SAFE_FREE(ps);
}

/**
 * @brief Frees all proxy_service structures from the all_ps hash table.
 *
 * Iterates through the all_ps hash table, removes each element,
 * and frees the associated proxy_service structure using free_proxy_service.
 * Finally, sets all_ps to NULL.
 */
void free_all_proxy_services(void)
{
	struct proxy_service *current_ps, *tmp;

	HASH_ITER(hh, all_ps, current_ps, tmp) {
		HASH_DEL(all_ps, current_ps);  /* delete it (all_ps advances to next) */
		free_proxy_service(current_ps); /* free it */
	}
	all_ps = NULL; /* Ensure the hash table head is NULL after clearing */
}
