
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <pthread.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>

#include "common.h"
#include "debug.h"
#include "config.h"
#include "utils.h"
#include "tcp_redir.h"

struct tcp_redir_cfg {
    char *server_addr;
    char  local_ip[64];
    int   remote_port;
    int   local_port;
    int   stop_read_fd;
};

/**
 * @brief Structure for TCP redirection service
 */
struct tcp_redir_service {
    struct event_base      *base;        /**< libevent base for event handling */
    struct evconnlistener  *listener;    /**< TCP listener */
    struct tcp_redir_cfg    cfg;         /**< deep-copied config independent of SIGHUP */
    struct sockaddr_in      server_addr; /**< server address information */
};

#define MAX_TCP_REDIR_WORKERS 64

struct tcp_redir_worker_entry {
    pthread_t tid;
    int       stop_write_fd;
    int       active;
};

static pthread_mutex_t g_redir_lock = PTHREAD_MUTEX_INITIALIZER;
static struct tcp_redir_worker_entry g_redir_workers[MAX_TCP_REDIR_WORKERS];

struct tcp_redir_conn {
    struct bufferevent *bev_in;
    struct bufferevent *bev_out;
};

/**
 * @brief Read callback function for handling incoming data
 *
 * This callback function is triggered when data is received on the local connection.
 * It reads the data from the input buffer and writes it to the output buffer.
 *
 * @param bev The bufferevent that triggered the callback
 * @param arg The partner bufferevent
 */
static void read_cb(struct bufferevent *bev, void *arg)
{
    struct tcp_redir_conn *conn = (struct tcp_redir_conn *)arg;
    if (!bev || !conn) {
        debug(LOG_ERR, "Invalid bufferevent parameters");
        return;
    }

    struct bufferevent *bev_out = (bev == conn->bev_in) ? conn->bev_out : conn->bev_in;
    struct evbuffer *input = bufferevent_get_input(bev);
    struct evbuffer *output = bev_out ? bufferevent_get_output(bev_out) : NULL;

    if (!input || !output) {
        debug(LOG_ERR, "Failed to get buffers");
        return;
    }

    size_t len = evbuffer_get_length(input);
    if (len > 0) {
        if (evbuffer_add_buffer(output, input) < 0) {
            debug(LOG_ERR, "Failed to transfer buffer data");
            return;
        }
        debug(LOG_DEBUG, "Transferred %zu bytes", len);
    }
}

/**
 * @brief Event callback function for handling bufferevent state changes
 *
 * @param bev The bufferevent that triggered the callback
 * @param events The events that occurred
 * @param arg The partner bufferevent
 */
static void event_cb(struct bufferevent *bev, short events, void *arg)
{
    struct tcp_redir_conn *conn = (struct tcp_redir_conn *)arg;
    
    if (!bev || !conn) {
        debug(LOG_ERR, "Invalid bufferevent parameters");
        return;
    }

    if (events & BEV_EVENT_CONNECTED) {
        debug(LOG_INFO, "Connection established successfully");
        return;
    }

    if (events & (BEV_EVENT_ERROR | BEV_EVENT_EOF)) {
        const char *msg = (events & BEV_EVENT_ERROR) ? 
                         "Connection error occurred" : 
                         "Connection closed by peer";
        debug(LOG_INFO, "%s", msg);

        if (conn->bev_in)
            bufferevent_free(conn->bev_in);
        if (conn->bev_out)
            bufferevent_free(conn->bev_out);
        free(conn);
    }
}

/**
 * @brief Callback function for accepting new TCP connections
 *
 * @param listener The event listener that received the connection
 * @param fd The socket file descriptor for the new connection
 * @param address The address structure of the connecting client
 * @param socklen The length of the address structure
 * @param arg User-provided argument (tcp_redir_service structure)
 */
static void accept_cb(struct evconnlistener *listener, evutil_socket_t fd,
    struct sockaddr *address, int socklen, void *arg)
{
    struct tcp_redir_service *trs = (struct tcp_redir_service *)arg;
    struct tcp_redir_conn *conn = calloc(1, sizeof(struct tcp_redir_conn));
    if (!conn) {
        evutil_closesocket(fd);
        return;
    }

    // Create local bufferevent
    conn->bev_in = bufferevent_socket_new(trs->base, fd, 
                                   BEV_OPT_CLOSE_ON_FREE|BEV_OPT_DEFER_CALLBACKS);
    if (!conn->bev_in) {
        debug(LOG_ERR, "Failed to create local bufferevent");
        evutil_closesocket(fd);
        free(conn);
        return;
    }

    // Create remote bufferevent
    conn->bev_out = bufferevent_socket_new(trs->base, -1, 
                                    BEV_OPT_CLOSE_ON_FREE|BEV_OPT_DEFER_CALLBACKS);
    if (!conn->bev_out) {
        debug(LOG_ERR, "Failed to create remote bufferevent");
        bufferevent_free(conn->bev_in);
        free(conn);
        return;
    }

    // Connect to remote server
    if (bufferevent_socket_connect(conn->bev_out, (struct sockaddr *)&(trs->server_addr), 
                                  sizeof(trs->server_addr)) < 0) {
        debug(LOG_ERR, "Failed to connect to remote server: %s", strerror(errno));
        bufferevent_free(conn->bev_in);
        bufferevent_free(conn->bev_out);
        free(conn);
        return;
    }

    // Setup callbacks and enable events
    bufferevent_setcb(conn->bev_in, read_cb, NULL, event_cb, conn);
    bufferevent_setcb(conn->bev_out, read_cb, NULL, event_cb, conn);
    bufferevent_enable(conn->bev_in, EV_READ|EV_WRITE);
    bufferevent_enable(conn->bev_out, EV_READ|EV_WRITE);

    debug(LOG_INFO, "Connected to remote server %s:%d",
          trs->cfg.server_addr, trs->cfg.remote_port);
}

static int setup_server_address(struct tcp_redir_service *trs, const char *server_addr) {
    if (!server_addr || !*server_addr)
        return -1;
    if (is_valid_ip_address(server_addr)) {
        if (inet_pton(AF_INET, server_addr, &trs->server_addr.sin_addr) == 1)
            return 0;
    }
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(server_addr, NULL, &hints, &res);
    if (rc != 0 || !res) {
        debug(LOG_ERR, "Failed to resolve %s: %s", server_addr, gai_strerror(rc));
        return -1;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    trs->server_addr.sin_addr = sin->sin_addr;
    freeaddrinfo(res);
    return 0;
}

static int initialize_listener(struct event_base *base, struct tcp_redir_service *trs) {
    struct sockaddr_in sin = {
        .sin_family = AF_INET,
        .sin_port = htons(trs->cfg.local_port),
    };
    if (inet_pton(AF_INET, trs->cfg.local_ip, &sin.sin_addr) != 1) {
        debug(LOG_WARNING, "Invalid tcp_redir local_ip '%s', falling back to 127.0.0.1",
              trs->cfg.local_ip);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    trs->listener = evconnlistener_new_bind(base, accept_cb, trs,
        LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, -1, 
        (struct sockaddr *)&sin, sizeof(sin));

    if (!trs->listener) {
        debug(LOG_ERR, "Failed to create listener");
        return -1;
    }
    return 0;
}

static void tcp_redir_stop_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd; (void)what;
    struct event_base *base = (struct event_base *)arg;
    if (base)
        event_base_loopbreak(base);
}

/**
 * @brief Worker thread function for TCP redirection.
 * 
 * This function serves as the entry point for a worker thread that handles
 * TCP redirection operations. It processes the redirected TCP connections
 * according to the deep-copied configuration specified in the argument.
 *
 * @param arg Pointer to thread-specific tcp_redir_cfg
 * @return void* Returns NULL on completion
 */
static void *tcp_redir_worker(void *arg) {
    struct tcp_redir_cfg *cfg = (struct tcp_redir_cfg *)arg;
    struct event_base *base;
    struct tcp_redir_service trs = {0};

    if (!cfg || !cfg->server_addr) {
        debug(LOG_ERR, "Invalid arguments");
        if (cfg) {
            if (cfg->stop_read_fd >= 0) close(cfg->stop_read_fd);
            free(cfg->server_addr);
            free(cfg);
        }
        return NULL;
    }

    trs.cfg = *cfg;
    free(cfg);

    if (!(base = event_base_new())) {
        debug(LOG_ERR, "Failed to create event base");
        close(trs.cfg.stop_read_fd);
        free(trs.cfg.server_addr);
        return NULL;
    }

    // Initialize tcp_redir_service structure
    trs.base = base;
    trs.server_addr.sin_family = AF_INET;
    trs.server_addr.sin_port = htons(trs.cfg.remote_port);

    if (setup_server_address(&trs, trs.cfg.server_addr) < 0) {
        close(trs.cfg.stop_read_fd);
        free(trs.cfg.server_addr);
        event_base_free(base);
        return NULL;
    }

    if (initialize_listener(base, &trs) < 0) {
        close(trs.cfg.stop_read_fd);
        free(trs.cfg.server_addr);
        event_base_free(base);
        return NULL;
    }

    evutil_make_socket_nonblocking(trs.cfg.stop_read_fd);
    struct event *stop_ev = event_new(base, trs.cfg.stop_read_fd, EV_READ | EV_PERSIST,
                                      tcp_redir_stop_cb, base);
    if (stop_ev)
        event_add(stop_ev, NULL);

    event_base_dispatch(base);

    if (stop_ev) {
        event_del(stop_ev);
        event_free(stop_ev);
    }
    if (trs.listener) {
        evconnlistener_free(trs.listener);
        trs.listener = NULL;
    }
    close(trs.cfg.stop_read_fd);
    free(trs.cfg.server_addr);
    event_base_free(base);

    return NULL;
}

void stop_tcp_redir_services(void)
{
    pthread_mutex_lock(&g_redir_lock);
    for (int i = 0; i < MAX_TCP_REDIR_WORKERS; i++) {
        if (g_redir_workers[i].active) {
            pthread_t tid = g_redir_workers[i].tid;
            int wfd = g_redir_workers[i].stop_write_fd;
            g_redir_workers[i].stop_write_fd = -1;
            g_redir_workers[i].active = 0;
            if (wfd >= 0) {
                char b = 1;
                if (write(wfd, &b, 1) < 0) {
                    /* closing wfd below will also wake stop_read_fd */
                }
                close(wfd);
            }
            pthread_mutex_unlock(&g_redir_lock);
            pthread_join(tid, NULL);
            pthread_mutex_lock(&g_redir_lock);
        }
    }
    pthread_mutex_unlock(&g_redir_lock);
}

/**
 * @brief Starts the TCP redirection service for a given proxy service.
 * 
 * Deep-copies required config fields before spawning the worker thread so
 * subsequent SIGHUP config reloads cannot cause UAF in the worker.
 *
 * @param ps Pointer to the proxy service structure containing service configuration
 */
void start_tcp_redir_service(struct proxy_service *ps)
{
    struct common_conf *c_conf = get_common_config();
    if (!ps || !c_conf || !c_conf->server_addr) {
        debug(LOG_ERR, "Invalid proxy service parameter");
        return;
    }

    int slot = -1;
    pthread_mutex_lock(&g_redir_lock);
    for (int i = 0; i < MAX_TCP_REDIR_WORKERS; i++) {
        if (!g_redir_workers[i].active) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_redir_lock);
        debug(LOG_ERR, "Maximum tcp_redir workers reached");
        return;
    }

    int stop_pipe[2] = {-1, -1};
    if (pipe(stop_pipe) != 0) {
        pthread_mutex_unlock(&g_redir_lock);
        debug(LOG_ERR, "Failed to create stop pipe for tcp_redir: %s", strerror(errno));
        return;
    }

    struct tcp_redir_cfg *cfg = calloc(1, sizeof(*cfg));
    if (!cfg) {
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        pthread_mutex_unlock(&g_redir_lock);
        return;
    }
    cfg->server_addr = strdup(c_conf->server_addr);
    if (!cfg->server_addr) {
        free(cfg);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        pthread_mutex_unlock(&g_redir_lock);
        return;
    }
    snprintf(cfg->local_ip, sizeof(cfg->local_ip), "%s",
             (ps->local_ip && ps->local_ip[0]) ? ps->local_ip : "127.0.0.1");
    cfg->remote_port = ps->remote_port;
    cfg->local_port = ps->local_port;
    cfg->stop_read_fd = stop_pipe[0];

    pthread_t tid;
    int ret = pthread_create(&tid, NULL, tcp_redir_worker, cfg);
    if (ret != 0) {
        debug(LOG_ERR, "Failed to create tcp_redir worker thread: %s", strerror(ret));
        free(cfg->server_addr);
        free(cfg);
        close(stop_pipe[0]);
        close(stop_pipe[1]);
        pthread_mutex_unlock(&g_redir_lock);
        return;
    }

    g_redir_workers[slot].tid = tid;
    g_redir_workers[slot].stop_write_fd = stop_pipe[1];
    g_redir_workers[slot].active = 1;
    pthread_mutex_unlock(&g_redir_lock);

    debug(LOG_INFO, "TCP redirection service started successfully");
}