
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "../debug.h"
#include "../mongoose.h"
#include "httpd.h"

static const char *s_listening_address = "http://0.0.0.0:8000";

static pthread_mutex_t g_httpd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_httpd_tid;
static int g_httpd_active = 0;
static volatile sig_atomic_t g_httpd_stop = 0;

struct httpd_cfg {
    char *root_dir_spec;
    char listen_addr[128];
};

static void
httpd_handler(struct mg_connection *c, int ev, void *ev_data, void *fn_data)
{
    if (ev == MG_EV_HTTP_MSG)
    {
        const char *root_dir = fn_data ? (const char *)fn_data : ".";
        struct mg_http_message *hm = ev_data, tmp = {0};
        struct mg_str unknown = mg_str_n("?", 1), *cl;
        struct mg_http_serve_opts opts = {0};
        opts.root_dir = root_dir;
        mg_http_serve_dir(c, hm, &opts);
        mg_http_parse((char *)c->send.buf, c->send.len, &tmp);
        cl = mg_http_get_header(&tmp, "Content-Length");
        if (cl == NULL)
            cl = &unknown;
        debug(LOG_INFO, "HTTP: %.*s %.*s %.*s %.*s\n",
              (int)hm->method.len, hm->method.ptr,
              (int)hm->uri.len, hm->uri.ptr,
              (int)tmp.uri.len, tmp.uri.ptr,
              (int)cl->len, cl->ptr);
    }
}

static void *
httpd_thread(void *arg)
{
    char path[MG_PATH_MAX] = ".";
    struct mg_mgr mgr;
    struct mg_connection *c;
    struct httpd_cfg *cfg = (struct httpd_cfg *)arg;
    char *root_spec = cfg ? cfg->root_dir_spec : NULL;
    char listen_addr[128];
    snprintf(listen_addr, sizeof(listen_addr), "%s",
             (cfg && cfg->listen_addr[0]) ? cfg->listen_addr : s_listening_address);
    free(cfg);

    if (!root_spec || !*root_spec) {
        debug(LOG_ERR, "httpd: missing root directory configuration");
        free(root_spec);
        return NULL;
    }

    // Root directory must not contain double dots. Make it absolute
    // Do the conversion only if the root dir spec does not contain overrides
    if (strchr(root_spec, ',') == NULL)
    {
        char *result = realpath(root_spec, path);
        if (result == NULL) {
            debug(LOG_ERR, "Failed to resolve real path for %s: %s", root_spec, strerror(errno));
            free(root_spec);
            return NULL;
        }
    } else {
        snprintf(path, sizeof(path), "%s", root_spec);
    }
    free(root_spec);

    mg_mgr_init(&mgr);
    if ((c = mg_http_listen(&mgr, listen_addr, httpd_handler, path)) == NULL)
    {
        debug(LOG_ERR, "Cannot listen on %s. Use http://ADDR:PORT or :PORT",
              listen_addr);
        mg_mgr_free(&mgr);
        return NULL;
    }

    debug(LOG_INFO, "Listening on     : %s", listen_addr);
    debug(LOG_INFO, "Web root         : [%s]", path);
    while (!g_httpd_stop)
        mg_mgr_poll(&mgr, 200);
    mg_mgr_free(&mgr);
    return NULL;
}

void stop_httpd_service(void)
{
    pthread_mutex_lock(&g_httpd_lock);
    if (g_httpd_active) {
        pthread_t tid = g_httpd_tid;
        g_httpd_stop = 1;
        pthread_mutex_unlock(&g_httpd_lock);
        pthread_join(tid, NULL);
        pthread_mutex_lock(&g_httpd_lock);
        g_httpd_active = 0;
    }
    pthread_mutex_unlock(&g_httpd_lock);
}

void start_httpd_service(struct proxy_service *ps)
{
    if (!ps || !ps->s_root_dir) {
        debug(LOG_ERR, "httpd: invalid proxy service or root_dir");
        return;
    }

    stop_httpd_service();

    struct httpd_cfg *cfg = calloc(1, sizeof(*cfg));
    if (!cfg)
        return;
    cfg->root_dir_spec = strdup(ps->s_root_dir);
    if (!cfg->root_dir_spec) {
        free(cfg);
        return;
    }
    snprintf(cfg->listen_addr, sizeof(cfg->listen_addr), "http://%s:%d",
             (ps->local_ip && ps->local_ip[0]) ? ps->local_ip : "127.0.0.1",
             ps->local_port > 0 ? ps->local_port : 8000);

    pthread_mutex_lock(&g_httpd_lock);
    g_httpd_stop = 0;
    if (pthread_create(&g_httpd_tid, NULL, httpd_thread, cfg) != 0)
    {
        debug(LOG_ERR, "Failed to create httpd thread\n");
        free(cfg->root_dir_spec);
        free(cfg);
        pthread_mutex_unlock(&g_httpd_lock);
        return;
    }
    g_httpd_active = 1;
    pthread_mutex_unlock(&g_httpd_lock);
}