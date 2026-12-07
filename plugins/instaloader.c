
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#include <json-c/json.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <event2/http.h>
#include <event2/buffer.h>

#include "../common.h"
#include "../debug.h"
#include "../config.h"
#include "instaloader.h"

struct instaloader_param {
    char    action[10];
    char    profile[100];
};

// define instaloader worker function

/* Allowlist for instaloader target argument; rejects leading '-' and shell metacharacters. */
static int
safe_shell_arg(const char *s)
{
    if (!s || !*s || s[0] == '-')
        return 0;
    if (strlen(s) > 200)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') ||
              strchr(":/?=%.~_-,@", *p)))
            return 0;
    }
    return 1;
}

static void *
instaloader_worker(void *param)
{
    struct instaloader_param *p = (struct instaloader_param *)param;
    debug(LOG_DEBUG, "instaloader: action: %s, profile: %s\n", p->action, p->profile);

    if (mkdir("instaloader", 0755) != 0 && errno != EEXIST) {
        debug(LOG_ERR, "instaloader: mkdir failed: %s", strerror(errno));
    }

    if (strcmp(p->action, "download") == 0) {
        if (!safe_shell_arg(p->profile)) {
            debug(LOG_ERR, "instaloader: unsafe profile argument rejected");
            free(param);
            return NULL;
        }
        int pipefd[2];
        if (pipe(pipefd) != 0) {
            debug(LOG_ERR, "instaloader: pipe failed: %s", strerror(errno));
            free(param);
            return NULL;
        }
        pid_t pid = fork();
        if (pid < 0) {
            debug(LOG_ERR, "instaloader: fork failed: %s", strerror(errno));
            close(pipefd[0]);
            close(pipefd[1]);
            free(param);
            return NULL;
        }
        if (pid == 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            dup2(pipefd[1], STDERR_FILENO);
            if (pipefd[1] > STDERR_FILENO)
                close(pipefd[1]);
            if (chdir("instaloader") != 0)
                _exit(127);
            char *const argv[] = {
                "instaloader",
                "--no-captions",
                "--no-metadata-json",
                "--no-compress-json",
                "--no-pictures",
                "--",
                p->profile,
                NULL
            };
            execvp("instaloader", argv);
            _exit(127);
        }
        close(pipefd[1]);
        FILE *fp = fdopen(pipefd[0], "r");
        if (fp) {
            char buf[512] = {0};
            while (fgets(buf, sizeof(buf), fp) != NULL) {
                debug(LOG_DEBUG, "instaloader: %s", buf);
                memset(buf, 0, sizeof(buf));
            }
            fclose(fp);
        } else {
            close(pipefd[0]);
        }
        int status = 0;
        waitpid(pid, &status, 0);
    } else if (strcmp(p->action, "stop") == 0) {
        debug(LOG_WARNING, "instaloader: stop action ignored");
    } else {
        debug(LOG_ERR, "instaloader: unknown action: %s\n", p->action);
    }

    // free param
    free(param);

    return 0;
}

static int
parse_instaloader_command(char *json_data, struct instaloader_param *param)
{
    // parse json data with json-c to param
    json_object *jobj = json_tokener_parse(json_data);
    if (jobj == NULL) {
        debug(LOG_ERR, "instaloader: json_tokener_parse failed\n");
        return -1;
    }

    // get action
    json_object *jaction = NULL;
    if (!json_object_object_get_ex(jobj, "action", &jaction)) {
        debug(LOG_ERR, "instaloader: json_object_object_get_ex failed\n");
        json_object_put(jobj);
        return -1;
    }
    const char *action = json_object_get_string(jaction);
    if (!action || strlen(action) >= sizeof(param->action)) {
        debug(LOG_ERR, "instaloader: invalid action\n");
        json_object_put(jobj);
        return -1;
    }
    snprintf(param->action, sizeof(param->action), "%s", action);
    if (strcmp(param->action, "stop") == 0) {
        json_object_put(jobj);
        return 0;
    }

    // get profile
    json_object *jprofile = NULL;
    if (!json_object_object_get_ex(jobj, "profile", &jprofile)) {
        debug(LOG_ERR, "instaloader: json_object_object_get_ex failed\n");
        json_object_put(jobj);
        return -1;
    }
    const char *profile = json_object_get_string(jprofile);
    if (!safe_shell_arg(profile)) {
        debug(LOG_ERR, "instaloader: invalid or unsafe profile argument\n");
        json_object_put(jobj);
        return -1;
    }
    size_t prof_len = strlen(profile);
    if (prof_len >= sizeof(param->profile))
        prof_len = sizeof(param->profile) - 1;
    memcpy(param->profile, profile, prof_len);
    param->profile[prof_len] = '\0';

    // free json object
    json_object_put(jobj);

    return 0;
}

static void
instaloader_response(struct evhttp_request *req, char *result)
{
    struct evbuffer *resp = evbuffer_new();
    if (!resp) {
        evhttp_send_error(req, HTTP_INTERNAL, "Internal Error");
        return;
    }
    evbuffer_add_printf(resp, "{\"status\": \"%s\"}", result);
    evhttp_add_header(evhttp_request_get_output_headers(req), "Content-Type", "application/json");
    evhttp_send_reply(req, HTTP_OK, "OK", resp);
    evbuffer_free(resp);
}

// define instaloader read callback function
static void
instaloader_read_cb(struct evhttp_request *req, void *args)
{
#define BUFF_LEN 4096
    (void)args;
    // read data from bufferevent
    char data[BUFF_LEN] = {0};
    struct evbuffer *input = evhttp_request_get_input_buffer(req);
    size_t len = evbuffer_get_length(input);
    if (len >= BUFF_LEN) {
        debug(LOG_ERR, "instaloader: data length is too long\n");
        instaloader_response(req, "data length is too long");
        return;
    }

    // parse http post and get its json data
    evbuffer_copyout(input, data, len);
    debug(LOG_DEBUG, "instaloader: data: %s\n", data);

    struct instaloader_param *param = (struct instaloader_param *)calloc(1, sizeof(struct instaloader_param));
    if (!param) {
        instaloader_response(req, "out of memory");
        return;
    }

    int nret = parse_instaloader_command(data, param);
    if (nret != 0) {
        debug(LOG_ERR, "instaloader: parse_command failed\n");
        free(param);
        instaloader_response(req, "failed to parse command");
        return;
    }

    // create a thread
    pthread_t thread;
    // create a thread attribute
    pthread_attr_t attr;
    // initialize thread attribute
    pthread_attr_init(&attr);
    // set thread attribute to detach
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    // create a thread
    if (pthread_create(&thread, &attr, instaloader_worker, param) != 0) {
        pthread_attr_destroy(&attr);
        free(param);
        instaloader_response(req, "failed to create worker");
        return;
    }
    // destroy thread attribute
    pthread_attr_destroy(&attr);

    instaloader_response(req, "ok");
}

// define instaloader http post callback function
void
instaloader_http_post_cb(struct evhttp_request *req, void *arg)
{
    // check http request method
    if (evhttp_request_get_command(req) != EVHTTP_REQ_POST) {
        debug(LOG_ERR, "instaloader: http request method is not POST\n");
        evhttp_send_error(req, HTTP_BADMETHOD, "Method Not Allowed");
        return;
    }

    // Check the HTTP request content type
    const char *content_type = evhttp_find_header(evhttp_request_get_input_headers(req), "Content-Type");
    if (content_type == NULL || strcmp(content_type, "application/json") != 0) {
        debug(LOG_ERR, "instaloader: http request content type is not application/json\n");
        evhttp_send_error(req, HTTP_BADREQUEST, "Bad Request");
        return;
    }

    // get json data from http request
    instaloader_read_cb(req, arg);

}


// define instaloader service
static void *
instaloader_service(void *local_port)
{
    uint16_t port = *(uint16_t *)local_port;
    free(local_port);
    // Initialize libevent
    struct event_base *base = event_base_new();
    if (!base) {
        debug(LOG_ERR, "instaloader: Failed to initialize libevent\n");
        return NULL;
    }

    // Create a new HTTP server
    struct evhttp *http = evhttp_new(base);
    if (!http) {
        debug(LOG_ERR, "Failed to create HTTP server\n");
        event_base_free(base);
        return NULL;
    }


    if (evhttp_bind_socket(http, "127.0.0.1", port) != 0) {
        debug(LOG_ERR, "Failed to bind HTTP server to 127.0.0.1:%d\n", port);
        evhttp_free(http);
        event_base_free(base);
        return NULL;
    }

    debug(LOG_DEBUG, "instaloader: start instaloader service on 127.0.0.1:%d\n", port);

    // Set up a callback function for handling HTTP requests
    evhttp_set_cb(http, "/", instaloader_http_post_cb, NULL);

    // Start the event loop
    event_base_dispatch(base);

    // Clean up
    evhttp_free(http);
    event_base_free(base);
    return NULL;
}


int 
start_instaloader_service(uint16_t local_port)
{
    uint16_t *p = (uint16_t *)malloc(sizeof(uint16_t));
    if (!p)
        return -1;
    *p = local_port;
    // create a thread
    pthread_t thread;
    // create a thread attribute
    pthread_attr_t attr;
    // initialize thread attribute
    pthread_attr_init(&attr);
    // set thread attribute to detach
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    // create a thread
    if (pthread_create(&thread, &attr, instaloader_service, (void *)p) != 0) {
        pthread_attr_destroy(&attr);
        free(p);
        return -1;
    }
    // destroy thread attribute
    pthread_attr_destroy(&attr);

    return 0;
}