
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#ifndef _INSTALOADER_H_
#define _INSTALOADER_H_

struct evhttp_request;

int start_instaloader_service(uint16_t local_port);
void instaloader_http_post_cb(struct evhttp_request *req, void *arg);

#endif