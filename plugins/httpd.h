
// SPDX-License-Identifier: GPL-3.0-only
/*
 * Copyright (c) 2023 Dengfeng Liu <liudf0716@gmail.com>
 */

#ifndef _HTTPD_H
#define _HTTPD_H

#include "../client.h"

void start_httpd_service(struct proxy_service *ps);
void stop_httpd_service(void);

#endif