// SPDX-License-Identifier: GPL-3.0-only
#ifndef XFRPC_METRICS_H
#define XFRPC_METRICS_H

#include <stddef.h>
#include <stdint.h>

struct event_base;
struct proxy_client;

int metrics_server_start(struct event_base *base);
void metrics_server_stop(void);

void metrics_record_client_tx(size_t bytes);
void metrics_record_client_rx(size_t bytes);
void metrics_client_opened(void);
void metrics_client_closed(void);
uint64_t metrics_bytes_tx(void);
uint64_t metrics_bytes_rx(void);
uint64_t metrics_active_clients(void);

#endif
