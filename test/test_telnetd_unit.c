// SPDX-License-Identifier: GPL-3.0-only
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#undef NDEBUG
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../plugins/telnetd.c"

static int alloc_loopback_port(void)
{
	for (int p = 20100; p < 20200; p++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) continue;
		int one = 1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		struct sockaddr_in sa;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sa.sin_port = htons((uint16_t)p);
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			close(fd);
			return p;
		}
		close(fd);
	}
	return -1;
}

static void test_remove_iacs_wrap_and_split(void)
{
	struct tsession ts;
	memset(&ts, 0, sizeof(ts));
	ts.buf1 = calloc(1, BUFSIZE);
	assert(ts.buf1 != NULL);

	/* Case 1: Circular wrap-around containing embedded IAC sequence (IAC DO NAWS) + data */
	const unsigned char payload[] = {
		'A', 'B', IAC, DO, TELOPT_NAWS, 'C', 'D', '\r', '\n', 'E'
	};
	ts.wridx1 = BUFSIZE - 4; /* forces payload[4..] to wrap to index 0 */
	ts.rdidx1 = (ts.wridx1 + sizeof(payload)) % BUFSIZE;
	ts.size1 = sizeof(payload);
	for (size_t i = 0; i < sizeof(payload); i++)
		ts.buf1[(ts.wridx1 + i) % BUFSIZE] = (char)payload[i];

	int num_totty = 0;
	char *out = remove_iacs(&ts, &num_totty);
	/* 'A', 'B', 'C', 'D', '\r', 'E' => 6 bytes (\r\n mapped to \r) */
	assert(num_totty == 6);
	assert(memcmp(out, "ABCD\rE", 6) == 0);
	assert(ts.wait_more_iac == 0);
	/* remove_iacs leaves the num_totty terminal bytes for pty write loop to drain */
	assert(ts.size1 == num_totty);
	ts.wridx1 = (ts.wridx1 + num_totty) % BUFSIZE;
	ts.size1 -= num_totty;
	assert(ts.size1 == 0);

	/* Case 2: Wrap-around split with incomplete IAC at end of buffer */
	const unsigned char part1[] = { 'X', 'Y', IAC, WILL };
	ts.wridx1 = BUFSIZE - 2;
	ts.size1 = sizeof(part1);
	ts.rdidx1 = (ts.wridx1 + sizeof(part1)) % BUFSIZE;
	for (size_t i = 0; i < sizeof(part1); i++)
		ts.buf1[(ts.wridx1 + i) % BUFSIZE] = (char)part1[i];

	num_totty = 0;
	out = remove_iacs(&ts, &num_totty);
	assert(num_totty == 2);
	assert(memcmp(out, "XY", 2) == 0);
	ts.wridx1 = (ts.wridx1 + num_totty) % BUFSIZE;
	ts.size1 -= num_totty;
	assert(ts.size1 == 2); /* IAC + WILL remain */

	/* Calling remove_iacs with only partial IAC sets wait_more_iac=1 */
	num_totty = 0;
	out = remove_iacs(&ts, &num_totty);
	assert(num_totty == 0);
	assert(ts.wait_more_iac == 1);
	assert(ts.size1 == 2);

	/* Complete the split IAC by appending TELOPT_ECHO and 'Z' */
	ts.buf1[ts.rdidx1] = (char)TELOPT_ECHO;
	ts.rdidx1 = (ts.wridx1 + ts.size1 + 1) % BUFSIZE;
	ts.size1++;
	ts.buf1[(ts.wridx1 + ts.size1) % BUFSIZE] = 'Z';
	ts.rdidx1 = (ts.wridx1 + ts.size1 + 1) % BUFSIZE;
	ts.size1++;

	out = remove_iacs(&ts, &num_totty);
	assert(num_totty == 1);
	assert(memcmp(out, "Z", 1) == 0);
	assert(ts.wait_more_iac == 0);
	ts.wridx1 = (ts.wridx1 + num_totty) % BUFSIZE;
	ts.size1 -= num_totty;
	assert(ts.size1 == 0);

	free(ts.buf1);
	printf("PASS: test_remove_iacs_wrap_and_split\n");
}

static void test_telnetd_bind_loopback_and_nonblock(void)
{
	int port = alloc_loopback_port();
	assert(port >= 20100 && port <= 21999);

	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		simple_telnetd_start_addr("127.0.0.1", (uint16_t)port);
		for (;;) pause();
		_exit(0);
	}

	int connected = 0;
	for (int attempt = 0; attempt < 40; attempt++) {
		int cfd = socket(AF_INET, SOCK_STREAM, 0);
		assert(cfd >= 0);
		struct sockaddr_in sa;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		sa.sin_port = htons((uint16_t)port);
		if (connect(cfd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			unsigned char rbuf[32];
			/* Should quickly receive initial IAC negotiation or accept cleanly */
			usleep(50000);
			ssize_t rn = recv(cfd, rbuf, sizeof(rbuf), MSG_DONTWAIT);
			(void)rn;
			close(cfd);
			connected = 1;
			break;
		}
		close(cfd);
		usleep(25000);
	}

	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	assert(connected == 1);
	printf("PASS: test_telnetd_bind_loopback_and_nonblock\n");
}

int main(void)
{
	test_remove_iacs_wrap_and_split();
	test_telnetd_bind_loopback_and_nonblock();
	return 0;
}
