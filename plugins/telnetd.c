/*
 * Simple telnet server
 * Bjorn Wesen, Axis Communications AB (bjornw@axis.com)
 *
 * This file is distributed under the GNU Public License (GPL),
 * please see the file LICENSE for further information.
 *
 * ---------------------------------------------------------------------------
 * (C) Copyright 2000, Axis Communications AB, LUND, SWEDEN
 ****************************************************************************
 *
 * The telnetd manpage says it all:
 *
 *   Telnetd operates by allocating a pseudo-terminal device (see pty(4))  for
 *   a client, then creating a login process which has the slave side of the
 *   pseudo-terminal as stdin, stdout, and stderr. Telnetd manipulates the
 *   master side of the pseudo-terminal, implementing the telnet protocol and
 *   passing characters between the remote client and the login process.
 *
 * Vladimir Oleynik <dzo@simtreas.ru> 2001
 *     Set process group corrections, initial busybox port
 *
 * BusyBox is distributed under version 2 of the General Public License please
 * see the file LICENSE for further information. Version 2 is the only version
 * of this license which this version of BusyBox
 * (or modified versions derived from this one) may be
 * distributed under.
 * https://busybox.net/downloads/busybox-0.60.5.tar.bz2
 */

#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <termios.h>
#include <arpa/telnet.h>
#include <ctype.h>
#include <sys/syslog.h>
#include <pthread.h>

#include "telnetd.h"
#include "../debug.h"


typedef struct sockaddr_in sockaddr_type;
static const char *loginpath = "/bin/login";

/* shell name and arguments */

static const char *argv_init[] = {NULL, NULL};

/* structure that describes a session */

struct tsession
{
	struct tsession *next;
	int sockfd, ptyfd;
	int shell_pid;
	int wait_more_iac;
	/* two circular buffers */
	char *buf1, *buf2;
	int rdidx1, wridx1, size1;
	int rdidx2, wridx2, size2;
};

/*

   This is how the buffers are used. The arrows indicate the movement
   of data.

   +-------+     wridx1++     +------+     rdidx1++     +----------+
   |       | <--------------  | buf1 | <--------------  |          |
   |       |     size1--      +------+     size1++      |          |
   |  pty  |                                            |  socket  |
   |       |     rdidx2++     +------+     wridx2++     |          |
   |       |  --------------> | buf2 |  --------------> |          |
   +-------+     size2++      +------+     size2--      +----------+

   Each session has got two buffers.

*/

static int maxfd;
static struct tsession *sessions;

/*

   Remove all IAC's from the buffer pointed to by bf (recieved IACs are ignored
   and must be removed so as to not be interpreted by the terminal).  Make an
   uninterrupted string of characters fit for the terminal.  Do this by packing
   all characters meant for the terminal sequentially towards the end of bf.

   Return a pointer to the beginning of the characters meant for the terminal.
   and make *num_totty the number of characters that should be sent to
   the terminal.

   Note - If an IAC (3 byte quantity) starts before (bf + len) but extends
   past (bf + len) then that IAC will be left unprocessed and *processed will be
   less than len.

   FIXME - if we mean to send 0xFF to the terminal then it will be escaped,
   what is the escape character?  We aren't handling that situation here.

   CR-LF ->'s CR mapping is also done here, for convenience

  */
static void
telnetd_linearize_buf1(struct tsession *ts)
{
	if (ts->size1 <= 0 || ts->wridx1 + ts->size1 <= BUFSIZE)
		return;
	unsigned char linear[BUFSIZE];
	int first = BUFSIZE - ts->wridx1;
	int second = ts->size1 - first;
	memcpy(linear, ts->buf1 + ts->wridx1, (size_t)first);
	memcpy(linear + first, ts->buf1, (size_t)second);
	memcpy(ts->buf1, linear, (size_t)ts->size1);
	ts->wridx1 = 0;
	ts->rdidx1 = (ts->size1 == BUFSIZE) ? 0 : ts->size1;
}

static size_t
telnetd_consume_iac(struct tsession *ts, const unsigned char *ptr,
		    const unsigned char *end)
{
	if ((ptr + 2) >= end)
		return 0;
	/* IAC -> SB -> TELOPT_NAWS -> 4-byte -> IAC -> SE */
	if (ptr[1] == SB && ptr[2] == TELOPT_NAWS) {
		struct winsize ws;
		if ((ptr + 8) >= end)
			return 0;
		ws.ws_col = (ptr[3] << 8) | ptr[4];
		ws.ws_row = (ptr[5] << 8) | ptr[6];
		(void)ioctl(ts->ptyfd, TIOCSWINSZ, (char *)&ws);
		return 9;
	}
	/* skip 3-byte IAC non-SB cmd */
	return 3;
}

static char *
remove_iacs(struct tsession *ts, int *pnum_totty)
{
	telnetd_linearize_buf1(ts);

	unsigned char *ptr0 = (unsigned char *)(ts->buf1 + ts->wridx1);
	unsigned char *ptr = ptr0;
	unsigned char *totty = ptr;
	unsigned char *end = ptr + ts->size1;
	int processed;
	int num_totty;

	while (ptr < end)
	{
		if (*ptr != IAC)
		{
			int c = *ptr;
			*totty++ = *ptr++;
			/* We now map \r\n ==> \r for pragmatic reasons. */
			if (c == '\r' && ptr < end && (*ptr == '\n' || *ptr == 0))
				ptr++;
		}
		else
		{
			size_t step = telnetd_consume_iac(ts, ptr, end);
			if (step == 0)
				break;
			ptr += step;
		}
	}

	processed = ptr - ptr0;
	num_totty = totty - ptr0;
	ts->wridx1 += processed - num_totty;
	ts->size1 -= processed - num_totty;
	if (ts->wridx1 >= BUFSIZE)
		ts->wridx1 -= BUFSIZE;
	ts->wait_more_iac = (ptr < end && num_totty == 0);
	*pnum_totty = num_totty;
	return memmove(ptr - num_totty, ptr0, num_totty);
}

static int 
getpty(char *line)
{
#ifdef OLD_GETPTY
	int p;
	p = open("/dev/ptmx", 2);
	if (p > 0)
	{
		grantpt(p);
		unlockpt(p);
		strcpy(line, ptsname(p));
		return (p);
	}
	return -1;
#else

	int p;
	p = open("/dev/ptmx", O_RDWR);
	if (p >= 0)
	{
		grantpt(p);
		unlockpt(p);
		if (ptsname_r(p, line, GETPTY_BUFSIZE - 1) != 0)
		{
			debug(LOG_ERR, "ptsname error (is /dev/pts mounted?)");
			return -1;
		}
		line[GETPTY_BUFSIZE - 1] = '\0';
		return p;
	}
	struct stat stb;
	int i;
	int j;

	strcpy(line, "/dev/ptyXX");

	for (i = 0; i < 16; i++)
	{
		line[8] = "pqrstuvwxyzabcde"[i];
		line[9] = '0';
		if (stat(line, &stb) < 0)
		{
			continue;
		}
		for (j = 0; j < 16; j++)
		{
			line[9] = j < 10 ? j + '0' : j - 10 + 'a';
			p = open(line, O_RDWR | O_NOCTTY);
			if (p >= 0)
			{
				line[5] = 't';
				return p;
			}
		}
	}
	return -1;
#endif
}

static void 
send_iac(struct tsession *ts, unsigned char command, int option)
{
	/* We rely on that there is space in the buffer for now.  */
	char *b = ts->buf2 + ts->rdidx2;
	*b++ = IAC;
	*b++ = command;
	*b++ = option;
	ts->rdidx2 += 3;
	ts->size2 += 3;
}

static struct tsession *
make_new_session(int sockfd)
{
	struct termios termbuf;
	int pty, pid;
	char tty_name[32];
	struct tsession *ts = calloc(1, sizeof(struct tsession) + BUFSIZE * 2);
	if (!ts)
		return NULL;

	int fl = fcntl(sockfd, F_GETFL, 0);
	if (fl >= 0)
		fcntl(sockfd, F_SETFL, fl | O_NONBLOCK);

	ts->buf1 = (char *)(&ts[1]);
	ts->buf2 = ts->buf1 + BUFSIZE;
	ts->sockfd = sockfd;

	ts->rdidx1 = ts->wridx1 = ts->size1 = 0;
	ts->rdidx2 = ts->wridx2 = ts->size2 = 0;

	/* Got a new connection, set up a tty and spawn a shell.  */

	pty = getpty(tty_name);

	if (pty < 0)
	{
		debug(LOG_ERR, "All network ports in use!");
		return 0;
	}

	if (pty > maxfd)
		maxfd = pty;

	ts->ptyfd = pty;

	/* Make the telnet client understand we will echo characters so it
	 * should not do it locally. We don't tell the client to run linemode,
	 * because we want to handle line editing and tab completion and other
	 * stuff that requires char-by-char support.
	 */

	send_iac(ts, DO, TELOPT_ECHO);
	send_iac(ts, DO, TELOPT_NAWS);
	send_iac(ts, DO, TELOPT_LFLOW);
	send_iac(ts, WILL, TELOPT_ECHO);
	send_iac(ts, WILL, TELOPT_SGA);

	if ((pid = fork()) < 0)
	{
		syslog(LOG_ERR, "Can`t forking");
		close(pty);
		free(ts);
		return NULL;
	}
	if (pid == 0)
	{
		/* In child, open the child's side of the tty.  */
		int i;

		for (i = 0; i <= maxfd; i++)
			close(i);
		/* make new process group */
		setsid();

		if (open(tty_name, O_RDWR) < 0)
		{
			syslog(LOG_ERR, "Could not open tty");
			exit(1);
		}
		int fd1 = dup(0);
		if (fd1 < 0) {
			syslog(LOG_ERR, "Failed to duplicate fd 0 (first time): %s", strerror(errno));
		}
		int fd2 = dup(0);
		if (fd2 < 0) {
			syslog(LOG_ERR, "Failed to duplicate fd 0 (second time): %s", strerror(errno));
		}

		tcsetpgrp(0, getpid());

		/* The pseudo-terminal allocated to the client is configured to operate in
		 * cooked mode, and with XTABS CRMOD enabled (see tty(4)).
		 */

		tcgetattr(0, &termbuf);
		termbuf.c_lflag |= ECHO; /* if we use readline we dont want this */
		termbuf.c_oflag |= ONLCR | XTABS;
		termbuf.c_iflag |= ICRNL;
		termbuf.c_iflag &= ~IXOFF;
		/*termbuf.c_lflag &= ~ICANON;*/
		tcsetattr(0, TCSANOW, &termbuf);

		/* exec shell, with correct argv and env */
		execv(loginpath, (char *const *)argv_init);

		/* NOT REACHED */
		syslog(LOG_ERR, "execv error");
		exit(1);
	}

	ts->shell_pid = pid;

	return ts;
}

static void 
free_session(struct tsession *ts)
{
	struct tsession *t = sessions;

	/* Unlink this telnet session from the session list.  */
	if (t == ts)
		sessions = ts->next;
	else
	{
		while (t->next != ts)
			t = t->next;
		t->next = ts->next;
	}

	if (ts->shell_pid > 0) {
		kill(ts->shell_pid, SIGKILL);
		wait4(ts->shell_pid, NULL, 0, NULL);
	}

	close(ts->ptyfd);
	close(ts->sockfd);

	if (ts->ptyfd == maxfd || ts->sockfd == maxfd)
		maxfd--;
	if (ts->ptyfd == maxfd || ts->sockfd == maxfd)
		maxfd--;

	free(ts);
}

struct telnetd_start_arg {
	char local_ip[64];
	uint16_t port;
};

static int
telnetd_is_retryable_errno(int err)
{
	return err == EINTR || err == EAGAIN || err == EWOULDBLOCK;
}

static int
telnetd_open_master_socket(const char *bind_ip, uint16_t portnbr)
{
	sockaddr_type sa;
	int on = 1;
	int master_fd = socket(SOCKET_TYPE, SOCK_STREAM, 0);
	if (master_fd < 0) {
		debug(LOG_ERR, "Unable to create socket\n");
		return -1;
	}
	(void)setsockopt(master_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

	memset((void *)&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(portnbr);
	if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
		debug(LOG_ERR, "Invalid telnetd bind_ip '%s', falling back to 127.0.0.1", bind_ip);
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	}

	if (bind(master_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		debug(LOG_ERR, "Failed to bind socket: %s\n", strerror(errno));
		close(master_fd);
		return -1;
	}

	if (listen(master_fd, 1) < 0) {
		debug(LOG_ERR, "Socket failed to listen\n");
		close(master_fd);
		return -1;
	}
	return master_fd;
}

static void
telnetd_build_fdsets(int master_fd, fd_set *rdfdset, fd_set *wrfdset)
{
	FD_ZERO(rdfdset);
	FD_ZERO(wrfdset);
	FD_SET(master_fd, rdfdset);

	for (struct tsession *ts = sessions; ts; ts = ts->next) {
		if (ts->size1 > 0 && !ts->wait_more_iac)
			FD_SET(ts->ptyfd, wrfdset);
		if (ts->size1 < BUFSIZE)
			FD_SET(ts->sockfd, rdfdset);
		if (ts->size2 > 0)
			FD_SET(ts->sockfd, wrfdset);
		if (ts->size2 < BUFSIZE)
			FD_SET(ts->ptyfd, rdfdset);
	}
}

static void
telnetd_accept_session(int master_fd)
{
	sockaddr_type sa;
	socklen_t salen = sizeof(sa);
	int fd = accept(master_fd, (struct sockaddr *)&sa, &salen);
	if (fd < 0)
		return;

	struct tsession *new_ts = make_new_session(fd);
	if (new_ts) {
		new_ts->next = sessions;
		sessions = new_ts;
		if (fd > maxfd)
			maxfd = fd;
	} else {
		close(fd);
	}
}

static int
telnetd_write_to_pty(struct tsession *ts, fd_set *wrfdset)
{
	if (!ts->size1 || ts->wait_more_iac || !FD_ISSET(ts->ptyfd, wrfdset))
		return 0;

	int num_totty;
	char *ptr = remove_iacs(ts, &num_totty);
	if (num_totty <= 0)
		return 0;

	int w = write(ts->ptyfd, ptr, num_totty);
	if (w < 0) {
		if (!telnetd_is_retryable_errno(errno)) {
			free_session(ts);
			return -1;
		}
		return 0;
	}
	ts->wridx1 += w;
	ts->size1 -= w;
	if (ts->wridx1 >= BUFSIZE)
		ts->wridx1 -= BUFSIZE;
	return 0;
}

static int
telnetd_write_to_sock(struct tsession *ts, fd_set *wrfdset)
{
	if (!ts->size2 || !FD_ISSET(ts->sockfd, wrfdset))
		return 0;

	int maxlen = MIN(BUFSIZE - ts->wridx2, ts->size2);
	int w = write(ts->sockfd, ts->buf2 + ts->wridx2, maxlen);
	if (w < 0) {
		if (!telnetd_is_retryable_errno(errno)) {
			free_session(ts);
			return -1;
		}
		return 0;
	}
	ts->wridx2 += w;
	ts->size2 -= w;
	if (ts->wridx2 == BUFSIZE)
		ts->wridx2 = 0;
	return 0;
}

static int
telnetd_read_from_sock(struct tsession *ts, fd_set *rdfdset)
{
	if (ts->size1 >= BUFSIZE || !FD_ISSET(ts->sockfd, rdfdset))
		return 0;

	int maxlen = MIN(BUFSIZE - ts->rdidx1, BUFSIZE - ts->size1);
	int r = read(ts->sockfd, ts->buf1 + ts->rdidx1, maxlen);
	if (r == 0 || (r < 0 && !telnetd_is_retryable_errno(errno))) {
		free_session(ts);
		return -1;
	}
	if (r < 0)
		return 1;

	ts->wait_more_iac = 0;
	if (!*(ts->buf1 + ts->rdidx1 + r - 1)) {
		r--;
		if (!r)
			return 1;
	}
	ts->rdidx1 += r;
	ts->size1 += r;
	if (ts->rdidx1 == BUFSIZE)
		ts->rdidx1 = 0;
	return 0;
}

static int
telnetd_read_from_pty(struct tsession *ts, fd_set *rdfdset)
{
	if (ts->size2 >= BUFSIZE || !FD_ISSET(ts->ptyfd, rdfdset))
		return 0;

	int maxlen = MIN(BUFSIZE - ts->rdidx2, BUFSIZE - ts->size2);
	int r = read(ts->ptyfd, ts->buf2 + ts->rdidx2, maxlen);
	if (!r || (r < 0 && !telnetd_is_retryable_errno(errno))) {
		free_session(ts);
		return -1;
	}
	if (r > 0) {
		ts->rdidx2 += r;
		ts->size2 += r;
		if (ts->rdidx2 == BUFSIZE)
			ts->rdidx2 = 0;
	}
	return 0;
}

static void
telnetd_process_session(struct tsession *ts, fd_set *rdfdset, fd_set *wrfdset)
{
	if (telnetd_write_to_pty(ts, wrfdset) != 0)
		return;
	if (telnetd_write_to_sock(ts, wrfdset) != 0)
		return;
	if (telnetd_read_from_sock(ts, rdfdset) != 0)
		return;
	if (telnetd_read_from_pty(ts, rdfdset) != 0)
		return;

	if (ts->size1 == 0) {
		ts->rdidx1 = 0;
		ts->wridx1 = 0;
		ts->wait_more_iac = 0;
	}
	if (ts->size2 == 0) {
		ts->rdidx2 = 0;
		ts->wridx2 = 0;
	}
}

static void
telnetd_process_all_sessions(fd_set *rdfdset, fd_set *wrfdset)
{
	struct tsession *ts = sessions;
	while (ts) {
		struct tsession *next = ts->next;
		telnetd_process_session(ts, rdfdset, wrfdset);
		ts = next;
	}
}

static int
telnetd_has_login_shell(const char *path)
{
	struct stat st;
	if (stat(path, &st) != 0)
		return 0;
	return S_ISREG(st.st_mode) && (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
}

// create a function for a thread, so we can use it in the main function
static void *
simple_telnetd_thread(void *arg)
{
	int master_fd;
	fd_set rdfdset, wrfdset;
	int selret;
	struct telnetd_start_arg *targ = (struct telnetd_start_arg *)arg;
	uint16_t portnbr = targ ? targ->port : 2323;
	char bind_ip[64] = "127.0.0.1";
	if (targ && targ->local_ip[0]) {
		snprintf(bind_ip, sizeof(bind_ip), "%s", targ->local_ip);
	}
	free(arg);
	debug(LOG_INFO, "Starting telnetd on %s:%d\n", bind_ip, portnbr);

	if (!telnetd_has_login_shell(loginpath))
	{
		debug(LOG_ERR, "No login shell found at %s\n", loginpath);
		return NULL;
	}

	argv_init[0] = loginpath;
	sessions = 0;

	master_fd = telnetd_open_master_socket(bind_ip, portnbr);
	if (master_fd < 0)
		return NULL;

	maxfd = master_fd;

	do
	{
		telnetd_build_fdsets(master_fd, &rdfdset, &wrfdset);
		selret = select(maxfd + 1, &rdfdset, &wrfdset, 0, 0);

		if (selret < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (!selret)
			break;
		if (FD_ISSET(master_fd, &rdfdset))
			telnetd_accept_session(master_fd);

		telnetd_process_all_sessions(&rdfdset, &wrfdset);
	} while (1);

	close(master_fd);
	return 0;
}

int
simple_telnetd_start_addr(const char *local_ip, uint16_t port)
{
	pthread_t thread;
	struct telnetd_start_arg *arg = calloc(1, sizeof(*arg));
	if (!arg)
		return -1;
	snprintf(arg->local_ip, sizeof(arg->local_ip), "%s",
	         (local_ip && local_ip[0]) ? local_ip : "127.0.0.1");
	arg->port = port;
	if (pthread_create(&thread, NULL, simple_telnetd_thread, arg) != 0) {
		free(arg);
		return -1;
	}
	pthread_detach(thread);
	return 0;
}

int 
simple_telnetd_start(uint16_t port)
{
	return simple_telnetd_start_addr("127.0.0.1", port);
}