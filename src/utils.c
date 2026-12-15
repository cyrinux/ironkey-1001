/*
 * utils.c - small helpers (sysfs, string, password prompt)
 */

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "utils.h"

int	str_contains_ci(const char *haystack, const char *needle)
{
	size_t	hlen;
	size_t	nlen;
	size_t	i;
	size_t	j;

	hlen = strlen(haystack);
	nlen = strlen(needle);
	if (nlen > hlen)
		return (0);
	i = 0;
	while (i <= hlen - nlen)
	{
		j = 0;
		while (j < nlen
			&& tolower((unsigned char)haystack[i + j])
			== tolower((unsigned char)needle[j]))
			j++;
		if (j == nlen)
			return (1);
		i++;
	}
	return (0);
}

int	read_sysfs_int(const char *path, int base)
{
	FILE	*f;
	char	buf[32];

	f = fopen(path, "r");
	if (!f)
		return (-1);
	if (!fgets(buf, sizeof(buf), f))
	{
		fclose(f);
		return (-1);
	}
	fclose(f);
	return ((int)strtol(buf, NULL, base));
}

int	read_sysfs_str(const char *path, char *out, size_t sz)
{
	FILE	*f;

	f = fopen(path, "r");
	if (!f)
		return (-1);
	if (sz == 0 || !fgets(out, (int)sz, f))
	{
		fclose(f);
		return (-1);
	}
	fclose(f);
	out[strcspn(out, "\n")] = 0;
	return (0);
}

/*
** Prompt on stderr with ECHO off; read a line (trailing newline stripped)
** into buf. The terminal is
** restored on every path, including EOF and SIGINT/SIGTERM (so a Ctrl-C at
** the password prompt does not leave the shell with echo disabled). The
** buffer must be zeroed by the caller.
*/
static void	prompt_signal(int sig)
{
	(void)sig;
	_exit(130);
}

void	prompt_password(char *buf, size_t sz)
{
	struct termios	old;
	struct termios	new;
	struct sigaction	sa;
	struct sigaction	old_int;
	struct sigaction	old_term;
	size_t	n;
	int		changed;
	int		got;

	if (sz == 0)
		return ;
	memset(buf, 0, sz);
	buf[0] = 0;
	fprintf(stderr, "IronKey password: ");
	fflush(stderr);
	changed = 0;
	got = 0;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = prompt_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, &old_int);
	sigaction(SIGTERM, &sa, &old_term);
	if (tcgetattr(STDIN_FILENO, &old) == 0)
	{
		new = old;
		new.c_lflag &= ~(tcflag_t)ECHO;
		if (tcsetattr(STDIN_FILENO, TCSANOW, &new) == 0)
			changed = 1;
	}
	if (fgets(buf, (int)sz, stdin))
		got = 1;
	if (changed)
		tcsetattr(STDIN_FILENO, TCSANOW, &old);
	sigaction(SIGINT, &old_int, NULL);
	sigaction(SIGTERM, &old_term, NULL);
	fprintf(stderr, "\n");
	fflush(stderr);
	if (!got)
		buf[0] = 0;
	n = strlen(buf);
	if (n && buf[n - 1] == '\n')
		buf[--n] = 0;
}
