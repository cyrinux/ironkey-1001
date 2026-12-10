/*
 * utils.c - small helpers (sysfs, string, password prompt)
 */

#include <ctype.h>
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
	if (!fgets(out, sz, f))
	{
		fclose(f);
		return (-1);
	}
	fclose(f);
	out[strcspn(out, "\n")] = 0;
	return (0);
}

void	prompt_password(char *buf, size_t sz)
{
	struct termios	old;
	struct termios	new;

	fprintf(stderr, "IronKey password: ");
	tcgetattr(STDIN_FILENO, &old);
	new = old;
	new.c_lflag &= ~(tcflag_t)ECHO;
	tcsetattr(STDIN_FILENO, TCSANOW, &new);
	if (!fgets(buf, sz, stdin))
		buf[0] = 0;
	tcsetattr(STDIN_FILENO, TCSANOW, &old);
	fprintf(stderr, "\n");
	buf[strcspn(buf, "\n")] = 0;
}
