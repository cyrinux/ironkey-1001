/*
** ik1001_main.c - "ironkey1001": native unlocker for the original IronKey
** (USB 1953:1001, firmware 1.xx). Default action is the password-free
** --status; unlocking needs an explicit --unlock.
*/

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "ik1001.h"
#include "utils.h"

typedef struct s_opts
{
	int			unlock;
	int			readonly;
	int			pw_stdin;
	int			selftest;
	const char	*device;
}	t_opts;

static void	usage(const char *p)
{
	printf("Usage: %s [--status | --unlock [--readonly] [--password-stdin]]"
		" [--device /dev/sdX] [-v]\n"
		"       %s --selftest\n\n"
		"Original IronKey (USB 1953:1001, firmware 1.xx) on Linux.\n"
		"  --status          handshake + state only, never sends a password"
		" (default)\n"
		"  --unlock          unlock (prompts for the password)\n"
		"  --readonly        unlock read-only (vendor flag 0xFFFA)\n"
		"  --password-stdin  read the password from stdin\n"
		"  --device PATH     IronKey \"Secure Drive\" node (/dev/sdX or "
		"/dev/sgN)\n"
		"  --selftest        offline checks against a simulated device\n"
		"  -v                trace every CDB (plaintext, before encryption)\n",
		p, p);
}

static int	parse(int ac, char **av, t_opts *o)
{
	int	i;

	memset(o, 0, sizeof(*o));
	for (i = 1; i < ac; i++)
	{
		if (!strcmp(av[i], "--status"))
			o->unlock = 0;
		else if (!strcmp(av[i], "--unlock"))
			o->unlock = 1;
		else if (!strcmp(av[i], "--readonly"))
			o->readonly = 1;
		else if (!strcmp(av[i], "--password-stdin"))
			o->pw_stdin = 1;
		else if (!strcmp(av[i], "--selftest"))
			o->selftest = 1;
		else if (!strcmp(av[i], "--device") && i + 1 < ac)
			o->device = av[++i];
		else if (!strncmp(av[i], "--device=", 9) && av[i][9])
			o->device = av[i] + 9;
		else if (!strcmp(av[i], "-v") || !strcmp(av[i], "--verbose"))
			g_ik_verbose = 1;
		else
			return (usage(av[0]), -1);
	}
	return (0);
}

/*
** Read one password line as a C string (<= 255 bytes, trailing newline
** stripped). The protocol hashes only (length & 0xFF) bytes, so a longer
** or truncated line is rejected instead of silently authenticating a
** prefix. The buffer is wiped on failure; the caller wipes it after use.
*/
static int	read_password(const t_opts *o, char *buf, size_t sz)
{
	size_t	n;
	size_t	cap;
	int		c;
	int		overlong;

	if (sz < 257)
		return (-1);
	memset(buf, 0, sz);
	if (!o->pw_stdin)
	{
		prompt_password(buf, sz);
		n = strlen(buf);
		if (n == 0 || n > 255)
		{
			fprintf(stderr, "Error: empty or over-long password\n");
			OPENSSL_cleanse(buf, sz);
			return (-1);
		}
		return (0);
	}
	/* sz is 300: read a line of up to 298 bytes + newline + NUL so a
	** line of exactly 255 bytes plus newline is not mistaken for an
	** overlong one. */
	cap = sz - 2;
	if (!fgets(buf, (int)cap, stdin))
	{
		fprintf(stderr, "Error: empty or over-long password\n");
		OPENSSL_cleanse(buf, sz);
		return (-1);
	}
	n = strlen(buf);
	overlong = 0;
	if (n > 0 && buf[n - 1] == '\n')
		buf[--n] = 0;
	else
	{
		/* No newline inside the buffer. If fgets stopped at the cap,
		** the line is longer than any valid password: drain it so it does
		** not become a shell command, and reject. If EOF was reached the
		** line simply lacked a trailing newline, which is fine. */
		if (!feof(stdin))
		{
			while ((c = getchar()) != EOF && c != '\n')
				overlong = 1;
		}
	}
	if (overlong || n == 0 || n > 255)
	{
		fprintf(stderr, "Error: empty or over-long password\n");
		OPENSSL_cleanse(buf, sz);
		return (-1);
	}
	return (0);
}

static int	open_target(t_ik *k, const t_opts *o)
{
	char	path[256];
	char	rev[5];

	if (o->device)
	{
		/* Do not silently truncate: the kernel would open a different
		** device than the one the user named. */
		if (snprintf(path, sizeof(path), "%s", o->device)
				>= (int)sizeof(path))
		{
			fprintf(stderr, "Error: device path too long\n");
			return (-1);
		}
	}
	else if (ik_find_device(path, sizeof(path)) != 0)
	{
		fprintf(stderr, "Error: no IronKey \"Secure Drive\" disk found "
			"(try --device).\n");
		return (-1);
	}
	if (ik_open_device(k, path) != 0 || ik_check_old_protocol(k, rev) != 0)
		return (-1);
	printf("Device                : %s (IronKey, firmware rev %s)\n", path,
		rev);
	return (0);
}

int	main(int ac, char **av)
{
	t_opts	o;
	t_ik	k;
	char	pw[300];
	int		r;

	if (parse(ac, av, &o) != 0)
		return (2);
	if (o.selftest)
		return (ik_selftest());
	if (geteuid() != 0)
		fprintf(stderr, "Warning: not root; SG_IO will likely be denied.\n");
	ik_init(&k);
	if (open_target(&k, &o) != 0)
	{
		ik_dispose(&k);
		OPENSSL_cleanse(&k, sizeof(k));
		return (2);
	}
	if (!o.unlock)
		r = ik_run_status(&k);
	else if (read_password(&o, pw, sizeof(pw)) != 0)
		r = 2;
	else
	{
		r = ik_run_unlock(&k, pw, o.readonly ? 0xFFFA : 0x0000);
		OPENSSL_cleanse(pw, sizeof(pw));
	}
	ik_dispose(&k);
	OPENSSL_cleanse(&k, sizeof(k));
	return (r);
}
