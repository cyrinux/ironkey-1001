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
		else if (!strcmp(av[i], "-v") || !strcmp(av[i], "--verbose"))
			g_ik_verbose = 1;
		else
			return (usage(av[0]), -1);
	}
	return (0);
}

static int	get_password(const t_opts *o, char *buf, size_t sz)
{
	size_t	n;

	if (!o->pw_stdin)
		prompt_password(buf, sz);
	else if (!fgets(buf, (int)sz, stdin))
		buf[0] = 0;
	n = strlen(buf);
	if (n && buf[n - 1] == '\n')
		buf[--n] = 0;
	if (n == 0 || n > 255)
	{
		fprintf(stderr, "Error: empty or over-long password\n");
		return (-1);
	}
	return (0);
}

static int	open_target(t_ik *k, const t_opts *o)
{
	char	path[64];
	char	rev[5];

	if (o->device)
		snprintf(path, sizeof(path), "%s", o->device);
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
		return (ik_dispose(&k), 2);
	if (!o.unlock)
		r = ik_run_status(&k);
	else if (get_password(&o, pw, sizeof(pw)) != 0)
		r = 2;
	else
	{
		r = ik_run_unlock(&k, pw, o.readonly ? 0xFFFA : 0x0000);
		OPENSSL_cleanse(pw, sizeof(pw));
	}
	ik_dispose(&k);
	return (r);
}
