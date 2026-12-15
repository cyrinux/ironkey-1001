/*
** ik1001_flow.c - full sequences: bring-up (= vendor main up to status),
**                 status-only report, and password unlock (fcn.0804d8e7).
*/

#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>

#include "ik1001.h"

static int	step(const char *what, int r)
{
	if (r != 0)
		fprintf(stderr, "Error: %s failed\n", what);
	else if (g_ik_verbose)
		fprintf(stderr, "ok: %s\n", what);
	return (r);
}

/*
** Vendor order (main @ 0x804ef72..0x804f18b): fw version, config (no
** session), session open, commit, info, key refresh unless info == 1.
** No password is involved anywhere in here.
*/
int	ik_bringup(t_ik *k, t_ik_state *st)
{
	uint16_t	fw;

	memset(st, 0, sizeof(*st));
	st->attempts = -1;
	if (step("firmware version query (20 E3 2C)", ik_fwver(k, &fw)) != 0)
		return (-1);
	printf("Firmware version word : 0x%04x (%s key refresh, %s unlock send)\n",
		fw, fw >= IK_FW_REFRESH_V2_MIN ? "v2" : "v1",
		ik_unlock_is_chunked(fw) ? "chunked" : "single-CDB");
	if (step("config query (20 E0 24 01)", ik_config(k, &st->config)) != 0)
		return (-1);
	printf("Config word           : 0x%04x%s\n", st->config,
		(st->config & 1) ? " (enterprise)" : "");
	if (st->config & ~0x3F)
	{
		fprintf(stderr, "Error: config 0x%04x not supported by the vendor "
			"client either\n", st->config);
		return (-1);
	}
	if (step("session open (20 E3 20 00 02)", ik_session_open(k)) != 0
		|| step("session commit (20 E3 20 03)", ik_session_commit(k)) != 0)
		return (-1);
	printf("Session               : %02x %02x (secure channel up)\n",
		k->sess[0], k->sess[1]);
	if (step("device info (20 E0 0A)", ik_info(k, &st->info_mode)) != 0)
		return (-1);
	if (st->info_mode != 1
		&& step("key refresh (20 E0 2A / 2E)", ik_key_refresh(k)) != 0)
		return (-1);
	printf("Info mode             : %u (%s)\n", st->info_mode,
		st->info_mode == 1 ? "no refresh" : "key refreshed");
	return (0);
}

static int	read_state(t_ik *k, t_ik_state *st)
{
	if (step("initialized query (20 E0 25)",
			ik_initialized(k, &st->initialized)) != 0
		|| step("lock state query (20 E0 2D)",
			ik_unlocked(k, &st->unlocked)) != 0)
		return (-1);
	if (ik_attempts(k, &st->attempts) != 0)
		st->attempts = -1;
	return (0);
}

static void	print_state(const t_ik_state *st)
{
	printf("Initialized           : %s\n", st->initialized ? "yes" : "NO");
	printf("State                 : %s\n", st->unlocked ? "unlocked"
		: "locked");
	if (st->attempts < 0 || st->attempts == 0xFF)
		printf("Attempts remaining    : unknown\n");
	else
		printf("Attempts remaining    : %d\n", st->attempts);
}

int	ik_run_status(t_ik *k)
{
	t_ik_state	st;
	t_ik_pub	pub;

	if (ik_bringup(k, &st) != 0 || read_state(k, &st) != 0)
		return (2);
	print_state(&st);
	if (step("unlock key read (20 E0 0B 06 01)",
			ik_read_unlock_pub(k, &pub)) != 0)
		return (2);
	printf("Unlock key            : RSA-%zu, e %zu byte(s)\n",
		pub.n_len * 8, pub.e_len);
	OPENSSL_cleanse(&pub, sizeof(pub));
	printf("\nStatus OK: every pre-password step of the protocol worked.\n");
	return (st.unlocked ? 0 : 1);
}

static int	report_failure(t_ik *k)
{
	int	left;

	fprintf(stderr, "Unlock rejected (sense %x/%02x/%02x).\n",
		k->sense_key, k->asc, k->ascq);
	if (ik_attempts(k, &left) == 0 && left != 0xFF)
	{
		fprintf(stderr, "Attempts remaining: %d\n", left);
		if (left <= 1)
			fprintf(stderr, "Do NOT retry automatically: the drive "
				"erases itself on the next wrong attempt.\n");
	}
	fprintf(stderr, "Unplug and replug the IronKey before trying again.\n");
	return (1);
}

static int	send_password(t_ik *k, const char *pw, uint16_t flags)
{
	t_ik_pub	pub;
	uint8_t		nonce[8];
	uint8_t		ct[256];
	int			r;

	memset(ct, 0, sizeof(ct));
	if (step("unlock key read (20 E0 0B 06 01)",
			ik_read_unlock_pub(k, &pub)) != 0
		|| step("nonce (20 E0 0D 08 01)", ik_nonce(k, nonce)) != 0
		|| step("password encryption", ik_password_ct(&pub, pw, nonce,
				ct)) != 0)
	{
		OPENSSL_cleanse(&pub, sizeof(pub));
		OPENSSL_cleanse(nonce, sizeof(nonce));
		OPENSSL_cleanse(ct, sizeof(ct));
		return (-1);
	}
	r = ik_unlock_send(k, ct, sizeof(ct), flags);
	OPENSSL_cleanse(&pub, sizeof(pub));
	OPENSSL_cleanse(nonce, sizeof(nonce));
	OPENSSL_cleanse(ct, sizeof(ct));
	return (r);
}

int	ik_run_unlock(t_ik *k, const char *password, uint16_t flags)
{
	t_ik_state	st;
	int			yes;

	if (ik_bringup(k, &st) != 0 || read_state(k, &st) != 0)
	{
		fprintf(stderr, "Handshake failed: password NOT sent.\n");
		return (2);
	}
	print_state(&st);
	if (st.unlocked)
	{
		printf("This IronKey is already unlocked.\n");
		return (0);
	}
	if (!st.initialized)
	{
		fprintf(stderr, "This IronKey is not initialized.\n");
		return (2);
	}
	if (st.attempts >= 0 && st.attempts <= 1)
	{
		fprintf(stderr, "Refusing: final attempt before self-destruct.\n");
		return (2);
	}
	if (send_password(k, password, flags) != 0)
		return (report_failure(k));
	if (ik_unlocked(k, &yes) != 0 || !yes)
		return (report_failure(k));
	printf("\nUnlock successful%s.\n", flags == 0xFFFA ? " (read-only)" : "");
	printf("The secure volume is the IronKey \"Secure Drive\" disk; "
		"check lsblk.\n");
	return (0);
}
