/*
** ik1001_proto.c - individual vendor commands of the 1953:1001 protocol.
**                  Each function names the vendor routine it ports.
*/

#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ik1001.h"

static const uint8_t	g_bootstrap_key[16] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
};

static double	now_s(void)
{
	struct timespec	ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((double)ts.tv_sec + (double)ts.tv_nsec / 1e9);
}

/* fcn.08052fae: 20 E3 2C 00, FROM 14, fw = r[3]<<8 | r[2] */
int	ik_fwver(t_ik *k, uint16_t *fw)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_SESS, 0x2C, 0x00};
	uint8_t			r[14];
	size_t			got;

	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0
		|| got < 4)
		return (-1);
	*fw = (uint16_t)(r[3] << 8 | r[2]);
	k->fw = *fw;
	return (0);
}

/* fcn.08050da6 + fcn.0804d641: 20 E0 24 01, FROM 512, no session */
int	ik_config(t_ik *k, uint16_t *cfg)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x24, 0x01};
	uint8_t			r[512];
	size_t			got;

	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0)
		return (-1);
	/* Need the config word at 313 and the sentinel word at 327. A short
	** reply must not be read past its delivered bytes (the buffer is
	** pre-filled with 0xFF for FROM transfers, but only got bytes are
	** meaningful). */
	if (got < 329 || (r[327] | r[328] << 8) == 0xFFFF)
		return (-1);
	*cfg = (uint16_t)(r[313] | r[314] << 8);
	return (0);
}

/* fcn.08059a71: 20 E3 20 00 flag 00, FROM 2 -> session id */
static int	open_once(t_ik *k, uint8_t flag)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_SESS, 0x20, 0x00, flag, 0x00};
	uint8_t			r[2];
	size_t			got;

	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0
		|| got < 2)
		return (-1);
	k->sess[0] = r[0];
	k->sess[1] = r[1];
	if (ctr_set_key(&k->ctr, g_bootstrap_key, 16) < 0)
		return (-1);
	k->enc_on = 0;
	return (0);
}

/* fcn.08059c84: poll flag 0x02 for 5 s (250 ms steps), then flag 0x03 */
int	ik_session_open(t_ik *k)
{
	double	end;

	end = now_s() + 5.0;
	while (open_once(k, 0x02) != 0)
	{
		if (now_s() >= end)
			return (open_once(k, 0x03));
		usleep(250000);
	}
	return (0);
}

/* fcn.08058fc0: 20 E3 20 03 s0 s1 retry, no data -> encryption on */
static int	commit_once(t_ik *k, uint8_t retry)
{
	uint8_t	cdb[7];

	cdb[0] = IK_OP;
	cdb[1] = IK_CLS_SESS;
	cdb[2] = 0x20;
	cdb[3] = 0x03;
	cdb[4] = k->sess[0];
	cdb[5] = k->sess[1];
	cdb[6] = retry;
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_NONE, NULL, 0, NULL) != 0)
		return (-1);
	k->enc_on = 1;
	ctr_reset_position(&k->ctr);
	return (0);
}

int	ik_session_commit(t_ik *k)
{
	double	end;

	end = now_s() + 5.0;
	while (commit_once(k, 0) != 0)
	{
		if (now_s() >= end)
			return (commit_once(k, 1));
		usleep(250000);
	}
	return (0);
}

/* fcn.08053db8: 20 E0 0A, FROM 31; r[2]==0, mode = r[4]<<8 | r[5] */
int	ik_info(t_ik *k, uint16_t *mode)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x0A};
	uint8_t			r[31];
	size_t			got;

	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0
		|| got <= 13 || r[2] != 0)
		return (-1);
	*mode = (uint16_t)(r[4] << 8 | r[5]);
	return (0);
}

/*
** fcn.08055a5d: 20 E0 02 n (n<=60), FROM min(64, rem+4); payload = reply+4,
** count = transferred-4; stop on 0. Terminator 20 E0 02 00, FROM 4.
**
** A device that never sends the terminator must not keep us looping:
** every iteration asks for at least one more payload byte (or consumes
** the rest of rem), so the loop is bounded by `want`. A short reply
** (<4 bytes) is treated as a protocol error, not as the terminator.
** `want` is capped at 4 KiB (the protocol's largest blob is 512 bytes).
*/
#define IK_CHUNK_MAX	64
#define IK_CHUNK_READ_MAX	4096

int	ik_chunked_read(t_ik *k, uint8_t *out, size_t want, size_t *total)
{
	uint8_t	cdb[4];
	uint8_t	r[IK_CHUNK_MAX + 4];
	size_t	n;
	size_t	xfer;
	size_t	got;
	size_t	rem;
	int		rc;

	if (want > IK_CHUNK_READ_MAX || (!out && want))
		return (-1);
	*total = 0;
	rem = want;
	cdb[0] = IK_OP;
	cdb[1] = IK_CLS_BASE;
	cdb[2] = 0x02;
	while (rem > 0)
	{
		n = rem > IK_CHUNK_MAX ? IK_CHUNK_MAX : rem;
		xfer = rem > IK_CHUNK_MAX ? IK_CHUNK_MAX : rem + 4;
		cdb[3] = (uint8_t)n;
		if (ik_cmd(k, cdb, 4, IK_DIR_FROM, r, xfer, &got) != 0)
			return (-1);
		if (got < 4)
			return (-1);
		if (got == 4)
			break ;
		got -= 4;
		if (got > rem)
			got = rem;
		memcpy(out + *total, r + 4, got);
		*total += got;
		rem -= got;
	}
	cdb[3] = 0x00;
	rc = ik_cmd(k, cdb, 4, IK_DIR_FROM, r, 4, &got);
	OPENSSL_cleanse(r, sizeof(r));
	return (rc == 0 ? 0 : -1);
}

/*
** fcn.08055d9b: 20 E1 d0..d7 while >8 left; then 20 E2 n d.. (n<=7);
** terminator 20 E2 00. Each with a 4-byte FROM data phase (+0x770 == 0).
*/
int	ik_bulk_write(t_ik *k, const uint8_t *p, size_t len)
{
	uint8_t	cdb[10];
	uint8_t	r[4];
	size_t	n;

	memset(cdb, 0, sizeof(cdb));
	cdb[0] = IK_OP;
	if (!p && len)
		return (-1);
	while (len > 8)
	{
		cdb[1] = IK_CLS_BULK8;
		memcpy(cdb + 2, p, 8);
		if (ik_cmd(k, cdb, 10, IK_DIR_FROM, r, 4, NULL) != 0)
			goto fail;
		p += 8;
		len -= 8;
	}
	while (len > 0)
	{
		n = len > 6 ? 7 : len;
		memset(cdb + 2, 0, 8);
		cdb[1] = IK_CLS_BULKN;
		cdb[2] = (uint8_t)n;
		memcpy(cdb + 3, p, n);
		if (ik_cmd(k, cdb, 10, IK_DIR_FROM, r, 4, NULL) != 0)
			goto fail;
		p += n;
		len -= n;
	}
	memset(cdb + 2, 0, 8);
	cdb[1] = IK_CLS_BULKN;
	if (ik_cmd(k, cdb, 10, IK_DIR_FROM, r, 4, NULL) != 0)
		goto fail;
	OPENSSL_cleanse(cdb, sizeof(cdb));
	return (0);
fail:
	OPENSSL_cleanse(cdb, sizeof(cdb));
	return (-1);
}

static int	query2(t_ik *k, uint8_t op, int *yes)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, op, 0x00};
	uint8_t			r[2];
	size_t			got;

	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0
		|| got < 1)
		return (-1);
	*yes = r[0] != 0;
	return (0);
}

/* fcn.0805471f: 20 E0 25 00, FROM 2 */
int	ik_initialized(t_ik *k, int *yes)
{
	return (query2(k, 0x25, yes));
}

/* fcn.080529ef: 20 E0 2D, FROM 2 */
int	ik_unlocked(t_ik *k, int *yes)
{
	return (query2(k, 0x2D, yes));
}

/* fcn.08050ab2: 20 E0 30, FROM 4, left = r[3]<<8 | r[2] (0xFF: unknown) */
int	ik_attempts(t_ik *k, int *left)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x30};
	uint8_t			r[4];
	size_t			got;

	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, sizeof(r), &got) != 0
		|| got < 4)
		return (-1);
	*left = r[3] << 8 | r[2];
	return (0);
}

/* fcn.08054b74(h, 8, .., 1): 20 E0 0D 08 01, FROM 8, exactly 8 */
int	ik_nonce(t_ik *k, uint8_t nonce[8])
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x0D, 0x08, 0x01};
	size_t			got;

	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, nonce, 8, &got) != 0
		|| got != 8)
		return (-1);
	return (0);
}

/* fcn.08055144 / fcn.0805516f: which unlock-send layout this fw takes */
int	ik_unlock_is_chunked(uint16_t fw)
{
	if (fw >= 0x100 && fw <= 0x113)
		return (1);
	if ((fw >= 0x114 && fw <= 0x131) || fw <= 0x0F)
		return (1);
	return (0);
}

/*
** fcn.0805aa9a, user id 0x0010 (fcn.0804d8e7 passes 0x10):
**  chunked: 20 E0 0F 06 01 00 10 fh fl FD|FE + <=64 bytes TO (FE = last)
**  single : 20 E0 0F 06 01 00 10 fh fl FE ro  + 256 bytes TO (14-byte CDB)
*/
int	ik_unlock_send(t_ik *k, const uint8_t *ct, size_t ct_len,
		uint16_t flags)
{
	uint8_t	cdb[14];
	size_t	off;
	size_t	n;
	int		rc;

	memset(cdb, 0, sizeof(cdb));
	cdb[0] = IK_OP;
	cdb[1] = IK_CLS_BASE;
	cdb[2] = 0x0F;
	cdb[3] = 0x06;
	cdb[4] = 0x01;
	cdb[5] = 0x00;
	cdb[6] = 0x10;
	cdb[7] = (uint8_t)(flags >> 8);
	cdb[8] = (uint8_t)flags;
	if (!ct || ct_len != 256)
		return (-1);
	if (!ik_unlock_is_chunked(k->fw))
	{
		cdb[9] = 0xFE;
		if ((uint16_t)(flags + 7) <= 1)
			cdb[10] = 1;
		if (flags == 0xFFF9)
		{
			cdb[7] = 0xFF;
			cdb[8] = 0xFB;
		}
		rc = ik_cmd(k, cdb, 14, IK_DIR_TO, (void *)ct, ct_len, NULL);
	}
	else
	{
		rc = 0;
		for (off = 0; off < ct_len && rc == 0; off += n)
		{
			n = ct_len - off > 64 ? 64 : ct_len - off;
			cdb[9] = (ct_len - off > 64) ? 0xFD : 0xFE;
			rc = ik_cmd(k, cdb, 10, IK_DIR_TO, (void *)(ct + off), n,
					NULL);
		}
	}
	OPENSSL_cleanse(cdb, sizeof(cdb));
	return (rc);
}
