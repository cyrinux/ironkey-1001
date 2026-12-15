/*
** ik1001_xport.c - device discovery, protocol-generation check and the
**                  generic vendor command sender (port of fcn.0805bf18).
*/

#include <dirent.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <scsi/sg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ik1001.h"

int	g_ik_verbose = 0;

/* Upper bound on one SG_IO data transfer. The protocol's largest payload
** is the 512-byte config blob; anything larger is a bug in the caller. */
#define IK_XFER_MAX	1024

static void	hexdump(const char *tag, const uint8_t *p, size_t n)
{
	size_t	i;

	fprintf(stderr, "  %s", tag);
	for (i = 0; i < n; i++)
		fprintf(stderr, " %02x", p[i]);
	fprintf(stderr, "\n");
}

/* ── real SG_IO transport ──────────────────────────────────────── */

static int	sg_xfer(void *ctx, int dir, const uint8_t cdb[16], uint8_t *buf,
				size_t len, size_t *got, uint8_t *sense, size_t *sense_len)
{
	sg_io_hdr_t	h;
	int			fd;

	fd = *(int *)ctx;
	if (len > IK_XFER_MAX)
		return (-1);
	memset(&h, 0, sizeof(h));
	h.interface_id = 'S';
	h.dxfer_direction = SCSI_DIR_NONE;
	if (len && dir == IK_DIR_TO)
		h.dxfer_direction = SCSI_DIR_TO;
	else if (len && dir == IK_DIR_FROM)
		h.dxfer_direction = SCSI_DIR_FROM;
	h.cmd_len = 16;
	h.mx_sb_len = 16;
	h.dxfer_len = (unsigned int)len;
	h.dxferp = len ? buf : NULL;
	h.cmdp = (unsigned char *)cdb;
	h.sbp = sense;
	h.timeout = IK_TIMEOUT_MS;
	if (ioctl(fd, SG_IO, &h) < 0)
	{
		perror("SG_IO");
		return (-1);
	}
	*sense_len = h.sb_len_wr > 16 ? 16 : h.sb_len_wr;
	/* A reply can come back short (resid) and a buggy or malicious
	** device can also report a resid larger than the buffer: clamp both
	** ends, never copy more than was asked for. */
	if (dir == IK_DIR_FROM && len)
	{
		if (h.resid > 0)
			*got = (size_t)h.resid >= len ? 0 : len - (size_t)h.resid;
		else
			*got = len;
	}
	else
		*got = len;
	if (h.sb_len_wr > 0 || h.status != 0 || h.host_status != 0)
		return (1);
	return (0);
}

void	ik_init(t_ik *k)
{
	memset(k, 0, sizeof(*k));
	k->fd = -1;
	ctr_init(&k->ctr);
}

void	ik_dispose(t_ik *k)
{
	if (k->fd >= 0)
		close(k->fd);
	k->fd = -1;
	ctr_free(&k->ctr);
	OPENSSL_cleanse(k->sess, sizeof(k->sess));
	k->enc_on = 0;
}

int	ik_open_device(t_ik *k, const char *path)
{
	struct stat	st;
	int			fd;

	if (snprintf(k->path, sizeof(k->path), "%s", path) >= (int)sizeof(k->path))
	{
		fprintf(stderr, "Error: device path too long\n");
		return (-1);
	}
	/* vendor: open(path, O_RDWR|O_NONBLOCK) @ 0x8059ee1 */
	fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
	{
		perror(path);
		return (-1);
	}
	if (fstat(fd, &st) != 0)
	{
		perror(path);
		close(fd);
		return (-1);
	}
	if (!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode))
	{
		fprintf(stderr, "Error: %s is not a block or SCSI generic device\n",
			path);
		close(fd);
		return (-1);
	}
	k->fd = fd;
	k->xfer = sg_xfer;
	k->xfer_ctx = &k->fd;
	return (0);
}

/*
** ── discovery: the IronKey "Secure Drive" LUN ─────────────────────
** The vendor tool walks /sys/block and issues SG_IO on the hdd LUN's
** block node (confirmed on real hardware: /dev/sdq, "--status" worked).
*/

static int	sysfs_word(const char *path, char *out, size_t sz)
{
	FILE	*f;
	size_t	n;

	f = fopen(path, "r");
	if (!f)
		return (-1);
	n = fread(out, 1, sz - 1, f);
	fclose(f);
	out[n] = 0;
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' '))
		out[--n] = 0;
	return (0);
}

int	ik_find_device(char *out, size_t sz)
{
	DIR				*d;
	struct dirent	*e;
	char			p[512];
	char			v[64];

	d = opendir("/sys/block");
	if (!d)
		return (-1);
	while ((e = readdir(d)))
	{
		if (strncmp(e->d_name, "sd", 2) != 0 || strlen(e->d_name) > 20)
			continue ;
		snprintf(p, sizeof(p), "/sys/block/%s/device/vendor", e->d_name);
		if (sysfs_word(p, v, sizeof(v)) != 0 || strncmp(v, "IronKey", 7) != 0)
			continue ;
		snprintf(p, sizeof(p), "/sys/block/%s/device/model", e->d_name);
		if (sysfs_word(p, v, sizeof(v)) == 0 && strstr(v, "Secure Drive"))
		{
			snprintf(out, sz, "/dev/%s", e->d_name);
			closedir(d);
			return (0);
		}
	}
	closedir(d);
	return (-1);
}

/*
** Generation check, port of fcn.0805b410: sysfs rev "2.x" -> new protocol;
** else INQUIRY rev "X.YY" with X != '1' -> new; anything else -> 0x1001.
*/
int	ik_check_old_protocol(t_ik *k, char rev[5])
{
	uint8_t	inq[96];

	memset(inq, 0, sizeof(inq));
	if (scsi_inquiry(k->fd, inq) != 0)
	{
		fprintf(stderr, "Error: INQUIRY failed on %s\n", k->path);
		return (-1);
	}
	memcpy(rev, inq + 32, 4);
	rev[4] = 0;
	if (strncmp((char *)inq + 8, "IronKey", 7) != 0)
	{
		fprintf(stderr, "Error: %s is not an IronKey\n", k->path);
		return (-1);
	}
	if (inq[33] == '.' && inq[32] != '1')
	{
		fprintf(stderr, "Error: firmware rev %s uses the newer (S200) "
			"protocol; use ironkey_unlock instead.\n", rev);
		return (-1);
	}
	return (0);
}

/* ── generic sender (fcn.0805bf18) ─────────────────────────────── */

int	ik_cdb_is_exempt(uint8_t op)
{
	/* data phase left in clear (0x805bf97..0x805bfc0, old protocol) */
	return (op == 0x26 || op == 0x14 || op == 0x2B);
}

static void	classify(const t_ik *k, const uint8_t *cdb, int *enc_cdb,
				int *enc_data)
{
	*enc_cdb = 0;
	*enc_data = 0;
	if (cdb[0] != IK_OP || cdb[1] < IK_CLS_BASE || cdb[1] > IK_CLS_MAX
		|| cdb[1] == IK_CLS_SESS)
		return ;
	*enc_cdb = k->enc_on;
	*enc_data = ik_cdb_is_exempt(cdb[2]) ? 0 : k->enc_on;
}

static void	seal_cdb(t_ik *k, uint8_t cdb[16])
{
	uint16_t	crc;

	crc = crc_ccitt16(cdb, 14);
	cdb[14] = (uint8_t)(crc >> 8);
	cdb[15] = (uint8_t)(crc & 0xFF);
	ctr_step(&k->ctr, cdb + 2, cdb + 2, 14);
}

static int	finish(t_ik *k, int r, const uint8_t *sense, size_t sl)
{
	k->sense_key = 0;
	k->asc = 0;
	k->ascq = 0;
	/* Fixed-format sense data: response code 0x70, SENSE KEY at byte 2,
	** ASC at 12 and ASCQ at 13. Descriptor-format sense (0x73) has a
	** different layout and is not decoded here. */
	if (sl >= 14 && sense[0] == 0x70)
	{
		k->sense_key = sense[2] & 0x0F;
		k->asc = sense[12];
		k->ascq = sense[13];
	}
	if (g_ik_verbose && r != 0)
		fprintf(stderr, "  -> failed (r=%d sense %x/%02x/%02x)\n", r,
			k->sense_key, k->asc, k->ascq);
	return (r);
}

int	ik_cmd(t_ik *k, const uint8_t *cdb_in, size_t cdb_len, int dir,
		void *data, size_t len, size_t *got)
{
	uint8_t	cdb[16];
	uint8_t	sense[32];
	uint8_t	*tmp;
	size_t	sl;
	size_t	n;
	int		enc_cdb;
	int		enc_data;
	int		r;

	if (!cdb_in || cdb_len == 0 || cdb_len > IK_CDB_MAX)
		return (-1);
	if (len > IK_XFER_MAX || (len && !data))
		return (-1);
	if (dir == IK_DIR_NONE && len != 0)
		return (-1);
	if (dir != IK_DIR_NONE && dir != IK_DIR_TO && dir != IK_DIR_FROM)
		return (-1);
	memset(cdb, 0, sizeof(cdb));
	memcpy(cdb, cdb_in, cdb_len);
	if (g_ik_verbose)
		hexdump("cdb", cdb, cdb_len < 10 ? cdb_len : 10);
	classify(k, cdb, &enc_cdb, &enc_data);
	if (enc_cdb)
		seal_cdb(k, cdb);
	if (cdb[0] == IK_OP)
	{
		if ((cdb[1] & IK_CLS_BASE) != IK_CLS_BASE)
			return (-1);
		cdb[0] = IK_OP_WIRE;
	}
	tmp = calloc(1, len ? len : 1);
	if (!tmp)
		return (-1);
	if (dir == IK_DIR_TO && len)
	{
		memcpy(tmp, data, len);
		if (enc_data)
			ctr_step(&k->ctr, tmp, tmp, len);
	}
	else if (len)
		memset(tmp, 0xFF, len);
	n = 0;
	sl = 0;
	memset(sense, 0, sizeof(sense));
	r = k->xfer(k->xfer_ctx, dir, cdb, tmp, len, &n, sense, &sl);
	/* Defensive clamp on whatever the transport reports. */
	if (n > len)
		n = 0;
	if (r == 0 && dir == IK_DIR_FROM && len)
	{
		if (enc_data && n)
			ctr_step(&k->ctr, (uint8_t *)data, tmp, n);
		else
			memcpy(data, tmp, n);
		if (g_ik_verbose)
			hexdump("rx ", (uint8_t *)data, n > 16 ? 16 : n);
	}
	if (got)
		*got = (r == 0) ? n : 0;
	/* tmp holds decrypted protocol data and, for password sends, the
	** encrypted password; wipe it before handing it back. */
	OPENSSL_cleanse(tmp, len ? len : 1);
	free(tmp);
	return (finish(k, r, sense, sl));
}
