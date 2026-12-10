/*
** scsi.c - SG_IO transport, CRC-CCITT-16, AES-CTR keystream primitives
**          used by the IronKey S200 protocol.
*/

#include <scsi/sg.h>
#include <string.h>
#include <sys/ioctl.h>

#include "scsi.h"

/* ── AES-CTR context lifecycle ─────────────────────────────────── */

void	ctr_init(t_ctr_ctx *c)
{
	memset(c, 0, sizeof(*c));
}

void	ctr_free(t_ctr_ctx *c)
{
	if (c->cipher)
	{
		EVP_CIPHER_CTX_free(c->cipher);
		c->cipher = NULL;
	}
	c->ready = 0;
}

static const EVP_CIPHER	*ctr_alg_for(int key_bytes)
{
	if (key_bytes == 16)
		return (EVP_aes_128_ecb());
	if (key_bytes == 24)
		return (EVP_aes_192_ecb());
	if (key_bytes == 32)
		return (EVP_aes_256_ecb());
	return (NULL);
}

int	ctr_set_key(t_ctr_ctx *c, const uint8_t *key, int key_bytes)
{
	const EVP_CIPHER	*alg;

	alg = ctr_alg_for(key_bytes);
	if (!alg)
		return (-1);
	ctr_free(c);
	c->cipher = EVP_CIPHER_CTX_new();
	if (!c->cipher)
		return (-1);
	if (!EVP_EncryptInit_ex(c->cipher, alg, NULL, key, NULL))
		return (-1);
	EVP_CIPHER_CTX_set_padding(c->cipher, 0);
	memset(c->ctr, 0, sizeof(c->ctr));
	memset(c->ks, 0, sizeof(c->ks));
	c->ks_pos = 0;
	c->ready = 1;
	return (0);
}

void	ctr_set_counter(t_ctr_ctx *c, const uint8_t counter[16])
{
	memcpy(c->ctr, counter, 16);
}

void	ctr_reset_position(t_ctr_ctx *c)
{
	c->ks_pos = 0;
}

/* ── AES-CTR streaming step ────────────────────────────────────── */

static void	ctr_incr(uint8_t ctr[16])
{
	int	j;

	for (j = 15; j >= 0; j--)
		if (++ctr[j] != 0)
			return ;
}

static void	ctr_regen_block(t_ctr_ctx *c)
{
	int	outl;

	outl = 0;
	EVP_EncryptUpdate(c->cipher, c->ks, &outl, c->ctr, 16);
	ctr_incr(c->ctr);
}

void	ctr_step(t_ctr_ctx *c, uint8_t *out, const uint8_t *in, size_t n)
{
	size_t	i;

	for (i = 0; i < n; i++)
	{
		if (c->ks_pos == 0)
			ctr_regen_block(c);
		out[i] = in[i] ^ c->ks[c->ks_pos];
		c->ks_pos = (uint8_t)((c->ks_pos + 1) & 0x0F);
	}
}

/* ── CRC-CCITT-16 (reversed poly 0x8408) ───────────────────────── */

static uint16_t	crc_step_byte(uint16_t crc, uint8_t b)
{
	int	k;

	for (k = 0; k < 8; k++)
	{
		if ((b ^ crc) & 1)
			crc = (crc >> 1) ^ 0x8408;
		else
			crc >>= 1;
		b >>= 1;
	}
	return (crc);
}

uint16_t	crc_ccitt16(const uint8_t *data, size_t len)
{
	uint16_t	crc;
	size_t		i;

	crc = 0;
	for (i = 0; i < len; i++)
		crc = crc_step_byte(crc, data[i]);
	return (crc);
}

/* ── SG_IO wrappers ────────────────────────────────────────────── */

int	scsi_raw(int fd, int dir, uint8_t cdb[SCSI_CDB_LEN],
			 void *data, size_t data_len,
			 uint8_t sb[SCSI_SB_LEN], size_t *sb_out)
{
	sg_io_hdr_t	hdr;

	memset(&hdr, 0, sizeof(hdr));
	hdr.interface_id = 'S';
	hdr.dxfer_direction = dir;
	hdr.cmd_len = SCSI_CDB_LEN;
	hdr.mx_sb_len = SCSI_SB_LEN;
	hdr.dxfer_len = (unsigned int)data_len;
	hdr.dxferp = data;
	hdr.cmdp = cdb;
	hdr.sbp = sb;
	hdr.timeout = SCSI_TIMEOUT_MS;
	if (ioctl(fd, SG_IO, &hdr) < 0)
		return (-1);
	if (sb_out)
		*sb_out = hdr.sb_len_wr;
	if (hdr.status != 0)
		return (1);
	return (0);
}

static void	inquiry_fill_hdr(sg_io_hdr_t *hdr, uint8_t *cdb, uint8_t *sb,
							 uint8_t *out)
{
	memset(hdr, 0, sizeof(*hdr));
	hdr->interface_id = 'S';
	hdr->dxfer_direction = SCSI_DIR_FROM;
	hdr->cmd_len = 6;
	hdr->mx_sb_len = SCSI_SB_LEN;
	hdr->dxfer_len = 96;
	hdr->dxferp = out;
	hdr->cmdp = cdb;
	hdr->sbp = sb;
	hdr->timeout = 5000;
}

int	scsi_inquiry(int fd, uint8_t out[96])
{
	uint8_t		cdb[6];
	uint8_t		sb[SCSI_SB_LEN];
	sg_io_hdr_t	hdr;

	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x12;
	cdb[4] = 0x60;
	inquiry_fill_hdr(&hdr, cdb, sb, out);
	if (ioctl(fd, SG_IO, &hdr) < 0)
		return (-1);
	if (hdr.status != 0)
		return (1);
	return (0);
}
