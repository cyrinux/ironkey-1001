/*
** scsi.c - SG_IO transport, CRC-CCITT-16, AES-CTR keystream primitives
**          used by the IronKey S200 protocol.
**
** Only the INQUIRY wrapper lives here now; every command that carries
** protocol data goes through ik_cmd() in ik1001_xport.c, which handles the
** CRC seal, opcode rewrite and the secure channel.
*/

#include <openssl/crypto.h>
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
	OPENSSL_cleanse(c->ctr, sizeof(c->ctr));
	OPENSSL_cleanse(c->ks, sizeof(c->ks));
	c->ks_pos = 0;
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
	if (!EVP_EncryptInit_ex(c->cipher, alg, NULL, key, NULL)
		|| !EVP_CIPHER_CTX_set_padding(c->cipher, 0))
		return (-1);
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

static int	ctr_regen_block(t_ctr_ctx *c)
{
	int	outl;

	outl = 0;
	if (!c->ready || !c->cipher
		|| EVP_EncryptUpdate(c->cipher, c->ks, &outl, c->ctr, 16) != 1
		|| outl != 16)
		return (-1);
	ctr_incr(c->ctr);
	return (0);
}

/*
** XOR n bytes with the keystream. Blocks are generated one ECB encryption
** at a time (the vendor's AES_ctr128_encrypt model) but all complete
** blocks of the request are produced in one EVP_EncryptUpdate call, which
** is dramatically faster than one call per 16-byte block on x86/arm64.
** out may alias in.
*/
void	ctr_step(t_ctr_ctx *c, uint8_t *out, const uint8_t *in, size_t n)
{
	uint8_t		ctrs[16 * 64];
	uint8_t		blk[16 * 64];
	size_t		i;
	size_t		chunk;
	size_t		whole;
	size_t		start;
	int			outl;

	while (n)
	{
		chunk = n < sizeof(blk) ? n : sizeof(blk);
		whole = 0;
		/* Only start a batch on a block boundary with a live cipher;
		** otherwise consume the buffered keystream bytes one by one. */
		if (c->ks_pos == 0 && c->ready && c->cipher)
		{
			whole = (chunk / 16) * 16;
			/* Build the counter blocks ctr, ctr+1, ... then encrypt them
			** all in one call. */
			memcpy(ctrs, c->ctr, 16);
			for (start = 16; start < whole; start += 16)
			{
				ctr_incr(c->ctr);
				memcpy(ctrs + start, c->ctr, 16);
			}
			outl = 0;
			if (whole && EVP_EncryptUpdate(c->cipher, blk, &outl,
					ctrs, (int)whole) == 1 && outl == (int)whole)
			{
				for (i = 0; i < whole; i++)
					out[i] = in[i] ^ blk[i];
				/* c->ctr now holds the last block used; advance it once
				** so the next block starts at the following counter. */
				ctr_incr(c->ctr);
			}
			else
				whole = 0;
		}
		for (i = whole; i < chunk; i++)
		{
			if (c->ks_pos == 0)
			{
				if (ctr_regen_block(c) != 0)
					c->ks[c->ks_pos] = 0;
				c->ks_pos = 1;
				out[i] = in[i] ^ c->ks[0];
			}
			else
			{
				out[i] = in[i] ^ c->ks[c->ks_pos];
				c->ks_pos = (c->ks_pos + 1) & 0x0F;
			}
		}
		out += chunk;
		in += chunk;
		n -= chunk;
	}
	OPENSSL_cleanse(blk, sizeof(blk));
	OPENSSL_cleanse(ctrs, sizeof(ctrs));
}

/* ── CRC-CCITT-16 (reversed poly 0x8408, init 0) ───────────────── */

/* Table-driven CRC-CCITT-16: same 0x8408 reflected polynomial as the
** vendor's bitwise routine (fcn.0805b33f), but ~8x faster per byte. */
static uint16_t	g_crc_table[256];
static int		g_crc_table_ready;

static uint16_t	crc_step_byte_bitwise(uint16_t crc, uint8_t b)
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

static void	crc_table_init(void)
{
	int	i;

	for (i = 0; i < 256; i++)
		g_crc_table[i] = crc_step_byte_bitwise(0, (uint8_t)i);
	g_crc_table_ready = 1;
}

uint16_t	crc_ccitt16(const uint8_t *data, size_t len)
{
	uint16_t	crc;
	size_t		i;

	if (!g_crc_table_ready)
		crc_table_init();
	crc = 0;
	for (i = 0; i < len; i++)
		crc = (crc >> 8) ^ g_crc_table[(crc ^ data[i]) & 0xFF];
	return (crc);
}

/* ── SG_IO INQUIRY ─────────────────────────────────────────────── */

int	scsi_inquiry(int fd, uint8_t out[96])
{
	uint8_t		cdb[6];
	uint8_t		sb[SCSI_SB_LEN];
	sg_io_hdr_t	hdr;

	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x12;
	cdb[4] = 0x60;
	memset(&hdr, 0, sizeof(hdr));
	hdr.interface_id = 'S';
	hdr.dxfer_direction = SCSI_DIR_FROM;
	hdr.cmd_len = 6;
	hdr.mx_sb_len = SCSI_SB_LEN;
	hdr.dxfer_len = 96;
	hdr.dxferp = out;
	hdr.cmdp = cdb;
	hdr.sbp = sb;
	hdr.timeout = 5000;
	if (ioctl(fd, SG_IO, &hdr) < 0)
		return (-1);
	if (hdr.status != 0 || hdr.host_status != 0 || hdr.sb_len_wr > 0)
		return (1);
	return (0);
}
