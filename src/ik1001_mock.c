/*
** ik1001_mock.c - simulated 1953:1001 device for the offline self-test.
** It keeps its own CTR state, decrypts/CRC-checks every sealed CDB and
** applies the same exempt-data rule, so any keystream desync on the host
** side shows up as a CRC failure.
*/

#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include "ik1001.h"
#include "ik1001_mock.h"

static void	put_tlv(uint8_t *p, size_t *o, uint8_t t, const uint8_t *v,
				size_t l)
{
	p[(*o)++] = t;
	if (l >= 0xFF)
	{
		p[(*o)++] = 0xFF;
		p[(*o)++] = (uint8_t)(l >> 8);
		p[(*o)++] = (uint8_t)l;
	}
	else
		p[(*o)++] = (uint8_t)l;
	memcpy(p + *o, v, l);
	*o += l;
}

static size_t	dev_tlv(t_mock *m, uint8_t *out)
{
	BIGNUM			*n;
	BIGNUM			*e;
	uint8_t			nb[256];
	uint8_t			eb[8];
	size_t			o;
	int				el;

	n = NULL;
	e = NULL;
	EVP_PKEY_get_bn_param(m->dev, OSSL_PKEY_PARAM_RSA_N, &n);
	EVP_PKEY_get_bn_param(m->dev, OSSL_PKEY_PARAM_RSA_E, &e);
	BN_bn2binpad(n, nb, 256);
	el = BN_bn2bin(e, eb);
	o = 0;
	put_tlv(out, &o, 2, eb, (size_t)el);
	put_tlv(out, &o, 1, nb, 256);
	BN_free(n);
	BN_free(e);
	return (o);
}

/*
** RSA private operation with PKCS#1 v1.5 padding. The mock "signs" the
** key blob with the CA private key (private encrypt) and decrypts the
** host's ciphertexts with the device private key.
*/
static int	rsa_priv_op(EVP_PKEY *pk, int pad, const uint8_t *in,
		size_t in_len, uint8_t *out, size_t *out_len)
{
	EVP_PKEY_CTX	*ctx;
	size_t			l;
	int				r;

	if (!pk)
		return (-1);
	l = *out_len;
	ctx = EVP_PKEY_CTX_new(pk, NULL);
	if (!ctx)
		return (-1);
	r = -1;
	if (EVP_PKEY_decrypt_init(ctx) == 1
		&& EVP_PKEY_CTX_set_rsa_padding(ctx, pad) == 1
		&& EVP_PKEY_decrypt(ctx, out, &l, in, in_len) == 1)
	{
		*out_len = l;
		r = 0;
	}
	EVP_PKEY_CTX_free(ctx);
	return (r);
}

static int	rsa_priv_dec(EVP_PKEY *pk, const uint8_t *in, size_t in_len,
		uint8_t *out, size_t *out_len)
{
	return (rsa_priv_op(pk, RSA_PKCS1_PADDING, in, in_len, out, out_len));
}

static int	rsa_priv_raw(EVP_PKEY *pk, const uint8_t *in, size_t in_len,
		uint8_t *out, size_t *out_len)
{
	return (rsa_priv_op(pk, RSA_NO_PADDING, in, in_len, out, out_len));
}

int	mock_init(t_mock *m, uint16_t fw, EVP_PKEY *ca, EVP_PKEY *dev,
		const char *pw)
{
	uint8_t	plain[512];
	size_t	tl;
	size_t	bl;

	memset(m, 0, sizeof(*m));
	ctr_init(&m->ctr);
	m->fw = fw;
	m->ca = ca;
	m->dev = dev;
	m->attempts = 10;
	snprintf(m->pw, sizeof(m->pw), "%s", pw);
	memset(plain, 0, sizeof(plain));
	tl = dev_tlv(m, plain + 14);
	plain[0] = 1;
	plain[4] = (uint8_t)tl;
	plain[5] = (uint8_t)(tl >> 8);
	/* The device signs the blob with the CA private key using the PKCS#1
	** v1.5 type-1 block: 00 01 FF..FF 00 || M. EVP_PKEY_encrypt on a
	** private key is a public operation, so the private op is done with
	** raw padding on a pre-built block. The host verifies it with the raw
	** public operation and checks the type-1 block before accepting M. */
	{
		uint8_t	block[512];
		size_t	mlen;

		mlen = 14 + tl;
		memset(block, 0, sizeof(block));
		block[0] = 0x00;
		block[1] = 0x01;
		memset(block + 2, 0xFF, 512 - mlen - 3);
		block[512 - mlen - 1] = 0x00;
		memcpy(block + 512 - mlen, plain, mlen);
		bl = 512;
		if (rsa_priv_raw(ca, block, 512, m->blob, &bl) != 0 || bl != 512)
			return (-1);
		OPENSSL_cleanse(block, sizeof(block));
	}
	OPENSSL_cleanse(plain, sizeof(plain));
	m->key0b_len = dev_tlv(m, m->key0b);
	return (0);
}

static void	install(t_mock *m, const uint8_t *mat)
{
	uint8_t	c[16];

	ctr_set_key(&m->ctr, mat, 16);
	memset(c, 0, 16);
	memcpy(c, mat + 16, 6);
	ctr_set_counter(&m->ctr, c);
	ctr_reset_position(&m->ctr);
}

static int	finish_bulk(t_mock *m)
{
	uint8_t	p[256];
	uint8_t	h[96];
	size_t	l;
	int		n;

	l = sizeof(p);
	n = rsa_priv_dec(m->dev, m->bulk, 256, p, &l) == 0 ? (int)l : -1;
	m->bulk_len = 0;
	if (m->refresh_mode == 2 && n == 32)
	{
		memcpy(h, m->r1, 32);
		memcpy(h + 32, m->r2, 32);
		memcpy(h + 64, p, 32);
		SHA256(h, 96, m->pending);
	}
	else if (m->refresh_mode == 3 && n == 64)
		memcpy(m->pending, p, 32);
	else
		return (-1);
	m->pending_ok = 1;
	OPENSSL_cleanse(p, sizeof(p));
	return (0);
}

static int	unlock_done(t_mock *m)
{
	uint8_t	p[256];
	uint8_t	want[32];
	size_t	l;
	int		n;

	l = sizeof(p);
	n = rsa_priv_dec(m->dev, m->ulk, 256, p, &l) == 0 ? (int)l : -1;
	m->ulk_len = 0;
	SHA256((uint8_t *)m->pw, strlen(m->pw), want);
	if (n == 40 && memcmp(p, want, 32) == 0 && memcmp(p + 32, m->nonce, 8)
		== 0)
	{
		m->unlocked = 1;
		OPENSSL_cleanse(p, sizeof(p));
		return (0);
	}
	m->attempts--;
	OPENSSL_cleanse(p, sizeof(p));
	return (-1);
}

/* fills reply r (len cap), returns <0 on protocol failure */
static int	serve(t_mock *m, const uint8_t *c, int dir, uint8_t *d,
				size_t len, size_t *n)
{
	*n = 0;
	if (c[1] == IK_CLS_SESS && c[2] == 0x2C)
		return (d[2] = (uint8_t)m->fw, d[3] = (uint8_t)(m->fw >> 8),
			*n = 14, 0);
	if (c[1] == IK_CLS_SESS && c[2] == 0x20 && c[3] == 0x00)
	{
		d[0] = 0x5A;
		d[1] = 0x01;
		*n = 2;
		ctr_set_key(&m->ctr, (const uint8_t *)"\x00\x01\x02\x03\x04\x05"
			"\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16);
		m->enc = 0;
		return (0);
	}
	if (c[1] == IK_CLS_SESS && c[2] == 0x20 && c[3] == 0x03)
		return (c[4] == 0x5A ? (m->enc = 1, ctr_reset_position(&m->ctr),
				0) : -1);
	if (c[1] == IK_CLS_BULK8)
		return (memcpy(m->bulk + m->bulk_len, c + 2, 8), m->bulk_len += 8,
			*n = 4, 0);
	if (c[1] == IK_CLS_BULKN && c[2])
		return (memcpy(m->bulk + m->bulk_len, c + 3, c[2]),
			m->bulk_len += c[2], *n = 4, 0);
	if (c[1] == IK_CLS_BULKN)
		return (*n = 4, finish_bulk(m));
	if (c[1] != IK_CLS_BASE)
		return (-1);
	return (mock_serve_base(m, c, dir, d, len, n));
}

int	mock_xfer(void *ctx, int dir, const uint8_t cdb[16], uint8_t *buf,
		size_t len, size_t *got, uint8_t *sense, size_t *sl)
{
	t_mock		*m;
	uint8_t		c[16];
	uint16_t	crc;
	int			sealed;
	int			enc_data;
	size_t		n;

	m = ctx;
	memcpy(c, cdb, 16);
	if (c[0] != IK_OP_WIRE || c[1] < IK_CLS_BASE)
		return (m->errors++, -1);
	c[0] = IK_OP;
	sealed = m->enc && c[1] != IK_CLS_SESS;
	if (sealed)
	{
		ctr_step(&m->ctr, c + 2, c + 2, 14);
		crc = crc_ccitt16(c, 14);
		if (c[14] != (uint8_t)(crc >> 8) || c[15] != (uint8_t)crc)
			return (m->errors++, fprintf(stderr, "mock: CRC mismatch\n"),
				-1);
	}
	m->cmds++;
	enc_data = sealed && !ik_cdb_is_exempt(c[2]);
	if (enc_data && dir == IK_DIR_TO && len)
		ctr_step(&m->ctr, buf, buf, len);
	if (sealed && ik_cdb_is_exempt(c[2]))
		m->exempt_seen++;
	if (dir == IK_DIR_FROM && len)
		memset(buf, 0, len);
	if (serve(m, c, dir, buf, len, &n) != 0)
	{
		*sl = 14;
		sense[0] = 0x70;	/* fixed-format sense data */
		sense[2] = 0x09;
		sense[12] = 0x98;
		sense[13] = 0x42;
		*got = 0;
		return (1);
	}
	if (n > len)
		n = len;
	if (enc_data && dir == IK_DIR_FROM && n)
		ctr_step(&m->ctr, buf, buf, n);
	*got = dir == IK_DIR_FROM ? n : len;
	if (m->pending_ok)
	{
		install(m, m->pending);
		m->pending_ok = 0;
	}
	return (0);
}

/* the 0xE0-class command set */
int	mock_serve_base(t_mock *m, const uint8_t *c, int dir, uint8_t *d,
		size_t len, size_t *n)
{
	size_t	k;

	(void)dir;
	if (c[2] == 0x24)
		return (memset(d, 0, len), d[313] = 0, *n = 512, 0);
	if (c[2] == 0x0A)
		return (d[2] = 0, d[4] = 0, d[5] = 0, *n = 31, 0);
	if (c[2] == 0x2A || (c[2] == 0x0B && c[3] == 0x06))
	{
		m->src = c[2] == 0x2A ? m->blob : m->key0b;
		m->src_len = c[2] == 0x2A ? 512 : m->key0b_len;
		m->src_pos = 0;
		return (d[2] = 0, *n = 4, 0);
	}
	if (c[2] == 0x02)
	{
		k = m->src_len - m->src_pos;
		if (k > c[3])
			k = c[3];
		if (k + 4 > len)
			k = len - 4;
		memcpy(d + 4, m->src + m->src_pos, k);
		m->src_pos += k;
		return (*n = k + 4, 0);
	}
	if (c[2] == 0x2E)
	{
		m->refresh_mode = c[4];
		if (c[6] != 0x5A)
			return (-1);
		if (c[4] == 0)
			memcpy(m->r1, d, 32);
		if (c[4] == 1)
			return (RAND_bytes(m->r2, 32), memcpy(d, m->r2, 32), *n = 32, 0);
		return (0);
	}
	if (c[2] == 0x25)
		return (d[0] = 1, *n = 2, 0);
	if (c[2] == 0x2D)
		return (d[0] = (uint8_t)m->unlocked, *n = 2, 0);
	if (c[2] == 0x30)
		return (d[2] = (uint8_t)m->attempts, *n = 4, 0);
	if (c[2] == 0x0D)
		return (RAND_bytes(m->nonce, 8), memcpy(d, m->nonce, 8), *n = 8, 0);
	if (c[2] == 0x0F)
	{
		m->last_unlock_cdb9 = c[9];
		memcpy(m->ulk + m->ulk_len, d, len);
		m->ulk_len += len;
		return (c[9] == 0xFE ? unlock_done(m) : 0);
	}
	return (-1);
}
