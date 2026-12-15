/*
** ik1001_keys.c - device public keys, secure-channel key refresh and the
**                 password ciphertext (fcn.08056308, fcn.080592f6,
**                 fcn.08059939, fcn.0805acbf).
*/

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "ik1001.h"

/* The two 4096-bit CA keys in .data (0x80ff620, 0x80ff960), tried in order. */
static const char	g_ca1[] =
"-----BEGIN PUBLIC KEY-----\n"
"MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAxzm+cM3Ama/MxqM6oKuL\n"
"GMGSro7+xCnwgrCTxrlqdAgfQqT45eTE9QWcxAYmsDJmNkCDI/Ao3pzb2qB8vtKi\n"
"Qsb+cegt0GuBuEF5vDbc1JHMBxSBFQyqppoY65m6RJSU2VJu0P13e6qq5AeMt4k/\n"
"FkiyDzdeJ60hd2PySU8gVVsMpUgiZAeXvvf8Ce401QOsNBuSCmM7WcVIOU5mg9EF\n"
"M9bqRmXRywLXaZG3HE/oQYCTGv3ygbYBAg5SpePAorngounc2jOUGYIt348oxSjt\n"
"hNJOe2UYJbRFk2qZysaTZsz2VnRHPwae9xQ3jsv/lq/xCZqevn+LyFcKbvxWzg+9\n"
"xO3FRjsHz0kKsNjl9D0x5SBh0hMyLcQr1iWPTzmI/fg/s3oDgZ/T8znvO137Cr7c\n"
"PJh3IXfTFpaIAFsYibwM72bALzmfPWxgnErmqEFdrFwL7cIvXfLjahpe1f3eC5Oi\n"
"GdZmpzXIw/4WveW0d+6eG9yY9epf9IVXKIUACXI8wn749qmpuqAgtNXwDOPFcxUP\n"
"NMB8bWXR1RMwqTLZNuT+fdgerhIrZWF33DCFq5SMf810MJq2HQDEM3KjK1mi9GGp\n"
"L1hiQG+zTSUmufoqUO6muqlni/5QjvdNIH9Tk5KnYUHa766kt8i0uiZV/rkkhF41\n"
"CasWG8KcFrQ42eKWuoPIM+0CAwEAAQ==\n"
"-----END PUBLIC KEY-----\n";

static const char	g_ca2[] =
"-----BEGIN PUBLIC KEY-----\n"
"MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAykAJFU9VhBBFJy+rrt6i\n"
"wjhqp0riJP4Fpr8TxVaH63gBMjcOj6Ey8ImVrQQwq7J3Ce4H4GXuI6llv9lJ1cgo\n"
"F1/9WZi3++ptfVjYyfxQnz31zICAi/zt+LK+6deNCm4hLe+UwwIUeT8ScSy2/hdO\n"
"Nhas1rapoff2p2mi8ZvH/dWe501mJD9phZLpiTDl7vhxIL54zee4xK/6pKaKpcCo\n"
"xmQmy3+HdVDX4HgE50kdz9GQCtWUv/0dZx9HaIbZBfrxyYwvymVbRJCNX8UovNBM\n"
"RgEm0cqlxWNzfbsAijspsivwRRJjt7D0s33QumKoJOAq1BFcZDohLr34tmbKjo2t\n"
"Zkp2o9zXmbdJMvFuG3k7tiESV2Glv1roMMrhb2YeHy2iShNy5Ss+QW+GIpbVKM8e\n"
"K2WpwMu05e5R6UzjOhp9+o2HwB6kyqbzP4n70Cq65OHMXCHO3dPN392lZb4eozw3\n"
"TjeOhSpDEsjAlM26XuTpS7ct3oiqbr06vU3pWjjBHkrHeX1eooeXsy34MwyinHjJ\n"
"6SspSfrAtQ8LxW6pt9VpCw4v2uI0eJ5smr1NPQ5oDS6p3vt+S87w0HAV0RJfnduj\n"
"Eyk3n0+/dfTfH8DHI4uwysdd/2dDHsVmmiTaRx7sLubNUiZsZIvvxA0jkhY0uOVK\n"
"0XpVIexq/jyfkyDtJzDj778CAwEAAQ==\n"
"-----END PUBLIC KEY-----\n";

static EVP_PKEY		*g_ca1_key;
static EVP_PKEY		*g_ca2_key;
static EVP_PKEY		*g_ca_override;

/* The CA keys never change: parse them once and keep the EVP_PKEYs. */
static EVP_PKEY	*load_pub(const char *pem)
{
	BIO			*bio;
	EVP_PKEY	*pk;

	if (!pem)
		return (NULL);
	bio = BIO_new_mem_buf(pem, -1);
	pk = bio ? PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL) : NULL;
	BIO_free(bio);
	ERR_clear_error();
	return (pk);
}

void	ik_set_ca_override(const char *pem)
{
	EVP_PKEY_free(g_ca_override);
	g_ca_override = load_pub(pem);
}

/* ── TLV: type, len (0xFF -> 16-bit BE len follows), value ──────── */

int	ik_tlv_find(const uint8_t *buf, size_t len, uint8_t type,
		const uint8_t **val, size_t *val_len)
{
	size_t	p;
	size_t	l;
	size_t	h;

	p = 0;
	while (p + 2 <= len)
	{
		l = buf[p + 1];
		h = 2;
		if (l == 0xFF)
		{
			if (p + 4 > len)
				return (-1);
			l = (size_t)buf[p + 2] << 8 | buf[p + 3];
			h = 4;
		}
		if (l > len - p - h)
			return (-1);
		if (buf[p] == type)
		{
			*val = buf + p + h;
			*val_len = l;
			return (0);
		}
		p += h + l;
	}
	return (-1);
}

/* fcn.0805276c (type 2 = e) / fcn.080527e0 (type 1 = n) */
int	ik_pub_from_tlv(t_ik_pub *pub, const uint8_t *tlv, size_t len)
{
	if (ik_tlv_find(tlv, len, 2, &pub->e, &pub->e_len) != 0
		|| ik_tlv_find(tlv, len, 1, &pub->n, &pub->n_len) != 0)
		return (-1);
	/* The unlock key is always RSA-2048: n is 256 bytes and e is a
	** small positive integer. A device (or a MITM on the cable) that
	** returns anything else must not be silently encrypted to. */
	if (pub->n_len != 256 || pub->e_len < 1 || pub->e_len > 8
		|| (pub->n[0] & 0x80) == 0)
		return (-1);
	{
		size_t	i;
		int		nz;

		nz = 0;
		for (i = pub->e_len; i > 0; i--)
			nz |= pub->e[i - 1];
		if (nz == 0)
			return (-1);
	}
	return (0);
}

/* fcn.08053b12(h, 6, 1): 20 E0 0B 06 01, FROM 4 (r[2]==0), then 270 B */
int	ik_read_unlock_pub(t_ik *k, t_ik_pub *pub)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x0B, 0x06, 0x01};
	uint8_t			r[4];

	size_t			got;

	memset(pub, 0, sizeof(*pub));
	memset(r, 0, sizeof(r));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, 4, &got) != 0
		|| got < 3 || r[2] != 0)
		return (-1);
	if (ik_chunked_read(k, pub->raw, 270, &pub->raw_len) != 0
		|| pub->raw_len == 0)
		return (-1);
	return (ik_pub_from_tlv(pub, pub->raw, pub->raw_len));
}

/*
** Verify a CA-signed blob: EVP_PKEY_verify_recover with PKCS#1 v1.5
** padding performs the public-key operation (x^e mod n) and checks the
** type-1 block (00 01 FF..FF 00 || M) -- exactly what
** RSA_public_decrypt(..., RSA_PKCS1_PADDING) did in the vendor binary.
*/
static int	ca_decrypt(EVP_PKEY *pk, const uint8_t in[512], uint8_t *out)
{
	EVP_PKEY_CTX	*ctx;
	size_t			outl;
	int				n;

	if (!pk)
		return (-1);
	outl = 512;
	ctx = EVP_PKEY_CTX_new(pk, NULL);
	if (!ctx)
		return (-1);
	n = -1;
	if (EVP_PKEY_verify_recover_init(ctx) == 1
		&& EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1
		&& EVP_PKEY_verify_recover(ctx, out, &outl, in, 512) == 1
		&& outl <= 512)
		n = (int)outl;
	EVP_PKEY_CTX_free(ctx);
	ERR_clear_error();
	return (n);
}

/* fcn.0805617b: verify blob under CA1, else CA2 */
static int	blob_open(const uint8_t blob[512], uint8_t out[512], int *n)
{
	EVP_PKEY	*pk;

	memset(out, 0, 512);
	if (g_ca_override)
		pk = g_ca_override;
	else
	{
		if (!g_ca1_key)
			g_ca1_key = load_pub(g_ca1);
		if (!g_ca2_key)
			g_ca2_key = load_pub(g_ca2);
		pk = g_ca1_key;
	}
	*n = ca_decrypt(pk, blob, out);
	if (*n < 0 && !g_ca_override && g_ca2_key)
		*n = ca_decrypt(g_ca2_key, blob, out);
	if (*n >= 0 && *n > 512)
		*n = -1;
	return (*n < 0 ? -1 : 0);
}

/*
** fcn.08056216 + fcn.08056308: 20 E0 2A (FROM 4) + chunked read of 512 B,
** CA-verify; if word0 != 0, TLV at +14 with len word at +4. Else fall back
** to the 0x0B key read.
*/
int	ik_read_blob_pub(t_ik *k, t_ik_pub *pub)
{
	const uint8_t	cdb[] = {IK_OP, IK_CLS_BASE, 0x2A};
	uint8_t			r[4];
	uint8_t			blob[512];
	size_t			got;
	size_t			tl;
	int				n;

	memset(pub, 0, sizeof(*pub));
	if (ik_cmd(k, cdb, sizeof(cdb), IK_DIR_FROM, r, 4, &got) != 0
		|| ik_chunked_read(k, blob, 512, &got) != 0 || got != 512)
		return (-1);
	if (blob_open(blob, pub->raw, &n) != 0)
	{
		fprintf(stderr, "Error: device key blob failed CA verification\n");
		return (-1);
	}
	pub->raw_len = (size_t)n;
	if (n < 6)
		return (-1);
	if ((pub->raw[0] | pub->raw[1] << 8) == 0)
		return (ik_read_unlock_pub(k, pub));
	if (n < 14)
		return (-1);
	tl = (size_t)(pub->raw[4] | pub->raw[5] << 8);
	if (tl > (size_t)n - 14)
		tl = (size_t)n - 14;
	return (ik_pub_from_tlv(pub, pub->raw + 14, tl));
}

/* fcn.0805389e / fcn.0805acbf: RSA-2048 PKCS#1 v1.5 public encrypt */
int	ik_rsa_encrypt(const t_ik_pub *pub, const uint8_t *in, size_t len,
		uint8_t out[256])
{
	EVP_PKEY		*pk;
	EVP_PKEY_CTX	*fctx;
	EVP_PKEY_CTX	*ectx;
	OSSL_PARAM_BLD	*bld;
	OSSL_PARAM		*params;
	BIGNUM			*n;
	BIGNUM			*e;
	size_t			outl;
	int				r;

	if (!pub || !pub->n || !pub->e || !in || len > 192)
		return (-1);
	if (pub->n_len != 256 || pub->e_len == 0 || pub->e_len > 8)
		return (-1);
	n = BN_bin2bn(pub->n, (int)pub->n_len, NULL);
	e = BN_bin2bn(pub->e, (int)pub->e_len, NULL);
	bld = OSSL_PARAM_BLD_new();
	r = -1;
	params = NULL;
	pk = NULL;
	fctx = NULL;
	ectx = NULL;
	if (!n || !e || !bld)
		goto out;
	if (OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) != 1
		|| OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) != 1
		|| (params = OSSL_PARAM_BLD_to_param(bld)) == NULL
		|| (fctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)) == NULL
		|| EVP_PKEY_fromdata_init(fctx) != 1
		|| EVP_PKEY_fromdata(fctx, &pk, EVP_PKEY_PUBLIC_KEY, params) != 1)
		goto out;
	ectx = EVP_PKEY_CTX_new(pk, NULL);
	if (!ectx || EVP_PKEY_encrypt_init(ectx) != 1
		|| EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_PADDING) != 1)
		goto out;
	outl = 256;
	if (EVP_PKEY_encrypt(ectx, out, &outl, in, len) == 1 && outl == 256)
		r = 0;
out:
	EVP_PKEY_CTX_free(ectx);
	EVP_PKEY_CTX_free(fctx);
	EVP_PKEY_free(pk);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(bld);
	BN_clear_free(n);
	BN_clear_free(e);
	ERR_clear_error();
	return (r);
}

/* fcn.08059939 tail: AES-128 key = m[0..15], counter = m[16..21] || 0^10 */
int	ik_install_key(t_ik *k, const uint8_t *material)
{
	uint8_t	ctr[16];

	if (ctr_set_key(&k->ctr, material, 16) != 0)
		return (-1);
	memset(ctr, 0, sizeof(ctr));
	memcpy(ctr, material + 16, 6);
	ctr_set_counter(&k->ctr, ctr);
	ctr_reset_position(&k->ctr);
	OPENSSL_cleanse(ctr, sizeof(ctr));
	return (0);
}

static int	refresh_cdb(t_ik *k, uint8_t mode, int dir, uint8_t *d,
				size_t len)
{
	uint8_t	cdb[7];

	cdb[0] = IK_OP;
	cdb[1] = IK_CLS_BASE;
	cdb[2] = 0x2E;
	cdb[3] = 0x00;
	cdb[4] = mode;
	cdb[5] = 0x00;
	cdb[6] = k->sess[0];
	return (ik_cmd(k, cdb, sizeof(cdb), dir, d, len, NULL));
}

/* fcn.080592f6, fw <= 0x113: SHA-256(r1 || r2 || r3), r3 sent RSA'd */
static int	refresh_v1(t_ik *k, const t_ik_pub *pub, uint8_t mat[32])
{
	uint8_t		r[96];
	uint8_t		ct[256];
	EVP_MD_CTX	*md;
	unsigned int	ml;
	int				rc;

	memset(r, 0, sizeof(r));
	memset(ct, 0, sizeof(ct));
	md = NULL;
	rc = -1;
	if (RAND_bytes(r, 32) != 1 || RAND_bytes(r + 64, 32) != 1
		|| refresh_cdb(k, 0, IK_DIR_TO, r, 32) != 0
		|| refresh_cdb(k, 1, IK_DIR_FROM, r + 32, 32) != 0
		|| ik_rsa_encrypt(pub, r + 64, 32, ct) != 0
		|| refresh_cdb(k, 2, IK_DIR_NONE, NULL, 0) != 0
		|| ik_bulk_write(k, ct, 256) != 0)
		goto out;
	md = EVP_MD_CTX_new();
	if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1
		|| EVP_DigestUpdate(md, r, 96) != 1
		|| EVP_DigestFinal_ex(md, mat, &ml) != 1 || ml != 32)
		goto out;
	rc = 0;
out:
	EVP_MD_CTX_free(md);
	OPENSSL_cleanse(r, sizeof(r));
	OPENSSL_cleanse(ct, sizeof(ct));
	return (rc);
}

/* fcn.080592f6, fw > 0x113: 64 random bytes sent RSA'd, use first 32 */
static int	refresh_v2(t_ik *k, const t_ik_pub *pub, uint8_t mat[32])
{
	uint8_t	r[64];
	uint8_t	ct[256];
	int		rc;

	memset(ct, 0, sizeof(ct));
	rc = -1;
	if (RAND_bytes(r, 64) == 1 && ik_rsa_encrypt(pub, r, 64, ct) == 0
		&& refresh_cdb(k, 3, IK_DIR_NONE, NULL, 0) == 0
		&& ik_bulk_write(k, ct, 256) == 0)
	{
		memcpy(mat, r, 32);
		rc = 0;
	}
	OPENSSL_cleanse(r, sizeof(r));
	OPENSSL_cleanse(ct, sizeof(ct));
	return (rc);
}

int	ik_key_refresh(t_ik *k)
{
	t_ik_pub	pub;
	uint8_t		mat[32];
	int			r;

	if (ik_read_blob_pub(k, &pub) != 0)
	{
		fprintf(stderr, "Error: could not read device public key\n");
		return (-1);
	}
	if (k->fw >= IK_FW_REFRESH_V2_MIN)
		r = refresh_v2(k, &pub, mat);
	else
		r = refresh_v1(k, &pub, mat);
	if (r != 0)
	{
		fprintf(stderr, "Error: key refresh rejected\n");
		return (-1);
	}
	if (ik_install_key(k, mat) != 0)
	{
		fprintf(stderr, "Error: could not install session key\n");
		OPENSSL_cleanse(mat, sizeof(mat));
		return (-1);
	}
	OPENSSL_cleanse(mat, sizeof(mat));
	return (0);
}

/* fcn.0805acbf: RSA(SHA-256(pw[0 .. len & 0xFF]) || nonce8) */
int	ik_password_ct(const t_ik_pub *pub, const char *pw,
		const uint8_t nonce[8], uint8_t ct[256])
{
	uint8_t	plain[40];
	size_t	plen;
	int		r;

	plen = strlen(pw);
	/* The protocol folds the password length into one byte; refuse
	** rather than silently authenticating only a prefix. */
	if (plen > 255 || (!nonce && 0))
		return (-1);
	if (EVP_Digest((const void *)pw, plen, plain, NULL, EVP_sha256(), NULL)
		!= 1)
		return (-1);
	memcpy(plain + 32, nonce, 8);
	r = ik_rsa_encrypt(pub, plain, sizeof(plain), ct);
	OPENSSL_cleanse(plain, sizeof(plain));
	return (r);
}
