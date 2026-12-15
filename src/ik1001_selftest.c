/*
** ik1001_selftest.c - offline checks: CRC/CTR primitives and full
** status/unlock runs against the simulated device for every firmware
** branch (v1/v2 refresh, chunked/single unlock send). Never opens a device.
*/

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include "ik1001.h"
#include "ik1001_mock.h"

static int	g_fail = 0;
static FILE	*g_out = NULL;

static void	check(const char *what, int ok)
{
	fprintf(g_out ? g_out : stdout, "  [%s] %s\n", ok ? "PASS" : "FAIL",
		what);
	if (!ok)
		g_fail++;
}

/*
** ctr_step must match EVP_aes_128_ctr for arbitrary call boundaries,
** including partial tails that spill into a batch and odd chunk sizes.
*/
static int	test_ctr_chunks(void)
{
	uint8_t			key[16];
	uint8_t			iv[16];
	uint8_t			in[700];
	uint8_t			a[700];
	uint8_t			b[700];
	t_ctr_ctx		c;
	EVP_CIPHER_CTX	*x;
	int				l;
	size_t			o;
	size_t			step;
	int				ok;

	ok = 0;
	RAND_bytes(key, 16);
	RAND_bytes(iv, 16);
	RAND_bytes(in, sizeof(in));
	ctr_init(&c);
	if (ctr_set_key(&c, key, 16) != 0)
		return (0);
	ctr_set_counter(&c, iv);
	for (o = 0, step = 17; o < sizeof(in); o += step,
		step = (step * 7 + 3) % 97 + 1)
		ctr_step(&c, a + o, in + o, o + step > sizeof(in)
			? sizeof(in) - o : step);
	ctr_free(&c);
	x = EVP_CIPHER_CTX_new();
	if (!x || EVP_EncryptInit_ex(x, EVP_aes_128_ctr(), NULL, key, iv) != 1
		|| EVP_EncryptUpdate(x, b, &l, in, (int)sizeof(in)) != 1)
		return (0);
	EVP_CIPHER_CTX_free(x);
	ok = (memcmp(a, b, sizeof(in)) == 0);
	return (ok);
}

static int	test_ctr(void)
{
	uint8_t			key[16];
	uint8_t			iv[16];
	uint8_t			in[300];
	uint8_t			a[300];
	uint8_t			b[300];
	t_ctr_ctx		c;
	EVP_CIPHER_CTX	*x;
	int				l;
	size_t			o;
	size_t			step;

	RAND_bytes(key, 16);
	RAND_bytes(in, sizeof(in));
	memset(iv, 0, 16);
	RAND_bytes(iv, 6);
	ctr_init(&c);
	ctr_set_key(&c, key, 16);
	ctr_set_counter(&c, iv);
	for (o = 0, step = 1; o < sizeof(in); o += step, step = step % 23 + 7)
		ctr_step(&c, a + o, in + o, o + step > sizeof(in)
			? sizeof(in) - o : step);
	ctr_free(&c);
	x = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(x, EVP_aes_128_ctr(), NULL, key, iv);
	EVP_EncryptUpdate(x, b, &l, in, (int)sizeof(in));
	EVP_CIPHER_CTX_free(x);
	return (memcmp(a, b, sizeof(in)) == 0);
}

static char	*pubkey_pem(EVP_PKEY *pk)
{
	BIO		*b;
	char	*p;
	long	n;
	char	*s;

	b = BIO_new(BIO_s_mem());
	PEM_write_bio_PUBKEY(b, pk);
	n = BIO_get_mem_data(b, &p);
	s = calloc(1, (size_t)n + 1);
	memcpy(s, p, (size_t)n);
	BIO_free(b);
	return (s);
}

static EVP_PKEY	*gen(int bits)
{
	EVP_PKEY_CTX	*ctx;
	EVP_PKEY		*pk;

	pk = NULL;
	ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
	if (!ctx)
		return (NULL);
	if (EVP_PKEY_keygen_init(ctx) != 1
		|| EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) != 1
		|| EVP_PKEY_keygen(ctx, &pk) != 1)
		pk = NULL;
	EVP_PKEY_CTX_free(ctx);
	return (pk);
}

static void	attach(t_ik *k, t_mock *m)
{
	ik_init(k);
	m->enc = 0;
	k->xfer = mock_xfer;
	k->xfer_ctx = m;
}

static int	g_exempt = 0;

static void	run_fw(uint16_t fw, EVP_PKEY *ca, EVP_PKEY *dev, int rounds)
{
	t_mock	m;
	t_ik	k;
	char	what[160];
	int		i;
	int		ok;

	ok = (rounds > 0);
	for (i = 0; i < rounds; i++)
	{
		mock_init(&m, fw, ca, dev, "correct horse");
		attach(&k, &m);
		ok = ik_run_status(&k) == 1 && m.errors == 0;
		ik_dispose(&k);
		attach(&k, &m);
		ok = ok && ik_run_unlock(&k, "wrong", 0) == 1 && !m.unlocked
			&& m.attempts == 9 && m.errors == 0;
		ik_dispose(&k);
		attach(&k, &m);
		ok = ok && ik_run_unlock(&k, "correct horse", 0) == 0 && m.unlocked
			&& m.errors == 0 && m.last_unlock_cdb9 == 0xFE;
		ik_dispose(&k);
		g_exempt += m.exempt_seen;
		ctr_free(&m.ctr);
		if (!ok)
			break ;
	}
	snprintf(what, sizeof(what), "fw 0x%04x: %d x (status, wrong pw, right"
		" pw) against simulated device", fw, rounds);
	check(what, ok);
}

int	ik_selftest(void)
{
	EVP_PKEY	*ca;
	EVP_PKEY	*dev;
	char	*pem;
	FILE	*saved;
	int		saved_fd;
	int		null_fd;

	printf("Primitives\n");
	check("CRC-CCITT (0x8408 reflected) of \"123456789\" == 0x2189",
		crc_ccitt16((const uint8_t *)"123456789", 9) == 0x2189);
	check("streaming AES-128-CTR == EVP_aes_128_ctr", test_ctr());
	check("CTR with odd chunk boundaries == EVP_aes_128_ctr",
		test_ctr_chunks());
	/* TLV / key validation: malformed TLVs and non-RSA-2048 keys reject. */
	{
		uint8_t	bad[8] = {1, 0xFF, 0x01, 0x00, 0xFF, 0xFF, 0, 0};
		uint8_t	short_tlv[4] = {2, 1, 3, 1};
		t_ik_pub	pub;

		memset(&pub, 0, sizeof(pub));
		check("TLV walker rejects a truncated long entry",
			ik_tlv_find(bad, sizeof(bad), 1, (const uint8_t **)&pub.n,
				&pub.n_len) != 0);
		check("pub_from_tlv rejects missing / undersized key material",
			ik_pub_from_tlv(&pub, short_tlv, sizeof(short_tlv)) != 0);
		(void)bad;
	}
	/* Oversized / malformed CDB and transfer requests reject before SG_IO. */
	{
		t_ik	k;
		uint8_t	cdb[16] = {0};

		ik_init(&k);
		check("ik_cmd rejects a CDB longer than 14 bytes",
			ik_cmd(&k, cdb, 15, IK_DIR_NONE, NULL, 0, NULL) != 0);
		check("ik_cmd rejects a TO transfer with no buffer",
			ik_cmd(&k, cdb, 4, IK_DIR_TO, NULL, 4, NULL) != 0);
		ik_dispose(&k);
	}
	check("unlock send layout by fw (0x110/0x120 chunked, 0x200 single)",
		ik_unlock_is_chunked(0x110) && ik_unlock_is_chunked(0x120)
		&& !ik_unlock_is_chunked(0x200) && !ik_unlock_is_chunked(0x140));
	printf("Generating test CA (RSA-4096) and device key (RSA-2048)...\n");
	ca = gen(4096);
	dev = gen(2048);
	pem = pubkey_pem(ca);
	ik_set_ca_override(pem);
	printf("Simulated device (vendor flow, stderr shows expected rejections)\n");
	/* Silence the flow's stdout via fd 1; results go to a dup of it.
	** (musl's stdout is not assignable.) */
	fflush(stdout);
	saved_fd = dup(STDOUT_FILENO);
	null_fd = open("/dev/null", O_WRONLY);
	saved = saved_fd >= 0 ? fdopen(saved_fd, "w") : NULL;
	g_out = saved ? saved : stderr;
	if (null_fd >= 0)
		dup2(null_fd, STDOUT_FILENO);
	run_fw(0x0110, ca, dev, 8);
	run_fw(0x0120, ca, dev, 8);
	run_fw(0x0200, ca, dev, 8);
	fflush(stdout);
	if (saved)
		fflush(saved);
	if (saved_fd >= 0)
		dup2(saved_fd, STDOUT_FILENO);
	if (null_fd >= 0)
		close(null_fd);
	if (saved)
		fclose(saved);
	g_out = NULL;
	printf("  (exempt-opcode CDBs exercised: %d)\n", g_exempt);
	ik_set_ca_override(NULL);
	free(pem);
	EVP_PKEY_free(ca);
	EVP_PKEY_free(dev);
	printf("\n%s\n", g_fail ? "SELFTEST FAILED" : "SELFTEST PASSED");
	return (g_fail ? 1 : 0);
}
