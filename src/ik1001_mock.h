/*
** ik1001_mock.h - simulated device used only by --selftest
*/

#ifndef IK1001_MOCK_H
# define IK1001_MOCK_H

# include <openssl/evp.h>

# include "ik1001.h"

typedef struct s_mock
{
	t_ctr_ctx		ctr;
	int				enc;
	uint16_t		fw;
	EVP_PKEY		*ca;
	EVP_PKEY		*dev;
	char			pw[128];
	uint8_t			blob[512];
	uint8_t			key0b[300];
	size_t			key0b_len;
	const uint8_t	*src;
	size_t			src_len;
	size_t			src_pos;
	uint8_t			bulk[512];
	size_t			bulk_len;
	int				refresh_mode;
	uint8_t			r1[32];
	uint8_t			r2[32];
	uint8_t			pending[32];
	int				pending_ok;
	uint8_t			nonce[8];
	uint8_t			ulk[512];
	size_t			ulk_len;
	uint8_t			last_unlock_cdb9;
	int				unlocked;
	int				attempts;
	int				cmds;
	int				errors;
	int				exempt_seen;
}	t_mock;

int	mock_init(t_mock *m, uint16_t fw, EVP_PKEY *ca, EVP_PKEY *dev,
		const char *pw);
int	mock_xfer(void *ctx, int dir, const uint8_t cdb[16], uint8_t *buf,
		size_t len, size_t *got, uint8_t *sense, size_t *sl);
int	mock_serve_base(t_mock *m, const uint8_t *c, int dir, uint8_t *d,
		size_t len, size_t *n);

#endif
