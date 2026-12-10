/*
** scsi.h - SG_IO wrapper, CRC-CCITT-16 and AES-CTR keystream primitives
**          used by the IronKey S200 protocol.
*/

#ifndef SCSI_H
# define SCSI_H

# include <openssl/evp.h>
# include <stddef.h>
# include <stdint.h>

# define SCSI_CDB_LEN     16
# define SCSI_SB_LEN      32
# define SCSI_TIMEOUT_MS  20000

/* dxfer_direction values from <scsi/sg.h> */
# define SCSI_DIR_NONE  (-1)
# define SCSI_DIR_TO    (-2)
# define SCSI_DIR_FROM  (-3)

typedef struct s_ctr_ctx
{
	EVP_CIPHER_CTX	*cipher;
	uint8_t			ctr[16];
	uint8_t			ks[16];
	uint8_t			ks_pos;
	int				ready;
}	t_ctr_ctx;

void		ctr_init(t_ctr_ctx *c);
int			ctr_set_key(t_ctr_ctx *c, const uint8_t *key, int key_bytes);
void		ctr_set_counter(t_ctr_ctx *c, const uint8_t counter[16]);
void		ctr_reset_position(t_ctr_ctx *c);
void		ctr_step(t_ctr_ctx *c, uint8_t *out,
					 const uint8_t *in, size_t n);
void		ctr_free(t_ctr_ctx *c);

int			scsi_inquiry(int fd, uint8_t out[96]);
int			scsi_raw(int fd, int dir, uint8_t cdb[SCSI_CDB_LEN],
					 void *data, size_t data_len,
					 uint8_t sb[SCSI_SB_LEN], size_t *sb_out);

uint16_t	crc_ccitt16(const uint8_t *data, size_t len);

#endif
