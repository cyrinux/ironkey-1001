/*
** ik1001.h - original IronKey (USB 1953:1001, firmware rev "1.xx") unlock
**            protocol, ported from the vendor's 2010 i386 Linux unlocker
**            (CD build 40151). See PROTOCOL-1001.md for the derivation.
**
** All vendor commands go to the IronKey "Secure Drive" LUN (/dev/sdX or
** its /dev/sgN; confirmed on hardware with the vendor binary), opcode
** 0x20 with a "class" byte 0xE0..0xEF in CDB[1]; on the wire the opcode is
** rewritten to 0x21 (fcn.0805bf18 @ 0x805c051).
*/

#ifndef IK1001_H
# define IK1001_H

# include <stddef.h>
# include <stdint.h>

# include "scsi.h"

# define IK_OP           0x20
# define IK_OP_WIRE      0x21
# define IK_CLS_BASE     0xE0	/* +0x79d: normal commands          */
# define IK_CLS_BULK8    0xE1	/* +0x79e: 8-byte CDB-embedded write */
# define IK_CLS_BULKN    0xE2	/* +0x79f: n<=7 CDB-embedded write   */
# define IK_CLS_SESS     0xE3	/* +0x7a0: session class, never enc  */
# define IK_CLS_MAX      0xEF	/* +0x7bc                            */

# define IK_CDB_MAX      14
# define IK_TIMEOUT_MS   20000

# define IK_DIR_NONE     0
# define IK_DIR_TO       1
# define IK_DIR_FROM     2

/* Firmware-version gates (word from CDB 20 E3 2C, +0x146). */
# define IK_FW_REFRESH_V2_MIN  0x114	/* > 0x113: 64-byte random refresh */

/* Transport hook: real SG_IO, or the self-test's simulated device. */
typedef int	(*t_ik_xfer)(void *ctx, int dir, const uint8_t cdb[16],
				uint8_t *buf, size_t len, size_t *got,
				uint8_t *sense, size_t *sense_len);

typedef struct s_ik
{
	int			fd;
	char		path[256];
	t_ik_xfer	xfer;
	void		*xfer_ctx;
	uint16_t	fw;
	uint8_t		sess[2];
	int			enc_on;
	t_ctr_ctx	ctr;
	uint8_t		sense_key;
	uint8_t		asc;
	uint8_t		ascq;
	int			dry_run_logged;
}	t_ik;

typedef struct s_ik_pub
{
	uint8_t			raw[600];
	size_t			raw_len;
	const uint8_t	*n;
	size_t			n_len;
	const uint8_t	*e;
	size_t			e_len;
}	t_ik_pub;

typedef struct s_ik_state
{
	uint16_t	config;
	uint16_t	info_mode;
	int			initialized;
	int			unlocked;
	int			attempts;
}	t_ik_state;

/* ik1001_xport.c */
void	ik_init(t_ik *k);
void	ik_dispose(t_ik *k);
int		ik_open_device(t_ik *k, const char *path);
int		ik_find_device(char *out, size_t sz);
int		ik_check_old_protocol(t_ik *k, char rev[5]);
int		ik_cmd(t_ik *k, const uint8_t *cdb_in, size_t cdb_len, int dir,
			void *data, size_t len, size_t *got);
int		ik_cdb_is_exempt(uint8_t op);

/* ik1001_proto.c */
int		ik_fwver(t_ik *k, uint16_t *fw);
int		ik_config(t_ik *k, uint16_t *cfg);
int		ik_session_open(t_ik *k);
int		ik_session_commit(t_ik *k);
int		ik_info(t_ik *k, uint16_t *mode);
int		ik_chunked_read(t_ik *k, uint8_t *out, size_t want, size_t *got);
int		ik_bulk_write(t_ik *k, const uint8_t *data, size_t len);
int		ik_initialized(t_ik *k, int *yes);
int		ik_unlocked(t_ik *k, int *yes);
int		ik_attempts(t_ik *k, int *left);
int		ik_nonce(t_ik *k, uint8_t nonce[8]);
int		ik_unlock_send(t_ik *k, const uint8_t *ct, size_t ct_len,
			uint16_t flags);
int		ik_unlock_is_chunked(uint16_t fw);

/* ik1001_keys.c */
int		ik_tlv_find(const uint8_t *buf, size_t len, uint8_t type,
			const uint8_t **val, size_t *val_len);
int		ik_pub_from_tlv(t_ik_pub *pub, const uint8_t *tlv, size_t len);
int		ik_read_blob_pub(t_ik *k, t_ik_pub *pub);
int		ik_read_unlock_pub(t_ik *k, t_ik_pub *pub);
int		ik_rsa_encrypt(const t_ik_pub *pub, const uint8_t *in, size_t len,
			uint8_t out[256]);
int		ik_key_refresh(t_ik *k);
int		ik_password_ct(const t_ik_pub *pub, const char *pw,
			const uint8_t nonce[8], uint8_t ct[256]);
void	ik_install_key(t_ik *k, const uint8_t *material);
void	ik_set_ca_override(const char *pem);

/* ik1001_flow.c */
int		ik_bringup(t_ik *k, t_ik_state *st);
int		ik_run_status(t_ik *k);
int		ik_run_unlock(t_ik *k, const char *password, uint16_t flags);

/* ik1001_selftest.c */
int		ik_selftest(void);

extern int	g_ik_verbose;

#endif
