//! Thin wrappers over the OpenSSL 3 EVP API (libcrypto), used so the Rust
//! port makes the same EVP calls as the C tool: AES-CTR (ECB keystream),
//! RSA PKCS#1 v1.5 encrypt / verify-recover, SHA-256, random bytes.

use std::ffi::c_void;
use std::os::raw::{c_char, c_int};

use openssl_sys::{
    BIO, BIO_new_mem_buf, BIO_s_mem, BIO_get_mem_data, BN_bin2bn, BN_bn2bin,
    BN_bn2binpad, BN_free, EVP_CIPHER, EVP_CIPHER_CTX, EVP_CIPHER_CTX_free,
    EVP_CIPHER_CTX_new, EVP_CIPHER_CTX_set_padding, EVP_DigestFinal_ex,
    EVP_DigestInit_ex, EVP_DigestUpdate, EVP_EncryptInit_ex, EVP_EncryptUpdate,
    EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_PKEY, EVP_PKEY_CTX,
    EVP_PKEY_CTX_free, EVP_PKEY_CTX_new, EVP_PKEY_CTX_new_from_name,
    EVP_PKEY_CTX_set_rsa_padding, EVP_PKEY_CTX_set_rsa_keygen_bits,
    EVP_PKEY_decrypt, EVP_PKEY_decrypt_init, EVP_PKEY_encrypt,
    EVP_PKEY_encrypt_init, EVP_PKEY_free, EVP_PKEY_fromdata,
    EVP_PKEY_fromdata_init, EVP_PKEY_keygen, EVP_PKEY_keygen_init,
    EVP_PKEY_verify_recover, EVP_PKEY_verify_recover_init, EVP_PKEY_PUBLIC_KEY,
    EVP_sha256, OSSL_PARAM, OSSL_PARAM_BLD_free,
    OSSL_PARAM_BLD_new, OSSL_PARAM_BLD_push_BN, OSSL_PARAM_BLD_to_param,
    OSSL_PARAM_free, PEM_read_bio_PUBKEY, PEM_write_bio_PUBKEY, RAND_bytes,
};
use openssl_sys::BIGNUM;

pub const RSA_PKCS1_PADDING: c_int = 1;
pub const RSA_NO_PADDING: c_int = 3;

extern "C" {
    fn ERR_clear_error();
    fn BIO_free(bio: *mut BIO) -> c_int;
    fn EVP_PKEY_get_bn_param(pkey: *const EVP_PKEY, key_name: *const c_char,
                             bn: *mut *mut BIGNUM) -> c_int;
    fn EVP_aes_128_ecb() -> *const EVP_CIPHER;
    fn EVP_aes_192_ecb() -> *const EVP_CIPHER;
    fn EVP_aes_256_ecb() -> *const EVP_CIPHER;
}

pub fn cleanse(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub unsafe fn aes_128_ecb() -> *const EVP_CIPHER { EVP_aes_128_ecb() }
pub unsafe fn aes_192_ecb() -> *const EVP_CIPHER { EVP_aes_192_ecb() }
pub unsafe fn aes_256_ecb() -> *const EVP_CIPHER { EVP_aes_256_ecb() }
pub unsafe fn cipher_ctx_new() -> *mut EVP_CIPHER_CTX { EVP_CIPHER_CTX_new() }
pub unsafe fn cipher_ctx_free(c: *mut EVP_CIPHER_CTX) { EVP_CIPHER_CTX_free(c); }
pub unsafe fn cipher_ctx_set_padding(c: *mut EVP_CIPHER_CTX, n: c_int) -> bool {
    EVP_CIPHER_CTX_set_padding(c, n) == 1
}
pub unsafe fn encrypt_init_ex(c: *mut EVP_CIPHER_CTX, alg: *const EVP_CIPHER,
                              key: &[u8]) -> bool {
    EVP_EncryptInit_ex(c, alg, std::ptr::null_mut(), key.as_ptr(), std::ptr::null()) == 1
}
pub unsafe fn encrypt_update(c: *mut EVP_CIPHER_CTX, out: *mut u8,
                             outl: *mut c_int, input: *const u8,
                             len: c_int) -> c_int {
    EVP_EncryptUpdate(c, out, outl, input, len)
}

/// Parse a subject-public-key PEM ("BEGIN PUBLIC KEY").
pub fn load_pub_pem(pem: &str) -> Option<*mut EVP_PKEY> {
    let cstr = std::ffi::CString::new(pem).ok()?;
    unsafe {
        let bio = BIO_new_mem_buf(cstr.as_ptr() as *const c_void, -1);
        if bio.is_null() {
            return None;
        }
        let pk = PEM_read_bio_PUBKEY(bio, std::ptr::null_mut(), None, std::ptr::null_mut());
        BIO_free(bio);
        ERR_clear_error();
        if pk.is_null() { None } else { Some(pk) }
    }
}

/// EVP_PKEY_verify_recover with PKCS#1 v1.5 padding: public-key operation
/// of a type-1 block (`00 01 FF..FF 00 || M`). Returns M or None.
pub fn rsa_verify_recover(pk: *mut EVP_PKEY, input: &[u8]) -> Option<Vec<u8>> {
    let mut out = [0u8; 512];
    let mut outl: usize = out.len();
    unsafe {
        if pk.is_null() {
            return None;
        }
        let ctx = EVP_PKEY_CTX_new(pk, std::ptr::null_mut());
        if ctx.is_null() {
            return None;
        }
        let ok = EVP_PKEY_verify_recover_init(ctx) == 1
            && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1
            && EVP_PKEY_verify_recover(ctx, out.as_mut_ptr(), &mut outl,
                                       input.as_ptr(), input.len()) == 1
            && outl <= 512;
        EVP_PKEY_CTX_free(ctx);
        ERR_clear_error();
        if ok {
            Some(out[..outl].to_vec())
        } else {
            None
        }
    }
}

/// EVP_PKEY_encrypt with PKCS#1 v1.5 padding to an RSA public key built
/// from raw n and e bytes. Output is always 256 bytes.
pub fn rsa_encrypt_pkcs1(n: &[u8], e: &[u8], input: &[u8]) -> Option<[u8; 256]> {
    if input.len() > 192 || n.len() != 256 || e.is_empty() || e.len() > 8 {
        return None;
    }
    unsafe {
        let bn = BN_bin2bn(n.as_ptr(), n.len() as c_int, std::ptr::null_mut());
        let be = BN_bin2bn(e.as_ptr(), e.len() as c_int, std::ptr::null_mut());
        let bld = OSSL_PARAM_BLD_new();
        let mut pk: *mut EVP_PKEY = std::ptr::null_mut();
        let mut params: *mut OSSL_PARAM = std::ptr::null_mut();
        let mut fctx: *mut EVP_PKEY_CTX = std::ptr::null_mut();
        let mut ectx: *mut EVP_PKEY_CTX = std::ptr::null_mut();
        let mut ok = false;
        let mut out = [0u8; 256];
        if !bn.is_null() && !be.is_null() && !bld.is_null()
            && OSSL_PARAM_BLD_push_BN(bld, c"n".as_ptr(), bn) == 1
            && OSSL_PARAM_BLD_push_BN(bld, c"e".as_ptr(), be) == 1
        {
            params = OSSL_PARAM_BLD_to_param(bld);
            if !params.is_null() {
                fctx = EVP_PKEY_CTX_new_from_name(std::ptr::null_mut(),
                    c"RSA".as_ptr(), std::ptr::null_mut());
                if !fctx.is_null() && EVP_PKEY_fromdata_init(fctx) == 1
                    && EVP_PKEY_fromdata(fctx, &mut pk, EVP_PKEY_PUBLIC_KEY, params) == 1
                {
                    ectx = EVP_PKEY_CTX_new(pk, std::ptr::null_mut());
                    if !ectx.is_null()
                        && EVP_PKEY_encrypt_init(ectx) == 1
                        && EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_PADDING) == 1
                    {
                        let mut outl: usize = 256;
                        if EVP_PKEY_encrypt(ectx, out.as_mut_ptr(), &mut outl,
                                            input.as_ptr(), input.len()) == 1
                            && outl == 256
                        {
                            ok = true;
                        }
                    }
                }
            }
        }
        if !ectx.is_null() { EVP_PKEY_CTX_free(ectx); }
        if !fctx.is_null() { EVP_PKEY_CTX_free(fctx); }
        if !pk.is_null() { EVP_PKEY_free(pk); }
        if !params.is_null() { OSSL_PARAM_free(params); }
        if !bld.is_null() { OSSL_PARAM_BLD_free(bld); }
        if !bn.is_null() { BN_free(bn); }
        if !be.is_null() { BN_free(be); }
        ERR_clear_error();
        if ok { Some(out) } else { None }
    }
}

pub fn rand_bytes(buf: &mut [u8]) -> bool {
    unsafe { RAND_bytes(buf.as_mut_ptr(), buf.len() as c_int) == 1 }
}

pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    unsafe {
        let md = EVP_MD_CTX_new();
        if md.is_null() { return None; }
        let ok = EVP_DigestInit_ex(md, EVP_sha256(), std::ptr::null_mut()) == 1
            && EVP_DigestUpdate(md, data.as_ptr() as *const c_void, data.len()) == 1
            && EVP_DigestFinal_ex(md, out.as_mut_ptr(), std::ptr::null_mut()) == 1;
        EVP_MD_CTX_free(md);
        if ok { Some(out) } else { None }
    }
}

/// Private-key helpers for the test mock (generate, decrypt, raw private op).
pub struct TestRsaKey { pub pk: *mut EVP_PKEY }

impl TestRsaKey {
    pub fn generate(bits: c_int) -> Option<Self> {
        unsafe {
            let ctx = EVP_PKEY_CTX_new_from_name(std::ptr::null_mut(),
                c"RSA".as_ptr(), std::ptr::null_mut());
            if ctx.is_null() { return None; }
            let mut pk: *mut EVP_PKEY = std::ptr::null_mut();
            let ok = EVP_PKEY_keygen_init(ctx) == 1
                && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) == 1
                && EVP_PKEY_keygen(ctx, &mut pk) == 1;
            EVP_PKEY_CTX_free(ctx);
            if !ok || pk.is_null() { None } else { Some(TestRsaKey { pk }) }
        }
    }

    /// RSA private operation with the given padding (returns decoded data).
    pub fn priv_decrypt(&self, pad: c_int, input: &[u8]) -> Option<Vec<u8>> {
        unsafe {
            let mut out = [0u8; 512];
            let mut outl: usize = out.len();
            let ctx = EVP_PKEY_CTX_new(self.pk, std::ptr::null_mut());
            if ctx.is_null() { return None; }
            let ok = EVP_PKEY_decrypt_init(ctx) == 1
                && EVP_PKEY_CTX_set_rsa_padding(ctx, pad) == 1
                && EVP_PKEY_decrypt(ctx, out.as_mut_ptr(), &mut outl,
                                    input.as_ptr(), input.len()) == 1;
            EVP_PKEY_CTX_free(ctx);
            if ok { Some(out[..outl].to_vec()) } else { None }
        }
    }

    /// Export the public key as a PEM string (for the CA override).
    pub fn pubkey_pem(&self) -> Vec<u8> {
        unsafe {
            let b = openssl_sys::BIO_new(BIO_s_mem());
            PEM_write_bio_PUBKEY(b, self.pk);
            let mut p: *mut c_char = std::ptr::null_mut();
            let n = BIO_get_mem_data(b, &mut p);
            let bytes = std::slice::from_raw_parts(p as *const u8, n as usize).to_vec();
            BIO_free(b);
            bytes
        }
    }

    /// Modulus (256 bytes, big-endian) and exponent bytes.
    pub fn n_and_e(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        unsafe {
            let mut n: *mut BIGNUM = std::ptr::null_mut();
            let mut e: *mut BIGNUM = std::ptr::null_mut();
            let okn = EVP_PKEY_get_bn_param(self.pk, c"n".as_ptr(), &mut n);
            let oke = EVP_PKEY_get_bn_param(self.pk, c"e".as_ptr(), &mut e);
            if okn != 1 || oke != 1 {
                if !n.is_null() { BN_free(n); }
                if !e.is_null() { BN_free(e); }
                return None;
            }
            let mut nb = vec![0u8; 256];
            BN_bn2binpad(n, nb.as_mut_ptr(), 256);
            let mut eb = [0u8; 8];
            let el = BN_bn2bin(e, eb.as_mut_ptr());
            let el = if el < 0 { 0 } else { el as usize };
            BN_free(n);
            BN_free(e);
            Some((nb, eb[..el].to_vec()))
        }
    }
}

impl Drop for TestRsaKey {
    fn drop(&mut self) {
        unsafe { if !self.pk.is_null() { EVP_PKEY_free(self.pk); } }
    }
}

/// Reference AES-128-CTR (OpenSSL EVP_aes_128_ctr) for the CTR self-tests.
/// Equivalent to `EVP_EncryptInit_ex(x, EVP_aes_128_ctr(), NULL, key, iv)` +
/// `EVP_EncryptUpdate`.
pub fn ctr_reference(key: &[u8; 16], iv: &[u8; 16], out: &mut [u8], input: &[u8]) {
    unsafe {
        let ctr_fn = openssl_sys::EVP_aes_128_ctr;
        let ctx = EVP_CIPHER_CTX_new();
        let mut l: c_int = 0;
        EVP_EncryptInit_ex(ctx, ctr_fn(), std::ptr::null_mut(), key.as_ptr(), iv.as_ptr());
        EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut l, input.as_ptr(), input.len() as c_int);
        EVP_CIPHER_CTX_free(ctx);
    }
}
