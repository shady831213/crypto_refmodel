#[no_mangle]
extern "C" fn ref_logger_init() {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();
}

struct SvArray {
    ptr: *const u8,
    buf: Vec<u8>,
}

impl SvArray {
    fn new(ptr: *const u8) -> Self {
        extern "C" {
            fn svLength(da: *const u8, dim: u32) -> u32;
        }
        SvArray {
            ptr,
            buf: unsafe { vec![0u8; svLength(ptr, 1) as usize] },
        }
    }
    fn init(mut self) -> Self {
        extern "C" {
            fn svGetArrElemPtr1(da: *const u8, idx: u32) -> *mut u8;
        }
        unsafe {
            for i in 0..self.buf.len() {
                self.buf[i] = *svGetArrElemPtr1(self.ptr, i as u32);
            }
        }
        self
    }
    fn flush(&mut self) {
        extern "C" {
            fn svGetArrElemPtr1(da: *const u8, idx: u32) -> *mut u8;
        }
        unsafe {
            for i in 0..self.buf.len() {
                *svGetArrElemPtr1(self.ptr, i as u32) = self.buf[i];
            }
        }
    }
}

impl std::ops::Deref for SvArray {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl std::ops::DerefMut for SvArray {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

#[no_mangle]
extern "C" fn ref_aes_gcm_encrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    pt: *const u8,
    ct: *const u8,
    icv: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let mut icv_a = SvArray::new(icv);
    let r = ref_gcm::_ref_aes_gcm_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
        &mut icv_a,
    );
    ct_a.flush();
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_gcm_decrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    ct: *const u8,
    pt: *const u8,
    icv: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_gcm::_ref_aes_gcm_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
        &SvArray::new(icv).init(),
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_gcm_encrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    pt: *const u8,
    ct: *const u8,
    icv: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let mut icv_a = SvArray::new(icv);
    let r = ref_gcm::_ref_sm4_gcm_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
        &mut icv_a,
    );
    ct_a.flush();
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_gcm_decrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    ct: *const u8,
    pt: *const u8,
    icv: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_gcm::_ref_sm4_gcm_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
        &SvArray::new(icv).init(),
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_cbc_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_cbc::_ref_aes_cbc_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_cbc_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_cbc::_ref_aes_cbc_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_cbc_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_cbc::_ref_sm4_cbc_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_cbc_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_cbc::_ref_sm4_cbc_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_cfb_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_cfb::_ref_aes_cfb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_cfb_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_cfb::_ref_aes_cfb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_cfb_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_cfb::_ref_sm4_cfb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_cfb_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_cfb::_ref_sm4_cfb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ctr_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ctr::_ref_aes_ctr_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ctr_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ctr::_ref_aes_ctr_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ctr_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ctr::_ref_sm4_ctr_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ctr_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ctr::_ref_sm4_ctr_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ofb_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ofb::_ref_aes_ofb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ofb_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ofb::_ref_aes_ofb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ofb_encrypt(
    key: *const u8,
    iv: *const u8,
    pt: *const u8,
    ct: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ofb::_ref_sm4_ofb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ofb_decrypt(
    key: *const u8,
    iv: *const u8,
    ct: *const u8,
    pt: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ofb::_ref_sm4_ofb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ecb_encrypt(key: *const u8, pt: *const u8, ct: *const u8) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ecb::_ref_aes_ecb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ecb_decrypt(key: *const u8, ct: *const u8, pt: *const u8) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ecb::_ref_aes_ecb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ecb_encrypt(key: *const u8, pt: *const u8, ct: *const u8) -> bool {
    let mut ct_a = SvArray::new(ct);
    let r = ref_ecb::_ref_sm4_ecb_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(pt).init(),
        &mut ct_a,
    );
    ct_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ecb_decrypt(key: *const u8, ct: *const u8, pt: *const u8) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ecb::_ref_sm4_ecb_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(ct).init(),
        &mut pt_a,
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ccm_encrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    pt: *const u8,
    ct: *const u8,
    icv: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let mut icv_a = SvArray::new(icv);
    let r = ref_ccm::_ref_aes_ccm_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &mut SvArray::new(pt).init(),
        &mut ct_a,
        &mut icv_a,
    );
    ct_a.flush();
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_aes_ccm_decrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    ct: *const u8,
    pt: *const u8,
    icv: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ccm::_ref_aes_ccm_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &mut SvArray::new(ct).init(),
        &mut pt_a,
        &mut SvArray::new(icv).init(),
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ccm_encrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    pt: *const u8,
    ct: *const u8,
    icv: *const u8,
) -> bool {
    let mut ct_a = SvArray::new(ct);
    let mut icv_a = SvArray::new(icv);
    let r = ref_ccm::_ref_sm4_ccm_encrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &mut SvArray::new(pt).init(),
        &mut ct_a,
        &mut icv_a,
    );
    ct_a.flush();
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_sm4_ccm_decrypt(
    key: *const u8,
    iv: *const u8,
    aad: *const u8,
    ct: *const u8,
    pt: *const u8,
    icv: *const u8,
) -> bool {
    let mut pt_a = SvArray::new(pt);
    let r = ref_ccm::_ref_sm4_ccm_decrypt(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        &SvArray::new(aad).init(),
        &mut SvArray::new(ct).init(),
        &mut pt_a,
        &mut SvArray::new(icv).init(),
    );
    pt_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha1_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sha1_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha224_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sha224_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha256_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sha256_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha384_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sha384_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha512_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sha512_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sm3_digest(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_hmac::_ref_hmac_sm3_digest(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_hmac_sha1_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sha1_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_hmac_sha224_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sha224_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_hmac_sha256_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sha256_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_hmac_sha384_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sha384_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_hmac_sha512_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sha512_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_hmac_sm3_verify(key: *const u8, text: *const u8, icv: *const u8) -> bool {
    ref_hmac::_ref_hmac_sm3_verify(
        &SvArray::new(key).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_eea_snow3g_cipher(
    key: *const u8,
    iv: *const u8,
    tail: u8,
    src: *const u8,
    dst: *const u8,
) -> bool {
    let mut dst_a = SvArray::new(dst);
    let r = ref_eea::_ref_eea_snow3g_cipher(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        tail as usize,
        &SvArray::new(src).init(),
        &mut dst_a,
    );
    dst_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eea_aes_cipher(
    key: *const u8,
    iv: *const u8,
    tail: u8,
    src: *const u8,
    dst: *const u8,
) -> bool {
    let mut dst_a = SvArray::new(dst);
    let r = ref_eea::_ref_eea_aes_cipher(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        tail as usize,
        &SvArray::new(src).init(),
        &mut dst_a,
    );
    dst_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eea_zuc_cipher(
    key: *const u8,
    iv: *const u8,
    tail: u8,
    src: *const u8,
    dst: *const u8,
) -> bool {
    let mut dst_a = SvArray::new(dst);
    let r = ref_eea::_ref_eea_zuc_cipher(
        &SvArray::new(key).init(),
        &SvArray::new(iv).init(),
        tail as usize,
        &SvArray::new(src).init(),
        &mut dst_a,
    );
    dst_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eia_snow3g_digest(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_eia::_ref_eia_snow3g_digest(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eia_snow3g_verify(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    ref_eia::_ref_eia_snow3g_verify(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_eia_aes_digest(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_eia::_ref_eia_aes_digest(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eia_aes_verify(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    ref_eia::_ref_eia_aes_verify(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

#[no_mangle]
extern "C" fn ref_eia_zuc_digest(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    let mut icv_a = SvArray::new(icv);
    let r = ref_eia::_ref_eia_zuc_digest(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &mut icv_a,
    );
    icv_a.flush();
    r
}

#[no_mangle]
extern "C" fn ref_eia_zuc_verify(
    key: *const u8,
    tail: u8,
    iv: *const u8,
    text: *const u8,
    icv: *const u8,
) -> bool {
    ref_eia::_ref_eia_zuc_verify(
        &SvArray::new(key).init(),
        tail as usize,
        &SvArray::new(iv).init(),
        &SvArray::new(text).init(),
        &SvArray::new(icv).init(),
    )
}

mod ref_gcm {
    use aes_gcm::{
        aead::{Aead, Payload},
        aes::{
            cipher::consts::{U12, U16, U8},
            Aes128, Aes192, Aes256,
        },
        Aes128Gcm, Aes256Gcm, AesGcm, KeyInit,
    };
    use sm4::Sm4;

    type Aes192Gcm = AesGcm<Aes192, U12>;

    type Aes128Gcm64Icv = AesGcm<Aes128, U12, U8>;
    type Aes192Gcm64Icv = AesGcm<Aes192, U12, U8>;
    type Aes256Gcm64Icv = AesGcm<Aes256, U12, U8>;
    type Aes128Gcm96Icv = AesGcm<Aes128, U12, U12>;
    type Aes192Gcm96Icv = AesGcm<Aes192, U12, U12>;
    type Aes256Gcm96Icv = AesGcm<Aes256, U12, U12>;

    type Aes128Gcm128Iv = AesGcm<Aes128, U16>;
    type Aes192Gcm128Iv = AesGcm<Aes192, U16>;
    type Aes256Gcm128Iv = AesGcm<Aes256, U16>;

    type Aes128Gcm128Iv64Icv = AesGcm<Aes128, U16, U8>;
    type Aes192Gcm128Iv64Icv = AesGcm<Aes192, U16, U8>;
    type Aes256Gcm128Iv64Icv = AesGcm<Aes256, U16, U8>;
    type Aes128Gcm128Iv96Icv = AesGcm<Aes128, U16, U12>;
    type Aes192Gcm128Iv96Icv = AesGcm<Aes192, U16, U12>;
    type Aes256Gcm128Iv96Icv = AesGcm<Aes256, U16, U12>;

    type Sm4Gcm = AesGcm<Sm4, U12>;
    type Sm4Gcm64Icv = AesGcm<Sm4, U12, U8>;
    type Sm4Gcm96Icv = AesGcm<Sm4, U12, U12>;
    type Sm4Gcm128Iv = AesGcm<Sm4, U16>;
    type Sm4Gcm128Iv64Icv = AesGcm<Sm4, U16, U8>;
    type Sm4Gcm128Iv96Icv = AesGcm<Sm4, U16, U12>;

    pub fn _ref_aes_gcm_encrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        let key_len = key.len() << 3;
        let iv_len = iv.len() << 3;
        let icv_len = icv.len() << 3;
        tracing::debug!("ref_aes_gcm_encrypt!");

        match key_len {
            128 => match iv_len {
                96 => match icv_len {
                    64 => Aes128Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes128Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes128Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes128Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes128Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes128Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_encrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            192 => match iv_len {
                96 => match icv_len {
                    64 => Aes192Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes192Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes192Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes192Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes192Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes192Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_encrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            256 => match iv_len {
                96 => match icv_len {
                    64 => Aes256Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes256Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes256Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes256Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Aes256Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Aes256Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_aes_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_encrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            _ => {
                println!("ref_aes_gcm_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            ct[..pt.len() as usize].copy_from_slice(&r[..pt.len() as usize]);
            icv[..].copy_from_slice(&r[pt.len() as usize..]);
        })
        .map_err(|e| {
            println!("ref_aes_gcm_encrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_aes_gcm_decrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        ct: &[u8],
        pt: &mut [u8],
        icv: &[u8],
    ) -> bool {
        let key_len = key.len() << 3;
        let iv_len = iv.len() << 3;
        let icv_len = icv.len() << 3;
        let ct = [ct, icv].concat();
        tracing::debug!("ref_aes_gcm_decrypt!");

        match key_len {
            128 => match iv_len {
                96 => match icv_len {
                    64 => Aes128Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes128Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes128Gcm::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes128Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes128Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes128Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_decrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            192 => match iv_len {
                96 => match icv_len {
                    64 => Aes192Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes192Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes192Gcm::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes192Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes192Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes192Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_decrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            256 => match iv_len {
                96 => match icv_len {
                    64 => Aes256Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes256Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes256Gcm::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Aes256Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Aes256Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Aes256Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_aes_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_aes_gcm_decrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            _ => {
                println!("ref_aes_gcm_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_aes_gcm_decrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_sm4_gcm_encrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &[u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        let key_len = key.len() << 3;
        let iv_len = iv.len() << 3;
        let icv_len = icv.len() << 3;
        tracing::debug!("ref_sm4_gcm_encrypt!");

        match key_len {
            128 => match iv_len {
                96 => match icv_len {
                    64 => Sm4Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Sm4Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Sm4Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_sm4_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Sm4Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    96 => Sm4Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    128 => Sm4Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .encrypt(iv.into(), Payload { aad, msg: pt }),
                    _ => {
                        println!("ref_sm4_gcm_encrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_sm4_gcm_encrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            _ => {
                println!("ref_sm4_gcm_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            ct[..pt.len() as usize].copy_from_slice(&r[..pt.len() as usize]);
            icv[..].copy_from_slice(&r[pt.len() as usize..]);
        })
        .map_err(|e| {
            println!("ref_sm4_gcm_encrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_sm4_gcm_decrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        ct: &[u8],
        pt: &mut [u8],
        icv: &[u8],
    ) -> bool {
        let key_len = key.len() << 3;
        let iv_len = iv.len() << 3;
        let icv_len = icv.len() << 3;
        let ct = [ct, icv].concat();
        tracing::debug!("ref_sm4_gcm_decrypt!");

        match key_len {
            128 => match iv_len {
                96 => match icv_len {
                    64 => Sm4Gcm64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Sm4Gcm96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Sm4Gcm::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_sm4_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                128 => match icv_len {
                    64 => Sm4Gcm128Iv64Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    96 => Sm4Gcm128Iv96Icv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    128 => Sm4Gcm128Iv::new_from_slice(key)
                        .unwrap()
                        .decrypt(iv.into(), Payload { aad, msg: &ct }),
                    _ => {
                        println!("ref_sm4_gcm_decrypt: Invalid icv_len {}!", icv_len);
                        return true;
                    }
                },
                _ => {
                    println!("ref_sm4_gcm_decrypt: Invalid iv_len {}!", iv_len);
                    return true;
                }
            },
            _ => {
                println!("ref_sm4_gcm_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_sm4_gcm_decrypt: fail! {:?}", e);
        })
        .is_err()
    }
}
mod ref_cbc {
    use aes::{
        cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit},
        Aes128, Aes192, Aes256,
    };
    use cbc::{Decryptor, Encryptor};
    use sm4::Sm4;

    type Aes192CbcEnc = Encryptor<Aes192>;
    type Aes192CbcDec = Decryptor<Aes192>;
    type Aes128CbcEnc = Encryptor<Aes128>;
    type Aes128CbcDec = Decryptor<Aes128>;
    type Aes256CbcEnc = Encryptor<Aes256>;
    type Aes256CbcDec = Decryptor<Aes256>;

    type Sm4CbcEnc = Encryptor<Sm4>;
    type Sm4CbcDec = Decryptor<Sm4>;

    pub fn _ref_aes_cbc_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_cbc_encrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_cbc_encrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        let r = match key_len {
            128 => Aes128CbcEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            192 => Aes192CbcEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            256 => Aes256CbcEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_aes_cbc_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_cbc_decrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_cbc_decrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Aes128CbcDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            192 => Aes192CbcDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            256 => Aes256CbcDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_aes_cbc_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_aes_gcm_decrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_sm4_cbc_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_cbc_encrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_cbc_encrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        let r = match key_len {
            128 => Sm4CbcEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_sm4_cbc_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_sm4_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_cbc_decrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_cbc_decrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Sm4CbcDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_sm4_cbc_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_sm4_cbc_decrypt: fail! {:?}", e);
        })
        .is_err()
    }
}

mod ref_cfb {
    use aes::{
        cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit},
        Aes128, Aes192, Aes256,
    };
    use cfb_mode::{Decryptor, Encryptor};
    use sm4::Sm4;

    type Aes192CfbEnc = Encryptor<Aes192>;
    type Aes192CfbDec = Decryptor<Aes192>;
    type Aes128CfbEnc = Encryptor<Aes128>;
    type Aes128CfbDec = Decryptor<Aes128>;
    type Aes256CfbEnc = Encryptor<Aes256>;
    type Aes256CfbDec = Decryptor<Aes256>;

    type Sm4CfbEnc = Encryptor<Sm4>;
    type Sm4CfbDec = Decryptor<Sm4>;

    pub fn _ref_aes_cfb_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_cfb_encrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_cfb_encrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        let r = match key_len {
            128 => Aes128CfbEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            192 => Aes192CfbEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            256 => Aes256CfbEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_aes_cfb_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_aes_cfb_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_cfb_decrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_cfb_decrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Aes128CfbDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            192 => Aes192CfbDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            256 => Aes256CfbDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_aes_cfb_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_aes_gcm_decrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_sm4_cfb_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_cfb_encrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_cfb_encrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        let r = match key_len {
            128 => Sm4CfbEnc::new_from_slices(key, iv)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_sm4_cfb_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_sm4_cfb_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_cfb_decrypt!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_cfb_decrypt: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Sm4CfbDec::new_from_slices(key, iv)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_sm4_cfb_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_sm4_cfb_decrypt: fail! {:?}", e);
        })
        .is_err()
    }
}

mod ref_ctr {
    use aes::{
        cipher::{KeyIvInit, StreamCipher},
        Aes128, Aes192, Aes256,
    };
    use ctr::Ctr128BE;
    use sm4::Sm4;

    type Aes192Ctr = Ctr128BE<Aes192>;
    type Aes128Ctr = Ctr128BE<Aes128>;
    type Aes256Ctr = Ctr128BE<Aes256>;

    type Sm4Ctr = Ctr128BE<Sm4>;

    fn _ref_aes_ctr(key: &[u8], iv: &[u8], input: &[u8], output: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ctr!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_ctr: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Aes128Ctr::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            192 => Aes192Ctr::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            256 => Aes256Ctr::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            _ => {
                println!("ref_aes_ctr: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map_err(|e| {
            println!("ref_aes_ctr: fail! {:?}", e);
        })
        .is_err()
    }

    fn _ref_sm4_ctr(key: &[u8], iv: &[u8], input: &[u8], output: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ctr!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_ctr: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Sm4Ctr::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            _ => {
                println!("ref_sm4_ctr: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map_err(|e| {
            println!("ref_sm4_ctr: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_aes_ctr_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ctr_encrypt!");
        _ref_aes_ctr(key, iv, pt, ct)
    }

    pub fn _ref_aes_ctr_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ctr_decrypt!");
        _ref_aes_ctr(key, iv, ct, pt)
    }

    pub fn _ref_sm4_ctr_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ctr_encrypt!");
        _ref_sm4_ctr(key, iv, pt, ct)
    }

    pub fn _ref_sm4_ctr_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ctr_decrypt!");
        _ref_sm4_ctr(key, iv, ct, pt)
    }
}

mod ref_ofb {
    use aes::{
        cipher::{KeyIvInit, StreamCipher},
        Aes128, Aes192, Aes256,
    };
    use ofb::Ofb;
    use sm4::Sm4;

    type Aes192Ofb = Ofb<Aes192>;
    type Aes128Ofb = Ofb<Aes128>;
    type Aes256Ofb = Ofb<Aes256>;

    type Sm4Ofb = Ofb<Sm4>;

    fn _ref_aes_ofb(key: &[u8], iv: &[u8], input: &[u8], output: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ofb!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_aes_ofb: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Aes128Ofb::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            192 => Aes192Ofb::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            256 => Aes256Ofb::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            _ => {
                println!("ref_aes_ofb: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map_err(|e| {
            println!("ref_aes_ofb: fail! {:?}", e);
        })
        .is_err()
    }

    fn _ref_sm4_ofb(key: &[u8], iv: &[u8], input: &[u8], output: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ofb!");
        let key_len = key.len() << 3;
        if iv.len() != 12 && iv.len() != 16 {
            println!(
                "ref_sm4_ofb: Invalid iv len {}, expected for 12 or 16!",
                iv.len()
            );
            return true;
        }
        match key_len {
            128 => Sm4Ofb::new_from_slices(key, iv)
                .unwrap()
                .apply_keystream_b2b(input, output),
            _ => {
                println!("ref_sm4_ofb: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map_err(|e| {
            println!("ref_sm4_ofb: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_aes_ofb_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ofb_encrypt!");
        _ref_aes_ofb(key, iv, pt, ct)
    }

    pub fn _ref_aes_ofb_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ofb_decrypt!");
        _ref_aes_ofb(key, iv, ct, pt)
    }

    pub fn _ref_sm4_ofb_encrypt(key: &[u8], iv: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ofb_encrypt!");
        _ref_sm4_ofb(key, iv, pt, ct)
    }

    pub fn _ref_sm4_ofb_decrypt(key: &[u8], iv: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ofb_decrypt!");
        _ref_sm4_ofb(key, iv, ct, pt)
    }
}

mod ref_ecb {
    use aes::{
        cipher::{
            block_padding::NoPadding,
            crypto_common::{InnerInit, InnerUser},
            generic_array::ArrayLength,
            BlockBackend, BlockCipher, BlockClosure, BlockDecryptMut, BlockEncryptMut,
            BlockSizeUser, KeyInit,
        },
        Aes128, Aes192, Aes256,
    };
    use sm4::Sm4;
    struct Closure<BS, BC>
    where
        BS: ArrayLength<u8>,
        BC: BlockClosure<BlockSize = BS>,
    {
        f: BC,
    }

    impl<BS, BC> BlockSizeUser for Closure<BS, BC>
    where
        BS: ArrayLength<u8>,
        BC: BlockClosure<BlockSize = BS>,
    {
        type BlockSize = BS;
    }

    impl<BS, BC> BlockClosure for Closure<BS, BC>
    where
        BS: ArrayLength<u8>,
        BC: BlockClosure<BlockSize = BS>,
    {
        #[inline(always)]
        fn call<B: BlockBackend<BlockSize = Self::BlockSize>>(self, backend: &mut B) {
            self.f.call(backend);
        }
    }

    #[derive(Clone)]
    struct Encryptor<C>
    where
        C: BlockCipher + BlockEncryptMut,
    {
        cipher: C,
    }
    impl<C> BlockSizeUser for Encryptor<C>
    where
        C: BlockCipher + BlockEncryptMut,
    {
        type BlockSize = C::BlockSize;
    }

    impl<C> InnerUser for Encryptor<C>
    where
        C: BlockCipher + BlockEncryptMut,
    {
        type Inner = C;
    }

    impl<C> InnerInit for Encryptor<C>
    where
        C: BlockCipher + BlockEncryptMut,
    {
        fn inner_init(inner: Self::Inner) -> Self {
            Encryptor { cipher: inner }
        }
    }

    impl<C> BlockEncryptMut for Encryptor<C>
    where
        C: BlockCipher + BlockEncryptMut,
    {
        fn encrypt_with_backend_mut(&mut self, f: impl BlockClosure<BlockSize = Self::BlockSize>) {
            let Self { cipher } = self;
            cipher.encrypt_with_backend_mut(Closure { f })
        }
    }

    #[derive(Clone)]
    struct Decryptor<C>
    where
        C: BlockCipher + BlockDecryptMut,
    {
        cipher: C,
    }
    impl<C> BlockSizeUser for Decryptor<C>
    where
        C: BlockCipher + BlockDecryptMut,
    {
        type BlockSize = C::BlockSize;
    }

    impl<C> InnerUser for Decryptor<C>
    where
        C: BlockCipher + BlockDecryptMut,
    {
        type Inner = C;
    }

    impl<C> InnerInit for Decryptor<C>
    where
        C: BlockCipher + BlockDecryptMut,
    {
        fn inner_init(inner: Self::Inner) -> Self {
            Decryptor { cipher: inner }
        }
    }

    impl<C> BlockDecryptMut for Decryptor<C>
    where
        C: BlockCipher + BlockDecryptMut,
    {
        fn decrypt_with_backend_mut(&mut self, f: impl BlockClosure<BlockSize = Self::BlockSize>) {
            let Self { cipher } = self;
            cipher.decrypt_with_backend_mut(Closure { f })
        }
    }

    type Aes192EcbEnc = Encryptor<Aes192>;
    type Aes192EcbDec = Decryptor<Aes192>;
    type Aes128EcbEnc = Encryptor<Aes128>;
    type Aes128EcbDec = Decryptor<Aes128>;
    type Aes256EcbEnc = Encryptor<Aes256>;
    type Aes256EcbDec = Decryptor<Aes256>;

    type Sm4EcbEnc = Encryptor<Sm4>;
    type Sm4EcbDec = Decryptor<Sm4>;

    pub fn _ref_aes_ecb_encrypt(key: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ecb_encrypt!");
        let key_len = key.len() << 3;
        let r = match key_len {
            128 => Aes128EcbEnc::new_from_slice(key)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            192 => Aes192EcbEnc::new_from_slice(key)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            256 => Aes256EcbEnc::new_from_slice(key)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_aes_ecb_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_aes_ecb_decrypt(key: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_aes_ecb_decrypt!");
        let key_len = key.len() << 3;
        match key_len {
            128 => Aes128EcbDec::new_from_slice(key)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            192 => Aes192EcbDec::new_from_slice(key)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            256 => Aes256EcbDec::new_from_slice(key)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_aes_ecb_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_aes_gcm_decrypt: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_sm4_ecb_encrypt(key: &[u8], pt: &[u8], ct: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ecb_encrypt!");
        let key_len = key.len() << 3;
        let r = match key_len {
            128 => Sm4EcbEnc::new_from_slice(key)
                .unwrap()
                .encrypt_padded_vec_mut::<NoPadding>(pt),
            _ => {
                println!("ref_sm4_ecb_encrypt: Invalid key_len {}!", key_len);
                return true;
            }
        };
        ct.copy_from_slice(&r);
        false
    }

    pub fn _ref_sm4_ecb_decrypt(key: &[u8], ct: &[u8], pt: &mut [u8]) -> bool {
        tracing::debug!("ref_sm4_ecb_decrypt!");
        let key_len = key.len() << 3;
        match key_len {
            128 => Sm4EcbDec::new_from_slice(key)
                .unwrap()
                .decrypt_padded_vec_mut::<NoPadding>(ct),
            _ => {
                println!("ref_sm4_ecb_decrypt: Invalid key_len {}!", key_len);
                return true;
            }
        }
        .map(|r| {
            pt.copy_from_slice(&r[..]);
        })
        .map_err(|e| {
            println!("ref_sm4_ecb_decrypt: fail! {:?}", e);
        })
        .is_err()
    }
}

mod ref_ccm {
    use aes::{Aes128, Aes192, Aes256};
    use ccm::{
        aead::{Aead, KeyInit, Payload},
        consts::*,
        Ccm,
    };
    use sm4::Sm4;

    fn aes_ccm(
        encrypt: bool,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &mut [u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        let key_len = key.len() << 3;
        macro_rules! do_aes_ccm_with_aes {
            (
            $aes:ty, $n:ty
        ) => {
                if icv.len() == 16 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U16, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 12 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U12, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 8 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U8, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 6 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U6, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 4 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U4, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else {
                    println!(
                        "ref_aes_ccm: Invalid icv_len {}, valid values 8 or 16!",
                        icv.len()
                    );
                    true
                }
            };
        }

        macro_rules! do_aes_ccm_with_nonce {
            (
            $n:ty
        ) => {
                match key_len {
                    128 => do_aes_ccm_with_aes!(Aes128, $n),
                    256 => do_aes_ccm_with_aes!(Aes256, $n),
                    192 => do_aes_ccm_with_aes!(Aes192, $n),
                    _ => {
                        println!("ref_aes_ccm: Invalid key_len {}!", key_len);
                        true
                    }
                }
            };
        }
        match iv.len() {
            7 => {
                do_aes_ccm_with_nonce!(U7)
            }
            8 => {
                do_aes_ccm_with_nonce!(U8)
            }
            9 => {
                do_aes_ccm_with_nonce!(U9)
            }
            10 => {
                do_aes_ccm_with_nonce!(U10)
            }
            11 => {
                do_aes_ccm_with_nonce!(U11)
            }
            12 => {
                do_aes_ccm_with_nonce!(U12)
            }
            13 => {
                do_aes_ccm_with_nonce!(U13)
            }
            _ => {
                println!(
                    "ref_aes_ccm: Invalid iv_len {}, valid values 7 to 13!",
                    iv.len()
                );
                true
            }
        }
    }

    fn sm4_ccm(
        encrypt: bool,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &mut [u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        let key_len = key.len() << 3;
        macro_rules! do_aes_ccm_with_aes {
            (
            $aes:ty, $n:ty
        ) => {
                if icv.len() == 16 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U16, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 12 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U12, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 8 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U8, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 6 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U6, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else if icv.len() == 4 {
                    do_aes_ccm(
                        encrypt,
                        Ccm::<$aes, U4, $n>::new_from_slice(key).unwrap(),
                        iv,
                        aad,
                        pt,
                        ct,
                        icv,
                    )
                } else {
                    println!(
                        "ref_sm4_ccm: Invalid icv_len {}, valid values 8 or 16!",
                        icv.len()
                    );
                    true
                }
            };
        }

        macro_rules! do_aes_ccm_with_nonce {
            (
            $n:ty
        ) => {
                match key_len {
                    128 => do_aes_ccm_with_aes!(Sm4, $n),
                    _ => {
                        println!("ref_sm4_ccm: Invalid key_len {}!", key_len);
                        true
                    }
                }
            };
        }
        match iv.len() {
            7 => {
                do_aes_ccm_with_nonce!(U7)
            }
            8 => {
                do_aes_ccm_with_nonce!(U8)
            }
            9 => {
                do_aes_ccm_with_nonce!(U9)
            }
            10 => {
                do_aes_ccm_with_nonce!(U10)
            }
            11 => {
                do_aes_ccm_with_nonce!(U11)
            }
            12 => {
                do_aes_ccm_with_nonce!(U12)
            }
            13 => {
                do_aes_ccm_with_nonce!(U13)
            }
            _ => {
                println!(
                    "ref_aes_ccm: Invalid iv_len {}, valid values 7 to 13!",
                    iv.len()
                );
                true
            }
        }
    }

    fn do_aes_ccm<AES: Aead>(
        encrypt: bool,
        aes: AES,
        iv: &[u8],
        aad: &[u8],
        pt: &mut [u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        if encrypt {
            aes.encrypt(iv.into(), Payload { aad, msg: pt }).map(|r| {
                ct.copy_from_slice(&r[..ct.len()]);
                icv.copy_from_slice(&r[ct.len()..])
            })
        } else {
            aes.decrypt(
                iv.into(),
                Payload {
                    aad: aad,
                    msg: &[ct, icv].concat(),
                },
            )
            .map(|r| {
                pt.copy_from_slice(&r);
            })
        }
        .map_err(|e| {
            println!("ref_aes_ccm: fail! {:?}", e);
        })
        .is_err()
    }

    pub fn _ref_aes_ccm_encrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &mut [u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        tracing::debug!("ref_aes_ccm_encrypt!");
        aes_ccm(true, key, iv, aad, pt, ct, icv)
    }

    pub fn _ref_aes_ccm_decrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        ct: &mut [u8],
        pt: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        tracing::debug!("ref_aes_ccm_decrypt!");
        aes_ccm(false, key, iv, aad, pt, ct, icv)
    }

    pub fn _ref_sm4_ccm_encrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        pt: &mut [u8],
        ct: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        tracing::debug!("ref_sm4_ccm_encrypt!");
        sm4_ccm(true, key, iv, aad, pt, ct, icv)
    }

    pub fn _ref_sm4_ccm_decrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        ct: &mut [u8],
        pt: &mut [u8],
        icv: &mut [u8],
    ) -> bool {
        tracing::debug!("ref_sm4_ccm_decrypt!");
        sm4_ccm(false, key, iv, aad, pt, ct, icv)
    }
}

mod ref_hmac {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
    use sm3::Sm3;

    pub fn _ref_hmac_sha1_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sha1_digest!");
        match Hmac::<Sha1>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                icv.copy_from_slice(&mac.finalize().into_bytes());
                false
            }
            Err(e) => {
                println!("ref_hmac_sha1_digest: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha224_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sha224_digest!");
        match Hmac::<Sha224>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                icv.copy_from_slice(&mac.finalize().into_bytes());
                false
            }
            Err(e) => {
                println!("ref_hmac_sha224_digest: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha256_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sha256_digest!");
        match Hmac::<Sha256>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                icv.copy_from_slice(&mac.finalize().into_bytes());
                false
            }
            Err(e) => {
                println!("ref_hmac_sha256_digest: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha384_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sha384_digest!");
        match Hmac::<Sha384>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                icv.copy_from_slice(&mac.finalize().into_bytes());
                false
            }
            Err(e) => {
                println!("ref_hmac_sha384_digest: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha512_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sha512_digest!");
        match icv.len() {
            64 => match Hmac::<Sha512>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    icv.copy_from_slice(&mac.finalize().into_bytes());
                    false
                }
                Err(e) => {
                    println!("ref_hmac_sha512_digest: fail! {:?}", e);
                    true
                }
            },
            32 => match Hmac::<Sha512_256>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    icv.copy_from_slice(&mac.finalize().into_bytes());
                    false
                }
                Err(e) => {
                    println!("ref_hmac_sha512_digest: fail! {:?}", e);
                    true
                }
            },
            28 => match Hmac::<Sha512_224>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    icv.copy_from_slice(&mac.finalize().into_bytes());
                    false
                }
                Err(e) => {
                    println!("ref_hmac_sha512_digest: fail! {:?}", e);
                    true
                }
            },
            l => {
                println!("ref_hmac_sha512_digest: fail! Invalid icv len {}, valid value: 64 for sha512, 32 for sha512_256, or 28 for sha512_224!", l);
                true
            }
        }
    }

    pub fn _ref_hmac_sm3_digest(key: &[u8], text: &[u8], icv: &mut [u8]) -> bool {
        tracing::debug!("ref_hmac_sm3_digest!");
        match Hmac::<Sm3>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                icv.copy_from_slice(&mac.finalize().into_bytes());
                false
            }
            Err(e) => {
                println!("ref_hmac_sm3_digest: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha1_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sha1_verify!");
        match Hmac::<Sha1>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                if let Err(e) = mac.verify_slice(icv) {
                    println!("ref_hmac_sha1_verify: fail! {:?}", e);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                println!("ref_hmac_sha1_verify: fail! {:?}", e);
                true
            }
        }
    }
    pub fn _ref_hmac_sha224_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sha224_verify!");
        match Hmac::<Sha224>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                if let Err(e) = mac.verify_slice(icv) {
                    println!("ref_hmac_sha224_verify: fail! {:?}", e);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                println!("ref_hmac_sha224_verify: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha256_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sha256_verify!");
        match Hmac::<Sha256>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                if let Err(e) = mac.verify_slice(icv) {
                    println!("ref_hmac_sha256_verify: fail! {:?}", e);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                println!("ref_hmac_sha256_verify: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha384_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sha384_verify!");
        match Hmac::<Sha384>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                if let Err(e) = mac.verify_slice(icv) {
                    println!("ref_hmac_sha384_verify: fail! {:?}", e);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                println!("ref_hmac_sha384_verify: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_hmac_sha512_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sha512_verify!");
        if let Err(e) = match icv.len() {
            64 => match Hmac::<Sha512>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    mac.verify_slice(icv)
                }
                Err(e) => {
                    println!("ref_hmac_sha512_verify: fail! {:?}", e);
                    return true;
                }
            },
            32 => match Hmac::<Sha512_256>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    mac.verify_slice(icv)
                }
                Err(e) => {
                    println!("ref_hmac_sha512_verify: fail! {:?}", e);
                    return true;
                }
            },
            28 => match Hmac::<Sha512_224>::new_from_slice(key) {
                Ok(mut mac) => {
                    mac.update(text);
                    mac.verify_slice(icv)
                }
                Err(e) => {
                    println!("ref_hmac_sha512_verify: fail! {:?}", e);
                    return true;
                }
            },
            l => {
                println!("ref_hmac_sha512_verify: fail! Invalid icv len {}, valid value: 64 for sha512, 32 for sha512_256, or 28 for sha512_224!", l);
                return true;
            }
        } {
            println!("ref_hmac_sha512_verify: fail! {:?}", e);
            true
        } else {
            false
        }
    }
    pub fn _ref_hmac_sm3_verify(key: &[u8], text: &[u8], icv: &[u8]) -> bool {
        tracing::debug!("ref_hmac_sm3_verify!");
        match Hmac::<Sm3>::new_from_slice(key) {
            Ok(mut mac) => {
                mac.update(text);
                if let Err(e) = mac.verify_slice(icv) {
                    println!("ref_hmac_sm3_verify: fail! {:?}", e);
                    true
                } else {
                    false
                }
            }
            Err(e) => {
                println!("ref_hmac_sm3_verify: fail! {:?}", e);
                true
            }
        }
    }
}

mod ref_eea {
    fn eea_data_mask(dst: &mut [u8], tail: usize) {
        let tail_len = tail as u8 & 0x7;
        if tail_len != 0 {
            let tail_mask: u8 = (1 << tail_len) - 1;
            dst[dst.len() - 1] = dst[dst.len() - 1] & tail_mask.reverse_bits();
        }
    }

    fn eea_data_padding(data: &[u8], bsize: usize) -> Vec<u8> {
        let mut p = vec![0u8; data.len()];
        p.copy_from_slice(data);
        let tail_len = data.len() & (bsize - 1);
        if tail_len != 0 {
            for _ in 0..(bsize - tail_len) {
                p.push(0);
            }
        }
        p
    }

    fn eea_process<F: FnMut(&[u8], &mut [u8]) -> bool>(
        bsize: usize,
        tail: usize,
        src: &[u8],
        dst: &mut [u8],
        mut f: F,
    ) -> bool {
        let src_p = eea_data_padding(src, bsize);
        let mut dst_p = eea_data_padding(dst, bsize);
        if f(&src_p, &mut dst_p) {
            return true;
        }
        dst.copy_from_slice(&dst_p[..dst.len()]);
        eea_data_mask(dst, tail);
        false
    }

    pub fn _ref_eea_snow3g_cipher(
        key: &[u8],
        iv: &[u8],
        tail: usize,
        src: &[u8],
        dst: &mut [u8],
    ) -> bool {
        use snow3g::{
            cipher::{KeyIvInit, StreamCipher},
            Snow3G,
        };
        tracing::debug!("ref_eea_snow3g_cipher!");
        match Snow3G::new_from_slices(key, iv) {
            Ok(mut cipher) => eea_process(4, tail, src, dst, |s, d| {
                cipher
                    .apply_keystream_b2b(s, d)
                    .map_err(|e| {
                        println!("ref_eea_snow3g_cipher: fail! {:?}", e);
                    })
                    .is_err()
            }),
            Err(e) => {
                println!("ref_eea_snow3g_cipher: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_eea_aes_cipher(
        key: &[u8],
        iv: &[u8],
        tail: usize,
        src: &[u8],
        dst: &mut [u8],
    ) -> bool {
        use aes::{
            cipher::{KeyIvInit, StreamCipher},
            Aes128,
        };
        use ctr::Ctr64BE;
        tracing::debug!("ref_eea_aes_cipher!");
        match Ctr64BE::<Aes128>::new_from_slices(key, iv) {
            Ok(mut cipher) => eea_process(16, tail, src, dst, |s, d| {
                cipher
                    .apply_keystream_b2b(s, d)
                    .map_err(|e| {
                        println!("ref_eea_aes_cipher: fail! {:?}", e);
                    })
                    .is_err()
            }),
            Err(e) => {
                println!("ref_eea_aes_cipher: fail! {:?}", e);
                true
            }
        }
    }

    pub fn _ref_eea_zuc_cipher(
        key: &[u8],
        iv: &[u8],
        tail: usize,
        src: &[u8],
        dst: &mut [u8],
    ) -> bool {
        use zuc::{
            cipher::{KeyIvInit, StreamCipher},
            Zuc,
        };
        tracing::debug!("ref_eea_zuc_cipher!");
        match Zuc::new_from_slices(key, iv) {
            Ok(mut cipher) => eea_process(4, tail, src, dst, |s, d| {
                cipher
                    .apply_keystream_b2b(s, d)
                    .map_err(|e| {
                        println!("ref_eea_zuc_cipher: fail! {:?}", e);
                    })
                    .is_err()
            }),
            Err(e) => {
                println!("ref_eea_zuc_cipher: fail! {:?}", e);
                true
            }
        }
    }
}

mod ref_eia {
    pub fn _ref_eia_snow3g_digest(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &mut [u8],
    ) -> bool {
        use snow3g::{cipher::KeyIvInit, digest::InnerInit, Mac, Snow3G, Snow3GMac, Snow3GMacCore};
        tracing::debug!("ref_eia_snow3g_digest!");
        if icv.len() != 4 {
            println!("ref_eia_snow3g_digest: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 16 {
            println!("ref_eia_snow3g_digest: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = Snow3GMacCore::inner_init((
            match Snow3G::new_from_slices(key, iv) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_snow3g_digest: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = Snow3GMac::from_core(core);
        mac.update(text);
        icv.copy_from_slice(&mac.finalize().into_bytes());
        false
    }

    pub fn _ref_eia_snow3g_verify(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &[u8],
    ) -> bool {
        use snow3g::{cipher::KeyIvInit, digest::InnerInit, Mac, Snow3G, Snow3GMac, Snow3GMacCore};
        tracing::debug!("ref_eia_snow3g_verify!");
        if icv.len() != 4 {
            println!("ref_eia_snow3g_verify: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 16 {
            println!("ref_eia_snow3g_verify: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = Snow3GMacCore::inner_init((
            match Snow3G::new_from_slices(key, iv) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_snow3g_verify: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = Snow3GMac::from_core(core);
        mac.update(text);
        if let Err(e) = mac.verify_truncated_left(icv) {
            println!("ref_eia_aes_verify: fail! {:?}", e);
            true
        } else {
            false
        }
    }

    pub fn _ref_eia_aes_digest(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &mut [u8],
    ) -> bool {
        use aes::{cipher::KeyInit, Aes128};
        use cmac::{digest::crypto_common::InnerInit, Cmac, CmacCore, Mac};
        tracing::debug!("ref_eia_aes_digest!");
        if icv.len() != 4 {
            println!("ref_eia_aes_digest: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 8 {
            println!("ref_eia_aes_digest: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = CmacCore::<Aes128>::inner_init((
            match Aes128::new_from_slice(key) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_aes_digest: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = Cmac::<Aes128>::from_core(core);
        mac.update(&[iv, text].concat());
        icv.copy_from_slice(&mac.finalize().into_bytes()[..icv.len()]);
        false
    }

    pub fn _ref_eia_aes_verify(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &[u8],
    ) -> bool {
        use aes::{cipher::KeyInit, Aes128};
        use cmac::{digest::crypto_common::InnerInit, Cmac, CmacCore, Mac};
        tracing::debug!("ref_eia_aes_verify!");
        if icv.len() != 4 {
            println!("ref_eia_aes_verify: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 8 {
            println!("ref_eia_aes_verify: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = CmacCore::<Aes128>::inner_init((
            match Aes128::new_from_slice(key) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_aes_verify: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = Cmac::<Aes128>::from_core(core);
        mac.update(&[iv, text].concat());
        if let Err(e) = mac.verify_truncated_left(icv) {
            println!("ref_eia_aes_verify: fail! {:?}", e);
            true
        } else {
            false
        }
    }

    pub fn _ref_eia_zuc_digest(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &mut [u8],
    ) -> bool {
        use zuc::{cipher::KeyIvInit, digest::InnerInit, Mac, Zuc, ZucMac, ZucMacCore};
        tracing::debug!("ref_eia_zuc_digest!");
        if icv.len() != 4 {
            println!("ref_eia_zuc_digest: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 16 {
            println!("ref_eia_zuc_digest: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = ZucMacCore::inner_init((
            match Zuc::new_from_slices(key, iv) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_aes_digest: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = ZucMac::from_core(core);
        mac.update(text);
        icv.copy_from_slice(&mac.finalize().into_bytes());
        false
    }

    pub fn _ref_eia_zuc_verify(
        key: &[u8],
        tail: usize,
        iv: &[u8],
        text: &[u8],
        icv: &[u8],
    ) -> bool {
        use zuc::{cipher::KeyIvInit, digest::InnerInit, Mac, Zuc, ZucMac, ZucMacCore};
        tracing::debug!("ref_eia_zuc_digest!");
        if icv.len() != 4 {
            println!("ref_eia_zuc_digest: Invalid icv len! {}", icv.len() * 8);
            return true;
        }
        if iv.len() != 16 {
            println!("ref_eia_zuc_digest: Invalid iv len! {}", iv.len() * 8);
            return true;
        }
        let core = ZucMacCore::inner_init((
            match Zuc::new_from_slices(key, iv) {
                Ok(cipher) => cipher,
                Err(e) => {
                    println!("ref_eia_aes_digest: fail! {:?}", e);
                    return true;
                }
            },
            tail,
        ));
        let mut mac = ZucMac::from_core(core);
        mac.update(text);
        if let Err(e) = mac.verify_truncated_left(icv) {
            println!("ref_eia_zuc_verify: fail! {:?}", e);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;
    #[test_log::test]
    fn aes_gcm_test() {
        //testvector from https://github.com/RustCrypto/AEADs/blob/master/aes-gcm/tests/aes256gcm.rs#L1417
        let key = hex!("dd73670fb221f7ee185f5818065e22dda3780fc900fc02ef00232c661d7bffce");
        let iv = hex!("c33de65344cfbf228e1652bd");
        let pt = hex!("ada4d98147b30e5a901229952a");
        let aad = hex!("e1a5e52427f1c5b887575a6f2c445429");
        let icv = hex!("404e3a9b9f5ddab9ee169a7c7c2cf7af");
        let ct = hex!("6ed4e4bd1f953d47c5288c48f4");
        let mut encrypt_result = vec![0; ct.len()];
        let mut icv_result = vec![0; icv.len()];

        let status = ref_gcm::_ref_aes_gcm_encrypt(
            &key,
            &iv,
            &aad,
            &pt,
            &mut encrypt_result,
            &mut icv_result,
        );
        assert!(!status);
        assert_eq!(ct.to_vec(), encrypt_result);
        assert_eq!(icv.to_vec(), icv_result);

        let mut decrypt_result = vec![0; pt.len()];
        let status = ref_gcm::_ref_aes_gcm_decrypt(
            &key,
            &iv,
            &aad,
            &encrypt_result,
            &mut decrypt_result,
            &icv_result,
        );
        assert!(!status);
        assert_eq!(pt.to_vec(), decrypt_result);
    }

    #[test_log::test]
    fn aes_cbc_test() {
        //testvector from https://www.rfc-editor.org/rfc/rfc3602 Case #5
        let key = hex!("90d382b4 10eeba7a d938c46c ec1a82bf");
        let iv = hex!("e96e8c08 ab465763 fd098d45 dd3ff893");
        let pt = hex!(
            "08000ebd a70a0000 8e9c083d b95b0700 08090a0b 0c0d0e0f 10111213 14151617
                18191a1b 1c1d1e1f 20212223 24252627 28292a2b 2c2d2e2f 30313233 34353637
                01020304 05060708 090a0b0c 0d0e0e01"
        );
        let ct = hex!(
            "f663c25d 325c18c6 a9453e19 4e120849 a4870b66 cc6b9965 330013b4 898dc856
                a4699e52 3a55db08 0b59ec3a 8e4b7e52 775b07d1 db34ed9c 538ab50c 551b874a
                a269add0 47ad2d59 13ac19b7 cfbad4a6"
        );
        let mut encrypt_result = vec![0; ct.len()];

        let status = ref_cbc::_ref_aes_cbc_encrypt(&key, &iv, &pt, &mut encrypt_result);
        assert!(!status);
        assert_eq!(ct.to_vec(), encrypt_result);

        let mut decrypt_result = vec![0; pt.len()];
        let status = ref_cbc::_ref_aes_cbc_decrypt(&key, &iv, &encrypt_result, &mut decrypt_result);
        assert!(!status);
        assert_eq!(pt.to_vec(), decrypt_result);
    }

    #[test_log::test]
    fn aes_ccm_test() {
        //testvector from https://www.rfc-editor.org/rfc/rfc3610 Packet Vector #2
        let key = hex!("C0 C1 C2 C3  C4 C5 C6 C7  C8 C9 CA CB  CC CD CE CF");
        let iv = hex!("00 00 00 04  03 02 01 A0  A1 A2 A3 A4  A5");
        let mut pt =
            hex!("08 09 0A 0B  0C 0D 0E 0F  10 11 12 13  14 15 16 17  18 19 1A 1B  1C 1D 1E 1F");
        let aad = hex!("00 01 02 03  04 05 06 07");
        let icv = hex!("A0 91 D5 6E  10 40 09 16");
        let ct =
            hex!("72 C9 1A 36  E1 35 F8 CF  29 1C A8 94  08 5C 87 E3  CC 15 C4 39  C9 E4 3A 3B");
        let mut encrypt_result = vec![0; ct.len()];
        let mut icv_result = vec![0; icv.len()];

        let status = ref_ccm::_ref_aes_ccm_encrypt(
            &key,
            &iv,
            &aad,
            &mut pt,
            &mut encrypt_result,
            &mut icv_result,
        );
        assert!(!status);
        assert_eq!(ct.to_vec(), encrypt_result);
        assert_eq!(icv.to_vec(), icv_result);

        let mut decrypt_result = vec![0; pt.len()];
        let status = ref_ccm::_ref_aes_ccm_decrypt(
            &key,
            &iv,
            &aad,
            &mut encrypt_result,
            &mut decrypt_result,
            &mut icv_result,
        );
        assert!(!status);
        assert_eq!(pt.to_vec(), decrypt_result);
    }

    #[test_log::test]
    fn hmac_test() {
        //testvector from https://www.rfc-editor.org/rfc/rfc4868 Test Case PRF-2
        let key = hex!(
            "4a656665 00000000 00000000 00000000
        00000000 00000000 00000000 00000000
        00000000 00000000 00000000 00000000
        00000000 00000000 00000000 00000000"
        );
        let text = hex!("7768617420646f2079612077616e7420666f72206e6f7468696e673f");
        let icv = hex!("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let mut icv_result = vec![0; icv.len()];

        let status = ref_hmac::_ref_hmac_sha256_digest(&key, &text, &mut icv_result);
        assert!(!status);
        assert_eq!(icv.to_vec(), icv_result);

        let status = ref_hmac::_ref_hmac_sha256_verify(&key, &text, &icv_result);
        assert!(!status);
    }

    fn eea_snow3g_iv(counter: u32, bearer: u32, dir: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[0] = ((bearer << 3) | ((dir & 0x1) << 2)) as u8;
        (&mut iv[4..8]).copy_from_slice(&counter.to_be_bytes());
        let mut iv_lo = [0u8; 8];
        iv_lo.copy_from_slice(&iv[..8]);
        (&mut iv[8..]).copy_from_slice(&iv_lo);
        iv
    }

    fn eea_eia_snow3g_key(key: [u8; 16]) -> [u8; 16] {
        [&key[12..], &key[8..12], &key[4..8], &key[..4]]
            .concat()
            .try_into()
            .unwrap()
    }

    #[test_log::test]
    fn eea_snow3g_cipher_test() {
        let counter = hex!("72A4F20F");
        let bearer: u32 = 0xc;
        let dir: u32 = 1;
        let iv = eea_snow3g_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = eea_eia_snow3g_key(hex!("2B D6 45 9F 82 C5 B3 00 95 2C 49 10 48 81 FF 48"));

        let pt = hex!(
            "7EC61272 743BF161 4726446A 6C38CED1
        66F6CA76 EB543004 4286346C EF130F92
        922B0345 0D3A9975 E5BD2EA0 EB55AD8E
        1B199E3E C4316020 E9A1B285 E7627953
        59B7BDFD 39BEF4B2 484583D5 AFE082AE
        E638BF5F D5A60619 3901A08F 4AB41AAB
        9B134880"
        );

        let ct = hex!(
            "8CEBA629 43DCED3A 0990B06E A1B0A2C4
        FB3CEDC7 1B369F42 BA64C1EB 6665E72A
        A1C9BB0D EAA20FE8 6058B8BA EE2C2E7F
        0BECCE48 B52932A5 3C9D5F93 1A3A7C53
        2259AF43 25E2A65E 3084AD5F 6A513B7B
        DDC1B65F 0AA0D97A 053DB55A 88C4C4F9
        605E4140"
        );
        let mut buffer = vec![0u8; ct.len()];
        let bit_len = 798;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eea::_ref_eea_snow3g_cipher(&key, &iv, tail, &pt, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &ct);
    }

    fn eea_zuc_iv(counter: u32, bearer: u32, dir: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[4] = ((bearer << 3) | ((dir & 0x1) << 2)) as u8;
        (&mut iv[..4]).copy_from_slice(&counter.to_be_bytes());
        let mut iv_lo = [0u8; 8];
        iv_lo.copy_from_slice(&iv[..8]);
        (&mut iv[8..]).copy_from_slice(&iv_lo);
        iv
    }

    #[test_log::test]
    fn eea_zuc_cipher_test() {
        let counter = hex!("2738cdaa");
        let bearer: u32 = 0x1a;
        let dir: u32 = 0;
        let iv = eea_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("e1 3f ed 21 b4 6e 4e 7e c3 12 53 b2 bb 17 b3 e0");

        let pt = hex!(
            "8d74e20d 54894e06 d3cb13cb 3933065e 8674be62 adb1c72b 3a646965 ab63cb7b
        7854dfdc 27e84929 f49c64b8 72a490b1 3f957b64 827e71f4 1fbd4269 a42c97f8
        24537027 f86e9f4a d82d1df4 51690fdd 98b6d03f 3a0ebe3a 312d6b84 0ba5a182
        0b2a2c97 09c090d2 45ed267c f845ae41 fa975d33 33ac3009 fd40eba9 eb5b8857
        14b768b6 97138baf 21380eca 49f644d4 8689e421 5760b906 739f0d2b 3f091133
        ca15d981 cbe401ba f72d05ac e05cccb2 d297f4ef 6a5f58d9 1246cfa7 7215b892
        ab441d52 78452795 ccb7f5d7 9057a1c4 f77f80d4 6db2033c b79bedf8 e60551ce
        10c667f6 2a97abaf abbcd677 2018df96 a282ea73 7ce2cb33 1211f60d 5354ce78
        f9918d9c 206ca042 c9b62387 dd709604 a50af16d 8d35a890 6be484cf 2e74a928
        99403643 53249b27 b4c9ae29 eddfc7da 6418791a 4e7baa06 60fa6451 1f2d685c
        c3a5ff70 e0d2b742 92e3b8a0 cd6b04b1 c790b8ea d2703708 540dea2f c09c3da7
        70f65449 e84d817a 4f551055 e19ab850 18a0028b 71a144d9 6791e9a3 57793350
        4eee0060 340c69d2 74e1bf9d 805dcbcc 1a6faa97 6800b6ff 2b671dc4 63652fa8
        a33ee509 74c1c21b e01eabb2 16743026 9d72ee51 1c9dde30 797c9a25 d86ce74f
        5b961be5 fdfb6807 814039e7 137636bd 1d7fa9e0 9efd2007 505906a5 ac45dfde
        ed7757bb ee745749 c2963335 0bee0ea6 f409df45 801600
        "
        );

        let ct = hex!(
            "94eaa4aa 30a57137 ddf09b97 b25618a2 0a13e2f1 0fa5bf81 61a879cc 2ae797a6
        b4cf2d9d f31debb9 905ccfec 97de605d 21c61ab8 531b7f3c 9da5f039 31f8a064
        2de48211 f5f52ffe a10f392a 04766998 5da454a2 8f080961 a6c2b62d aa17f33c
        d60a4971 f48d2d90 9394a55f 48117ace 43d708e6 b77d3dc4 6d8bc017 d4d1abb7
        7b7428c0 42b06f2f 99d8d07c 9879d996 00127a31 985f1099 bbd7d6c1 519ede8f
        5eeb4a61 0b349ac0 1ea23506 91756bd1 05c974a5 3eddb35d 1d4100b0 12e522ab
        41f4c5f2 fde76b59 cb8b96d8 85cfe408 0d1328a0 d636cc0e dc05800b 76acca8f
        ef672084 d1f52a8b bd8e0993 320992c7 ffbae17c 408441e0 ee883fc8 a8b05e22
        f5ff7f8d 1b48c74c 468c467a 028f09fd 7ce91109 a570a2d5 c4d5f4fa 18c5dd3e
        4562afe2 4ef77190 1f59af64 5898acef 088abae0 7e92d52e b2de5504 5bb1b7c4
        164ef2d7 a6cac15e eb926d7e a2f08b66 e1f759f3 aee44614 725aa3c7 482b3084
        4c143ff8 5b53f1e5 83c50125 7dddd096 b81268da a303f172 34c23335 41f0bb8e
        190648c5 807c866d 71932286 09adb948 686f7de2 94a802cc 38f7fe52 08f5ea31
        96d0167b 9bdd02f0 d2a5221c a508f893 af5c4b4b b9f4f520 fd84289b 3dbe7e61
        497a7e2a 584037ea 637b6981 127174af 57b471df 4b2768fd 79c1540f b3edf2ea
        22cb69be c0cf8d93 3d9c6fdd 645e8505 91cca3d6 2c0cc0 "
        );
        let mut buffer = vec![0u8; ct.len()];
        let bit_len = 4019;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eea::_ref_eea_zuc_cipher(&key, &iv, tail, &pt, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &ct);
    }

    fn eea_aes_iv(counter: u32, bearer: u32, dir: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv[4] = ((bearer << 3) | ((dir & 0x1) << 2)) as u8;
        (&mut iv[..4]).copy_from_slice(&counter.to_be_bytes());
        println!("{:#x?}", iv);
        iv
    }

    #[test_log::test]
    fn eea_aes_cipher_test() {
        let counter = hex!("398a59b4");
        let bearer: u32 = 0x15;
        let dir: u32 = 1;
        let iv = eea_aes_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("d3c5d592 327fb11c 4035c668 0af8c6d1");

        let pt = hex!("981ba682 4c1bfb1a b4854720 29b71d80 8ce33e2c c3c0b5fc 1f3de8a6 dc66b1f0");

        let ct = hex!("e9fed8a6 3d155304 d71df20b f3e82214 b20ed7da d2f233dc 3c22d7bd eeed8e78");
        let mut buffer = vec![0u8; ct.len()];
        let bit_len = 253;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eea::_ref_eea_aes_cipher(&key, &iv, tail, &pt, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &ct);
    }

    fn eia_aes_iv(counter: u32, bearer: u32, dir: u32) -> [u8; 8] {
        let mut iv = [0u8; 8];
        iv[4] = ((bearer << 3) | ((dir & 0x1) << 2)) as u8;
        (&mut iv[..4]).copy_from_slice(&counter.to_be_bytes());
        println!("{:#x?}", iv);
        iv
    }

    #[test_log::test]
    fn eia_aes_mac_test1() {
        let counter = hex!("38a6f056");
        let bearer: u32 = 0x18;
        let dir: u32 = 0;
        let iv = eia_aes_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("2bd6459f 82c5b300 952c4910 4881ff48");

        let text = hex!("33323462 63393840");

        let icv = hex!("118c6eb8");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 58;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_aes_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_aes_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_aes_mac_test5() {
        let counter = hex!("36af6144");
        let bearer: u32 = 0xf;
        let dir: u32 = 1;
        let iv = eia_aes_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("83fd23a2 44a74cf3 58da3019 f1722635");

        let text = hex!(
            "35c68716 633c66fb 750c2668 65d53c11 ea05b1e9 fa49c839 8d48e1ef a5909d39 
            47902837 f5ae96d5 a05bc8d6 1ca8dbef 1b13a4b4 abfe4fb1 006045b6 74bb5472 
            9304c382 be53a5af 05556176 f6eaa2ef 1d05e4b0 83181ee6 74cda5a4 85f74d7a"
        );

        let icv = hex!("e657e182");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 768;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_aes_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_aes_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_aes_mac_test6() {
        let counter = hex!("36af6144");
        let bearer: u32 = 0x18;
        let dir: u32 = 0;
        let iv = eia_aes_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("6832a65c ff447362 1ebdd4ba 26a921fe");

        let text = hex!(
            "d3c53839 62682071 77656676 20323837 63624098 1ba6824c 1bfb1ab4 85472029 
            b71d808c e33e2cc3 c0b5fc1f 3de8a6dc"
        );

        let icv = hex!("f0668c1e");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 383;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_aes_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_aes_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    fn eia_zuc_iv(counter: u32, bearer: u32, dir: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        (&mut iv[..4]).copy_from_slice(&counter.to_be_bytes());
        iv[4] = (bearer as u8) << 3;
        iv[8] = iv[0] ^ ((dir as u8) << 7);
        iv[9] = iv[1];
        for i in 2..=5 {
            iv[i + 8] = iv[i];
        }
        iv[14] = iv[6] ^ ((dir as u8) << 7);
        iv[15] = iv[7];
        iv
    }

    #[test_log::test]
    fn eia_zuc_mac_test1() {
        let counter = hex!("00000000");
        let bearer: u32 = 0x0;
        let dir: u32 = 0;
        let iv = eia_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00");

        let text = hex!("00");

        let icv = hex!("c8a9595e");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 1;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_zuc_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_zuc_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_zuc_mac_test2() {
        let counter = hex!("561eb2dd");
        let bearer: u32 = 0x14;
        let dir: u32 = 0;
        let iv = eia_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("47 05 41 25 56 1e b2 dd a9 40 59 da 05 09 78 50");

        let text = hex!("00000000 00000000 00000000");

        let icv = hex!("6719a088");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 90;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_zuc_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_zuc_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_zuc_mac_test3() {
        let counter = hex!("a94059da");
        let bearer: u32 = 0xa;
        let dir: u32 = 1;
        let iv = eia_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("c9 e6 ce c4 60 7c 72 db 00 0a ef a8 83 85 ab 0a");

        let text = hex!(
            "983b41d4 7d780c9e 1ad11d7e b70391b1 de0b35da 2dc62f83 e7b78d63 06ca0ea0
            7e941b7b e91348f9 fcb170e2 217fecd9 7f9f68ad b16e5d7d 21e569d2 80ed775c
            ebde3f40 93c53881 00"
        );

        let icv = hex!("fae8ff0b");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 577;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_zuc_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_zuc_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_zuc_mac_test4() {
        let counter = hex!("05097850");
        let bearer: u32 = 0x10;
        let dir: u32 = 1;
        let iv = eia_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("c8 a4 82 62 d0 c2 e2 ba c4 b9 6e f7 7e 80 ca 59");

        let text = hex!(
            "b546430b f87b4f1e e834704c d6951c36 e26f108c f731788f 48dc34f1 678c0522
            1c8fa7ff 2f39f477 e7e49ef6 0a4ec2c3 de24312a 96aa26e1 cfba5756 3838b297
            f47e8510 c779fd66 54b14338 6fa639d3 1edbd6c0 6e47d159 d94362f2 6aeeedee
            0e4f49d9 bf841299 5415bfad 56ee82d1 ca7463ab f085b082 b09904d6 d990d43c

            f2e062f4 0839d932 48b1eb92 cdfed530 0bc14828 0430b6d0 caa094b6 ec8911ab
            7dc36824 b824dc0a f6682b09 35fde7b4 92a14dc2 f4364803 8da2cf79 170d2d50
            133fd494 16cb6e33 bea90b8b f4559b03 732a01ea 290e6d07 4f79bb83 c10e5800
            15cc1a85 b36b5501 046e9c4b dcae5135 690b8666 bd54b7a7 03ea7b6f 220a5469
            a568027e"
        );

        let icv = hex!("004ac4d6");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 2079;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_zuc_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_zuc_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_zuc_mac_test5() {
        let counter = hex!("561eb2dd");
        let bearer: u32 = 0x1c;
        let dir: u32 = 0;
        let iv = eia_zuc_iv(u32::from_be_bytes(counter), bearer, dir);
        let key = hex!("6b 8b 08 ee 79 e0 b5 98 2d 6d 12 8e a9 f2 20 cb");

        let text = hex!(
            "5bad7247 10ba1c56 d5a315f8 d40f6e09 3780be8e 8de07b69 92432018 e08ed96a
            5734af8b ad8a575d 3a1f162f 85045cc7 70925571 d9f5b94e 454a77c1 6e72936b
            f016ae15 7499f054 3b5d52ca a6dbeab6 97d2bb73 e41b8075 dce79b4b 86044f66
            1d4485a5 43dd7860 6e0419e8 059859d3 cb2b67ce 0977603f 81ff839e 33185954
            4cfbc8d0 0fef1a4c 8510fb54 7d6b06c6 11ef44f1 bce107cf a45a06aa b360152b
            28dc1ebe 6f7fe09b 0516f9a5 b02a1bd8 4bb0181e 2e89e19b d8125930 d178682f
            3862dc51 b636f04e 720c47c3 ce51ad70 d94b9b22 55fbae90 6549f499 f8c6d399
            47ed5e5d f8e2def1 13253e7b 08d0a76b 6bfc68c8 12f375c7 9b8fe5fd 85976aa6
            d46b4a23 39d8ae51 47f680fb e70f978b 38effd7b 2f7866a2 2554e193 a94e98a6
            8b74bd25 bb2b3f5f b0a5fd59 887f9ab6 8159b717 8d5b7b67 7cb546bf 41eadca2
            16fc1085 0128f8bd ef5c8d89 f96afa4f a8b54885 565ed838 a950fee5 f1c3b0a4
            f6fb71e5 4dfd169e 82cecc72 66c850e6 7c5ef0ba 960f5214 060e71eb 172a75fc
            1486835c bea65344 65b055c9 6a72e410 52241823 25d83041 4b40214d aa8091d2
            e0fb010a e15c6de9 0850973b df1e423b e148a237 b87a0c9f 34d4b476 05b803d7
            43a86a90 399a4af3 96d3a120 0a62f3d9 507962e8 e5bee6d3 da2bb3f7 237664ac
            7a292823 900bc635 03b29e80 d63f6067 bf8e1716 ac25beba 350deb62 a99fe031
            85eb4f69 937ecd38 7941fda5 44ba67db 09117749 38b01827 bcc69c92 b3f772a9
            d2859ef0 03398b1f 6bbad7b5 74f7989a 1d10b2df 798e0dbf 30d65874 64d24878
            cd00c0ea ee8a1a0c c753a279 79e11b41 db1de3d5 038afaf4 9f5c682c 3748d8a3
            a9ec54e6 a371275f 1683510f 8e4f9093 8f9ab6e1 34c2cfdf 4841cba8 8e0cff2b
            0bcc8e6a dcb71109 b5198fec f1bb7e5c 531aca50 a56a8a3b 6de59862 d41fa113
            d9cd9578 08f08571 d9a4bb79 2af271f6 cc6dbb8d c7ec36e3 6be1ed30 8164c31c
            7c0afc54 1c"
        );

        let icv = hex!("0ca12792");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 5670;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_zuc_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_zuc_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    fn eia_snow3g_iv(counter: u32, fresh: u32, dir: u32) -> [u8; 16] {
        let mut iv = [0u8; 16];
        let iv0 = fresh ^ (dir << 15);
        (&mut iv[..4]).copy_from_slice(&iv0.to_be_bytes());
        let iv1 = counter ^ (dir << 31);
        (&mut iv[4..8]).copy_from_slice(&iv1.to_be_bytes());
        (&mut iv[8..12]).copy_from_slice(&fresh.to_be_bytes());
        (&mut iv[12..]).copy_from_slice(&counter.to_be_bytes());
        println!("{:#x?}", iv);
        iv
    }

    #[test_log::test]
    fn eia_snow3g_mac_test1() {
        let counter = hex!("38A6F056");
        let fresh = hex!("05D2EC49");
        let dir: u32 = 0;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!("2B D6 45 9F 82 C5 B3 00 95 2C 49 10 48 81 FF 48"));

        let text = hex!("6B227737296F393C 8079353EDC87E2E8 05D2EC49A4F2D8E0");

        let icv = hex!("2BCE1820");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 189;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_snow3g_mac_test2() {
        let counter = hex!("3EDC87E2");
        let fresh = hex!("A4F2D8E2");
        let dir: u32 = 1;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!(" D4 2F 68 24 28 20 1C AF CD 9F 97 94 5E 6D E7 B7"));

        let text = hex!("B5924384328A4AE0 0B737109F8B6C8DD 2B4DB63DD533981C EB19AAD52A5B2BC0");

        let icv = hex!("FC7B18BD");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 254;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_snow3g_mac_test3() {
        let counter = hex!("36AF6144");
        let fresh = hex!("9838F03A");
        let dir: u32 = 1;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!(" FD B9 CF DF 28 93 6C C4 83 A3 18 69 D8 1B 8F AB"));

        let text = hex!(
            "5932BC0ACE2B0ABA 33D8AC188AC54F34 6FAD10BF9DEE2920 B43BD0C53A915CB7
        DF6CAA72053ABFF2
        "
        );

        let icv = hex!("02F1FAAF");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 319;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_snow3g_mac_test4() {
        let counter = hex!("14793E41");
        let fresh = hex!("0397E8FD");
        let dir: u32 = 1;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!(" C7 36 C6 AA B2 2B FF F9 1E 26 98 D2 E2 2A D5 7E"));

        let text = hex!(
            "D0A7D463DF9FB2B2 78833FA02E235AA1 72BD970C1473E129 07FB648B6599AAA0
            B24A038665422B20 A499276A50427009"
        );

        let icv = hex!("38B554C0");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 384;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_snow3g_mac_test5() {
        let counter = hex!("296F393C");
        let fresh = hex!("6B227737");
        let dir: u32 = 1;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!("F4 EB EC 69 E7 3E AF 2E B2 CF 6A F4 B3 12 0F FD"));

        let text = hex!(
            "10BFFF839E0C7165 8DBB2D1707E14572 4F41C16F48BF403C 3B18E38FD5D1663B
            6F6D900193E3CEA8 BB4F1B4F5BE82203 2232A78D7D75238D 5E6DAECD3B4322CF
            59BC7EA84AB18811 B5BFB7BC553F4FE4 4478CE287A148799 90D18D12CA79D2C8
            55149021CD5CE8CA 0371CA04FCCE143E 3D7CFEE94585B588 5CAC46068B"
        );

        let icv = hex!("061745AE");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 1000;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }

    #[test_log::test]
    fn eia_snow3g_mac_test6() {
        let counter = hex!("296F393C");
        let fresh = hex!("6B227737");
        let dir: u32 = 1;
        let iv = eia_snow3g_iv(u32::from_be_bytes(counter), u32::from_be_bytes(fresh), dir);
        let key = eea_eia_snow3g_key(hex!("B3 12 0F FD B2 CF 6A F4 E7 3E AF 2E F4 EB EC 69"));

        let text = hex!(
            "0000000000000000 0101010101010101 E0958045F3A0BBA4 E3968346F0A3B8A7
            C02A018AE6407652 26B987C913E6CBF0 83570016CF83EFBC 61C082513E21561A
            427C009D28C298EF ACE78ED6D56C2D45 05AD032E9C04DC60 E73A81696DA665C6
            C48603A57B45AB33 221585E68EE31691 87FB0239528632DD 656C807EA3248B7B
            46D002B2B5C7458E B85B9CE95879E034 0859055E3B0ABBC3 EACE8719CAA80265
            C97205D5DC4BCC90 2FE1839629ED7132 8A0F0449F588557E 6898860E042AECD8
            4B2404C212C9222D A5BF8A89EF679787 0CF50771A60F66A2 EE62853657ADDF04
            CDDE07FA414E11F1 2B4D81B9B4E8AC53 8EA30666688D881F 6C348421992F31B9
            4F8806ED8FCCFF4C 9123B89642527AD6 13B109BF75167485 F1268BF884B4CD23
            D29A0934925703D6 34098F7767F1BE74 91E708A8BB949A38 73708AEF4A36239E
            50CC08235CD5ED6B BE578668A17B58C1 171D0B90E813A9E4 F58A89D719B11042
            D6360B1B0F52DEB7 30A58D58FAF46315 954B0A8726914759 77DC88C0D733FEFF
            54600A0CC1D0300A AAEB94572C6E95B0 1AE90DE04F1DCE47 F87E8FA7BEBF77E1
            DBC20D6BA85CB914 3D518B285DFA04B6 98BF0CF7819F20FA 7A288EB0703D995C
            59940C7C66DE57A9 B70F82379B70E203 1E450FCFD2181326 FCD28D8823BAAA80
            DF6E0F4435596475 39FD8907C0FFD9D7 9C130ED81C9AFD9B 7E848C9FED38443D
            5D380E53FBDB8AC8 C3D3F06876054F12 2461107DE92FEA09 C6F6923A188D53AF
            E54A10F60E6E9D5A 03D996B5FBC820F8 A637116A27AD04B4 44A0932DD60FBD12
            671C11E1C0EC73E7 89879FAA3D42C64D 20CD1252742A3768 C25A901585888ECE
            E1E612D9936B403B 0775949A66CDFD99 A29B1345BAA8D9D5 400C91024B0A6073
            63B013CE5DE9AE86 9D3B8D95B0570B3C 2D391422D32450CB CFAE96652286E96D
            EC1214A934652798 0A8192EAC1C39A3A AF6F15351DA6BE76 4DF89772EC0407D0
            6E4415BEFAE7C925 80DF9BF507497C8F 2995160D4E218DAA CB02944ABF83340C
            E8BE1686A960FAF9 0E2D90C55CC6475B ABC3171A80A36317 4954955D7101DAB1
            6AE8179167E21444 B443A9EAAA7C91DE 36D118C39D389F8D D4469A846C9A262B
            F7FA18487A79E8DE 11699E0B8FDF557C B48719D453BA7130 56109B93A218C896
            75AC195FB4FB0663 9B3797144955B3C9 327D1AEC003D42EC D0EA98ABF19FFB4A
            F3561A67E77C35BF 15C59C2412DA881D B02B1BFBCEBFAC51 52BC99BC3F1D15F7
            71001B7029FEDB02 8F8B852BC4407EB8 3F891C9CA733254F DD1E9EDB56919CE9
            FEA21C174072521C 18319A54B5D4EFBE BDDF1D8B69B1CBF2 5F489FCC98137254
            7CF41D008EF0BCA1 926F934B735E090B 3B251EB33A36F82E D9B29CF4CB944188
            FA0E1E38DD778F7D 1C9D987B28D132DF B9731FA4F4B41693 5BE49DE30516AF35
            78581F2F13F561C0 663361941EAB249A 4BC123F8D15CD711 A956A1BF20FE6EB7
            8AEA2373361DA042 6C79A530C3BB1DE0 C99722EF1FDE39AC 2B00A0A8EE7C800A
            08BC2264F89F4EFF E627AC2F0531FB55 4F6D21D74C590A70 ADFAA390BDFBB3D6
            8E46215CAB187D23 68D5A71F5EBEC081 CD3B20C082DBE4CD 2FACA28773795D6B
            0C10204B659A939E F29BBE1088243624 429927A7EB576DD3 A00EA5E01AF5D475
            83B2272C0C161A80 6521A16FF9B0A722 C0CF26B025D5836E 2258A4F7D4773AC8
            01E4263BC294F43D EF7FA8703F3A4197 463525887652B0B2 A4A2A7CF87F00914
            871E25039113C7E1 618DA34064B57A43 C463249FB8D05E0F 26F4A6D84972E7A9
            054824145F91295C DBE39A6F920FACC6 59712B46A54BA295 BBE6A90154E91B33
            985A2BCD420AD5C6 7EC9AD8EB7AC6864 DB272A516BC94C28 39B0A8169A6BF58E
            1A0C2ADA8C883B7B F497A49171268ED1 5DDD2969384E7FF4 BF4AAB2EC9ECC652
            9CF629E2DF0F08A7 7A65AFA12AA9B505 DF8B287EF6CC9149 3D1CAA39076E28EF
            1EA028F5118DE61A E02BB6AEFC3343A0 50292F199F401857 B2BEAD5E6EE2A1F1
            91022F9278016F04 7791A9D18DA7D2A6 D27F2E0E51C2F6EA 30E8AC49A0604F4C
            13542E85B68381B9 FDCFA0CE4B2D3413 54852D360245C536 B612AF71F3E77C90
            95AE2DBDE504B265 733DABFE10A20FC7 D6D32C21CCC72B8B 3444AE663D65922D
            17F82CAA2B865CD8 8913D291A6589902 6EA1328439723C19 8C36B0C3C8D085BF
            AF8A320FDE334B4A 4919B44C2B95F6E8 ECF73393F7F0D2A4 0E60B1D406526B02
            2DDC331810B1A5F7 C347BD53ED1F105D 6A0D30ABA477E178 889AB2EC55D558DE
            AB2630204336962B 4DB5B663B6902B89 E85B31BC6AF50FC5 0ACCB3FB9B57B663
            297031378DB47896 D7FBAF6C600ADD2C 67F936DB037986DB 856EB49CF2DB3F7D
            A6D23650E438F188 4041B013119E4C2A E5AF37CCCDFB6866 0738B58B3C59D1C0
            248437472ABA1F35 CA1FB90CD714AA9F 635534F49E7C5BBA 81C2B6B36FDEE21C
            A27E347F793D2CE9 44EDB23C8C9B914B E10335E350FEB507 0394B7A4A15C0CA1
            20283568B7BFC254 FE838B137A2147CE 7C113A3A4D65499D 9E86B87DBCC7F03B
            BD3A3AB1AA243ECE 5BA9BCF25F82836C FE473B2D83E7A720 1CD0B96A72451E86
            3F6C3BA664A6D073 D1F7B5ED990865D9 78BD3815D06094FC 9A2ABA5221C22D5A
            B996389E3721E3AF 5F05BEDDC2875E0D FAEB39021EE27A41 187CBB45EF40C3E7
            3BC03989F9A30D12 C54BA7D2141DA8A8 75493E65776EF35F 97DEBC2286CC4AF9
            B4623EEE902F840C 52F1B8AD658939AE F71F3F72B9EC1DE2 1588BD35484EA444
            36343FF95EAD6AB1 D8AFB1B2A303DF1B 71E53C4AEA6B2E3E 9372BE0D1BC99798
            B0CE3CC10D2A596D 565DBA82F88CE4CF F3B33D5D24E9C083 1124BF1AD54B7925
            32983DD6C3A8B7D0
            "
        );

        let icv = hex!("179F2FA6");
        let mut buffer = vec![0u8; icv.len()];
        let bit_len = 16448;
        let tail = bit_len & 0x7;
        println!("tail = {}, key = {:#x?}", tail, key);

        let status = ref_eia::_ref_eia_snow3g_digest(&key, tail, &iv, &text, &mut buffer);
        assert!(!status);
        println!("{:#x?}", buffer);
        assert_eq!(&buffer, &icv);
        let status = ref_eia::_ref_eia_snow3g_verify(&key, tail, &iv, &text, &icv);
        assert!(!status);
    }
}
