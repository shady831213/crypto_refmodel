`ifndef __BHA_IPSEC_REFMODEL_SVH__
`define __BHA_IPSEC_REFMODEL_SVH__
import  "DPI-C" function void ref_logger_init();
import "DPI-C" function bit ref_aes_gcm_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] pt[],
    output bit[7:0] ct[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_aes_gcm_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] ct[],
    output bit[7:0] pt[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_sm4_gcm_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] pt[],
    output bit[7:0] ct[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_sm4_gcm_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] ct[],
    output bit[7:0] pt[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_aes_cbc_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_aes_cbc_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_sm4_cbc_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_sm4_cbc_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_aes_cfb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_aes_cfb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_sm4_cfb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_sm4_cfb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_aes_ctr_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_aes_ctr_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_sm4_ctr_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_sm4_ctr_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_aes_ofb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_aes_ofb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_sm4_ofb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_sm4_ofb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_aes_ecb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_aes_ecb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_sm4_ecb_encrypt(
    input bit[7:0] key[],
    input bit[7:0] pt[],
    output bit[7:0] ct[]
    );

import "DPI-C" function bit ref_sm4_ecb_decrypt(
    input bit[7:0] key[],
    input bit[7:0] ct[],
    output bit[7:0] pt[]
    );

import "DPI-C" function bit ref_aes_ccm_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] pt[],
    output bit[7:0] ct[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_aes_ccm_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] ct[],
    output bit[7:0] pt[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_sm4_ccm_encrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] pt[],
    output bit[7:0] ct[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_sm4_ccm_decrypt(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input bit[7:0] add[],
    input bit[7:0] ct[],
    output bit[7:0] pt[],
    input bit[7:0] icv[]
    );


import "DPI-C" function bit ref_hmac_sha1_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha1_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha224_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha224_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha256_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha256_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha384_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha384_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha512_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sha512_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sm3_digest(
    input bit[7:0] key[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
    );

import "DPI-C" function bit ref_hmac_sm3_verify(
    input bit[7:0] key[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
    );

import "DPI-C" function bit ref_eea_snow3g_cipher(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input byte unsigned tail,
    input bit[7:0] src[],
    output bit[7:0] dst[]
    );

import "DPI-C" function bit ref_eea_aes_cipher(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input byte unsigned tail,
    input bit[7:0] src[],
    output bit[7:0] dst[]
    );

import "DPI-C" function bit ref_eea_zuc_cipher(
    input bit[7:0] key[],
    input bit[7:0] iv[],
    input byte unsigned tail,
    input bit[7:0] src[],
    output bit[7:0] dst[]
    );

import "DPI-C" function bit ref_eia_snow3g_digest(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
);

import "DPI-C" function bit ref_eia_snow3g_verify(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
);

import "DPI-C" function bit ref_eia_aes_digest(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
);

import "DPI-C" function bit ref_eia_aes_verify(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
);

import "DPI-C" function bit ref_eia_zuc_digest(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    output bit[7:0] icv[]
);

import "DPI-C" function bit ref_eia_zuc_verify(
    input bit[7:0] key[],
    input byte unsigned tail,
    input bit[7:0] iv[],
    input bit[7:0] text[],
    input bit[7:0] icv[]
);
`endif