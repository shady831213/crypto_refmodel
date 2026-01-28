module sv_test();
`include "crypto_refmodel.svh"

function automatic void str_to_array(ref bit[7:0] a[], input string s);
    a = new[s.len() >> 1];
    for(int i = 0; i < s.len(); i+=2) begin
        a[i>>1] = s.substr(i, i+1).atohex();
    end
endfunction

function automatic void aes_gcm_test();
    //testvector from https://github.com/RustCrypto/AEADs/blob/master/aes-gcm/tests/aes256gcm.rs#L1417
    bit[7:0] key[];
    bit[7:0] iv[];
    bit[7:0] pt[];
    bit[7:0] aad[];
    bit[7:0] icv[];
    bit[7:0] ct[];

    bit[7:0] encrypt_result[];
    bit[7:0] decrypt_result[];
    bit[7:0] icv_result[];
    bit status;
    $display("------aes_gcm_test------");

    str_to_array(key, "dd73670fb221f7ee185f5818065e22dda3780fc900fc02ef00232c661d7bffce");
    str_to_array(iv, "c33de65344cfbf228e1652bd");
    str_to_array(pt, "ada4d98147b30e5a901229952a");
    str_to_array(aad, "e1a5e52427f1c5b887575a6f2c445429");
    str_to_array(icv, "404e3a9b9f5ddab9ee169a7c7c2cf7af");
    str_to_array(ct, "6ed4e4bd1f953d47c5288c48f4");

    encrypt_result = new[ct.size()];
    decrypt_result = new[pt.size()];
    icv_result = new[icv.size()];

    status = ref_aes_gcm_encrypt(
        key,
        iv,
        aad,
        pt,
        encrypt_result,
        icv_result);

    if (status) begin
        $display("ref_aes_gcm_encrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(icv[i]) begin
        $display("icv_result[%0d] = %0x, icv[%0d]= %0x", i, icv_result[i], i, icv[i]);
        if (icv_result[i] != icv[i]) begin
            $display("ref_aes_gcm_encrypt fail!");
            $error();
            $finish(1);
        end
    end

    status = ref_aes_gcm_decrypt(
        key,
        iv,
        aad,
        encrypt_result,
        decrypt_result,
        icv_result);

    if (status) begin
        $display("ref_aes_gcm_decrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(pt[i]) begin
        $display("decrypt_result[%0d] = %0x, pt[%0d]= %0x", i, decrypt_result[i], i, pt[i]);
        if (decrypt_result[i] != pt[i]) begin
            $display("ref_aes_gcm_decrypt fail!");
            $error();
            $finish(1);
        end
    end
    $display("---aes_gcm_test pass!---");
endfunction


function automatic void aes_cbc_test();
    //testvector from https://www.rfc-editor.org/rfc/rfc3602 Case #5
    bit[7:0] key[];
    bit[7:0] iv[];
    bit[7:0] pt[];
    bit[7:0] ct[];

    bit[7:0] encrypt_result[];
    bit[7:0] decrypt_result[];
    bit status;
    $display("------aes_cbc_test------");

    str_to_array(key, "90d382b410eeba7ad938c46cec1a82bf");
    str_to_array(iv, "e96e8c08ab465763fd098d45dd3ff893");
    str_to_array(pt, "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536370102030405060708090a0b0c0d0e0e01");
    str_to_array(ct, "f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874aa269add047ad2d5913ac19b7cfbad4a6");

    encrypt_result = new[ct.size()];
    decrypt_result = new[pt.size()];

    status = ref_aes_cbc_encrypt(
        key,
        iv,
        pt,
        encrypt_result);

    if (status) begin
        $display("ref_aes_cbc_encrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(ct[i]) begin
        $display("encrypt_result[%0d] = %0x, ct[%0d]= %0x", i, encrypt_result[i], i, ct[i]);
        if (encrypt_result[i] != ct[i]) begin
            $display("ref_aes_cbc_encrypt fail!");
            $error();
            $finish(1);
        end
    end

    status = ref_aes_cbc_decrypt(
        key,
        iv,
        encrypt_result,
        decrypt_result);

    if (status) begin
        $display("ref_aes_cbc_decrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(pt[i]) begin
        $display("decrypt_result[%0d] = %0x, pt[%0d]= %0x", i, decrypt_result[i], i, pt[i]);
        if (decrypt_result[i] != pt[i]) begin
            $display("ref_aes_cbc_decrypt fail!");
            $error();
            $finish(1);
        end
    end
    $display("---aes_cbc_test pass!---");
endfunction

function automatic void aes_ccm_test();
    //testvector from https://www.rfc-editor.org/rfc/rfc3610 Packet Vector #2
    bit[7:0] key[];
    bit[7:0] iv[];
    bit[7:0] pt[];
    bit[7:0] aad[];
    bit[7:0] icv[];
    bit[7:0] ct[];

    bit[7:0] encrypt_result[];
    bit[7:0] decrypt_result[];
    bit[7:0] icv_result[];
    bit status;
    $display("------aes_ccm_test------");

    str_to_array(key, "C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF");
    str_to_array(iv, "00000004030201A0A1A2A3A4A5");
    str_to_array(pt, "08090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    str_to_array(aad, "0001020304050607");
    str_to_array(icv, "A091D56E10400916");
    str_to_array(ct, "72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3B");

    encrypt_result = new[ct.size()];
    decrypt_result = new[pt.size()];
    icv_result = new[icv.size()];

    status = ref_aes_ccm_encrypt(
        key,
        iv,
        aad,
        pt,
        encrypt_result,
        icv_result);

    if (status) begin
        $display("ref_aes_ccm_encrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(icv[i]) begin
        $display("icv_result[%0d] = %0x, icv[%0d]= %0x", i, icv_result[i], i, icv[i]);
        if (icv_result[i] != icv[i]) begin
            $display("ref_aes_ccm_encrypt fail!");
            $error();
            $finish(1);
        end
    end

    status = ref_aes_ccm_decrypt(
        key,
        iv,
        aad,
        encrypt_result,
        decrypt_result,
        icv_result);

    if (status) begin
        $display("ref_aes_ccm_decrypt status is 1!");
        $error();
        $finish(1);
    end
    foreach(pt[i]) begin
        $display("decrypt_result[%0d] = %0x, pt[%0d]= %0x", i, decrypt_result[i], i, pt[i]);
        if (decrypt_result[i] != pt[i]) begin
            $display("ref_aes_ccm_decrypt fail!");
            $error();
            $finish(1);
        end
    end
    $display("---aes_ccm_test pass!---");
endfunction

function automatic void hmac_test();
    //testvector from https://www.rfc-editor.org/rfc/rfc4868 Test Case PRF-2
    bit[7:0] key[];
    bit[7:0] text[];
    bit[7:0] icv[];

    bit[7:0] icv_result[];
    bit status;
    $display("--------hmac_test-------");

    str_to_array(key, "4a656665000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
    str_to_array(text, "7768617420646f2079612077616e7420666f72206e6f7468696e673f");
    str_to_array(icv, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    icv_result = new[icv.size()];

    status = ref_hmac_sha256_digest(
        key,
        text,
        icv_result);

    if (status) begin
        $display("ref_hmac_sha256_digest status is 1!");
        $error();
        $finish(1);
    end
    foreach(icv[i]) begin
        $display("icv_result[%0d] = %0x, icv[%0d]= %0x", i, icv_result[i], i, icv[i]);
        if (icv_result[i] != icv[i]) begin
            $display("ref_hmac_sha256_digest fail!");
            $error();
            $finish(1);
        end
    end

    status = ref_hmac_sha256_verify(
        key,
        text,
        icv_result);

    if (status) begin
        $display("ref_hmac_sha256_verify status is 1!");
        $error();
        $finish(1);
    end
    $display("-----hmac_test pass!----");
endfunction

initial begin
    $display("test!");
    ref_logger_init();
    aes_gcm_test();
    aes_cbc_test();
    aes_ccm_test();
    hmac_test();
    $finish(0);
end
endmodule