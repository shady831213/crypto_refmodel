# supported algms
- aes, aes-gcm, aes-ccm, aes-cbc, aes-cfb, aes-crt, aes-ofb, aes-ecb
- sm4, sm4-gcm, sm4-ccm, sm4-cbc, sm4-cfb, sm4-crt, sm4-ofb, sm4-ecb
- hmac-sha1, hmac-sha224, hmacc-sha256, hmac-sha384, hmac-sha256, hmac-sm3
- zuc
- snow3g
- 

# Compile and use dpi

```sh
cargo build --release
```

dpi is in

```sh
target/release/crypto_refmodel.so
```

include dpi-sv

```verilog
...
`include "crypto_refmodel.svh"
...

```

In filelist

```
+incdir+{REFMODEL_ROOT}/sv

or

-incdir {REFMODEL_ROOT}/sv
```

# rust test

```sh
cargo test
```

# sv test

```sh
./etc/sv_test.sh
```
