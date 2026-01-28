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
