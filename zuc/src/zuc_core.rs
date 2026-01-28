pub use cipher;
use cipher::{
    consts::{U1, U16, U4},
    AlgorithmName, Block, BlockSizeUser, Iv, IvSizeUser, Key, KeyIvInit, KeySizeUser,
    ParBlocksSizeUser, StreamBackend, StreamCipherCore, StreamCipherCoreWrapper, StreamClosure,
};
use core::fmt;
use rcrypto::ZUC;

pub type Zuc = StreamCipherCoreWrapper<ZucCore>;

#[derive(Clone)]
pub struct ZucCore {
    inner: ZUC,
}

impl BlockSizeUser for ZucCore {
    type BlockSize = U4;
}

impl KeySizeUser for ZucCore {
    type KeySize = U16;
}

impl IvSizeUser for ZucCore {
    type IvSize = U16;
}

impl KeyIvInit for ZucCore {
    fn new(key: &Key<Self>, iv: &Iv<Self>) -> Self {
        let zuc = ZUC::from_slice(key, iv).unwrap();
        ZucCore { inner: zuc }
    }
}

impl StreamCipherCore for ZucCore {
    #[inline(always)]
    fn remaining_blocks(&self) -> Option<usize> {
        None
    }

    fn process_with_backend(&mut self, f: impl StreamClosure<BlockSize = Self::BlockSize>) {
        f.call(&mut Backend(self));
    }
}

impl AlgorithmName for ZucCore {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zuc")
    }
}

impl fmt::Debug for ZucCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZucCore { ... }")
    }
}

struct Backend<'a>(&'a mut ZucCore);

impl<'a> BlockSizeUser for Backend<'a> {
    type BlockSize = <ZucCore as BlockSizeUser>::BlockSize;
}

impl<'a> ParBlocksSizeUser for Backend<'a> {
    type ParBlocksSize = U1;
}

impl<'a> StreamBackend for Backend<'a> {
    #[inline(always)]
    fn gen_ks_block(&mut self, block: &mut Block<Self>) {
        block.copy_from_slice(&self.0.inner.zuc().to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::StreamCipher;
    use hex_literal::hex;
    #[test]
    fn zuc_test() {
        let key = hex!("3d 4c 4b e9 6a 82 fd ae b5 8f 64 1d b1 7b 45 5b");
        let iv = hex!("84 31 9a a8 de 69 15 ca 1f 6b da 6b fb d8 c7 66");
        let key_stream = vec![hex!("14f1c272"), hex!("3279c419")];
        let mut z = Zuc::new(&key.into(), &iv.into());
        for e in key_stream.iter() {
            let mut buffer = hex!("00000000");
            z.apply_keystream(&mut buffer);
            println!("actual: {:#x?}, expect: {:#x?}", buffer, e);
            assert_eq!(&buffer, e);
        }
    }
}
