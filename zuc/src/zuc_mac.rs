pub use digest::{self, Mac};

use crate::{Zuc, ZucCore};
use cipher::StreamCipher;
use core::fmt;
use digest::{
    block_buffer::Lazy,
    core_api::{
        AlgorithmName, Block, BlockSizeUser, Buffer, BufferKindUser, CoreWrapper, FixedOutputCore,
        UpdateCore,
    },
    crypto_common::{InnerInit, InnerUser},
    generic_array::{ArrayLength, GenericArray},
    MacMarker, Output, OutputSizeUser,
};

pub type ZucMac = CoreWrapper<ZucMacCore>;

#[derive(Clone)]
pub struct ZucMacCore {
    cipher: Zuc,
    state: Block<ZucCore>,
    tail: usize,
    key1: Block<ZucCore>,
    key2: Block<ZucCore>,
}

impl BlockSizeUser for ZucMacCore {
    type BlockSize = <ZucCore as BlockSizeUser>::BlockSize;
}

impl OutputSizeUser for ZucMacCore {
    type OutputSize = <ZucCore as BlockSizeUser>::BlockSize;
}

impl InnerUser for ZucMacCore {
    type Inner = (Zuc, usize);
}

impl MacMarker for ZucMacCore {}

impl InnerInit for ZucMacCore {
    #[inline]
    fn inner_init(inner: (Zuc, usize)) -> Self {
        let (mut cipher, tail) = inner;
        let state = Default::default();
        let mut key1: Block<ZucCore> = Default::default();
        let mut key2: Block<ZucCore> = Default::default();
        cipher.apply_keystream(&mut key1);
        cipher.apply_keystream(&mut key2);
        Self {
            cipher,
            state,
            tail,
            key1,
            key2,
        }
    }
}

impl BufferKindUser for ZucMacCore {
    type BufferKind = Lazy;
}

impl UpdateCore for ZucMacCore {
    #[inline]
    fn update_blocks(&mut self, blocks: &[Block<Self>]) {
        let Self {
            state,
            cipher,
            tail: _,
            key1,
            key2,
        } = self;
        for block in blocks {
            let mut key_tmp = [0u8; 4];
            key_tmp.copy_from_slice(key1);
            let key1_bits = u32::from_be_bytes(key_tmp) as u64;
            key_tmp.copy_from_slice(key2);
            let key2_bits = u32::from_be_bytes(key_tmp) as u64;
            let key_bits: u64 = key1_bits | (key2_bits << 32);
            for i in 0..Self::block_size() {
                for j in 0..8 {
                    let mask = ((1 << j) as u8).reverse_bits();
                    let mut key: Block<ZucCore> = Default::default();
                    key.copy_from_slice(
                        &((key_bits.rotate_left(((i << 3) + j) as u32)) as u32).to_be_bytes(),
                    );
                    if block[i] & mask != 0 {
                        xor(state, &key);
                    }
                }
            }
            key1.copy_from_slice(key2);
            let mut new_key: Block<ZucCore> = Default::default();
            cipher.apply_keystream(&mut new_key);
            key2.copy_from_slice(&new_key);
        }
    }
}

impl FixedOutputCore for ZucMacCore {
    #[inline]
    fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
        let Self {
            state,
            cipher,
            tail,
            key1,
            key2,
        } = self;
        let pos = buffer.get_pos();
        let buf = buffer.pad_with_zeros();

        let tail_len = *tail as u8 & 0x7;
        if tail_len != 0 {
            let tail_mask = (((1 << tail_len) - 1) as u8).reverse_bits();
            buf[pos - 1] = buf[pos - 1] & tail_mask;
        }

        let mut key_tmp = [0u8; 4];
        key_tmp.copy_from_slice(key1);
        let key1_bits = u32::from_be_bytes(key_tmp) as u64;
        key_tmp.copy_from_slice(key2);
        let key2_bits = u32::from_be_bytes(key_tmp) as u64;
        let key_bits: u64 = key1_bits | (key2_bits << 32);
        for i in 0..pos {
            for j in 0..if tail_len == 0 || i != pos - 1 {
                8
            } else {
                tail_len
            } as usize
            {
                let mask = ((1 << j) as u8).reverse_bits();
                let mut key: Block<ZucCore> = Default::default();
                key.copy_from_slice(
                    &((key_bits.rotate_left(((i << 3) + j) as u32)) as u32).to_be_bytes(),
                );
                if buf[i] & mask != 0 {
                    xor(state, &key);
                }
            }
        }
        let mut key: Block<ZucCore> = Default::default();
        key.copy_from_slice(
            &((key_bits.rotate_left((((pos - 1) << 3) + if tail_len == 0 {
                8
            } else {
                tail_len
            } as usize) as u32)) as u32)
                .to_be_bytes(),
        );
        xor(state, &key);

        let mut new_key: Block<ZucCore> = Default::default();
        cipher.apply_keystream(&mut new_key);
        xor(state, &new_key);

        out.copy_from_slice(state);
    }
}

impl AlgorithmName for ZucMacCore {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZucMac<")?;
        <ZucCore as AlgorithmName>::write_alg_name(f)?;
        f.write_str(">")
    }
}

impl fmt::Debug for ZucMacCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZucMacCore<")?;
        <ZucCore as AlgorithmName>::write_alg_name(f)?;
        f.write_str("> { ... }")
    }
}

#[inline(always)]
fn xor<N: ArrayLength<u8>>(buf: &mut GenericArray<u8, N>, data: &GenericArray<u8, N>) {
    for i in 0..N::USIZE {
        buf[i] ^= data[i];
    }
}
