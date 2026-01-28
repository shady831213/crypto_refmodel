pub use digest::{self, Mac};

use crate::{Snow3G, Snow3GCore};
use cipher::{consts::U8, StreamCipher};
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

pub type Snow3GMac = CoreWrapper<Snow3GMacCore>;

const C: u64 = 0x1b;

#[derive(Clone)]
pub struct Snow3GMacCore {
    state: Block<Snow3GMacCore>,
    tail: usize,
    p: Block<Snow3GMacCore>,
    q: Block<Snow3GMacCore>,
    otp: Block<Snow3GCore>,
    len: usize,
}

impl BlockSizeUser for Snow3GMacCore {
    type BlockSize = U8;
}

impl OutputSizeUser for Snow3GMacCore {
    type OutputSize = <Snow3GCore as BlockSizeUser>::BlockSize;
}

impl InnerUser for Snow3GMacCore {
    type Inner = (Snow3G, usize);
}

impl MacMarker for Snow3GMacCore {}

impl InnerInit for Snow3GMacCore {
    #[inline]
    fn inner_init(inner: (Snow3G, usize)) -> Self {
        let (mut cipher, tail) = inner;
        let state = Default::default();
        let mut p: Block<Snow3GMacCore> = Default::default();
        let mut q: Block<Snow3GMacCore> = Default::default();
        let mut otp: Block<Snow3GCore> = Default::default();

        let mut key: Block<Snow3GCore> = Default::default();
        cipher.apply_keystream(&mut key);
        p[..Snow3GCore::block_size()].copy_from_slice(&key);
        let mut key: Block<Snow3GCore> = Default::default();
        cipher.apply_keystream(&mut key);
        p[Snow3GCore::block_size()..].copy_from_slice(&key);

        let mut key: Block<Snow3GCore> = Default::default();
        cipher.apply_keystream(&mut key);
        q[..Snow3GCore::block_size()].copy_from_slice(&key);
        let mut key: Block<Snow3GCore> = Default::default();
        cipher.apply_keystream(&mut key);
        q[Snow3GCore::block_size()..].copy_from_slice(&key);

        cipher.apply_keystream(&mut otp);

        Self {
            state,
            tail,
            p,
            q,
            otp,
            len: 0,
        }
    }
}

impl BufferKindUser for Snow3GMacCore {
    type BufferKind = Lazy;
}

impl UpdateCore for Snow3GMacCore {
    #[inline]
    fn update_blocks(&mut self, blocks: &[Block<Self>]) {
        let Self {
            state,
            tail: _,
            p,
            q: _,
            otp: _,
            len,
        } = self;

        for block in blocks {
            xor(state, block);
            let eval = mul64(state, p, C);
            state.copy_from_slice(&eval);
            *len += Self::block_size();
        }
    }
}

impl FixedOutputCore for Snow3GMacCore {
    #[inline]
    fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
        let Self {
            state,
            tail,
            p,
            q,
            otp,
            len,
        } = self;
        let pos = buffer.get_pos();
        let buf = buffer.pad_with_zeros();

        let tail_len = *tail as u8 & 0x7;
        if tail_len != 0 {
            let tail_mask = (((1 << tail_len) - 1) as u8).reverse_bits();
            buf[pos - 1] = buf[pos - 1] & tail_mask;
        }
        let bit_len = ((pos - 1 + *len) << 3) + if tail_len == 0 { 8 } else { tail_len } as usize;

        xor(state, &buf);
        let eval = mul64(state, p, C);
        state.copy_from_slice(&eval);

        let mut bit_len_a: Block<Snow3GMacCore> = Default::default();
        bit_len_a.copy_from_slice(&(bit_len as u64).to_be_bytes());
        xor(state, &bit_len_a);
        let eval = mul64(state, q, C);

        let mut output: Block<Snow3GCore> = Default::default();
        output.copy_from_slice(&eval[..Snow3GCore::block_size()]);
        xor(&mut output, otp);
        out.copy_from_slice(&output);
    }
}

impl AlgorithmName for Snow3GMacCore {
    fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snow3GMac<")?;
        <Snow3GCore as AlgorithmName>::write_alg_name(f)?;
        f.write_str(">")
    }
}

impl fmt::Debug for Snow3GMacCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snow3GMacCore<")?;
        <Snow3GCore as AlgorithmName>::write_alg_name(f)?;
        f.write_str("> { ... }")
    }
}

#[inline(always)]
fn xor<N: ArrayLength<u8>>(buf: &mut GenericArray<u8, N>, data: &GenericArray<u8, N>) {
    for i in 0..N::USIZE {
        buf[i] ^= data[i];
    }
}

fn mul64x(v: u64, c: u64) -> u64 {
    if (v >> 63) != 0 {
        (v << 1) ^ c
    } else {
        v << 1
    }
}

fn mul64xpow(v: u64, i: usize, c: u64) -> u64 {
    if i == 0 {
        v
    } else {
        mul64xpow(mul64x(v, c), i - 1, c)
    }
}
fn mul64(data: &Block<Snow3GMacCore>, p: &Block<Snow3GMacCore>, c: u64) -> Block<Snow3GMacCore> {
    let mut v_a = [0u8; 8];
    v_a.copy_from_slice(data);
    let v = u64::from_be_bytes(v_a);
    let mut p_a = [0u8; 8];
    p_a.copy_from_slice(p);
    let p = u64::from_be_bytes(p_a);
    let mut r = 0u64;
    for i in 0..64 {
        if ((p >> i) & 1) != 0 {
            r ^= mul64xpow(v, i, c);
        }
    }
    let mut buf: Block<Snow3GMacCore> = Default::default();
    buf.copy_from_slice(&r.to_be_bytes());
    buf
}
