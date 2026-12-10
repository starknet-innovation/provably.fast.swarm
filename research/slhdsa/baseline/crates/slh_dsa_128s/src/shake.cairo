//! SHAKE-256 with at most 32 bytes of output, through Starknet's Keccak syscall. The input is padded
//! with SHAKE's domain bits and pad10*1 (0x1F, zeros, 0x80) into 136-byte blocks of 17 little-endian
//! lanes; the syscall absorbs them and returns the state's first 256 bits, the start of SHAKE's
//! output.

use starknet::SyscallResultTrait;

const RATE_BYTES: u32 = 136;

/// SHAKE256(input, 8 * out_len) for out_len <= 32.
pub fn shake256(input: Span<u8>, out_len: u32) -> Array<u8> {
    assert(out_len <= 32, 'SHAKE output over 32 bytes');
    let len = input.len();
    let total = (len + RATE_BYTES) / RATE_BYTES * RATE_BYTES;
    let mut lanes: Array<u64> = array![];
    let mut at = 0;
    while at != total {
        let mut lane: u64 = 0;
        let mut scale: u64 = 1;
        let mut k = 0;
        while k != 8 {
            let index = at + k;
            let mut byte: u64 = if index < len {
                (*input.at(index)).into()
            } else if index == len {
                0x1f
            } else {
                0
            };
            if index == total - 1 {
                byte = byte | 0x80;
            }
            lane += byte * scale;
            if k != 7 {
                scale *= 256;
            }
            k += 1;
        }
        lanes.append(lane);
        at += 8;
    }
    let state = starknet::syscalls::keccak_syscall(lanes.span()).unwrap_syscall();
    let byte: NonZero<u128> = 256_u128.try_into().unwrap();
    let mut low = state.low;
    let mut high = state.high;
    let mut out: Array<u8> = array![];
    let mut n = 0;
    while n != out_len {
        if n < 16 {
            let (above, b) = DivRem::div_rem(low, byte);
            out.append(b.try_into().unwrap());
            low = above;
        } else {
            let (above, b) = DivRem::div_rem(high, byte);
            out.append(b.try_into().unwrap());
            high = above;
        }
        n += 1;
    }
    out
}
