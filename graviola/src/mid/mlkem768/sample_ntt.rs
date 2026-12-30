// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use super::K;
use crate::mid::mlkem::N;
use crate::mid::mlkem::sample_ntt::{Shake128ForMlKem, sample_poly_ntt_8x};
use crate::mid::sha3;

/// Sample A^ from `rho`.
///
/// `ninth` optionally supplies the ninth polynomial's bytes, squeezed ahead of time.
pub(super) fn sample_ntt(rho: &[u8; 32], ninth: Option<NinthPoly>) -> [i16; K * K * N] {
    sample_ntt_internal::<false>(rho, ninth)
}

/// Sample transpose(A^) from `rho`.
///
/// `ninth` optionally supplies the ninth polynomial's bytes, squeezed ahead of time.
pub(super) fn sample_ntt_transposed(rho: &[u8; 32], ninth: Option<NinthPoly>) -> [i16; K * K * N] {
    sample_ntt_internal::<true>(rho, ninth)
}

/// The ninth polynomial of A^, `A[2][2]`, with its SHAKE128 output squeezed ahead of time.
///
/// It is the same in A^ and transpose(A^).  Its three squeezes depend only on `rho`,
/// so they can share keccak-f permutations with other work.
pub(super) struct NinthPoly {
    sponge: sha3::Shake128SqueezingSponge,
    bytes: [u8; sha3::SHAKE_128_R_BYTES * 3],
}

impl NinthPoly {
    /// Squeeze the ninth polynomial's bytes from `rho`, while `other` absorbs `other_blocks`.
    ///
    /// `other` must be at a block boundary.
    pub(super) fn squeeze_alongside<const R: usize, const PAD: u8>(
        rho: &[u8; 32],
        other: &mut sha3::Sponge<R, PAD>,
        other_blocks: &[[u8; R]; 3],
    ) -> Self {
        let mut sponge = sha3::Shake128Sponge::new_for_message(&[rho, &[2, 2]]);
        let mut bytes = [0; _];
        for (block, out) in other_blocks.iter().zip(bytes.as_chunks_mut().0) {
            other.absorb_block_and_squeeze(block, &mut sponge, out);
        }
        Self { sponge, bytes }
    }

    /// Squeeze the ninth polynomial's bytes, using `first_squeeze` for the first block.
    ///
    /// The callback must squeeze exactly one block into the supplied buffer.
    /// Its return value is returned alongside `Self`.
    pub(super) fn squeeze_first_with<T>(
        rho: &[u8; 32],
        first_squeeze: impl FnOnce(
            &mut sha3::Shake128SqueezingSponge,
            &mut [u8; sha3::SHAKE_128_R_BYTES],
        ) -> T,
    ) -> (Self, T) {
        let mut sponge = sha3::Shake128Sponge::new_for_message(&[rho, &[2, 2]]);
        let mut bytes = [0; _];
        let (first, rest) = bytes
            .split_first_chunk_mut::<{ sha3::SHAKE_128_R_BYTES }>()
            .unwrap();
        let t = first_squeeze(&mut sponge, first);
        sponge.squeeze(rest);
        (Self { sponge, bytes }, t)
    }
}

fn sample_ntt_internal<const TRANSPOSED: bool>(
    rho: &[u8; 32],
    ninth: Option<NinthPoly>,
) -> [i16; K * K * N] {
    let mut r = [0; _];

    // We have K * K polynomials to generate.  In this case, K := 3, so 9.
    // We attack this as one block of 8, followed by a stragger.

    let (output_8, output_tail) = r.split_at_mut(N * 8);

    let inputs = match TRANSPOSED {
        false => &[
            [0, 0],
            [1, 0],
            [2, 0],
            [0, 1],
            [1, 1],
            [2, 1],
            [0, 2],
            [1, 2],
        ],
        true => &[
            [0, 0],
            [0, 1],
            [0, 2],
            [1, 0],
            [1, 1],
            [1, 2],
            [2, 0],
            [2, 1],
        ],
    };

    sample_poly_ntt_8x(rho, inputs, output_8.try_into().unwrap());

    let output_tail = output_tail.try_into().unwrap();
    match ninth {
        Some(NinthPoly { sponge, bytes }) => {
            Shake128ForMlKem { sponge }.sample_from(&bytes, output_tail)
        }
        None => Shake128ForMlKem::new(&[rho, &[2, 2]]).sample_into(output_tail),
    }

    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::low;

    #[test]
    fn ninth_poly_matches_unpaired() {
        // About 1 in 120 ninth polynomials needs the tail case, which is
        // sampled from the sponge left in `NinthPoly`.
        let blocks = [[0x5a; sha3::SHA3_256_R_BYTES]; 3];
        let mut tail_cases = 0;
        for iter in 0..2000u32 {
            let mut rho = [0u8; 32];
            rho[..4].copy_from_slice(&iter.to_le_bytes());

            let expect = sample_ntt(&rho, None);

            let mut other = sha3::Sha3_256Sponge::new();
            let ninth = NinthPoly::squeeze_alongside(&rho, &mut other, &blocks);
            if (low::mlkem_rej_uniform_vartime(&mut [0; N], &ninth.bytes) as usize) < N {
                tail_cases += 1;
            }
            assert_eq!(
                sample_ntt(&rho, Some(ninth)),
                expect,
                "mismatch for iteration {iter}"
            );

            let (ninth, ()) =
                NinthPoly::squeeze_first_with(&rho, |sponge, out| sponge.squeeze(out));
            assert_eq!(
                sample_ntt(&rho, Some(ninth)),
                expect,
                "mismatch for iteration {iter}"
            );
        }
        assert!(tail_cases > 0);
    }
}
