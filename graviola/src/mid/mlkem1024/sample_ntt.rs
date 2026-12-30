// Written for Graviola by Joe Birr-Pixton, 2026.
// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use super::K;
use crate::mid::mlkem::N;
use crate::mid::mlkem::sample_ntt::sample_poly_ntt_8x;

/// Sample A^ from `rho`.
pub(super) fn sample_ntt(rho: &[u8; 32]) -> [i16; K * K * N] {
    sample_ntt_internal::<false>(rho)
}

/// Sample transpose(A^) from `rho`.
pub(super) fn sample_ntt_transposed(rho: &[u8; 32]) -> [i16; K * K * N] {
    sample_ntt_internal::<true>(rho)
}

fn sample_ntt_internal<const TRANSPOSED: bool>(rho: &[u8; 32]) -> [i16; K * K * N] {
    let mut r = [0; _];

    // We have K * K polynomials to generate.  In this case, K := 4, so 16.
    // That is two blocks of 8, with no straggler.

    // The polynomial in row `i` and column `j` of A^ is sampled from `rho || j || i`.
    let indices: [[u8; 2]; K * K] = core::array::from_fn(|position| {
        let (i, j) = ((position / K) as u8, (position % K) as u8);
        match TRANSPOSED {
            false => [j, i],
            true => [i, j],
        }
    });

    let (input_octets, _) = indices.as_chunks::<8>();
    let (output_octets, _) = r.as_chunks_mut::<{ N * 8 }>();

    for (inputs, outputs) in input_octets.iter().zip(output_octets.iter_mut()) {
        sample_poly_ntt_8x(rho, inputs, outputs);
    }

    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::low;
    use crate::mid::mlkem::sample_ntt::Shake128ForMlKem;
    use crate::mid::sha3;

    #[test]
    fn matches_single_sampling() {
        // About 1 in 120 polynomials needs the tail case, so this covers
        // a good number of those.
        let mut tail_cases = 0;
        for iter in 0..500u32 {
            let mut rho = [0u8; 32];
            rho[..4].copy_from_slice(&iter.to_le_bytes());

            let mut a_hat = [0i16; K * K * N];
            for (position, poly) in a_hat.as_chunks_mut::<N>().0.iter_mut().enumerate() {
                // FIPS 203, Algorithm 13: A^[i, j] <- SampleNTT(rho || j || i)
                let (i, j) = ((position / K) as u8, (position % K) as u8);
                Shake128ForMlKem::new(&[&rho, &[j, i]]).sample_into(poly);

                let mut bytes = [0u8; sha3::SHAKE_128_R_BYTES * 3];
                sha3::Shake128Sponge::new_for_message(&[&rho, &[j, i]]).squeeze(&mut bytes);
                if (low::mlkem_rej_uniform_vartime(&mut [0; N], &bytes) as usize) < N {
                    tail_cases += 1;
                }
            }

            let mut transpose_a_hat = [0i16; K * K * N];
            let (polys, _) = a_hat.as_chunks::<N>();
            for (position, poly) in transpose_a_hat.as_chunks_mut::<N>().0.iter_mut().enumerate() {
                let (i, j) = (position / K, position % K);
                *poly = polys[j * K + i];
            }

            assert_eq!(sample_ntt(&rho), a_hat, "mismatch for iteration {iter}");
            assert_eq!(
                sample_ntt_transposed(&rho),
                transpose_a_hat,
                "mismatch for iteration {iter}"
            );
        }
        assert!(tail_cases > 0);
    }
}
