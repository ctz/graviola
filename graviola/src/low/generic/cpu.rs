// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use core::sync::atomic::{AtomicBool, Ordering};

use crate::low::cpu::{has_required_features, unsupported_cpu};

#[inline]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(in crate::low) fn verify_cpu_features() {
    if !is_cpu_supported() {
        unsupported_cpu();
    }
}

// Caches the `check_cpu_support` result.
//
// Rust std already caches each individual CPU feature check, but the combined
// checks have a non-trivial cost on the hot path. Caching a successful result
// lets the compiler inline as single load + conditional-branch in each caller.
static CPU_SUPPORTED: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn is_cpu_supported() -> bool {
    CPU_SUPPORTED.load(Ordering::Relaxed) || check_cpu_support()
}

#[cold]
#[inline(never)]
#[cfg_attr(coverage_nightly, coverage(off))]
fn check_cpu_support() -> bool {
    let supported = has_required_features();
    if supported {
        CPU_SUPPORTED.store(true, Ordering::Relaxed);
    }
    supported
}
