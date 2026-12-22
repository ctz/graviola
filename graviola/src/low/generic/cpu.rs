// SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT-0

use crate::low::cpu::{has_required_features, unsupported_cpu};

#[inline]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(in crate::low) fn verify_cpu_features() {
    if !is_cpu_supported() {
        unsupported_cpu();
    }
}

#[inline]
pub(crate) fn is_cpu_supported() -> bool {
    has_required_features()
}
