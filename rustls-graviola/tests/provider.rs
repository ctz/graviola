#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use rustls::crypto::CryptoProvider;

#[test]
fn provider() {
    match rustls_provider_test::test(rustls_graviola::default_provider()) {
        Ok(report) => {
            println!("{report}");
            assert!(report.everything_was_tested());
        }
        Err(err) => {
            println!("{err}");
            panic!("{err:?}");
        }
    }
}

#[test]
fn against_aws_lc_rs() {
    against(
        rustls_graviola::default_provider(),
        rustls_aws_lc_rs::DEFAULT_PROVIDER,
    );
}

#[test]
fn aws_lc_rs_against_graviola() {
    against(
        rustls_aws_lc_rs::DEFAULT_PROVIDER,
        rustls_graviola::default_provider(),
    );
}

fn against(under_test: CryptoProvider, reference: CryptoProvider) {
    match rustls_provider_test::test_against(under_test, reference) {
        Ok(report) => println!("{report}"),
        Err(err) => {
            println!("{err}");
            panic!("{err:?}");
        }
    }
}
