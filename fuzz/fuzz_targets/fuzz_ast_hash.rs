// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use sumex_core::AstLanguage;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let lang = match selector % 3 {
        0 => AstLanguage::Rust,
        1 => AstLanguage::TypeScript,
        _ => AstLanguage::Tsx,
    };
    let src = String::from_utf8_lossy(rest);
    let _ = sumex_core::public_api_hash(lang, &src);
});
