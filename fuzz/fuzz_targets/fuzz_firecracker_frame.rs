// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use sumex_core::patch::OutputMatcher;
use sumex_runner::firecracker::{
    FramingMarkers, extract_outputs_from_tar_b64, parse_framed_output_with_outputs,
};

const MAX_FUZZ_TAR_BYTES: usize = 32 * 1024;

fuzz_target!(|data: &[u8]| {
    let markers = FramingMarkers::from_marker_tag("fuzz0000");
    let _ = parse_framed_output_with_outputs(data, &markers, false);
    let with_outs = parse_framed_output_with_outputs(data, &markers, true);

    if let Ok(matcher) = OutputMatcher::new(&["**/*".to_string()])
        && let Ok(dir) = tempfile::tempdir()
    {
        if let Ok(parsed) = with_outs
            && let Some(raw_b64) = parsed.outputs_b64
        {
            let _ = extract_outputs_from_tar_b64(&raw_b64, dir.path(), &matcher);
        } else if data.len() <= MAX_FUZZ_TAR_BYTES {
            let _ = extract_outputs_from_tar_b64(data, dir.path(), &matcher);
        }
    }
});
