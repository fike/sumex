// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "../../proto/sumex/v1/control_plane.proto",
                "../../proto/sumex/v1/worker_plane.proto",
            ],
            &["../../proto"],
        )?;
    Ok(())
}
