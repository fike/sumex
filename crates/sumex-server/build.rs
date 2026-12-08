fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(
            &["../../proto/sumex/v1/control_plane.proto"],
            &["../../proto"],
        )?;
    Ok(())
}
