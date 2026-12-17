// SPDX-License-Identifier: Apache-2.0
use anyhow::{Context, Result};
use std::path::PathBuf;
use tonic::transport::{Certificate, ClientTlsConfig, Identity, ServerTlsConfig};

/// Installs the process-wide `aws-lc-rs` CryptoProvider for `rustls` cleanly if not already installed.
pub fn ensure_rustls_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Optional TLS / mTLS PEM credential paths and expected peer SAN domain for gRPC listeners and clients.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpcTlsOptions {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub ca_cert_path: Option<PathBuf>,
    pub domain_name: Option<String>,
}

impl GrpcTlsOptions {
    /// Returns `true` if any TLS server or client configuration was supplied.
    pub fn is_enabled(&self) -> bool {
        self.cert_path.is_some()
            || self.key_path.is_some()
            || self.ca_cert_path.is_some()
            || self.trimmed_domain_name().is_some()
    }

    /// Returns `true` when both server/client certificate and private key paths are configured.
    pub fn has_identity(&self) -> bool {
        self.cert_path.is_some() && self.key_path.is_some()
    }

    fn trimmed_domain_name(&self) -> Option<&str> {
        self.domain_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn read_non_empty_pem(path: &PathBuf, label: &str) -> Result<Vec<u8>> {
        let bytes =
            std::fs::read(path).with_context(|| format!("read {label} at {}", path.display()))?;
        anyhow::ensure!(
            !bytes.iter().all(|b| b.is_ascii_whitespace()),
            "{label} at {} is empty",
            path.display()
        );
        Ok(bytes)
    }

    /// Validates and constructs Tonic server-side TLS (or mTLS when `ca_cert_path` is set).
    pub fn build_server_tls_config(&self) -> Result<Option<ServerTlsConfig>> {
        match (&self.cert_path, &self.key_path) {
            (Some(cert_path), Some(key_path)) => {
                ensure_rustls_crypto_provider();
                let cert = Self::read_non_empty_pem(cert_path, "gRPC TLS certificate")?;
                let key = Self::read_non_empty_pem(key_path, "gRPC TLS private key")?;
                let mut config = ServerTlsConfig::new().identity(Identity::from_pem(cert, key));
                if let Some(ca_path) = &self.ca_cert_path {
                    let ca = Self::read_non_empty_pem(ca_path, "gRPC CA certificate")?;
                    config = config.client_ca_root(Certificate::from_pem(ca));
                }
                Ok(Some(config))
            }
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("--grpc-tls-cert and --grpc-tls-key must be provided together")
            }
            (None, None) => {
                if self.ca_cert_path.is_some() {
                    anyhow::bail!(
                        "--grpc-ca-cert requires --grpc-tls-cert and --grpc-tls-key on gRPC servers"
                    );
                }
                Ok(None)
            }
        }
    }

    /// Validates and constructs Tonic client-side TLS / mTLS configuration when any TLS option is set.
    pub fn build_client_tls_config(&self) -> Result<Option<ClientTlsConfig>> {
        match (&self.cert_path, &self.key_path) {
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("--grpc-tls-cert and --grpc-tls-key must be provided together")
            }
            _ => {}
        }

        let domain = self.trimmed_domain_name();
        if self.ca_cert_path.is_none() && self.cert_path.is_none() && domain.is_none() {
            return Ok(None);
        }

        ensure_rustls_crypto_provider();
        let mut config = ClientTlsConfig::new();
        if let Some(ca_path) = &self.ca_cert_path {
            let ca = Self::read_non_empty_pem(ca_path, "gRPC CA certificate")?;
            config = config.ca_certificate(Certificate::from_pem(ca));
        } else {
            config = config.with_webpki_roots();
        }
        if let (Some(cert_path), Some(key_path)) = (&self.cert_path, &self.key_path) {
            let cert = Self::read_non_empty_pem(cert_path, "gRPC client TLS certificate")?;
            let key = Self::read_non_empty_pem(key_path, "gRPC client TLS private key")?;
            config = config.identity(Identity::from_pem(cert, key));
        }
        if let Some(domain_name) = domain {
            config = config.domain_name(domain_name.to_string());
        }
        Ok(Some(config))
    }
}

/// Validates that plaintext `http://` gRPC endpoints are rejected whenever TLS/mTLS is active.
pub fn enforce_tls_endpoint_scheme(endpoint: &str, tls_required: bool) -> Result<()> {
    if !tls_required {
        return Ok(());
    }
    let trimmed = endpoint.trim();
    if trimmed.to_ascii_lowercase().starts_with("http://") {
        anyhow::bail!(
            "plaintext http:// gRPC endpoint '{trimmed}' rejected while gRPC TLS/mTLS is enabled; use https://"
        );
    }
    if !trimmed.to_ascii_lowercase().starts_with("https://") {
        anyhow::bail!(
            "gRPC endpoint '{trimmed}' must use https:// scheme while gRPC TLS/mTLS is enabled"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{L1CasStore, WorkerNodeServiceImpl};
    use crate::engine::pb;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use std::sync::Arc;
    use std::time::Duration;
    use sumex_runner::LocalIsolatedRunner;
    use tempfile::TempDir;
    use tonic::transport::Server;

    struct EphemeralMtlsFixtures {
        _dir: TempDir,
        ca_cert: PathBuf,
        untrusted_ca_cert: PathBuf,
        server_cert: PathBuf,
        server_key: PathBuf,
        client_cert: PathBuf,
        client_key: PathBuf,
        untrusted_client_cert: PathBuf,
        untrusted_client_key: PathBuf,
    }

    fn issue_cert_signed_by(
        sans: Vec<String>,
        eku: ExtendedKeyUsagePurpose,
        ca_issuer: &Issuer<'_, KeyPair>,
    ) -> (String, String) {
        let mut params = CertificateParams::new(sans).unwrap();
        params.extended_key_usages = vec![eku];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, ca_issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn generate_mtls_fixtures() -> EphemeralMtlsFixtures {
        let dir = tempfile::tempdir().unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let mut bad_ca_params = CertificateParams::default();
        bad_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let bad_ca_key = KeyPair::generate().unwrap();
        let bad_ca_cert = bad_ca_params.self_signed(&bad_ca_key).unwrap();
        let bad_ca_issuer = Issuer::new(bad_ca_params, bad_ca_key);

        let (srv_pem, srv_key_pem) = issue_cert_signed_by(
            vec!["localhost".to_string(), "127.0.0.1".to_string()],
            ExtendedKeyUsagePurpose::ServerAuth,
            &ca_issuer,
        );
        let (cli_pem, cli_key_pem) = issue_cert_signed_by(
            vec!["sumex-worker.local".to_string()],
            ExtendedKeyUsagePurpose::ClientAuth,
            &ca_issuer,
        );
        let (bad_cli_pem, bad_cli_key_pem) = issue_cert_signed_by(
            vec!["rogue-client.local".to_string()],
            ExtendedKeyUsagePurpose::ClientAuth,
            &bad_ca_issuer,
        );

        let write = |name: &str, content: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, content).unwrap();
            p
        };

        EphemeralMtlsFixtures {
            ca_cert: write("ca.crt", &ca_cert.pem()),
            untrusted_ca_cert: write("bad-ca.crt", &bad_ca_cert.pem()),
            server_cert: write("server.crt", &srv_pem),
            server_key: write("server.key", &srv_key_pem),
            client_cert: write("client.crt", &cli_pem),
            client_key: write("client.key", &cli_key_pem),
            untrusted_client_cert: write("bad-client.crt", &bad_cli_pem),
            untrusted_client_key: write("bad-client.key", &bad_cli_key_pem),
            _dir: dir,
        }
    }

    #[test]
    fn validates_partial_and_empty_tls_options() {
        let empty = GrpcTlsOptions::default();
        assert!(!empty.is_enabled());
        assert!(empty.build_server_tls_config().unwrap().is_none());
        assert!(empty.build_client_tls_config().unwrap().is_none());

        let fixtures = generate_mtls_fixtures();

        let partial_srv_cert = GrpcTlsOptions {
            cert_path: Some(fixtures.server_cert.clone()),
            ..GrpcTlsOptions::default()
        };
        assert!(partial_srv_cert.build_server_tls_config().is_err());
        assert!(partial_srv_cert.build_client_tls_config().is_err());

        let partial_srv_key = GrpcTlsOptions {
            key_path: Some(fixtures.server_key.clone()),
            ..GrpcTlsOptions::default()
        };
        assert!(partial_srv_key.build_server_tls_config().is_err());
        assert!(partial_srv_key.build_client_tls_config().is_err());

        let ca_only_server = GrpcTlsOptions {
            ca_cert_path: Some(fixtures.ca_cert.clone()),
            ..GrpcTlsOptions::default()
        };
        assert!(ca_only_server.build_server_tls_config().is_err());
        assert!(ca_only_server.build_client_tls_config().unwrap().is_some());

        let empty_pem = fixtures._dir.path().join("empty.crt");
        std::fs::write(&empty_pem, "   \n").unwrap();
        let blank_srv = GrpcTlsOptions {
            cert_path: Some(empty_pem),
            key_path: Some(fixtures.server_key.clone()),
            ..GrpcTlsOptions::default()
        };
        assert!(blank_srv.build_server_tls_config().is_err());

        assert!(enforce_tls_endpoint_scheme("http://127.0.0.1:50051", false).is_ok());
        assert!(enforce_tls_endpoint_scheme("http://127.0.0.1:50051", true).is_err());
        assert!(enforce_tls_endpoint_scheme("127.0.0.1:50051", true).is_err());
        assert!(enforce_tls_endpoint_scheme("https://127.0.0.1:50051", true).is_ok());
    }

    #[tokio::test]
    async fn enforces_grpc_mtls_and_rejects_unauthenticated_untrusted_and_plaintext_peers() {
        let fixtures = generate_mtls_fixtures();
        let srv_tls = GrpcTlsOptions {
            cert_path: Some(fixtures.server_cert.clone()),
            key_path: Some(fixtures.server_key.clone()),
            ca_cert_path: Some(fixtures.ca_cert.clone()),
            domain_name: None,
        }
        .build_server_tls_config()
        .unwrap()
        .unwrap();

        let l1_dir = tempfile::tempdir().unwrap();
        let l1 = Arc::new(L1CasStore::open(l1_dir.path()).unwrap());
        let node = Arc::new(WorkerNodeServiceImpl::new(
            "mtls-worker".into(),
            Arc::new(LocalIsolatedRunner),
            l1,
            2,
        ));
        let svc = pb::worker_node_service_server::WorkerNodeServiceServer::from_arc(node);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(srv_tls)
                .unwrap()
                .add_service(svc)
                .serve_with_incoming(incoming)
                .await;
        });

        let https_url = format!("https://127.0.0.1:{port}");
        let http_url = format!("http://127.0.0.1:{port}");

        // 1. Valid mTLS client (with explicit CA + client identity + SAN) succeeds.
        let valid_client_tls = GrpcTlsOptions {
            cert_path: Some(fixtures.client_cert.clone()),
            key_path: Some(fixtures.client_key.clone()),
            ca_cert_path: Some(fixtures.ca_cert.clone()),
            domain_name: Some("localhost".into()),
        }
        .build_client_tls_config()
        .unwrap()
        .unwrap();
        let ch = crate::cluster::configure_grpc_endpoint_with_tls(
            &https_url,
            Duration::from_secs(5),
            Some(&valid_client_tls),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
        let mut client = pb::worker_node_service_client::WorkerNodeServiceClient::new(ch);
        let ping = client
            .ping(pb::WorkerPingRequest {})
            .await
            .unwrap()
            .into_inner();
        assert!(ping.ready);

        // 2. TLS-only client WITHOUT client identity is rejected by mTLS server.
        let no_id_tls = GrpcTlsOptions {
            ca_cert_path: Some(fixtures.ca_cert.clone()),
            domain_name: Some("localhost".into()),
            ..GrpcTlsOptions::default()
        }
        .build_client_tls_config()
        .unwrap()
        .unwrap();
        let mut no_id_fail = false;
        match crate::cluster::configure_grpc_endpoint_with_tls(
            &https_url,
            Duration::from_secs(2),
            Some(&no_id_tls),
        )
        .unwrap()
        .connect()
        .await
        {
            Err(_) => no_id_fail = true,
            Ok(ch) => {
                let mut c = pb::worker_node_service_client::WorkerNodeServiceClient::new(ch);
                if c.ping(pb::WorkerPingRequest {}).await.is_err() {
                    no_id_fail = true;
                }
            }
        }
        assert!(no_id_fail, "client without mTLS identity must fail");

        // 3. Client signed by an untrusted CA is rejected by mTLS server.
        let untrusted_cli_tls = GrpcTlsOptions {
            cert_path: Some(fixtures.untrusted_client_cert.clone()),
            key_path: Some(fixtures.untrusted_client_key.clone()),
            ca_cert_path: Some(fixtures.ca_cert.clone()),
            domain_name: Some("localhost".into()),
        }
        .build_client_tls_config()
        .unwrap()
        .unwrap();
        let mut untrusted_fail = false;
        match crate::cluster::configure_grpc_endpoint_with_tls(
            &https_url,
            Duration::from_secs(2),
            Some(&untrusted_cli_tls),
        )
        .unwrap()
        .connect()
        .await
        {
            Err(_) => untrusted_fail = true,
            Ok(ch) => {
                let mut c = pb::worker_node_service_client::WorkerNodeServiceClient::new(ch);
                if c.ping(pb::WorkerPingRequest {}).await.is_err() {
                    untrusted_fail = true;
                }
            }
        }
        assert!(untrusted_fail, "untrusted CA client cert must fail");

        // 4. Client verifying server against wrong CA fails.
        let wrong_ca_tls = GrpcTlsOptions {
            cert_path: Some(fixtures.client_cert.clone()),
            key_path: Some(fixtures.client_key.clone()),
            ca_cert_path: Some(fixtures.untrusted_ca_cert.clone()),
            domain_name: Some("localhost".into()),
        }
        .build_client_tls_config()
        .unwrap()
        .unwrap();
        assert!(
            crate::cluster::configure_grpc_endpoint_with_tls(
                &https_url,
                Duration::from_secs(2),
                Some(&wrong_ca_tls),
            )
            .unwrap()
            .connect()
            .await
            .is_err(),
            "client using untrusted server CA must fail"
        );

        // 5. Plaintext http:// is refused both when TLS is configured and against the TLS listener.
        assert!(
            crate::cluster::configure_grpc_endpoint_with_tls(
                &http_url,
                Duration::from_secs(2),
                Some(&valid_client_tls),
            )
            .is_err()
        );
        if let Ok(ch) = crate::cluster::configure_grpc_endpoint_with_tls(
            &http_url,
            Duration::from_secs(2),
            None,
        )
        .unwrap()
        .connect()
        .await
        {
            let mut plain_cli = pb::worker_node_service_client::WorkerNodeServiceClient::new(ch);
            assert!(plain_cli.ping(pb::WorkerPingRequest {}).await.is_err());
        }

        server_task.abort();
    }
}
