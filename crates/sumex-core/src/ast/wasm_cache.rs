// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "wasm-grammars")]
use super::registry::LanguagePackSource;
use super::registry::{AstRegistryError, LanguagePackRegistry};
use crate::boundary::Sha256Digest;
use crate::cas::{CasStore, sha256_hex};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum permitted byte size for a single WASM Tree-sitter grammar artifact.
pub const MAX_WASM_GRAMMAR_BYTES: usize = 16 * 1024 * 1024;
const GRAMMARS_SUBDIR: &str = "grammars";

/// Manifest describing an on-demand WASM grammar and its declarative `.scm` query pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmGrammarManifest {
    pub language_id: String,
    pub extensions: Vec<String>,
    pub wasm_sha256: String,
    pub public_api_scm: String,
    pub test_integrity_scm: String,
    pub enclosing_symbol_scm: String,
}

/// Validates a canonical language identifier (`[a-z][a-z0-9_-]{0,63}`).
pub fn validate_language_id(language_id: &str) -> Result<(), AstRegistryError> {
    let mut bytes = language_id.bytes();
    let Some(first) = bytes.next() else {
        return Err(AstRegistryError::InvalidLanguageId(language_id.to_string()));
    };
    if !first.is_ascii_lowercase() || language_id.len() > 64 {
        return Err(AstRegistryError::InvalidLanguageId(language_id.to_string()));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err(AstRegistryError::InvalidLanguageId(language_id.to_string()));
    }
    Ok(())
}

fn validate_wasm_grammar_bytes_with_limit(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), AstRegistryError> {
    if bytes.len() < 8 {
        return Err(AstRegistryError::InvalidWasm(format!(
            "binary too short ({} bytes; expected >= 8)",
            bytes.len()
        )));
    }
    if bytes.len() > max_bytes {
        return Err(AstRegistryError::SizeLimitExceeded(format!(
            "WASM grammar exceeds {max_bytes} bytes ({} bytes)",
            bytes.len()
        )));
    }
    if bytes.get(..4) != Some(b"\0asm") {
        return Err(AstRegistryError::InvalidWasm(
            "missing \\0asm WebAssembly magic header".to_string(),
        ));
    }
    Ok(())
}

/// Validates that `bytes` is within `MAX_WASM_GRAMMAR_BYTES` and begins with the WASM magic header.
pub fn validate_wasm_grammar_bytes(bytes: &[u8]) -> Result<(), AstRegistryError> {
    validate_wasm_grammar_bytes_with_limit(bytes, MAX_WASM_GRAMMAR_BYTES)
}

fn grammar_filename(language_id: &str, digest: &Sha256Digest) -> String {
    format!("{language_id}-{}.wasm", digest.hex())
}

fn check_grammars_dir_meta(meta: &cap_std::fs::Metadata) -> Result<(), AstRegistryError> {
    if meta.file_type().is_symlink() {
        return Err(AstRegistryError::PathViolation(format!(
            "refusing symlinked '{GRAMMARS_SUBDIR}' directory"
        )));
    }
    if !meta.is_dir() {
        return Err(AstRegistryError::PathViolation(format!(
            "'{GRAMMARS_SUBDIR}' exists and is not a directory"
        )));
    }
    Ok(())
}

fn open_grammars_dir(
    toolchains_dir: &PathBuf,
    create: bool,
) -> Result<Option<Dir>, AstRegistryError> {
    if create {
        std::fs::create_dir_all(toolchains_dir)?;
    } else if !toolchains_dir.exists() {
        return Ok(None);
    }
    let root_dir = Dir::open_ambient_dir(toolchains_dir, ambient_authority())?;
    match root_dir.symlink_metadata(GRAMMARS_SUBDIR) {
        Ok(meta) => check_grammars_dir_meta(&meta)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            match root_dir.create_dir(GRAMMARS_SUBDIR) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                    check_grammars_dir_meta(&root_dir.symlink_metadata(GRAMMARS_SUBDIR)?)?;
                }
                Err(create_err) => return Err(AstRegistryError::Io(create_err)),
            }
        }
        Err(e) => return Err(AstRegistryError::Io(e)),
    }
    Ok(Some(root_dir.open_dir(GRAMMARS_SUBDIR)?))
}

fn write_grammar_atomic(
    toolchains_dir: &PathBuf,
    filename: &str,
    wasm_bytes: &[u8],
) -> Result<(), AstRegistryError> {
    let Some(grammars_dir) = open_grammars_dir(toolchains_dir, true)? else {
        return Ok(());
    };
    if let Ok(meta) = grammars_dir.symlink_metadata(filename)
        && meta.file_type().is_symlink()
    {
        return Err(AstRegistryError::PathViolation(format!(
            "refusing symlink at grammar path '{filename}'"
        )));
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{filename}.{}.{seq}.tmp", std::process::id());
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let mut file = grammars_dir.open_with(&tmp_name, &opts)?;
    if let Err(err) = file
        .write_all(wasm_bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            grammars_dir.rename(&tmp_name, &grammars_dir, filename)
        })
    {
        let _ = grammars_dir.remove_file(&tmp_name);
        return Err(err.into());
    }
    Ok(())
}

fn read_grammar_confined(
    toolchains_dir: &PathBuf,
    filename: &str,
) -> Result<Option<Vec<u8>>, AstRegistryError> {
    read_grammar_confined_with_limit(toolchains_dir, filename, MAX_WASM_GRAMMAR_BYTES)
}

fn read_grammar_confined_with_limit(
    toolchains_dir: &PathBuf,
    filename: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, AstRegistryError> {
    let Some(grammars_dir) = open_grammars_dir(toolchains_dir, false)? else {
        return Ok(None);
    };
    let meta = match grammars_dir.symlink_metadata(filename) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AstRegistryError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(AstRegistryError::PathViolation(format!(
            "refusing symlinked grammar file '{filename}'"
        )));
    }
    if !meta.is_file() {
        return Err(AstRegistryError::PathViolation(format!(
            "grammar path '{filename}' is not a regular file"
        )));
    }
    let file = grammars_dir.open(filename)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64) + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(AstRegistryError::SizeLimitExceeded(format!(
            "WASM grammar file '{filename}' exceeds {max_bytes} bytes"
        )));
    }
    Ok(Some(bytes))
}

fn verify_loaded_bytes(
    language_id: &str,
    expected: &Sha256Digest,
    bytes: &[u8],
) -> Result<(), AstRegistryError> {
    validate_wasm_grammar_bytes(bytes)?;
    let actual = sha256_hex(bytes);
    if actual != expected.hex() {
        return Err(AstRegistryError::DigestMismatch {
            language_id: language_id.to_string(),
            expected: expected.hex().to_string(),
            actual,
        });
    }
    Ok(())
}

/// Content-addressed cache and optional dynamic loader for WASM Tree-sitter grammars.
#[derive(Clone, Default)]
pub struct CasGrammarCache {
    cas: Option<Arc<CasStore>>,
    toolchains_dir: Option<PathBuf>,
}

impl CasGrammarCache {
    /// Creates a cache backed by an optional `CasStore` and/or local `toolchains_dir`.
    pub fn new(cas: Option<Arc<CasStore>>, toolchains_dir: Option<PathBuf>) -> Self {
        Self {
            cas,
            toolchains_dir,
        }
    }

    /// Creates a cache backed exclusively by `CasStore`.
    pub fn with_cas(cas: Arc<CasStore>) -> Self {
        Self::new(Some(cas), None)
    }

    /// Creates a cache backed exclusively by a local `toolchains_dir`.
    pub fn with_toolchains_dir(toolchains_dir: PathBuf) -> Self {
        Self::new(None, Some(toolchains_dir))
    }

    /// Validates and persists a WASM grammar artifact, returning its canonical lowercase SHA-256 hex.
    pub async fn store_wasm_grammar(
        &self,
        language_id: &str,
        wasm_bytes: &[u8],
    ) -> Result<String, AstRegistryError> {
        validate_language_id(language_id)?;
        validate_wasm_grammar_bytes(wasm_bytes)?;
        let hex_digest = sha256_hex(wasm_bytes);
        let digest =
            Sha256Digest::parse(&hex_digest).map_err(|e| AstRegistryError::Cas(e.to_string()))?;

        if let Some(cas) = &self.cas {
            cas.put_blob(wasm_bytes)
                .await
                .map_err(|e| AstRegistryError::Cas(e.to_string()))?;
        }
        if let Some(dir) = &self.toolchains_dir {
            let filename = grammar_filename(language_id, &digest);
            write_grammar_atomic(dir, &filename, wasm_bytes)?;
        }
        Ok(hex_digest)
    }

    /// Loads and cryptographically verifies a cached WASM grammar artifact.
    /// Checks `CasStore` first, falling back to `toolchains_dir` (and backfilling `CasStore` on hit).
    pub async fn load_wasm_grammar(
        &self,
        language_id: &str,
        expected_sha256: &str,
    ) -> Result<Vec<u8>, AstRegistryError> {
        validate_language_id(language_id)?;
        let expected = Sha256Digest::parse(expected_sha256)
            .map_err(|e| AstRegistryError::InvalidWasm(e.to_string()))?;

        if let Some(cas) = &self.cas
            && let Ok(bytes) = cas.get_blob(&expected.prefixed()).await
        {
            verify_loaded_bytes(language_id, &expected, &bytes)?;
            return Ok(bytes);
        }

        if let Some(dir) = &self.toolchains_dir {
            let filename = grammar_filename(language_id, &expected);
            if let Some(bytes) = read_grammar_confined(dir, &filename)? {
                verify_loaded_bytes(language_id, &expected, &bytes)?;
                if let Some(cas) = &self.cas {
                    let _ = cas.put_blob(&bytes).await;
                }
                return Ok(bytes);
            }
        }

        Err(AstRegistryError::NotFound {
            language_id: language_id.to_string(),
            sha256: expected.hex().to_string(),
        })
    }

    /// Loads a verified WASM grammar and compiles its `.scm` query pack into `registry`.
    /// Requires building `sumex-core` with `--features wasm-grammars`.
    pub async fn load_into_registry(
        &self,
        manifest: &WasmGrammarManifest,
        registry: &mut LanguagePackRegistry,
    ) -> Result<(), AstRegistryError> {
        let wasm_bytes = self
            .load_wasm_grammar(&manifest.language_id, &manifest.wasm_sha256)
            .await?;

        #[cfg(feature = "wasm-grammars")]
        {
            let engine = tree_sitter::wasmtime::Engine::default();
            let mut store = tree_sitter::WasmStore::new(&engine).map_err(|e| {
                AstRegistryError::WasmLoadFailed {
                    language_id: manifest.language_id.clone(),
                    message: e.message,
                }
            })?;
            let language = store
                .load_language(&manifest.language_id, &wasm_bytes)
                .map_err(|e| AstRegistryError::WasmLoadFailed {
                    language_id: manifest.language_id.clone(),
                    message: e.message,
                })?;
            registry.register_pack(
                language,
                LanguagePackSource {
                    language_id: manifest.language_id.clone(),
                    extensions: manifest.extensions.clone(),
                    public_api_scm: manifest.public_api_scm.clone(),
                    test_integrity_scm: manifest.test_integrity_scm.clone(),
                    enclosing_symbol_scm: manifest.enclosing_symbol_scm.clone(),
                },
            )?;
            registry.wasm_stores.push(store);
            Ok(())
        }

        #[cfg(not(feature = "wasm-grammars"))]
        {
            let _ = (wasm_bytes, registry);
            Err(AstRegistryError::WasmFeatureDisabled {
                language_id: manifest.language_id.clone(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_wasm() -> Vec<u8> {
        // Minimal valid WASM v1 magic + version header (constructed dynamically, never committed).
        vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
    }

    #[test]
    fn validates_language_ids_and_wasm_headers_strictly() {
        assert_eq!(MAX_WASM_GRAMMAR_BYTES, 16 * 1024 * 1024);
        assert!(validate_language_id("python").is_ok());
        assert!(validate_language_id("tree_sitter-v2").is_ok());
        assert!(validate_language_id(&"a".repeat(64)).is_ok());
        for bad in ["", "../rust", "Rust", "1go", "a/b", "a.b", &"a".repeat(65)] {
            assert!(
                matches!(
                    validate_language_id(bad),
                    Err(AstRegistryError::InvalidLanguageId(_))
                ),
                "expected invalid language id for '{bad}'"
            );
        }

        assert!(validate_wasm_grammar_bytes(&synthetic_wasm()).is_ok());
        let mut exact_wasm = synthetic_wasm();
        exact_wasm.resize(32, 0);
        assert!(validate_wasm_grammar_bytes_with_limit(&exact_wasm, 32).is_ok());
        assert!(matches!(
            validate_wasm_grammar_bytes(b"\0asm"),
            Err(AstRegistryError::InvalidWasm(_))
        ));
        assert!(matches!(
            validate_wasm_grammar_bytes(b"NOT_WASM_1234"),
            Err(AstRegistryError::InvalidWasm(_))
        ));
        let mut oversized = exact_wasm;
        oversized.push(0);
        assert!(matches!(
            validate_wasm_grammar_bytes_with_limit(&oversized, 32),
            Err(AstRegistryError::SizeLimitExceeded(_))
        ));
    }

    #[tokio::test]
    async fn roundtrips_cas_and_toolchains_dir_with_backfill_and_tamper_checks() {
        let wasm = synthetic_wasm();
        let cas_dir = tempfile::tempdir().unwrap();
        let cas = Arc::new(CasStore::open(cas_dir.path()).await.unwrap());
        let toolchains = tempfile::tempdir().unwrap();

        // 1. CAS-only store/load
        let cas_only = CasGrammarCache::with_cas(Arc::clone(&cas));
        let sha = cas_only.store_wasm_grammar("kotlin", &wasm).await.unwrap();
        assert_eq!(
            cas_only.load_wasm_grammar("kotlin", &sha).await.unwrap(),
            wasm
        );
        assert!(matches!(
            cas_only.load_wasm_grammar("kotlin", &"0".repeat(64)).await,
            Err(AstRegistryError::NotFound { .. })
        ));

        // 2. toolchains_dir-only store/load (including overwrite & missing lookup) + dual cache backfill
        let tc_only = CasGrammarCache::with_toolchains_dir(toolchains.path().to_path_buf());
        let sha_tc = tc_only.store_wasm_grammar("ruby", &wasm).await.unwrap();
        assert_eq!(sha_tc, sha);
        // Re-storing over an existing regular file must succeed cleanly.
        assert_eq!(
            tc_only.store_wasm_grammar("ruby", &wasm).await.unwrap(),
            sha
        );
        // Missing grammar inside an existing `grammars/` dir returns NotFound.
        assert!(matches!(
            tc_only.load_wasm_grammar("missing_lang", &sha).await,
            Err(AstRegistryError::NotFound { .. })
        ));
        let fresh_cas_dir = tempfile::tempdir().unwrap();
        let fresh_cas = Arc::new(CasStore::open(fresh_cas_dir.path()).await.unwrap());
        let dual = CasGrammarCache::new(
            Some(Arc::clone(&fresh_cas)),
            Some(toolchains.path().to_path_buf()),
        );
        assert_eq!(dual.load_wasm_grammar("ruby", &sha).await.unwrap(), wasm);
        assert!(
            fresh_cas.get_blob(&format!("sha256:{sha}")).await.is_ok(),
            "expected CAS backfill from toolchains_dir"
        );

        // 2b. Exact-max vs over-by-one file size in read_grammar_confined_with_limit
        // (avoids allocating/hashing 32 MiB on every unit-test/mutant run).
        let mut exact_max_wasm = synthetic_wasm();
        exact_max_wasm.resize(32, 0);
        let max_sha = tc_only
            .store_wasm_grammar("exactmax", &exact_max_wasm)
            .await
            .unwrap();
        let max_filename = format!("exactmax-{max_sha}.wasm");
        assert_eq!(
            read_grammar_confined_with_limit(&toolchains.path().to_path_buf(), &max_filename, 32)
                .unwrap()
                .unwrap()
                .len(),
            32
        );
        let mut over_max_wasm = exact_max_wasm;
        over_max_wasm.push(0);
        std::fs::write(
            toolchains.path().join(GRAMMARS_SUBDIR).join(&max_filename),
            &over_max_wasm,
        )
        .unwrap();
        assert!(matches!(
            read_grammar_confined_with_limit(&toolchains.path().to_path_buf(), &max_filename, 32),
            Err(AstRegistryError::SizeLimitExceeded(_))
        ));

        // 3. Tampered file on disk fails closed with DigestMismatch
        let tampered_path = toolchains
            .path()
            .join(GRAMMARS_SUBDIR)
            .join(format!("ruby-{sha}.wasm"));
        let mut bad_wasm = wasm.clone();
        bad_wasm.push(0x99);
        std::fs::write(&tampered_path, &bad_wasm).unwrap();
        assert!(matches!(
            tc_only.load_wasm_grammar("ruby", &sha).await,
            Err(AstRegistryError::DigestMismatch { .. })
        ));

        // 4. load_into_registry returns WasmFeatureDisabled when wasm-grammars feature is off
        #[cfg(not(feature = "wasm-grammars"))]
        {
            let manifest = WasmGrammarManifest {
                language_id: "kotlin".into(),
                extensions: vec!["kt".into()],
                wasm_sha256: sha.clone(),
                public_api_scm: String::new(),
                test_integrity_scm: String::new(),
                enclosing_symbol_scm: String::new(),
            };
            let mut reg = LanguagePackRegistry::default();
            assert!(matches!(
                cas_only.load_into_registry(&manifest, &mut reg).await,
                Err(AstRegistryError::WasmFeatureDisabled { .. })
            ));
        }

        // 5. Symlinked grammars directory and grammar file are rejected
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let sym_root = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(outside.path(), sym_root.path().join(GRAMMARS_SUBDIR))
                .unwrap();
            let sym_cache = CasGrammarCache::with_toolchains_dir(sym_root.path().to_path_buf());
            assert!(matches!(
                sym_cache.store_wasm_grammar("zig", &wasm).await,
                Err(AstRegistryError::PathViolation(_))
            ));

            let file_root = tempfile::tempdir().unwrap();
            let grammars = file_root.path().join(GRAMMARS_SUBDIR);
            std::fs::create_dir_all(&grammars).unwrap();
            let ext_file = outside.path().join("ext.wasm");
            std::fs::write(&ext_file, &wasm).unwrap();
            std::os::unix::fs::symlink(&ext_file, grammars.join(format!("zig-{sha}.wasm")))
                .unwrap();
            let file_cache = CasGrammarCache::with_toolchains_dir(file_root.path().to_path_buf());
            assert!(matches!(
                file_cache.store_wasm_grammar("zig", &wasm).await,
                Err(AstRegistryError::PathViolation(_))
            ));
            assert!(matches!(
                file_cache.load_wasm_grammar("zig", &sha).await,
                Err(AstRegistryError::PathViolation(_))
            ));

            // Non-NotFound I/O errors from symlink_metadata must propagate instead of being masked.
            // Skip if running as root (uid 0 bypasses directory mode 0o400).
            let is_root = std::env::var("EUID").ok().as_deref() == Some("0")
                || std::fs::metadata("/proc/self")
                    .map(|m| {
                        use std::os::unix::fs::MetadataExt;
                        m.uid() == 0
                    })
                    .unwrap_or(false);
            if !is_root {
                use std::os::unix::fs::PermissionsExt;
                // Mode 0o400 allows opening the directory handle while denying fstatat/lookup (PermissionDenied).
                let locked_root = tempfile::tempdir().unwrap();
                std::fs::set_permissions(
                    locked_root.path(),
                    std::fs::Permissions::from_mode(0o400),
                )
                .unwrap();
                let locked_cache =
                    CasGrammarCache::with_toolchains_dir(locked_root.path().to_path_buf());
                let locked_load = locked_cache.load_wasm_grammar("zig", &sha).await;
                std::fs::set_permissions(
                    locked_root.path(),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap();
                assert!(matches!(locked_load, Err(AstRegistryError::Io(_))));

                let locked_gram_root = tempfile::tempdir().unwrap();
                let locked_gram = locked_gram_root.path().join(GRAMMARS_SUBDIR);
                std::fs::create_dir_all(&locked_gram).unwrap();
                std::fs::set_permissions(&locked_gram, std::fs::Permissions::from_mode(0o400))
                    .unwrap();
                let lg_cache =
                    CasGrammarCache::with_toolchains_dir(locked_gram_root.path().to_path_buf());
                let lg_write = lg_cache.store_wasm_grammar("zig", &wasm).await;
                let lg_read = lg_cache.load_wasm_grammar("zig", &sha).await;
                std::fs::set_permissions(&locked_gram, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert!(matches!(lg_write, Err(AstRegistryError::Io(_))));
                assert!(matches!(lg_read, Err(AstRegistryError::Io(_))));

                // Read-only parent directory must surface PermissionDenied from create_dir (not NotFound).
                let ro_root = tempfile::tempdir().unwrap();
                std::fs::set_permissions(ro_root.path(), std::fs::Permissions::from_mode(0o555))
                    .unwrap();
                let ro_cache = CasGrammarCache::with_toolchains_dir(ro_root.path().to_path_buf());
                let ro_write = ro_cache.store_wasm_grammar("zig", &wasm).await;
                std::fs::set_permissions(ro_root.path(), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert!(matches!(
                    ro_write,
                    Err(AstRegistryError::Io(ref e))
                        if e.kind() == std::io::ErrorKind::PermissionDenied
                ));
            }
        }
    }

    #[test]
    fn issue_425_write_grammar_atomic_handles_concurrent_writers_without_tmp_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path().to_path_buf();
        let payload = Arc::new(b"\0asm\x01\0\0\0concurrent".to_vec());
        let filename = "zig-concurrent.wasm";
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let dp = dir_path.clone();
                let bytes = Arc::clone(&payload);
                std::thread::spawn(move || write_grammar_atomic(&dp, filename, &bytes))
            })
            .collect();
        for h in handles {
            h.join()
                .unwrap()
                .expect("concurrent atomic write must succeed");
        }
        let grammars_dir = dir_path.join(GRAMMARS_SUBDIR);
        let final_bytes = std::fs::read(grammars_dir.join(filename)).unwrap();
        assert_eq!(final_bytes, *payload);
        let leftover_tmps: Vec<_> = std::fs::read_dir(&grammars_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "unexpected leftover .tmp files: {leftover_tmps:?}"
        );
    }
}
