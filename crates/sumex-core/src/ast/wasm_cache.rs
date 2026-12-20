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

/// Validates that `bytes` is within `MAX_WASM_GRAMMAR_BYTES` and begins with the WASM magic header.
pub fn validate_wasm_grammar_bytes(bytes: &[u8]) -> Result<(), AstRegistryError> {
    if bytes.len() < 8 {
        return Err(AstRegistryError::InvalidWasm(format!(
            "binary too short ({} bytes; expected >= 8)",
            bytes.len()
        )));
    }
    if bytes.len() > MAX_WASM_GRAMMAR_BYTES {
        return Err(AstRegistryError::SizeLimitExceeded(format!(
            "WASM grammar exceeds {MAX_WASM_GRAMMAR_BYTES} bytes ({} bytes)",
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

fn grammar_filename(language_id: &str, digest: &Sha256Digest) -> String {
    format!("{language_id}-{}.wasm", digest.hex())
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
        Ok(meta) => {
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
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            root_dir.create_dir(GRAMMARS_SUBDIR)?;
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
    match grammars_dir.symlink_metadata(filename) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(AstRegistryError::PathViolation(format!(
                "refusing symlink at grammar path '{filename}'"
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(AstRegistryError::Io(e)),
    }
    let tmp_name = format!("{filename}.{}.tmp", std::process::id());
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut file = grammars_dir.open_with(&tmp_name, &opts)?;
    file.write_all(wasm_bytes)?;
    file.sync_all()?;
    drop(file);
    grammars_dir.rename(&tmp_name, &grammars_dir, filename)?;
    Ok(())
}

fn read_grammar_confined(
    toolchains_dir: &PathBuf,
    filename: &str,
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
    if meta.len() > (MAX_WASM_GRAMMAR_BYTES as u64) {
        return Err(AstRegistryError::SizeLimitExceeded(format!(
            "WASM grammar file '{filename}' exceeds {MAX_WASM_GRAMMAR_BYTES} bytes"
        )));
    }
    let file = grammars_dir.open(filename)?;
    let mut bytes = Vec::new();
    file.take((MAX_WASM_GRAMMAR_BYTES as u64) + 1)
        .read_to_end(&mut bytes)?;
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
            registry.push_wasm_store(store);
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
        assert!(validate_language_id("python").is_ok());
        assert!(validate_language_id("tree_sitter-v2").is_ok());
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
        assert!(matches!(
            validate_wasm_grammar_bytes(b"\0asm"),
            Err(AstRegistryError::InvalidWasm(_))
        ));
        assert!(matches!(
            validate_wasm_grammar_bytes(b"NOT_WASM_1234"),
            Err(AstRegistryError::InvalidWasm(_))
        ));
        let mut oversized = synthetic_wasm();
        oversized.resize(MAX_WASM_GRAMMAR_BYTES + 1, 0);
        assert!(matches!(
            validate_wasm_grammar_bytes(&oversized),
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

        // 2. toolchains_dir-only store/load + dual cache backfill into a fresh CAS
        let tc_only = CasGrammarCache::with_toolchains_dir(toolchains.path().to_path_buf());
        let sha_tc = tc_only.store_wasm_grammar("ruby", &wasm).await.unwrap();
        assert_eq!(sha_tc, sha);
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
        }
    }
}
