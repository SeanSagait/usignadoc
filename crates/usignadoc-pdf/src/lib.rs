#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use lopdf::content::{Content, Operation};
use lopdf::{Document, Object, Stream, dictionary};
use ml_dsa::{B32, EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use thiserror::Error;
use usignadoc_core::{AuditEntry, SignatureField, Signer};

pub type Result<T> = std::result::Result<T, PdfError>;

const SEAL_CONTEXT: &[u8] = b"usignadoc-seal-v1";
const SEAL_CLASSICAL_DOMAIN: &[u8] = b"usignadoc-seal-classical-v1";
const SEAL_PQC_DOMAIN: &[u8] = b"usignadoc-seal-pqc-v1";
const PQC_BIND_DOMAIN: &[u8] = b"usignadoc-pqc-bind-v1";
const PQC_ALG_ID: &str = "ML-DSA-65-FIPS204";
const CLASSICAL_ALG_ID: &str = "Ed25519-SHA384";
const BYTERANGE_PLACEHOLDER: &str = "[0000000000 0000000000 0000000000 0000000000]";

#[derive(Debug, Error)]
pub enum PdfError {
    #[error("pdf parse or write error: {0}")]
    Lopdf(#[from] lopdf::Error),

    #[error("invalid pdf: {0}")]
    InvalidPdf(String),

    #[error("cryptographic seal verification failed: {0}")]
    SealVerification(String),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid signing key format: {0}")]
    InvalidKey(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfInfo {
    pub page_count: u32,
}

/// Hybrid classical (Ed25519) + post-quantum (NIST FIPS 204 ML-DSA-65) signing keypair.
pub struct HybridSigningKey {
    pub classical: EdSigningKey,
    pub pqc: MlSigningKey<MlDsa65>,
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridSigningKey")
            .field("classical_alg", &CLASSICAL_ALG_ID)
            .field("pqc_alg", &PQC_ALG_ID)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealMetadata {
    pub algorithm: String,
    pub classical_algorithm: String,
    pub pqc_algorithm: String,
    pub classical_public_key_hex: String,
    pub pqc_key_binding_sha384: String,
    pub audit_root_hash: String,
    pub sealed_at: String,
    pub classical_byterange: [usize; 4],
    pub pqc_byterange: [usize; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClassicalSigEnvelope {
    alg: String,
    public_key_hex: String,
    signature_hex: String,
    audit_root_hash: String,
    pqc_alg: String,
    pqc_key_binding_sha384: String,
    sealed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PqcSigEnvelope {
    alg: String,
    public_key_hex: String,
    signature_hex: String,
    audit_root_hash: String,
    sealed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedHybridKey {
    classical_seed_hex: String,
    pqc_seed_hex: String,
}

/// Generate a fresh Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204) signing keypair.
pub fn generate_signing_key() -> HybridSigningKey {
    let mut csprng = rand::rngs::OsRng;
    let classical = EdSigningKey::generate(&mut csprng);
    let mut seed_bytes = [0u8; 32];
    csprng.fill_bytes(&mut seed_bytes);
    let seed = B32::from(seed_bytes);
    let pqc = MlSigningKey::<MlDsa65>::from_seed(&seed);
    HybridSigningKey { classical, pqc }
}

fn load_signing_key_from_path(path: &Path) -> Result<HybridSigningKey> {
    let raw = fs::read_to_string(path)?;
    let persisted: PersistedHybridKey = serde_json::from_str(&raw)?;
    let classical_bytes: [u8; 32] = hex::decode(&persisted.classical_seed_hex)
        .map_err(|e| PdfError::InvalidKey(format!("bad classical seed hex: {e}")))?
        .try_into()
        .map_err(|_| PdfError::InvalidKey("classical seed must be 32 bytes".to_string()))?;
    let pqc_bytes: [u8; 32] = hex::decode(&persisted.pqc_seed_hex)
        .map_err(|e| PdfError::InvalidKey(format!("bad pqc seed hex: {e}")))?
        .try_into()
        .map_err(|_| PdfError::InvalidKey("pqc seed must be 32 bytes".to_string()))?;
    let classical = EdSigningKey::from_bytes(&classical_bytes);
    let pqc = MlSigningKey::<MlDsa65>::from_seed(&B32::from(pqc_bytes));
    Ok(HybridSigningKey { classical, pqc })
}

/// Load a persistent Hybrid Ed25519 + ML-DSA-65 signing keypair from `path`,
/// or generate and save a new one as JSON if the file does not exist yet.
pub fn load_or_generate_signing_key(path: impl AsRef<Path>) -> Result<HybridSigningKey> {
    let path = path.as_ref();
    match load_signing_key_from_path(path) {
        Ok(key) => return Ok(key),
        Err(PdfError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let mut csprng = rand::rngs::OsRng;
    let mut classical_bytes = [0u8; 32];
    let mut pqc_bytes = [0u8; 32];
    csprng.fill_bytes(&mut classical_bytes);
    csprng.fill_bytes(&mut pqc_bytes);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let persisted = PersistedHybridKey {
        classical_seed_hex: hex::encode(classical_bytes),
        pqc_seed_hex: hex::encode(pqc_bytes),
    };
    let json = serde_json::to_string_pretty(&persisted)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    match opts.open(path) {
        Ok(mut file) => {
            file.write_all(json.as_bytes())?;
            let classical = EdSigningKey::from_bytes(&classical_bytes);
            let pqc = MlSigningKey::<MlDsa65>::from_seed(&B32::from(pqc_bytes));
            Ok(HybridSigningKey { classical, pqc })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_signing_key_from_path(path),
        Err(e) => Err(PdfError::Io(e)),
    }
}

/// Generate a minimal valid single-page PDF in pure Rust (great for demos and tests).
pub fn create_sample_pdf(title: &str, body_lines: &[&str]) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let mut ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Tf", vec!["F1".into(), 18.into()]),
        Operation::new("Td", vec![50.into(), 750.into()]),
        Operation::new("Tj", vec![Object::string_literal(title)]),
        Operation::new("Tf", vec!["F1".into(), 12.into()]),
        Operation::new("Td", vec![0.into(), (-28).into()]),
    ];

    for line in body_lines {
        ops.push(Operation::new("Tj", vec![Object::string_literal(*line)]));
        ops.push(Operation::new("Td", vec![0.into(), (-18).into()]));
    }
    ops.push(Operation::new("ET", vec![]));

    let content = Content { operations: ops };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode()?));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
    });
    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.compress();

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to serialize pdf: {e}")))?;
    Ok(out)
}

/// Validate that bytes represent a readable PDF and return its page count.
pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInfo> {
    let doc = Document::load_mem(bytes)?;
    let page_count = doc.get_pages().len() as u32;
    if page_count == 0 {
        return Err(PdfError::InvalidPdf("PDF has zero pages".to_string()));
    }
    Ok(PdfInfo { page_count })
}

/// Domain-separated, length-prefixed SHA-384 digest (192-bit collision resistance,
/// matching ML-DSA-65's NIST Category 3 security level).
fn compute_byterange_digest(
    domain: &[u8],
    part1: &[u8],
    part2: &[u8],
    audit_root: &str,
    extra_binding: &[u8],
) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(domain);
    hasher.update((part1.len() as u64).to_be_bytes());
    hasher.update(part1);
    hasher.update((part2.len() as u64).to_be_bytes());
    hasher.update(part2);
    hasher.update((audit_root.len() as u64).to_be_bytes());
    hasher.update(audit_root.as_bytes());
    hasher.update((extra_binding.len() as u64).to_be_bytes());
    hasher.update(extra_binding);
    let out = hasher.finalize();
    let mut arr = [0u8; 48];
    arr.copy_from_slice(&out);
    arr
}

fn compute_pqc_key_binding(pqc_alg: &str, pqc_pubkey_bytes: &[u8]) -> String {
    let mut hasher = Sha384::new();
    hasher.update(PQC_BIND_DOMAIN);
    hasher.update((pqc_alg.len() as u64).to_be_bytes());
    hasher.update(pqc_alg.as_bytes());
    hasher.update((pqc_pubkey_bytes.len() as u64).to_be_bytes());
    hasher.update(pqc_pubkey_bytes);
    hex::encode(hasher.finalize())
}

/// Append a real PDF incremental update containing a `/Type /Sig` object with
/// `/ByteRange` and `/Contents <hex>`, then invoke `sign_fn` over the exact ByteRange slices.
fn append_sig_incremental_update<F>(
    pdf: &mut Vec<u8>,
    obj_num: u32,
    subfilter: &str,
    contents_byte_capacity: usize,
    sign_fn: F,
) -> Result<[usize; 4]>
where
    F: FnOnce(&[u8], &[u8]) -> Result<Vec<u8>>,
{
    let hex_len = contents_byte_capacity * 2;
    let zeros = "0".repeat(hex_len);

    let block_prefix = format!(
        "\n{obj_num} 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /{subfilter} /ByteRange "
    );
    let block_mid = " /Contents <";
    let block_suffix = "> >>\nendobj\n%%EOF\n";

    pdf.extend_from_slice(block_prefix.as_bytes());
    let br_start = pdf.len();
    pdf.extend_from_slice(BYTERANGE_PLACEHOLDER.as_bytes());
    pdf.extend_from_slice(block_mid.as_bytes());
    let lt_pos = pdf.len() - 1; // index of '<'
    let hex_start = pdf.len();
    pdf.extend_from_slice(zeros.as_bytes());
    let gt_pos = pdf.len(); // index of '>'
    pdf.extend_from_slice(block_suffix.as_bytes());

    let after_gt = gt_pos + 1;
    let tail_len = pdf.len() - after_gt;
    let br = [0usize, lt_pos, after_gt, tail_len];

    let br_str = format!("[{} {} {} {}]", br[0], br[1], br[2], br[3]);
    if br_str.len() > BYTERANGE_PLACEHOLDER.len() {
        return Err(PdfError::InvalidPdf("ByteRange exceeds placeholder width".to_string()));
    }
    let padded_br = format!("{:<width$}", br_str, width = BYTERANGE_PLACEHOLDER.len());
    pdf[br_start..br_start + BYTERANGE_PLACEHOLDER.len()].copy_from_slice(padded_br.as_bytes());

    let payload = sign_fn(&pdf[0..lt_pos], &pdf[after_gt..])?;
    if payload.len() > contents_byte_capacity {
        return Err(PdfError::InvalidPdf(format!(
            "signature payload ({} bytes) exceeds /Contents capacity ({contents_byte_capacity} bytes)",
            payload.len()
        )));
    }
    let encoded_hex = hex::encode(&payload);
    pdf[hex_start..hex_start + encoded_hex.len()].copy_from_slice(encoded_hex.as_bytes());

    Ok(br)
}

/// Append a Completion & Audit Certificate page, then seal the PDF with two sequential
/// `/Type /Sig` `/ByteRange` incremental updates:
/// 1. Classical Ed25519 signature committing to `SHA-384(ByteRange || audit_root || pqc_key_binding)`.
/// 2. Post-Quantum NIST FIPS 204 ML-DSA-65 signature covering the entire Update 1 PDF.
pub fn seal_pdf(
    original_pdf: &[u8],
    envelope_title: &str,
    signers: &[Signer],
    fields: &[SignatureField],
    audit_entries: &[AuditEntry],
    signing_key: &HybridSigningKey,
) -> Result<(Vec<u8>, SealMetadata)> {
    let mut doc = Document::load_mem(original_pdf)?;

    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });

    let audit_root = audit_entries
        .last()
        .map(|e| e.entry_hash.clone())
        .unwrap_or_else(|| usignadoc_core::audit::GENESIS_HASH.to_string());
    let sealed_at = Utc::now().to_rfc3339();

    let mut ops = vec![
        Operation::new("BT", vec![]),
        Operation::new("Tf", vec!["F1".into(), 16.into()]),
        Operation::new("Td", vec![50.into(), 750.into()]),
        Operation::new(
            "Tj",
            vec![Object::string_literal(
                "Usignadoc Completion & Hybrid PQC Audit Certificate",
            )],
        ),
        Operation::new("Tf", vec!["F1".into(), 11.into()]),
        Operation::new("Td", vec![0.into(), (-26).into()]),
        Operation::new(
            "Tj",
            vec![Object::string_literal(format!(
                "Document: {envelope_title}"
            ))],
        ),
        Operation::new("Td", vec![0.into(), (-18).into()]),
        Operation::new(
            "Tj",
            vec![Object::string_literal(format!("Sealed At: {sealed_at}"))],
        ),
        Operation::new("Td", vec![0.into(), (-18).into()]),
        Operation::new(
            "Tj",
            vec![Object::string_literal(
                "Seal Scheme: Two-Field Hybrid (Ed25519 + NIST FIPS 204 ML-DSA-65)",
            )],
        ),
        Operation::new("Td", vec![0.into(), (-18).into()]),
        Operation::new(
            "Tj",
            vec![Object::string_literal(format!(
                "Audit Chain Root: {audit_root}"
            ))],
        ),
        Operation::new("Td", vec![0.into(), (-24).into()]),
        Operation::new("Tj", vec![Object::string_literal("Signers:")]),
        Operation::new("Td", vec![0.into(), (-16).into()]),
    ];

    for signer in signers {
        let signed_str = signer
            .signed_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "pending".to_string());
        let line = format!(
            "- {} <{}> [{}] signed_at={}",
            signer.name,
            signer.email,
            signer.status.as_str(),
            signed_str
        );
        ops.push(Operation::new("Tj", vec![Object::string_literal(line)]));
        ops.push(Operation::new("Td", vec![0.into(), (-15).into()]));
    }

    ops.push(Operation::new("Td", vec![0.into(), (-10).into()]));
    ops.push(Operation::new(
        "Tj",
        vec![Object::string_literal("Completed Fields:")],
    ));
    ops.push(Operation::new("Td", vec![0.into(), (-16).into()]));

    for field in fields {
        let val = field.value.as_deref().unwrap_or("(empty)");
        let line = format!("- Page {} [{}]: {}", field.page, field.kind.as_str(), val);
        ops.push(Operation::new("Tj", vec![Object::string_literal(line)]));
        ops.push(Operation::new("Td", vec![0.into(), (-14).into()]));
    }
    ops.push(Operation::new("ET", vec![]));

    let content = Content { operations: ops };
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode()?));

    let catalog = doc.catalog()?.clone();
    let pages_id = catalog.get(b"Pages")?.as_reference()?;

    let cert_page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => content_id,
    });

    if let Ok(Object::Dictionary(pages_dict)) = doc.get_object_mut(pages_id) {
        if let Ok(Object::Array(kids)) = pages_dict.get_mut(b"Kids") {
            kids.push(cert_page_id.into());
        }
        let new_count = pages_dict
            .get(b"Count")
            .and_then(Object::as_i64)
            .unwrap_or(1)
            + 1;
        pages_dict.set("Count", new_count);
    }

    let next_obj_num = doc.max_id + 1;
    let mut sealed_bytes = Vec::new();
    doc.save_to(&mut sealed_bytes)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to serialize pre-seal pdf: {e}")))?;

    let pqc_vk_encoded = signing_key.pqc.expanded_key().verifying_key().encode();
    let pqc_vk_bytes: &[u8] = pqc_vk_encoded.as_ref();
    let pqc_key_binding = compute_pqc_key_binding(PQC_ALG_ID, pqc_vk_bytes);
    let classical_vk_hex = hex::encode(signing_key.classical.verifying_key().to_bytes());

    // Incremental Update 1: Classical Ed25519 /Sig committing to pqc_key_binding
    let classical_br = append_sig_incremental_update(
        &mut sealed_bytes,
        next_obj_num,
        "usignadoc.classical.v1",
        2048,
        |part1, part2| {
            let digest = compute_byterange_digest(
                SEAL_CLASSICAL_DOMAIN,
                part1,
                part2,
                &audit_root,
                pqc_key_binding.as_bytes(),
            );
            let sig: EdSignature = signing_key.classical.sign(&digest);
            let env = ClassicalSigEnvelope {
                alg: CLASSICAL_ALG_ID.to_string(),
                public_key_hex: classical_vk_hex.clone(),
                signature_hex: hex::encode(sig.to_bytes()),
                audit_root_hash: audit_root.clone(),
                pqc_alg: PQC_ALG_ID.to_string(),
                pqc_key_binding_sha384: pqc_key_binding.clone(),
                sealed_at: sealed_at.clone(),
            };
            Ok(serde_json::to_vec(&env)?)
        },
    )?;

    // Incremental Update 2: Post-Quantum ML-DSA-65 /Sig covering the entire Update 1 PDF
    let pqc_br = append_sig_incremental_update(
        &mut sealed_bytes,
        next_obj_num + 1,
        "usignadoc.pqc.mldsa65.v1",
        16384,
        |part1, part2| {
            let digest = compute_byterange_digest(SEAL_PQC_DOMAIN, part1, part2, &audit_root, &[]);
            let sig = signing_key
                .pqc
                .expanded_key()
                .sign_deterministic(&digest, SEAL_CONTEXT)
                .map_err(|_| PdfError::SealVerification("ML-DSA-65 signing failed".to_string()))?;
            let sig_encoded = sig.encode();
            let env = PqcSigEnvelope {
                alg: PQC_ALG_ID.to_string(),
                public_key_hex: hex::encode(pqc_vk_bytes),
                signature_hex: hex::encode(sig_encoded.as_slice()),
                audit_root_hash: audit_root.clone(),
                sealed_at: sealed_at.clone(),
            };
            Ok(serde_json::to_vec(&env)?)
        },
    )?;

    let meta = SealMetadata {
        algorithm: "Hybrid-TwoField-Ed25519-ML-DSA-65-SHA384-v1".to_string(),
        classical_algorithm: CLASSICAL_ALG_ID.to_string(),
        pqc_algorithm: PQC_ALG_ID.to_string(),
        classical_public_key_hex: classical_vk_hex,
        pqc_key_binding_sha384: pqc_key_binding,
        audit_root_hash: audit_root,
        sealed_at,
        classical_byterange: classical_br,
        pqc_byterange: pqc_br,
    };

    Ok((sealed_bytes, meta))
}

#[derive(Debug)]
struct ParsedSigBlock {
    subfilter: String,
    byterange: [usize; 4],
    lt_pos: usize,
    gt_pos: usize,
    payload: Vec<u8>,
}

fn find_sig_blocks(pdf: &[u8]) -> Result<Vec<ParsedSigBlock>> {
    let needle = b"/Type /Sig /Filter /Adobe.PPKLite /SubFilter /";
    let mut blocks = Vec::new();
    let mut search_from = 0usize;

    while let Some(rel) = pdf[search_from..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let start = search_from + rel + needle.len();
        let rest = &pdf[start..];
        let subfilter_end = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| PdfError::SealVerification("malformed /SubFilter".to_string()))?;
        let subfilter = String::from_utf8_lossy(&rest[..subfilter_end]).into_owned();

        let br_marker = b"/ByteRange [";
        let br_rel = rest
            .windows(br_marker.len())
            .position(|w| w == br_marker)
            .ok_or_else(|| PdfError::SealVerification("missing /ByteRange".to_string()))?;
        let br_num_start = br_rel + br_marker.len();
        let br_close = rest[br_num_start..]
            .iter()
            .position(|&b| b == b']')
            .ok_or_else(|| PdfError::SealVerification("unterminated /ByteRange".to_string()))?;
        let br_str = String::from_utf8_lossy(&rest[br_num_start..br_num_start + br_close]);
        let nums: Vec<usize> = br_str
            .split_whitespace()
            .map(|n| {
                n.parse::<usize>()
                    .map_err(|_| PdfError::SealVerification("bad /ByteRange integer".to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        if nums.len() != 4 {
            return Err(PdfError::SealVerification("/ByteRange must have 4 integers".to_string()));
        }
        let byterange = [nums[0], nums[1], nums[2], nums[3]];

        let contents_marker = b"/Contents <";
        let c_rel = rest
            .windows(contents_marker.len())
            .position(|w| w == contents_marker)
            .ok_or_else(|| PdfError::SealVerification("missing /Contents".to_string()))?;
        let hex_start = c_rel + contents_marker.len();
        let hex_end = rest[hex_start..]
            .iter()
            .position(|&b| b == b'>')
            .ok_or_else(|| PdfError::SealVerification("unterminated /Contents".to_string()))?;
        let hex_slice = &rest[hex_start..hex_start + hex_end];
        let raw_bytes = hex::decode(hex_slice)
            .map_err(|e| PdfError::SealVerification(format!("bad /Contents hex: {e}")))?;
        let trimmed_len = raw_bytes
            .iter()
            .rposition(|&b| b != 0)
            .map(|i| i + 1)
            .unwrap_or(0);

        let lt_pos = start + hex_start - 1;
        let gt_pos = start + hex_start + hex_end;

        blocks.push(ParsedSigBlock {
            subfilter,
            byterange,
            lt_pos,
            gt_pos,
            payload: raw_bytes[..trimmed_len].to_vec(),
        });

        search_from = gt_pos;
    }

    Ok(blocks)
}

fn slice_byterange(pdf: &[u8], br: [usize; 4]) -> Result<(&[u8], &[u8])> {
    let end1 = br[0]
        .checked_add(br[1])
        .ok_or_else(|| PdfError::SealVerification("ByteRange overflow".to_string()))?;
    let end2 = br[2]
        .checked_add(br[3])
        .ok_or_else(|| PdfError::SealVerification("ByteRange overflow".to_string()))?;
    if end1 > pdf.len() || end2 > pdf.len() || end1 > br[2] {
        return Err(PdfError::SealVerification("ByteRange out of bounds".to_string()));
    }
    Ok((&pdf[br[0]..end1], &pdf[br[2]..end2]))
}

fn validate_sig_byterange(block: &ParsedSigBlock, label: &str) -> Result<()> {
    let expected_after_gt = block
        .gt_pos
        .checked_add(1)
        .ok_or_else(|| PdfError::SealVerification(format!("{label} ByteRange overflow")))?;
    if block.byterange[0] != 0
        || block.byterange[1] != block.lt_pos
        || block.byterange[2] != expected_after_gt
    {
        return Err(PdfError::SealVerification(format!(
            "{label} ByteRange has unauthenticated gap around /Contents"
        )));
    }
    Ok(())
}

/// Fail-closed hybrid verifier:
/// 1. Verifies Update 1 (Classical Ed25519) over its exact `/ByteRange`.
/// 2. Enforces anti-strip protection: because Update 1 commits to `pqc_key_binding_sha384`,
///    verification FAILS CLOSED if Update 2 (ML-DSA-65) is missing, if Update 2 does not
///    cover Update 1, if its public key does not match the bound hash, or if ML-DSA-65 fails.
pub fn verify_pdf_seal(sealed_pdf: &[u8]) -> Result<SealMetadata> {
    verify_pdf_seal_inner(sealed_pdf, None)
}

/// Fail-closed hybrid verifier that additionally pins both the expected classical (Ed25519)
/// and post-quantum (ML-DSA-65) public keys from `expected_key`.
pub fn verify_pdf_seal_with_key(
    sealed_pdf: &[u8],
    expected_key: &HybridSigningKey,
) -> Result<SealMetadata> {
    verify_pdf_seal_inner(sealed_pdf, Some(expected_key))
}

fn verify_pdf_seal_inner(
    sealed_pdf: &[u8],
    expected_key: Option<&HybridSigningKey>,
) -> Result<SealMetadata> {
    let blocks = find_sig_blocks(sealed_pdf)?;
    let classical_blocks: Vec<&ParsedSigBlock> = blocks
        .iter()
        .filter(|b| b.subfilter == "usignadoc.classical.v1")
        .collect();
    if classical_blocks.is_empty() {
        return Err(PdfError::SealVerification(
            "missing classical /Sig block".to_string(),
        ));
    }
    if classical_blocks.len() > 1 {
        return Err(PdfError::SealVerification(
            "duplicate classical /Sig blocks".to_string(),
        ));
    }
    let classical_block = classical_blocks[0];
    validate_sig_byterange(classical_block, "classical")?;

    let c_env: ClassicalSigEnvelope = serde_json::from_slice(&classical_block.payload)?;
    if c_env.alg != CLASSICAL_ALG_ID {
        return Err(PdfError::SealVerification(format!(
            "unexpected classical algorithm: {}",
            c_env.alg
        )));
    }
    let (c_p1, c_p2) = slice_byterange(sealed_pdf, classical_block.byterange)?;
    let c_digest = compute_byterange_digest(
        SEAL_CLASSICAL_DOMAIN,
        c_p1,
        c_p2,
        &c_env.audit_root_hash,
        c_env.pqc_key_binding_sha384.as_bytes(),
    );

    let c_pub_bytes: [u8; 32] = hex::decode(&c_env.public_key_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad classical pubkey: {e}")))?
        .try_into()
        .map_err(|_| PdfError::SealVerification("classical pubkey must be 32 bytes".to_string()))?;
    if let Some(key) = expected_key
        && c_pub_bytes != key.classical.verifying_key().to_bytes()
    {
        return Err(PdfError::SealVerification(
            "classical public key does not match pinned signing key".to_string(),
        ));
    }
    let c_sig_bytes: [u8; 64] = hex::decode(&c_env.signature_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad classical sig: {e}")))?
        .try_into()
        .map_err(|_| PdfError::SealVerification("classical sig must be 64 bytes".to_string()))?;

    let c_vk = EdVerifyingKey::from_bytes(&c_pub_bytes)
        .map_err(|e| PdfError::SealVerification(format!("invalid ed25519 key: {e}")))?;
    let c_sig = EdSignature::from_bytes(&c_sig_bytes);
    c_vk.verify(&c_digest, &c_sig)
        .map_err(|e| PdfError::SealVerification(format!("classical signature invalid: {e}")))?;

    // Fail-closed anti-strip check: classical signature commits to PQC key binding
    if c_env.pqc_key_binding_sha384.is_empty() {
        return Err(PdfError::SealVerification("missing PQC key binding".to_string()));
    }

    let pqc_blocks: Vec<&ParsedSigBlock> = blocks
        .iter()
        .filter(|b| b.subfilter == "usignadoc.pqc.mldsa65.v1")
        .collect();
    if pqc_blocks.is_empty() {
        return Err(PdfError::SealVerification(
            "PQC downgrade/strip detected: classical signature is bound to ML-DSA-65, but PQC /Sig block is missing".to_string(),
        ));
    }
    if pqc_blocks.len() > 1 {
        return Err(PdfError::SealVerification(
            "duplicate PQC /Sig blocks".to_string(),
        ));
    }
    let pqc_block = pqc_blocks[0];
    validate_sig_byterange(pqc_block, "PQC")?;

    // Validate PQC ByteRange bounds with checked_add before computing endpoints
    let (p_p1, p_p2) = slice_byterange(sealed_pdf, pqc_block.byterange)?;

    // Ensure PQC incremental update covers the entire classical update and reaches EOF
    let classical_end = classical_block.byterange[2]
        .checked_add(classical_block.byterange[3])
        .ok_or_else(|| PdfError::SealVerification("classical ByteRange overflow".to_string()))?;
    let pqc_end = pqc_block.byterange[2]
        .checked_add(pqc_block.byterange[3])
        .ok_or_else(|| PdfError::SealVerification("PQC ByteRange overflow".to_string()))?;
    if pqc_block.byterange[1] < classical_end {
        return Err(PdfError::SealVerification(
            "PQC ByteRange does not cover classical signature update".to_string(),
        ));
    }
    if pqc_end != sealed_pdf.len() {
        return Err(PdfError::SealVerification(
            "trailing unauthenticated bytes after PQC signature".to_string(),
        ));
    }

    let p_env: PqcSigEnvelope = serde_json::from_slice(&pqc_block.payload)?;
    if p_env.alg != PQC_ALG_ID {
        return Err(PdfError::SealVerification(format!(
            "unexpected PQC algorithm: {}",
            p_env.alg
        )));
    }
    if c_env.pqc_alg != p_env.alg
        || c_env.audit_root_hash != p_env.audit_root_hash
        || c_env.sealed_at != p_env.sealed_at
    {
        return Err(PdfError::SealVerification(
            "classical and PQC signature envelopes disagree on metadata".to_string(),
        ));
    }

    let p_pub_bytes = hex::decode(&p_env.public_key_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad PQC pubkey hex: {e}")))?;
    if let Some(key) = expected_key {
        let expected_pqc_vk = key.pqc.expanded_key().verifying_key().encode();
        if p_pub_bytes.as_slice() != expected_pqc_vk.as_slice() {
            return Err(PdfError::SealVerification(
                "PQC public key does not match pinned signing key".to_string(),
            ));
        }
    }
    let recomputed_binding = compute_pqc_key_binding(&p_env.alg, &p_pub_bytes);
    if recomputed_binding != c_env.pqc_key_binding_sha384 {
        return Err(PdfError::SealVerification(
            "PQC public key does not match classical key-binding hash".to_string(),
        ));
    }

    let p_vk_encoded = EncodedVerifyingKey::<MlDsa65>::try_from(p_pub_bytes.as_slice())
        .map_err(|_| PdfError::SealVerification("invalid ML-DSA-65 pubkey length".to_string()))?;
    let p_vk = MlVerifyingKey::<MlDsa65>::decode(&p_vk_encoded);

    let p_sig_bytes = hex::decode(&p_env.signature_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad PQC sig hex: {e}")))?;
    let p_sig_encoded = EncodedSignature::<MlDsa65>::try_from(p_sig_bytes.as_slice())
        .map_err(|_| PdfError::SealVerification("invalid ML-DSA-65 signature length".to_string()))?;
    let p_sig = MlSignature::<MlDsa65>::decode(&p_sig_encoded)
        .ok_or_else(|| PdfError::SealVerification("malformed ML-DSA-65 signature".to_string()))?;

    let p_digest = compute_byterange_digest(SEAL_PQC_DOMAIN, p_p1, p_p2, &p_env.audit_root_hash, &[]);

    if !p_vk.verify_with_context(&p_digest, SEAL_CONTEXT, &p_sig) {
        return Err(PdfError::SealVerification(
            "ML-DSA-65 post-quantum signature verification failed".to_string(),
        ));
    }

    Ok(SealMetadata {
        algorithm: "Hybrid-TwoField-Ed25519-ML-DSA-65-SHA384-v1".to_string(),
        classical_algorithm: c_env.alg,
        pqc_algorithm: p_env.alg,
        classical_public_key_hex: c_env.public_key_hex,
        pqc_key_binding_sha384: c_env.pqc_key_binding_sha384,
        audit_root_hash: c_env.audit_root_hash,
        sealed_at: c_env.sealed_at,
        classical_byterange: classical_block.byterange,
        pqc_byterange: pqc_block.byterange,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use usignadoc_core::{AuditAction, FieldKind, SignerStatus, audit::GENESIS_HASH};
    use uuid::Uuid;

    fn make_sealed_fixture() -> (Vec<u8>, SealMetadata) {
        let pdf = create_sample_pdf(
            "Master Services Agreement",
            &["This agreement is entered into between Client and Vendor."],
        )
        .unwrap();
        let env_id = Uuid::new_v4();
        let signer_id = Uuid::new_v4();
        let signer = Signer {
            id: signer_id,
            envelope_id: env_id,
            name: "Jane Doe".to_string(),
            email: "jane@example.com".to_string(),
            role: "Client".to_string(),
            signing_token: "tok".to_string(),
            status: SignerStatus::Signed,
            signed_at: Some(Utc::now()),
            ip_address: Some("127.0.0.1".to_string()),
            user_agent: None,
        };
        let field = SignatureField {
            id: Uuid::new_v4(),
            envelope_id: env_id,
            signer_id,
            page: 1,
            x: 100.0,
            y: 200.0,
            width: 180.0,
            height: 40.0,
            kind: FieldKind::Signature,
            value: Some("/s/ Jane Doe".to_string()),
        };
        let audit = AuditEntry::new(
            env_id,
            1,
            "jane@example.com",
            AuditAction::SignerSigned,
            "{}",
            GENESIS_HASH,
        );
        let key = generate_signing_key();
        seal_pdf(&pdf, "MSA", &[signer], &[field], &[audit], &key).unwrap()
    }

    #[test]
    fn hybrid_pqc_seal_and_verify_roundtrip() {
        let (sealed, meta) = make_sealed_fixture();
        let verified = verify_pdf_seal(&sealed).unwrap();
        assert_eq!(verified.pqc_key_binding_sha384, meta.pqc_key_binding_sha384);
        assert_eq!(verified.audit_root_hash, meta.audit_root_hash);
        assert_eq!(verified.pqc_algorithm, "ML-DSA-65-FIPS204");
    }

    #[test]
    fn stripping_pqc_incremental_update_fails_closed() {
        let (sealed, meta) = make_sealed_fixture();
        // Truncate right after Update 1 (stripping the ML-DSA-65 incremental update)
        let after_classical = meta.classical_byterange[2] + meta.classical_byterange[3];
        let stripped = &sealed[..after_classical];
        let err = verify_pdf_seal(stripped).unwrap_err();
        assert!(err.to_string().contains("PQC downgrade/strip detected"));
    }

    #[test]
    fn tampering_with_pdf_body_fails_closed() {
        let (mut sealed, _) = make_sealed_fixture();
        // Flip a byte inside the PDF body covered by both ByteRanges
        sealed[10] ^= 0xFF;
        assert!(verify_pdf_seal(&sealed).is_err());
    }

    #[test]
    fn persistent_key_load_save_roundtrip() {
        let path = std::env::temp_dir().join(format!("usignadoc-test-{}.key.json", Uuid::new_v4()));
        let key1 = load_or_generate_signing_key(&path).unwrap();
        let key2 = load_or_generate_signing_key(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            key1.classical.verifying_key().to_bytes(),
            key2.classical.verifying_key().to_bytes()
        );
        assert_eq!(
            key1.pqc.expanded_key().verifying_key().encode().as_slice(),
            key2.pqc.expanded_key().verifying_key().encode().as_slice()
        );
    }

    #[test]
    fn byterange_gap_around_contents_is_rejected() {
        let (mut sealed, meta) = make_sealed_fixture();
        // Replace the classical ByteRange with one that leaves a 1-byte gap before '<'
        let orig_br = format!(
            "[{} {} {} {}]",
            meta.classical_byterange[0],
            meta.classical_byterange[1],
            meta.classical_byterange[2],
            meta.classical_byterange[3]
        );
        let gapped_br = format!(
            "[{} {} {} {}]",
            meta.classical_byterange[0],
            meta.classical_byterange[1] - 1,
            meta.classical_byterange[2],
            meta.classical_byterange[3]
        );
        let pos = sealed
            .windows(orig_br.len())
            .position(|w| w == orig_br.as_bytes())
            .expect("classical ByteRange not found");
        let padded = format!("{:<width$}", gapped_br, width = orig_br.len());
        sealed[pos..pos + orig_br.len()].copy_from_slice(padded.as_bytes());

        let err = verify_pdf_seal(&sealed).unwrap_err();
        assert!(
            err.to_string().contains("unauthenticated gap"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn duplicate_sig_blocks_are_rejected() {
        let (mut sealed, meta) = make_sealed_fixture();
        // Append a second classical /Sig block after the sealed PDF
        let after_classical = meta.classical_byterange[2] + meta.classical_byterange[3];
        let classical_marker = b"/Type /Sig /Filter /Adobe.PPKLite /SubFilter /usignadoc.classical.v1";
        let start = sealed
            .windows(classical_marker.len())
            .position(|w| w == classical_marker)
            .expect("classical /Sig block not found");
        let dup_slice = sealed[start..after_classical].to_vec();
        sealed.extend_from_slice(&dup_slice);

        let err = verify_pdf_seal(&sealed).unwrap_err();
        assert!(
            err.to_string().contains("duplicate classical /Sig blocks"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn verify_pdf_seal_with_key_rejects_wrong_key() {
        let pdf = create_sample_pdf("Pinned Key Test", &["Body"]).unwrap();
        let env_id = Uuid::new_v4();
        let audit = AuditEntry::new(
            env_id,
            1,
            "alice@example.com",
            AuditAction::EnvelopeCreated,
            "{}",
            GENESIS_HASH,
        );
        let signing_key = generate_signing_key();
        let wrong_key = generate_signing_key();
        let (sealed, _) = seal_pdf(&pdf, "Pinned", &[], &[], &[audit], &signing_key).unwrap();

        assert!(verify_pdf_seal_with_key(&sealed, &signing_key).is_ok());
        let err = verify_pdf_seal_with_key(&sealed, &wrong_key).unwrap_err();
        assert!(
            err.to_string().contains("does not match pinned signing key"),
            "unexpected error: {err}"
        );
    }
}
