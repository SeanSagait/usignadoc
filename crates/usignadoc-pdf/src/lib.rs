#![forbid(unsafe_code)]

use chrono::Utc;
use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, Verifier, VerifyingKey};
use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Object, Stream, dictionary};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use usignadoc_core::{AuditEntry, SignatureField, Signer};

pub type Result<T> = std::result::Result<T, PdfError>;

#[derive(Debug, Error)]
pub enum PdfError {
    #[error("pdf parse or write error: {0}")]
    Lopdf(#[from] lopdf::Error),

    #[error("invalid pdf: {0}")]
    InvalidPdf(String),

    #[error("cryptographic seal verification failed: {0}")]
    SealVerification(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfInfo {
    pub page_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealMetadata {
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub payload_sha256: String,
    pub audit_root_hash: String,
    pub sealed_at: String,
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

/// Append a Completion & Audit Certificate page and attach an Ed25519
/// cryptographic digital seal (PAdES-style metadata envelope) to the PDF.
pub fn seal_pdf(
    original_pdf: &[u8],
    envelope_title: &str,
    signers: &[Signer],
    fields: &[SignatureField],
    audit_entries: &[AuditEntry],
    signing_key: &SigningKey,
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
                "Usignadoc Completion & Audit Certificate",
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
        let line = format!(
            "- Page {} [{}]: {}",
            field.page,
            field.kind.as_str(),
            val
        );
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

    // Serialize pre-seal PDF to compute canonical digest
    let mut pre_seal_bytes = Vec::new();
    doc.save_to(&mut pre_seal_bytes)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to serialize pre-seal pdf: {e}")))?;

    let mut hasher = Sha256::new();
    hasher.update(&pre_seal_bytes);
    hasher.update(audit_root.as_bytes());
    let payload_sha256 = hex::encode(hasher.finalize());

    let signature: Signature = signing_key.sign(payload_sha256.as_bytes());
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    let seal = SealMetadata {
        algorithm: "Ed25519-SHA256-Usignadoc-PAdES-v1".to_string(),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
        payload_sha256: payload_sha256.clone(),
        audit_root_hash: audit_root.clone(),
        sealed_at: sealed_at.clone(),
    };

    // Embed seal metadata in PDF Info dictionary
    let mut info = Dictionary::new();
    info.set("Producer", Object::string_literal("Usignadoc (100% Safe Rust)"));
    info.set("UsignadocSealAlg", Object::string_literal(seal.algorithm.clone()));
    info.set("UsignadocSealPubKey", Object::string_literal(seal.public_key_hex.clone()));
    info.set("UsignadocSealSig", Object::string_literal(seal.signature_hex.clone()));
    info.set("UsignadocSealDigest", Object::string_literal(seal.payload_sha256.clone()));
    info.set("UsignadocAuditRoot", Object::string_literal(seal.audit_root_hash.clone()));
    info.set("UsignadocSealedAt", Object::string_literal(seal.sealed_at.clone()));

    let info_id = doc.add_object(info);
    doc.trailer.set("Info", info_id);

    let mut sealed_bytes = Vec::new();
    doc.save_to(&mut sealed_bytes)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to serialize sealed pdf: {e}")))?;

    Ok((sealed_bytes, seal))
}

/// Extract and cryptographically verify the Ed25519 seal embedded in a PDF.
pub fn verify_pdf_seal(sealed_pdf: &[u8]) -> Result<SealMetadata> {
    let doc = Document::load_mem(sealed_pdf)?;
    let info_ref = doc
        .trailer
        .get(b"Info")
        .map_err(|_| PdfError::SealVerification("missing Info dictionary".to_string()))?
        .as_reference()
        .map_err(|_| PdfError::SealVerification("Info is not a reference".to_string()))?;
    let info = doc
        .get_dictionary(info_ref)
        .map_err(|_| PdfError::SealVerification("cannot read Info dictionary".to_string()))?;

    let get_str = |key: &[u8]| -> Result<String> {
        let obj = info
            .get(key)
            .map_err(|_| PdfError::SealVerification(format!("missing key {:?}", String::from_utf8_lossy(key))))?;
        let bytes = obj
            .as_str()
            .map_err(|_| PdfError::SealVerification("expected string".to_string()))?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    };

    let seal = SealMetadata {
        algorithm: get_str(b"UsignadocSealAlg")?,
        public_key_hex: get_str(b"UsignadocSealPubKey")?,
        signature_hex: get_str(b"UsignadocSealSig")?,
        payload_sha256: get_str(b"UsignadocSealDigest")?,
        audit_root_hash: get_str(b"UsignadocAuditRoot")?,
        sealed_at: get_str(b"UsignadocSealedAt")?,
    };

    let pub_bytes: [u8; 32] = hex::decode(&seal.public_key_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad pubkey hex: {e}")))?
        .try_into()
        .map_err(|_| PdfError::SealVerification("pubkey must be 32 bytes".to_string()))?;
    let sig_bytes: [u8; 64] = hex::decode(&seal.signature_hex)
        .map_err(|e| PdfError::SealVerification(format!("bad sig hex: {e}")))?
        .try_into()
        .map_err(|_| PdfError::SealVerification("signature must be 64 bytes".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| PdfError::SealVerification(format!("invalid ed25519 key: {e}")))?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify(seal.payload_sha256.as_bytes(), &signature)
        .map_err(|e| PdfError::SealVerification(format!("signature verification failed: {e}")))?;

    Ok(seal)
}

/// Generate a fresh Ed25519 signing key for PAdES sealing.
pub fn generate_signing_key() -> SigningKey {
    let mut csprng = rand::rngs::OsRng;
    SigningKey::generate(&mut csprng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use usignadoc_core::{AuditAction, FieldKind, SignerStatus, audit::GENESIS_HASH};
    use uuid::Uuid;

    #[test]
    fn sample_pdf_seal_and_verify_roundtrip() {
        let pdf = create_sample_pdf(
            "Master Services Agreement",
            &["This agreement is entered into between Client and Vendor."],
        )
        .unwrap();
        let info = inspect_pdf(&pdf).unwrap();
        assert_eq!(info.page_count, 1);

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
        let (sealed, meta) = seal_pdf(&pdf, "MSA", &[signer], &[field], &[audit], &key).unwrap();
        assert_eq!(inspect_pdf(&sealed).unwrap().page_count, 2);

        let verified = verify_pdf_seal(&sealed).unwrap();
        assert_eq!(verified.signature_hex, meta.signature_hex);
        assert_eq!(verified.audit_root_hash, meta.audit_root_hash);
    }
}
