use super::super::{digest_name, hash_payload, ScriptSigner};
use super::cms_helpers::{
    signed_attribute_octets, signed_attribute_time, x509_digest_algorithm, x509_signature_algorithm,
};
use cms::signed_data::SignerInfo;
use der::Encode;
use x509_certificate::CapturedX509Certificate;

pub(super) struct SignerVerification {
    pub(super) message_digest_valid: bool,
    pub(super) cryptographic_valid: Option<bool>,
    pub(super) signer: ScriptSigner,
}

pub(super) fn verify_signer(
    signer: &SignerInfo,
    captured: Option<&CapturedX509Certificate>,
    serial: String,
    certificate_limited: bool,
    encapsulated: &[u8],
) -> SignerVerification {
    let digest_oid = signer.digest_alg.oid.to_string();
    let expected_digest = signer
        .signed_attrs
        .as_ref()
        .and_then(|attributes| signed_attribute_octets(attributes, "1.2.840.113549.1.9.4"));
    let actual_digest = hash_payload(&digest_oid, encapsulated);
    let signature_oid = signer.signature_algorithm.oid.to_string();
    let digest_algorithm = x509_digest_algorithm(&digest_oid);
    let signature_algorithm =
        digest_algorithm.and_then(|digest| x509_signature_algorithm(&signature_oid, digest));
    let signed_attributes = signer
        .signed_attrs
        .as_ref()
        .and_then(|attributes| attributes.to_der().ok());
    let signer_valid = match (captured, signed_attributes.as_ref(), signature_algorithm) {
        (Some(certificate), Some(attributes), Some(signature_algorithm)) => certificate
            .key_algorithm()
            .and_then(|key| signature_algorithm.resolve_verification_algorithm(key).ok())
            .is_some_and(|algorithm| {
                certificate
                    .verify_signed_data_with_algorithm(
                        attributes,
                        signer.signature.as_bytes(),
                        algorithm,
                    )
                    .is_ok()
            }),
        _ => false,
    };
    let issuer = captured
        .and_then(|certificate| certificate.issuer_common_name())
        .unwrap_or_default();
    let subject = captured
        .and_then(|certificate| certificate.subject_common_name())
        .unwrap_or_default();
    let thumbprint = captured.and_then(|certificate| {
        certificate
            .sha256_fingerprint()
            .ok()
            .map(|digest| hex::encode(digest.as_ref()))
    });
    SignerVerification {
        message_digest_valid: expected_digest.as_deref() == actual_digest.as_deref(),
        cryptographic_valid: if certificate_limited {
            None
        } else {
            Some(signer_valid)
        },
        signer: ScriptSigner {
            subject,
            issuer,
            serial_number: serial,
            sha256_thumbprint: thumbprint,
            digest_algorithm: digest_name(&digest_oid).into(),
            signature_algorithm: signature_algorithm
                .map(|algorithm| format!("{algorithm:?}").to_ascii_lowercase())
                .unwrap_or(signature_oid),
            signing_time: signer.signed_attrs.as_ref().and_then(signed_attribute_time),
        },
    }
}
