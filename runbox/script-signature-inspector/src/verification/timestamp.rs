#[cfg(not(target_arch = "wasm32"))]
use super::super::{hash_payload, ScriptSignatureInspection, ScriptSigner};

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct CmsTimestampState<'a> {
    pub(super) inspection: &'a mut ScriptSignatureInspection,
    pub(super) valid: &'a mut bool,
    pub(super) limited: &'a mut bool,
    pub(super) signers: &'a mut usize,
    pub(super) certificates_limited: bool,
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn verify_cms_countersignature(
    counter_signer: &cms::signed_data::SignerInfo,
    signed_content: &[u8],
    certificate_der: Option<Vec<u8>>,
    certificate_found: bool,
    serial_number: String,
    state: &mut CmsTimestampState<'_>,
) {
    use der::Encode;
    use x509_certificate::CapturedX509Certificate;

    *state.signers += 1;
    let digest_oid = counter_signer.digest_alg.oid.to_string();
    let expected_digest = counter_signer
        .signed_attrs
        .as_ref()
        .and_then(|attributes| super::signed_attribute_octets(attributes, "1.2.840.113549.1.9.4"));
    let actual_digest = hash_payload(&digest_oid, signed_content);
    if expected_digest.as_deref() != actual_digest.as_deref() {
        *state.valid = false;
    }
    let captured = certificate_der.and_then(|der| CapturedX509Certificate::from_der(der).ok());
    let signature_oid = counter_signer.signature_algorithm.oid.to_string();
    let signature_algorithm = super::x509_digest_algorithm(&digest_oid)
        .and_then(|digest| super::x509_signature_algorithm(&signature_oid, digest));
    let signed_attributes = counter_signer
        .signed_attrs
        .as_ref()
        .and_then(|attributes| attributes.to_der().ok());
    let signer_valid = match (
        captured.as_ref(),
        signed_attributes.as_ref(),
        signature_algorithm,
    ) {
        (Some(certificate), Some(attributes), Some(signature_algorithm)) => certificate
            .key_algorithm()
            .and_then(|key| signature_algorithm.resolve_verification_algorithm(key).ok())
            .is_some_and(|algorithm| {
                certificate
                    .verify_signed_data_with_algorithm(
                        attributes,
                        counter_signer.signature.as_bytes(),
                        algorithm,
                    )
                    .is_ok()
            }),
        _ => false,
    };
    if !certificate_found && state.certificates_limited {
        *state.limited = true;
    } else {
        *state.valid &= signer_valid;
    }
    let signing_time = counter_signer
        .signed_attrs
        .as_ref()
        .and_then(super::signed_attribute_time);
    if state.inspection.timestamp.signing_time.is_none() {
        state
            .inspection
            .timestamp
            .signing_time
            .clone_from(&signing_time);
    }
    state.inspection.timestamp.signers.push(ScriptSigner {
        subject: captured
            .as_ref()
            .and_then(|certificate| certificate.subject_common_name())
            .unwrap_or_default(),
        issuer: captured
            .as_ref()
            .and_then(|certificate| certificate.issuer_common_name())
            .unwrap_or_default(),
        serial_number,
        sha256_thumbprint: captured.as_ref().and_then(|certificate| {
            certificate
                .sha256_fingerprint()
                .ok()
                .map(|digest| hex::encode(digest.as_ref()))
        }),
        digest_algorithm: super::super::digest_name(&digest_oid).into(),
        signature_algorithm: signature_algorithm
            .map(|algorithm| format!("{algorithm:?}").to_ascii_lowercase())
            .unwrap_or(signature_oid),
        signing_time,
    });
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn verify_rfc3161_timestamp(
    timestamp_der: &[u8],
    signature: &[u8],
    inspection: &mut ScriptSignatureInspection,
    timestamp_valid: &mut bool,
    timestamp_signers: &mut usize,
) {
    use bcder::decode::Constructed;
    use cryptographic_message_syntax::asn1::rfc3161::TstInfo;

    match cryptographic_message_syntax::SignedData::parse_ber(timestamp_der) {
        Ok(timestamp) => {
            let timestamp_signer_infos = timestamp.signers().collect::<Vec<_>>();
            *timestamp_signers += timestamp_signer_infos.len();
            let tst_info = timestamp.signed_content().and_then(|content| {
                Constructed::decode(content, bcder::Mode::Der, TstInfo::take_from).ok()
            });
            if let Some(tst_info) = tst_info {
                let imprint_oid = tst_info
                    .message_imprint
                    .hash_algorithm
                    .algorithm
                    .to_string();
                let expected = tst_info.message_imprint.hashed_message.to_bytes();
                let actual = hash_payload(&imprint_oid, signature);
                if actual.as_deref() != Some(expected.as_ref()) {
                    *timestamp_valid = false;
                }
                inspection.timestamp.signing_time = Some(tst_info.gen_time.to_string());
            } else {
                *timestamp_valid = false;
                inspection
                    .issues
                    .push("RFC 3161 timestamp information is malformed".into());
            }
            for timestamp_signer in timestamp_signer_infos {
                if timestamp_signer
                    .verify_message_digest_with_signed_data(&timestamp)
                    .is_err()
                    || timestamp_signer
                        .verify_signature_with_signed_data(&timestamp)
                        .is_err()
                {
                    *timestamp_valid = false;
                }
                if inspection.timestamp.signing_time.is_none() {
                    inspection.timestamp.signing_time = timestamp_signer
                        .signed_attributes()
                        .and_then(|attributes| attributes.signing_time())
                        .map(ToString::to_string);
                }
                let certificate = timestamp_signer.certificate_issuer_and_serial().and_then(
                    |(issuer, serial)| {
                        timestamp.certificates().find(|certificate| {
                            certificate.issuer_name() == issuer
                                && certificate.serial_number_asn1() == serial
                        })
                    },
                );
                inspection.timestamp.signers.push(ScriptSigner {
                    subject: certificate
                        .and_then(|certificate| certificate.subject_common_name())
                        .unwrap_or_default(),
                    issuer: certificate
                        .and_then(|certificate| certificate.issuer_common_name())
                        .unwrap_or_default(),
                    serial_number: certificate
                        .map(|certificate| {
                            hex::encode_upper(certificate.serial_number_asn1().as_slice())
                        })
                        .unwrap_or_default(),
                    sha256_thumbprint: certificate.and_then(|certificate| {
                        certificate
                            .sha256_fingerprint()
                            .ok()
                            .map(|digest| hex::encode(digest.as_ref()))
                    }),
                    digest_algorithm: format!("{:?}", timestamp_signer.digest_algorithm())
                        .to_ascii_lowercase(),
                    signature_algorithm: format!("{:?}", timestamp_signer.signature_algorithm())
                        .to_ascii_lowercase(),
                    signing_time: timestamp_signer
                        .signed_attributes()
                        .and_then(|attributes| attributes.signing_time())
                        .map(ToString::to_string),
                });
            }
        }
        Err(error) => {
            *timestamp_valid = false;
            inspection
                .issues
                .push(format!("timestamp parse failed: {error}"));
        }
    }
}
