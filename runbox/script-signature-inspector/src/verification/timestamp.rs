#[cfg(not(target_arch = "wasm32"))]
use super::super::{hash_payload, ScriptSignatureInspection, ScriptSigner};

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
