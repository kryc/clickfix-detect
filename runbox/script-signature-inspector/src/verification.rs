#[cfg(not(target_arch = "wasm32"))]
use super::{digest_name, hash_payload, ScriptSigner};
use super::{ScriptSignatureInspection, ScriptSignatureLimits, ScriptSignatureStatus};

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_lines)]
pub(super) fn verify_cms(
    pkcs7: &[u8],
    content_valid: bool,
    limits: &ScriptSignatureLimits,
    inspection: &mut ScriptSignatureInspection,
) {
    use bcder::decode::Constructed;
    use cms::cert::CertificateChoices;
    use cms::signed_data::{SignedData, SignerIdentifier};
    use cryptographic_message_syntax::asn1::rfc3161::TstInfo;
    use der::{Decode, Encode};
    use x509_certificate::CapturedX509Certificate;

    let signed_data = match cms::content_info::ContentInfo::from_der(pkcs7)
        .and_then(|content| content.content.decode_as::<SignedData>())
    {
        Ok(signed_data) => signed_data,
        Err(error) => {
            inspection.status = ScriptSignatureStatus::Invalid;
            inspection
                .issues
                .push(format!("CMS content info parse failed: {error}"));
            return;
        }
    };
    let mut certificates = signed_data
        .certificates
        .as_ref()
        .map(|certificates| {
            certificates
                .0
                .iter()
                .filter_map(|certificate| match certificate {
                    CertificateChoices::Certificate(certificate) => Some(certificate),
                    CertificateChoices::Other(_) => None,
                })
                .take(limits.max_certificates.saturating_add(1))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let certificates_limited = certificates.len() > limits.max_certificates;
    certificates.truncate(limits.max_certificates);
    inspection.certificate_count = certificates.len();
    if certificates_limited {
        inspection.issues.push(format!(
            "CMS certificate count exceeds the configured limit of {}",
            limits.max_certificates
        ));
    }
    let encapsulated = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .map(|content| content.value().to_vec())
        .unwrap_or_default();
    let mut message_valid = true;
    let mut crypto_valid = true;
    let mut timestamp_present = false;
    let mut timestamp_valid = true;
    // Checks skipped because a caller limit was exhausted are unknown, not failed.
    let mut verification_limited = false;
    let mut message_limited = false;
    let mut timestamp_limited = false;
    let mut timestamp_signers = 0_usize;
    if signed_data.signer_infos.0.is_empty() {
        message_valid = false;
        crypto_valid = false;
        inspection.issues.push("CMS contains no signers".into());
    } else if signed_data.signer_infos.0.len() > limits.max_signers {
        verification_limited = true;
        message_limited = true;
        inspection.issues.push(format!(
            "CMS signer count exceeds the configured limit of {}; remaining signers were not verified",
            limits.max_signers
        ));
    }
    if signed_data.encap_content_info.econtent.is_none() {
        message_valid = false;
        inspection
            .issues
            .push("CMS encapsulated Authenticode content is missing".into());
    }
    for signer in signed_data.signer_infos.0.iter().take(limits.max_signers) {
        inspection.signer_count += 1;
        let digest_oid = signer.digest_alg.oid.to_string();
        let expected_digest = signer
            .signed_attrs
            .as_ref()
            .and_then(|attributes| signed_attribute_octets(attributes, "1.2.840.113549.1.9.4"));
        let actual_digest = hash_payload(&digest_oid, &encapsulated);
        if expected_digest.as_deref() != actual_digest.as_deref() {
            message_valid = false;
        }
        let certificate = certificates.iter().find(|certificate| match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(identity) => {
                certificate.tbs_certificate.issuer == identity.issuer
                    && certificate.tbs_certificate.serial_number == identity.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(_) => false,
        });
        let captured = certificate.and_then(|certificate| {
            certificate
                .to_der()
                .ok()
                .and_then(|der| CapturedX509Certificate::from_der(der).ok())
        });
        let signature_oid = signer.signature_algorithm.oid.to_string();
        let digest_algorithm = x509_digest_algorithm(&digest_oid);
        let signature_algorithm =
            digest_algorithm.and_then(|digest| x509_signature_algorithm(&signature_oid, digest));
        let signed_attributes = signer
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
                            signer.signature.as_bytes(),
                            algorithm,
                        )
                        .is_ok()
                }),
            _ => false,
        };
        if certificate.is_none() && certificates_limited {
            verification_limited = true;
        } else {
            crypto_valid &= signer_valid;
        }
        let issuer = captured
            .as_ref()
            .and_then(|certificate| certificate.issuer_common_name())
            .unwrap_or_default();
        let subject = captured
            .as_ref()
            .and_then(|certificate| certificate.subject_common_name())
            .unwrap_or_default();
        let serial = certificate
            .map(|certificate| {
                hex::encode_upper(certificate.tbs_certificate.serial_number.as_bytes())
            })
            .unwrap_or_default();
        let thumbprint = captured.as_ref().and_then(|certificate| {
            certificate
                .sha256_fingerprint()
                .ok()
                .map(|digest| hex::encode(digest.as_ref()))
        });
        inspection.signers.push(ScriptSigner {
            subject,
            issuer,
            serial_number: serial,
            sha256_thumbprint: thumbprint,
            digest_algorithm: digest_name(&digest_oid).into(),
            signature_algorithm: signature_algorithm
                .map(|algorithm| format!("{algorithm:?}").to_ascii_lowercase())
                .unwrap_or(signature_oid),
            signing_time: signer.signed_attrs.as_ref().and_then(signed_attribute_time),
        });
        if let Some(attributes) = &signer.unsigned_attrs {
            for attribute in attributes.iter() {
                let oid = attribute.oid.to_string();
                if oid == "1.2.840.113549.1.9.16.2.14" {
                    timestamp_present = true;
                    for value in attribute.values.iter() {
                        let timestamp_der = value.to_der().unwrap_or_default();
                        match cryptographic_message_syntax::SignedData::parse_ber(&timestamp_der) {
                            Ok(timestamp) => {
                                let timestamp_signer_infos =
                                    timestamp.signers().collect::<Vec<_>>();
                                timestamp_signers += timestamp_signer_infos.len();
                                let tst_info = timestamp.signed_content().and_then(|content| {
                                    Constructed::decode(
                                        content,
                                        bcder::Mode::Der,
                                        TstInfo::take_from,
                                    )
                                    .ok()
                                });
                                if let Some(tst_info) = tst_info {
                                    let imprint_oid = tst_info
                                        .message_imprint
                                        .hash_algorithm
                                        .algorithm
                                        .to_string();
                                    let expected =
                                        tst_info.message_imprint.hashed_message.to_bytes();
                                    let actual =
                                        hash_payload(&imprint_oid, signer.signature.as_bytes());
                                    if actual.as_deref() != Some(expected.as_ref()) {
                                        timestamp_valid = false;
                                    }
                                    inspection.timestamp.signing_time =
                                        Some(tst_info.gen_time.to_string());
                                } else {
                                    timestamp_valid = false;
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
                                        timestamp_valid = false;
                                    }
                                    if inspection.timestamp.signing_time.is_none() {
                                        inspection.timestamp.signing_time = timestamp_signer
                                            .signed_attributes()
                                            .and_then(|attributes| attributes.signing_time())
                                            .map(ToString::to_string);
                                    }
                                    let certificate = timestamp_signer
                                        .certificate_issuer_and_serial()
                                        .and_then(|(issuer, serial)| {
                                            timestamp.certificates().find(|certificate| {
                                                certificate.issuer_name() == issuer
                                                    && certificate.serial_number_asn1() == serial
                                            })
                                        });
                                    inspection.timestamp.signers.push(ScriptSigner {
                                        subject: certificate
                                            .and_then(|certificate| {
                                                certificate.subject_common_name()
                                            })
                                            .unwrap_or_default(),
                                        issuer: certificate
                                            .and_then(|certificate| {
                                                certificate.issuer_common_name()
                                            })
                                            .unwrap_or_default(),
                                        serial_number: certificate
                                            .map(|certificate| {
                                                hex::encode_upper(
                                                    certificate.serial_number_asn1().as_slice(),
                                                )
                                            })
                                            .unwrap_or_default(),
                                        sha256_thumbprint: certificate.and_then(|certificate| {
                                            certificate
                                                .sha256_fingerprint()
                                                .ok()
                                                .map(|digest| hex::encode(digest.as_ref()))
                                        }),
                                        digest_algorithm: format!(
                                            "{:?}",
                                            timestamp_signer.digest_algorithm()
                                        )
                                        .to_ascii_lowercase(),
                                        signature_algorithm: format!(
                                            "{:?}",
                                            timestamp_signer.signature_algorithm()
                                        )
                                        .to_ascii_lowercase(),
                                        signing_time: timestamp_signer
                                            .signed_attributes()
                                            .and_then(|attributes| attributes.signing_time())
                                            .map(ToString::to_string),
                                    });
                                }
                            }
                            Err(error) => {
                                timestamp_valid = false;
                                inspection
                                    .issues
                                    .push(format!("timestamp parse failed: {error}"));
                            }
                        }
                    }
                } else if oid == "1.2.840.113549.1.9.6" {
                    timestamp_present = true;
                    for value in attribute.values.iter() {
                        let counter_signer = match value.decode_as::<cms::signed_data::SignerInfo>()
                        {
                            Ok(counter_signer) => counter_signer,
                            Err(error) => {
                                timestamp_valid = false;
                                inspection.issues.push(format!(
                                    "timestamp countersignature parse failed: {error}"
                                ));
                                continue;
                            }
                        };
                        timestamp_signers += 1;
                        let digest_oid = counter_signer.digest_alg.oid.to_string();
                        let expected_digest =
                            counter_signer.signed_attrs.as_ref().and_then(|attributes| {
                                signed_attribute_octets(attributes, "1.2.840.113549.1.9.4")
                            });
                        let actual_digest = hash_payload(&digest_oid, signer.signature.as_bytes());
                        if expected_digest.as_deref() != actual_digest.as_deref() {
                            timestamp_valid = false;
                        }
                        let certificate =
                            certificates
                                .iter()
                                .find(|certificate| match &counter_signer.sid {
                                    SignerIdentifier::IssuerAndSerialNumber(identity) => {
                                        certificate.tbs_certificate.issuer == identity.issuer
                                            && certificate.tbs_certificate.serial_number
                                                == identity.serial_number
                                    }
                                    SignerIdentifier::SubjectKeyIdentifier(_) => false,
                                });
                        let captured = certificate.and_then(|certificate| {
                            certificate
                                .to_der()
                                .ok()
                                .and_then(|der| CapturedX509Certificate::from_der(der).ok())
                        });
                        let signature_oid = counter_signer.signature_algorithm.oid.to_string();
                        let signature_algorithm = x509_digest_algorithm(&digest_oid)
                            .and_then(|digest| x509_signature_algorithm(&signature_oid, digest));
                        let signed_attributes = counter_signer
                            .signed_attrs
                            .as_ref()
                            .and_then(|attributes| attributes.to_der().ok());
                        let signer_valid = match (
                            captured.as_ref(),
                            signed_attributes.as_ref(),
                            signature_algorithm,
                        ) {
                            (Some(certificate), Some(attributes), Some(signature_algorithm)) => {
                                certificate
                                    .key_algorithm()
                                    .and_then(|key| {
                                        signature_algorithm.resolve_verification_algorithm(key).ok()
                                    })
                                    .is_some_and(|algorithm| {
                                        certificate
                                            .verify_signed_data_with_algorithm(
                                                attributes,
                                                counter_signer.signature.as_bytes(),
                                                algorithm,
                                            )
                                            .is_ok()
                                    })
                            }
                            _ => false,
                        };
                        if certificate.is_none() && certificates_limited {
                            timestamp_limited = true;
                        } else {
                            timestamp_valid &= signer_valid;
                        }
                        let signing_time = counter_signer
                            .signed_attrs
                            .as_ref()
                            .and_then(signed_attribute_time);
                        if inspection.timestamp.signing_time.is_none() {
                            inspection.timestamp.signing_time.clone_from(&signing_time);
                        }
                        inspection.timestamp.signers.push(ScriptSigner {
                            subject: captured
                                .as_ref()
                                .and_then(|certificate| certificate.subject_common_name())
                                .unwrap_or_default(),
                            issuer: captured
                                .as_ref()
                                .and_then(|certificate| certificate.issuer_common_name())
                                .unwrap_or_default(),
                            serial_number: certificate
                                .map(|certificate| {
                                    hex::encode_upper(
                                        certificate.tbs_certificate.serial_number.as_bytes(),
                                    )
                                })
                                .unwrap_or_default(),
                            sha256_thumbprint: captured.as_ref().and_then(|certificate| {
                                certificate
                                    .sha256_fingerprint()
                                    .ok()
                                    .map(|digest| hex::encode(digest.as_ref()))
                            }),
                            digest_algorithm: digest_name(&digest_oid).into(),
                            signature_algorithm: signature_algorithm
                                .map(|algorithm| format!("{algorithm:?}").to_ascii_lowercase())
                                .unwrap_or(signature_oid),
                            signing_time,
                        });
                    }
                }
            }
        }
    }
    inspection.cms_message_digest_valid = check_result(message_valid, message_limited);
    inspection.cryptographic_signature_valid = check_result(crypto_valid, verification_limited);
    inspection.timestamp.present = timestamp_present;
    inspection.timestamp.cryptographic_valid = timestamp_present
        .then(|| check_result(timestamp_valid, timestamp_limited))
        .flatten();
    inspection.timestamp.signer_count = timestamp_signers;
    if content_valid && message_valid && crypto_valid && timestamp_valid {
        inspection.status = if verification_limited || timestamp_limited {
            ScriptSignatureStatus::Limited
        } else {
            ScriptSignatureStatus::CryptographicallyValid
        };
    } else {
        inspection.status = ScriptSignatureStatus::Invalid;
        if !message_valid {
            inspection
                .issues
                .push("CMS authenticated message digest is invalid".into());
        }
        if !crypto_valid {
            inspection
                .issues
                .push("CMS signer cryptography is invalid".into());
        }
        if timestamp_present && !timestamp_valid {
            inspection
                .issues
                .push("timestamp token cryptography is invalid".into());
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn check_result(passed: bool, limited: bool) -> Option<bool> {
    if !passed {
        Some(false)
    } else if limited {
        None
    } else {
        Some(true)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn signed_attribute_octets(
    attributes: &cms::signed_data::SignedAttributes,
    oid: &str,
) -> Option<Vec<u8>> {
    attributes
        .iter()
        .find(|attribute| attribute.oid.to_string() == oid)?
        .values
        .iter()
        .next()?
        .decode_as::<der::asn1::OctetString>()
        .ok()
        .map(|value| value.as_bytes().to_vec())
}

#[cfg(not(target_arch = "wasm32"))]
fn signed_attribute_time(attributes: &cms::signed_data::SignedAttributes) -> Option<String> {
    let value = attributes
        .iter()
        .find(|attribute| attribute.oid.to_string() == "1.2.840.113549.1.9.5")?
        .values
        .iter()
        .next()?;
    value
        .decode_as::<der::asn1::UtcTime>()
        .ok()
        .map(|time| time.to_date_time().to_string())
        .or_else(|| {
            value
                .decode_as::<der::asn1::GeneralizedTime>()
                .ok()
                .map(|time| time.to_date_time().to_string())
        })
}

#[cfg(not(target_arch = "wasm32"))]
fn x509_digest_algorithm(oid: &str) -> Option<x509_certificate::DigestAlgorithm> {
    use x509_certificate::DigestAlgorithm;

    match oid {
        "1.3.14.3.2.26" => Some(DigestAlgorithm::Sha1),
        "2.16.840.1.101.3.4.2.1" => Some(DigestAlgorithm::Sha256),
        "2.16.840.1.101.3.4.2.2" => Some(DigestAlgorithm::Sha384),
        "2.16.840.1.101.3.4.2.3" => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn x509_signature_algorithm(
    oid: &str,
    digest: x509_certificate::DigestAlgorithm,
) -> Option<x509_certificate::SignatureAlgorithm> {
    use x509_certificate::{DigestAlgorithm, SignatureAlgorithm};

    match oid {
        "1.2.840.113549.1.1.1" => match digest {
            DigestAlgorithm::Sha1 => Some(SignatureAlgorithm::RsaSha1),
            DigestAlgorithm::Sha256 => Some(SignatureAlgorithm::RsaSha256),
            DigestAlgorithm::Sha384 => Some(SignatureAlgorithm::RsaSha384),
            DigestAlgorithm::Sha512 => Some(SignatureAlgorithm::RsaSha512),
        },
        "1.2.840.113549.1.1.5" => Some(SignatureAlgorithm::RsaSha1),
        "1.2.840.113549.1.1.11" => Some(SignatureAlgorithm::RsaSha256),
        "1.2.840.113549.1.1.12" => Some(SignatureAlgorithm::RsaSha384),
        "1.2.840.113549.1.1.13" => Some(SignatureAlgorithm::RsaSha512),
        "1.2.840.10045.4.3.2" => Some(SignatureAlgorithm::EcdsaSha256),
        "1.2.840.10045.4.3.3" => Some(SignatureAlgorithm::EcdsaSha384),
        "1.3.101.112" => Some(SignatureAlgorithm::Ed25519),
        _ => None,
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn verify_cms(
    _pkcs7: &[u8],
    content_valid: bool,
    _limits: &ScriptSignatureLimits,
    inspection: &mut ScriptSignatureInspection,
) {
    if content_valid {
        inspection.status = ScriptSignatureStatus::IntegrityValid;
        inspection
            .issues
            .push("CMS signer verification is unavailable in the browser build".into());
    }
}
