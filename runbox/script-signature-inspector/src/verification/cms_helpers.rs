#[cfg(not(target_arch = "wasm32"))]
pub(super) fn check_result(passed: bool, limited: bool) -> Option<bool> {
    if !passed {
        Some(false)
    } else if limited {
        None
    } else {
        Some(true)
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn signed_attribute_octets(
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
pub(super) fn signed_attribute_time(
    attributes: &cms::signed_data::SignedAttributes,
) -> Option<String> {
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
pub(super) fn x509_digest_algorithm(oid: &str) -> Option<x509_certificate::DigestAlgorithm> {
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
pub(super) fn x509_signature_algorithm(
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
