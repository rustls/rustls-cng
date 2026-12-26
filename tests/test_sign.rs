use rustls::crypto::{SignatureScheme, SigningKey};
use rustls_cng::{
    key::SignaturePadding,
    signer::CngSigningKey,
    store::{CertStore, Pkcs12Flags},
};
use windows_sys::Win32::Security::Cryptography::{NCRYPT_EXPORT_POLICY_PROPERTY, NCryptGetProperty};

const PFX: &[u8] = include_bytes!("assets/rustls-ec.p12");
const PASSWORD: &str = "changeit";
const MESSAGE: &str = "Security is our business";

#[test]
fn test_sign() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store
        .find_by_subject_str("rustls")
        .expect("No signer certificate")
        .into_iter()
        .next()
        .unwrap();

    let offered = vec![
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ];

    let key = context.acquire_key(true).unwrap();
    let signing_key = CngSigningKey::new(key).unwrap();
    let signer = signing_key.choose_scheme(&offered).unwrap();
    assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP384_SHA384);

    let signature = signer.sign(MESSAGE.as_bytes()).unwrap();
    assert!(signature.len() >= 102);
}

#[test]
fn test_public_key() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store
        .find_by_subject_str("rustls")
        .expect("No signer certificate")
        .into_iter()
        .next()
        .unwrap();

    let key = context.acquire_key(true).unwrap();
    let signing_key = CngSigningKey::new(key).unwrap();
    let spki = signing_key.public_key().expect("No public key");

    // The exported SubjectPublicKeyInfo must be embedded verbatim in the certificate.
    let cert = context.as_der();
    assert!(cert.windows(spki.len()).any(|w| w == spki.as_ref()));
}

// Keys which are not persisted belong to the certificate context: acquiring and dropping them
// must not free the handle, and a key must stay usable after the context and the store are gone.
#[test]
fn test_non_persisted_key_lifetime() {
    let flags = Pkcs12Flags::ALWAYS_CNG_KSP | Pkcs12Flags::NO_PERSIST_KEY;
    let store = CertStore::from_pkcs12(PFX, PASSWORD, flags).expect("Cannot open cert store");
    let context = store.find_by_subject_str("rustls").unwrap().remove(0);

    drop(context.acquire_key(true).unwrap());

    let key = context.acquire_key(true).unwrap();
    drop(context);
    drop(store);

    let signature = key.sign(&[1u8; 48], SignaturePadding::None).unwrap();
    assert_eq!(signature.len(), 96);
}

#[test]
fn test_pkcs12_key_exportability() {
    const NCRYPT_ALLOW_EXPORT_FLAG: u32 = 1;

    for (flags, exportable) in [
        (Pkcs12Flags::ALWAYS_CNG_KSP, false),
        (Pkcs12Flags::ALWAYS_CNG_KSP | Pkcs12Flags::EXPORTABLE, true),
    ] {
        let store = CertStore::from_pkcs12(PFX, PASSWORD, flags).expect("Cannot open cert store");
        let context = store.find_by_subject_str("rustls").unwrap().remove(0);
        let key = context.acquire_key(true).unwrap();

        let mut policy = 0u32;
        let mut len = 0u32;
        let status = unsafe {
            NCryptGetProperty(
                key.inner(),
                NCRYPT_EXPORT_POLICY_PROPERTY,
                (&raw mut policy).cast(),
                4,
                &mut len,
                0,
            )
        };
        assert_eq!(status, 0);
        assert_eq!(policy & NCRYPT_ALLOW_EXPORT_FLAG != 0, exportable);
    }
}
