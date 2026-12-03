use rustls_cng::store::{CertStore, Pkcs12Flags};

const PFX: &[u8] = include_bytes!("assets/rustls-ec.p12");
const PASSWORD: &str = "changeit";

#[test]
fn test_find_by_subject_str() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store.find_by_subject_str("rustls").unwrap().into_iter().next();
    assert!(context.is_some());
}

#[test]
fn test_find_by_subject_name() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store.find_by_subject_name("CN=rustls-ec").unwrap().into_iter().next();
    assert!(context.is_some());
}

#[test]
fn test_find_by_issuer_str() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store.find_by_issuer_str("Inforce").unwrap().into_iter().next();
    assert!(context.is_some());
}

#[test]
fn test_find_by_issuer_name() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store
        .find_by_issuer_name("O=Inforce Technologies, CN=Inforce Technologies CA")
        .unwrap()
        .into_iter()
        .next();
    assert!(context.is_some());
}

#[test]
fn test_find_by_hash() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let sha1 = [
        0xDA, 0x58, 0x73, 0x60, 0xC0, 0xC3, 0x28, 0x79, 0xD1, 0x50, 0x84, 0xBE, 0x43, 0x95, 0x4E, 0xD1, 0x3A, 0xF2,
        0xF7, 0xD0,
    ];
    let context = store.find_by_sha1(sha1).unwrap().into_iter().next();
    assert!(context.is_some());
}

#[test]
fn test_find_by_hash256() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let sha256 = [
        0x71, 0xC6, 0xE5, 0xF1, 0x51, 0xE9, 0x43, 0x1C, 0xAA, 0xCD, 0xA4, 0x05, 0xD4, 0xA7, 0x8C, 0x6E, 0xC9, 0x0A,
        0x79, 0xB1, 0xD1, 0x58, 0x16, 0x20, 0xFF, 0xEB, 0xE9, 0x2F, 0xD5, 0x0D, 0x8C, 0xC7,
    ];

    let context = store.find_by_sha256(sha256).unwrap().into_iter().next();
    assert!(context.is_some());
}

#[test]
fn test_find_all() {
    let store = CertStore::from_pkcs12(PFX, PASSWORD, Pkcs12Flags::default()).expect("Cannot open cert store");

    let context = store.find_all().unwrap().into_iter().next();
    assert!(context.is_some());
}
