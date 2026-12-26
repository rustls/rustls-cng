use std::{
    fmt,
    hash::{Hash, Hasher},
    sync::Arc,
};

use rustls::{
    ClientConfig, ConfigBuilder, Error, ServerConfig,
    client::{ClientCredentialResolver, CredentialRequest, WantsClientCert},
    crypto::{Credentials, Identity, SelectedCredential},
    enums::CertificateType,
    pki_types::CertificateDer,
    server::{ClientHello, ServerCredentialResolver, WantsServerCert},
};

use crate::{key::NCryptKey, signer::CngSigningKey};

/// CNG credentials with a private key and a certificate chain.
#[derive(Clone, Debug)]
pub struct CngCredentials {
    pub key: NCryptKey,
    pub chain: Vec<CertificateDer<'static>>,
}

/// Create rustls credentials, checking that the key belongs to the end-entity certificate.
fn make_credentials(identity: Arc<Identity<'static>>, key: CngSigningKey) -> Result<Credentials, Error> {
    // Not every key storage provider can export a public key; the check is skipped for those.
    #[cfg(feature = "rustls-webpki")]
    if rustls::crypto::SigningKey::public_key(&key).is_some() {
        return Credentials::new(identity, Box::new(key));
    }

    Ok(Credentials::new_unchecked(identity, Box::new(key)))
}

/// Extension trait for `ConfigBuilder` to add CNG client credentials.
pub trait WithClientCngCredentials {
    /// Add client CNG credentials.
    fn with_client_cng_credentials(self, credentials: CngCredentials) -> Result<ClientConfig, Error>;
}

impl WithClientCngCredentials for ConfigBuilder<ClientConfig, WantsClientCert> {
    fn with_client_cng_credentials(self, credentials: CngCredentials) -> Result<ClientConfig, Error> {
        let key = CngSigningKey::new(credentials.key).map_err(|_| Error::NoSuitableCertificate)?;
        let identity = Arc::new(Identity::from_cert_chain(credentials.chain)?);
        self.with_client_credential_resolver(Arc::new(ClientCertResolver {
            credentials: make_credentials(identity.clone(), key)?,
            identity,
        }))
    }
}

#[derive(Debug)]
struct ClientCertResolver {
    credentials: Credentials,
    identity: Arc<Identity<'static>>,
}

impl ClientCredentialResolver for ClientCertResolver {
    fn resolve(&self, request: &CredentialRequest<'_>) -> Option<SelectedCredential> {
        self.credentials.signer(request.signature_schemes())
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        &[CertificateType::X509]
    }

    // rustls uses this to keep sessions of different client identities apart in a shared resumption store.
    fn hash_config(&self, mut h: &mut dyn Hasher) {
        self.identity.hash(&mut h);
    }
}

/// Extension trait for ConfigBuilder to add CNG server credentials.
pub trait WithServerCngCredentials {
    /// Register server CNG credentials resolver function.
    fn with_server_cng_credentials<F>(self, resolver: F) -> Result<ServerConfig, Error>
    where
        F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static;
}

impl WithServerCngCredentials for ConfigBuilder<ServerConfig, WantsServerCert> {
    fn with_server_cng_credentials<F>(self, resolver: F) -> Result<ServerConfig, Error>
    where
        F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static,
    {
        self.with_server_credential_resolver(Arc::new(ServerCertResolver(resolver)))
    }
}

struct ServerCertResolver<F>(F);

impl<F> fmt::Debug for ServerCertResolver<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCertResolver").finish()
    }
}

impl<F> ServerCredentialResolver for ServerCertResolver<F>
where
    F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static,
{
    fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        let credentials = self.0(client_hello)?;

        let signing_key = CngSigningKey::new(credentials.key).map_err(|_| Error::NoSuitableCertificate)?;

        make_credentials(Arc::new(Identity::from_cert_chain(credentials.chain)?), signing_key)?
            .signer(client_hello.signature_schemes())
            .ok_or_else(|| Error::General("No common schemes".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use std::hash::{DefaultHasher, Hasher};

    use rustls::{client::ClientCredentialResolver, crypto::Identity};

    use super::*;
    use crate::store::{CertStore, Pkcs12Flags};

    const CLIENT_PFX: &[u8] = include_bytes!("../tests/assets/rustls-client.pfx");
    const SERVER_PFX: &[u8] = include_bytes!("../tests/assets/rustls-server.pfx");

    fn load(pfx: &[u8], name: &str) -> (CngSigningKey, Arc<Identity<'static>>) {
        let store = CertStore::from_pkcs12(pfx, "changeit", Pkcs12Flags::default()).unwrap();
        let context = store.find_by_subject_str(name).unwrap().remove(0);
        let key = CngSigningKey::new(context.acquire_key(true).unwrap()).unwrap();
        let identity = Identity::from_cert_chain(vec![context.as_der().to_vec().into()]).unwrap();
        (key, Arc::new(identity))
    }

    fn config_hash(pfx: &[u8], name: &str) -> u64 {
        let (key, identity) = load(pfx, name);
        let resolver = ClientCertResolver {
            credentials: make_credentials(identity.clone(), key).unwrap(),
            identity,
        };
        let mut hasher = DefaultHasher::new();
        resolver.hash_config(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn test_hash_config_depends_on_identity() {
        let client = config_hash(CLIENT_PFX, "rustls-client");
        assert_eq!(client, config_hash(CLIENT_PFX, "rustls-client"));
        assert_ne!(client, config_hash(SERVER_PFX, "rustls-server"));
    }

    #[cfg(feature = "rustls-webpki")]
    #[test]
    fn test_mismatched_key_is_rejected() {
        let (key, _) = load(CLIENT_PFX, "rustls-client");
        let (_, identity) = load(SERVER_PFX, "rustls-server");
        assert!(matches!(
            make_credentials(identity, key),
            Err(Error::InconsistentKeys(_))
        ));
    }
}
