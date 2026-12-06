//! Extension traits for `rustls` config builders

use std::{fmt, sync::Arc};

use rustls::{
    ClientConfig, ConfigBuilder, Error, OtherError, ServerConfig, SignatureScheme,
    client::{ResolvesClientCert, WantsClientCert},
    pki_types::CertificateDer,
    server::{ClientHello, ResolvesServerCert, WantsServerCert},
    sign::CertifiedKey,
};

use crate::{key::NCryptKey, signer::CngSigningKey};

/// CNG credentials with a private key and a certificate chain.
#[derive(Clone, Debug)]
pub struct CngCredentials {
    pub key: NCryptKey,
    pub chain: Vec<CertificateDer<'static>>,
}

impl CngCredentials {
    fn into_certified_key(self) -> Result<(Arc<CertifiedKey>, CngSigningKey), Error> {
        let signing_key = CngSigningKey::new(self.key).map_err(|e| Error::Other(OtherError(Arc::new(e))))?;
        let certified_key = CertifiedKey::new(self.chain, Arc::new(signing_key.clone()));
        Ok((Arc::new(certified_key), signing_key))
    }
}

fn supports_any(key: &CngSigningKey, offered: &[SignatureScheme]) -> bool {
    key.supported_schemes().iter().any(|scheme| offered.contains(scheme))
}

/// Extension trait for `ConfigBuilder` to add CNG client credentials.
pub trait WithClientCngCredentials {
    /// Add client CNG credentials.
    fn with_client_cng_credentials(self, credentials: CngCredentials) -> Result<ClientConfig, Error>;
}

impl WithClientCngCredentials for ConfigBuilder<ClientConfig, WantsClientCert> {
    fn with_client_cng_credentials(self, credentials: CngCredentials) -> Result<ClientConfig, Error> {
        let (certified_key, signing_key) = credentials.into_certified_key()?;
        Ok(self.with_client_cert_resolver(Arc::new(ClientCertResolver {
            certified_key,
            signing_key,
        })))
    }
}

#[derive(Debug)]
struct ClientCertResolver {
    certified_key: Arc<CertifiedKey>,
    signing_key: CngSigningKey,
}

impl ResolvesClientCert for ClientCertResolver {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        supports_any(&self.signing_key, sigschemes).then(|| self.certified_key.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Extension trait for `ConfigBuilder` to add CNG server credentials.
pub trait WithServerCngCredentials {
    /// Register server CNG credentials resolver function.
    /// The function is called for every incoming TLS connection.
    fn with_server_cng_credentials<F>(self, resolver: F) -> ServerConfig
    where
        F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static;
}

impl WithServerCngCredentials for ConfigBuilder<ServerConfig, WantsServerCert> {
    fn with_server_cng_credentials<F>(self, resolver: F) -> ServerConfig
    where
        F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static,
    {
        self.with_cert_resolver(Arc::new(ServerCertResolver(resolver)))
    }
}

struct ServerCertResolver<F>(F);

impl<F> fmt::Debug for ServerCertResolver<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCertResolver").finish()
    }
}

impl<F> ResolvesServerCert for ServerCertResolver<F>
where
    F: Fn(&ClientHello) -> Result<CngCredentials, Error> + Send + Sync + 'static,
{
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let (certified_key, signing_key) = self.0(&client_hello)
            .and_then(CngCredentials::into_certified_key)
            .ok()?;

        supports_any(&signing_key, client_hello.signature_schemes()).then_some(certified_key)
    }
}
