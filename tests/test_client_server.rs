const CA_SUBJECT: &str = "Inforce Technologies CA";
const CLIENT_PFX: &[u8] = include_bytes!("assets/rustls-client.pfx");
const SERVER_PFX: &[u8] = include_bytes!("assets/rustls-server.pfx");
const PASSWORD: &str = "changeit";

mod client {
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpStream},
        sync::Arc,
    };

    use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream};

    use rustls_cng::{
        config::{CngCredentials, WithClientCngCredentials},
        store::{CertStore, Pkcs12Flags},
    };

    fn get_credentials(store: &CertStore, name: &str) -> anyhow::Result<CngCredentials> {
        let contexts = store.find_by_subject_str(name)?;
        let context = contexts.first().ok_or_else(|| anyhow::Error::msg("No client cert"))?;
        let key = context.acquire_key(true)?;
        let chain = context.as_chain_der()?.into_iter().map(Into::into).collect();
        Ok(CngCredentials { key, chain })
    }

    pub fn run_client(port: u16) -> anyhow::Result<()> {
        let store = CertStore::from_pkcs12(super::CLIENT_PFX, super::PASSWORD, Pkcs12Flags::default())?;

        let ca_cert_context = store.find_by_subject_str(super::CA_SUBJECT)?;
        let ca_cert = ca_cert_context.first().unwrap();

        let mut root_store = RootCertStore::empty();
        root_store.add(ca_cert.as_der().into())?;

        let credentials = get_credentials(&store, "rustls-client")?;

        let client_config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_client_cng_credentials(credentials)?;

        let mut connection = ClientConnection::new(Arc::new(client_config), "rustls-server".try_into()?)?;

        let mut client = TcpStream::connect(format!("localhost:{port}"))?;

        let mut tls_stream = Stream::new(&mut connection, &mut client);
        tls_stream.write_all(b"ping")?;
        tls_stream.sock.shutdown(Shutdown::Write)?;

        let mut buf = [0u8; 4];
        tls_stream.read_exact(&mut buf)?;
        assert_eq!(&buf, b"pong");

        tls_stream.sock.shutdown(Shutdown::Read)?;

        Ok(())
    }
}

mod server {
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpListener, TcpStream},
        sync::{Arc, mpsc::Sender},
    };

    use rustls::{
        RootCertStore, ServerConfig, ServerConnection, Stream,
        server::{ClientHello, WebPkiClientVerifier},
    };
    use rustls_cng::{
        config::{CngCredentials, WithServerCngCredentials},
        store::{CertStore, Pkcs12Flags},
    };

    fn resolve(store: &CertStore, client_hello: &ClientHello) -> Result<CngCredentials, rustls::Error> {
        let name = client_hello
            .server_name()
            .ok_or_else(|| rustls::Error::General("No SNI name".to_owned()))?;

        let contexts = store
            .find_by_subject_str(name)
            .map_err(|e| rustls::Error::General(e.to_string()))?;

        let (context, key) = contexts
            .into_iter()
            .find_map(|ctx| ctx.acquire_key(true).ok().map(|key| (ctx, key)))
            .ok_or_else(|| rustls::Error::General("No suitable certificate".to_owned()))?;

        let chain = context
            .as_chain_der()
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .into_iter()
            .map(Into::into)
            .collect();

        Ok(CngCredentials { key, chain })
    }

    fn handle_connection(mut stream: TcpStream, config: Arc<ServerConfig>) -> anyhow::Result<()> {
        let mut connection = ServerConnection::new(config)?;
        let mut tls_stream = Stream::new(&mut connection, &mut stream);

        let mut buf = [0u8; 4];
        tls_stream.read_exact(&mut buf)?;
        assert_eq!(&buf, b"ping");
        tls_stream.sock.shutdown(Shutdown::Read)?;
        tls_stream.write_all(b"pong")?;
        tls_stream.sock.shutdown(Shutdown::Write)?;

        Ok(())
    }

    pub fn run_server(sender: Sender<u16>) -> anyhow::Result<()> {
        let store = CertStore::from_pkcs12(super::SERVER_PFX, super::PASSWORD, Pkcs12Flags::default())?;

        let ca_cert_context = store.find_by_subject_str(super::CA_SUBJECT)?;
        let ca_cert = ca_cert_context.first().unwrap();

        let mut root_store = RootCertStore::empty();
        root_store.add(ca_cert.as_der().into())?;

        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store)).build().unwrap();

        let server_config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_server_cng_credentials(move |client_hello| resolve(&store, client_hello));

        let server = TcpListener::bind("127.0.0.1:0")?;

        let _ = sender.send(server.local_addr()?.port());

        let stream = server.incoming().next().unwrap()?;
        let config = Arc::new(server_config);
        handle_connection(stream, config)?;

        Ok(())
    }
}

#[test]
fn test_client_server() {
    let (tx, rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        server::run_server(tx).expect("server test failed");
    });

    let port = rx.recv().expect("server failed to start");
    client::run_client(port).expect("client test failed");
}
