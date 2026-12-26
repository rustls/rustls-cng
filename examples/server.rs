use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::Arc,
};

use rustls::{
    Connection, RootCertStore, ServerConfig,
    server::{ClientHello, WebPkiClientVerifier},
};
use rustls_cng::{
    config::{CngCredentials, WithServerCngCredentials},
    store::{CertStore, CertStoreType},
};
use rustls_util::StreamOwned;

const PORT: u16 = 8000;

fn get_credentials(name: &str) -> Result<CngCredentials, Box<dyn std::error::Error>> {
    let store = CertStore::open(CertStoreType::CurrentUser, "my")?;
    let (context, key) = store
        .find_by_subject_str(name)?
        .into_iter()
        .find_map(|ctx| {
            let key = ctx.acquire_key(false).ok()?;
            Some((ctx, key))
        })
        .ok_or("No server cert")?;
    let chain = context.as_chain_der()?.into_iter().map(Into::into).collect();
    Ok(CngCredentials { key, chain })
}

// The SNI name is controlled by the client, so it is only compared with the configured name
// and never used to search the certificate store.
fn resolve(
    server_name: &str,
    credentials: &CngCredentials,
    client_hello: &ClientHello,
) -> Result<CngCredentials, rustls::Error> {
    match client_hello.server_name() {
        Some(name) if name.as_ref().eq_ignore_ascii_case(server_name) => Ok(credentials.clone()),
        _ => {
            println!("Missing or unknown server name");
            Err(rustls::Error::NoSuitableCertificate)
        }
    }
}

fn handle_connection(stream: TcpStream, config: Arc<ServerConfig>) -> Result<(), Box<dyn std::error::Error>> {
    println!("Accepted incoming connection from {}", stream.peer_addr()?);
    let connection = Connection::new(config)?;
    let mut tls_stream = StreamOwned::new(connection, stream, Vec::new());

    let mut buf = [0u8; 4];
    tls_stream.read_exact(&mut buf)?;

    println!("{}", String::from_utf8_lossy(&buf));

    tls_stream.sock.shutdown(Shutdown::Read)?;

    tls_stream.write_all(b"pong")?;

    tls_stream.sock.shutdown(Shutdown::Write)?;

    Ok(())
}

fn accept(server: TcpListener, config: Arc<ServerConfig>) -> Result<(), Box<dyn std::error::Error>> {
    for stream in server.incoming().flatten() {
        let config = config.clone();
        std::thread::spawn(|| {
            let _ = handle_connection(stream, config);
        });
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 2 {
        println!("Usage: {} <server-name> [server-cert-name]", args[0]);
        return Ok(());
    }

    let server_name = args[1].clone();
    let credentials = get_credentials(args.get(2).unwrap_or(&server_name))?;

    let mut root_store = RootCertStore::empty();
    root_store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);

    let verifier = WebPkiClientVerifier::builder(Arc::new(root_store), &rustls_aws_lc_rs::DEFAULT_PROVIDER).build()?;

    let server_config = ServerConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_client_cert_verifier(Arc::new(verifier))
        .with_server_cng_credentials(move |client_hello| resolve(&server_name, &credentials, client_hello))?;

    let server = TcpListener::bind(format!("127.0.0.1:{PORT}"))?;

    println!("Listening on port {}", PORT);

    // to test: openssl s_client -servername SERVER_NAME -connect localhost:8000
    accept(server, Arc::new(server_config))?;

    Ok(())
}
