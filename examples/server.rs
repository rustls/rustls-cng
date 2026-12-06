use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    sync::Arc,
};

use clap::Parser;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, Stream,
    server::{ClientHello, WebPkiClientVerifier},
};
use rustls_cng::{
    config::{CngCredentials, WithServerCngCredentials},
    store::{CertStore, CertStoreType, Pkcs12Flags},
};

const PORT: u16 = 8000;

#[derive(Parser)]
#[clap(name = "rustls-server-sample")]
struct AppParams {
    #[clap(
        action,
        short = 'c',
        long = "ca-cert",
        help = "CA cert name to verify the peer certificate"
    )]
    ca_cert: String,

    #[clap(action, short = 'k', long = "keystore", help = "Use external PFX keystore")]
    keystore: Option<PathBuf>,

    #[clap(action, short = 'p', long = "password", help = "Keystore password or card pin")]
    password: Option<String>,
}

fn resolve(store: &CertStore, pin: Option<&str>, client_hello: &ClientHello) -> Result<CngCredentials, rustls::Error> {
    println!("Client hello server name: {:?}", client_hello.server_name());
    let name = client_hello
        .server_name()
        .ok_or_else(|| rustls::Error::General("No SNI name".to_owned()))?;

    // look up certificate by subject
    let contexts = store
        .find_by_subject_str(name)
        .map_err(|e| rustls::Error::General(e.to_string()))?;

    // attempt to acquire a private key
    let (context, key) = contexts
        .into_iter()
        .find_map(|ctx| {
            let key = ctx.acquire_key(true).ok()?;
            if let Some(pin) = pin {
                key.set_pin(pin).ok()?;
            }
            Some((ctx, key))
        })
        .ok_or_else(|| rustls::Error::General("No suitable certificate".to_owned()))?;

    println!("Key alg group: {:?}", key.algorithm_group());
    println!("Key alg: {:?}", key.algorithm());

    // attempt to acquire a full certificate chain
    let chain = context
        .as_chain_der()
        .map_err(|e| rustls::Error::General(e.to_string()))?;
    let chain = chain.into_iter().map(Into::into).collect();

    Ok(CngCredentials { key, chain })
}

fn handle_connection(mut stream: TcpStream, config: Arc<ServerConfig>) -> anyhow::Result<()> {
    println!("Accepted incoming connection from {}", stream.peer_addr()?);
    let mut connection = ServerConnection::new(config)?;
    let mut tls_stream = Stream::new(&mut connection, &mut stream);

    // perform handshake early to get and dump some protocol information
    if tls_stream.conn.is_handshaking() {
        tls_stream.conn.complete_io(tls_stream.sock)?;
    }

    println!("Protocol version: {:?}", tls_stream.conn.protocol_version());
    println!("Cipher suite: {:?}", tls_stream.conn.negotiated_cipher_suite());
    println!("SNI host name: {:?}", tls_stream.conn.server_name());
    println!(
        "Peer certificates: {:?}",
        tls_stream.conn.peer_certificates().map(|c| c.len())
    );

    let mut buf = [0u8; 4];
    tls_stream.read_exact(&mut buf)?;
    println!("{}", String::from_utf8_lossy(&buf));
    tls_stream.sock.shutdown(Shutdown::Read)?;
    tls_stream.write_all(b"pong")?;
    tls_stream.sock.shutdown(Shutdown::Write)?;

    Ok(())
}

fn accept(server: TcpListener, config: Arc<ServerConfig>) -> anyhow::Result<()> {
    for stream in server.incoming().flatten() {
        let config = config.clone();
        std::thread::spawn(|| {
            let _ = handle_connection(stream, config);
        });
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let params: AppParams = AppParams::parse();

    let store = if let Some(ref keystore) = params.keystore {
        let data = std::fs::read(keystore)?;
        CertStore::from_pkcs12(
            &data,
            params.password.as_deref().unwrap_or_default(),
            Pkcs12Flags::default(),
        )?
    } else {
        CertStore::open(CertStoreType::CurrentUser, "my")?
    };

    let ca_cert_context = store.find_by_subject_str(&params.ca_cert)?;
    let ca_cert = ca_cert_context.first().unwrap();

    let mut root_store = RootCertStore::empty();
    root_store.add(ca_cert.as_der().into())?;

    let verifier = WebPkiClientVerifier::builder(Arc::new(root_store)).build().unwrap();

    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_server_cng_credentials(move |client_hello| resolve(&store, params.password.as_deref(), client_hello));

    let server = TcpListener::bind(format!("0.0.0.0:{PORT}"))?;

    // to test: openssl s_client -servername HOSTNAME -connect localhost:8000
    accept(server, Arc::new(server_config))?;

    Ok(())
}
