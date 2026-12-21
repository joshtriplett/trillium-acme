#![allow(clippy::needless_question_mark)]

use std::fs::File;
use std::future::IntoFuture;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use trillium_acme::rustls_acme::caches::DirCache;
use trillium_acme::rustls_acme::futures_rustls::rustls::server::WebPkiClientVerifier;
use trillium_acme::rustls_acme::futures_rustls::rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
};
use trillium_acme::AcmeConfig;

// Retry the provided function until it returns true or 15 seconds have passed. If the latter,
// return an error.
fn retry_loop(f: impl Fn() -> anyhow::Result<bool>) -> anyhow::Result<()> {
    let time = Instant::now();
    while time.elapsed() <= Duration::from_secs(15) {
        match f() {
            Ok(true) => return Ok(()),
            Ok(false) => (),
            Err(e) => return Err(e),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    bail!("timeout");
}

struct OnDrop(Option<Box<dyn FnOnce()>>);
impl Drop for OnDrop {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}
fn on_drop(f: impl FnOnce() + 'static) -> OnDrop {
    OnDrop(Some(Box::new(f)))
}

fn pem_to_root_store(r: impl std::io::Read) -> anyhow::Result<RootCertStore> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls_pki_types::CertificateDer::pem_reader_iter(r)
        .collect::<Result<Vec<_>, _>>()
        .context("root certificate parsing")?;
    let root = roots.pop().context("root certificate")?;
    assert!(roots.is_empty());

    let mut root_store = RootCertStore::empty();
    root_store.add(root).context("root certificate")?;
    Ok(root_store)
}

fn pem_to_client_config(r: impl std::io::Read) -> anyhow::Result<ClientConfig> {
    Ok(ClientConfig::builder()
        .with_root_certificates(pem_to_root_store(r)?)
        .with_no_client_auth())
}

/// A TCP connector that always connects to the same place, for testing
struct TestTcpConnector(String, u16);

impl trillium_server_common::Connector for TestTcpConnector {
    type Udp = ();
    type Runtime = trillium_smol::SmolRuntime;
    type Transport = <trillium_smol::ClientConfig as trillium_client::Connector>::Transport;
    async fn connect(&self, url: &trillium_server_common::Url) -> std::io::Result<Self::Transport> {
        let mut url = url.clone();
        url.set_host(Some(self.0.as_str()))
            .expect("Url::set_host should not fail");
        url.set_port(Some(self.1))
            .expect("Url::set_port should not fail");
        trillium_smol::ClientConfig::new()
            .with_nodelay(true)
            .connect(&url)
            .await
    }

    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        Ok(vec![format!("{host}:{port}").parse().unwrap()])
    }

    fn runtime(&self) -> Self::Runtime {
        trillium_smol::SmolRuntime::default()
    }
}

#[test]
fn test_with_pebble() -> anyhow::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("Failed to install default crypto provider"))?;

    let tempdir = tempfile::tempdir()?;

    let log_path = tempdir.path().join("pebble-challtestsrv.log");
    let mut child = Command::new("pebble-challtestsrv")
        .args([
            "-http01",
            "",
            "-https01",
            "",
            "-tlsalpn01",
            "",
            "-doh",
            "",
            "-dnsserver",
            "127.0.0.1:8053",
            "-management",
            "127.0.0.1:8055",
        ])
        .stdout(File::create(&log_path)?)
        .spawn()?;
    retry_loop(|| {
        Ok(std::fs::read_to_string(&log_path)
            .context("reading pebble-challtestsrv log")?
            .contains("Creating TCP and UDP DNS server on 127.0.0.1:8053"))
    })
    .context("waiting for pebble-challtestsrv")?;
    let _exit_challtestsrv = on_drop(move || child.kill().expect("kill pebble-challtestsrv"));
    println!("pebble-challtestsrv started");

    let log_path = tempdir.path().join("pebble.log");
    let mut child = Command::new("pebble")
        .args([
            "-dnsserver",
            "127.0.0.1:8053",
            "-config",
            "tests/test-with-pebble/pebble-config.json",
        ])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .stdout(File::create(&log_path)?)
        .spawn()?;
    retry_loop(|| {
        Ok(std::fs::read_to_string(&log_path)
            .context("reading pebble log")?
            .contains("ACME directory available at: https://127.0.0.1:14000/dir"))
    })
    .context("waiting for pebble")?;
    let _exit_pebble = on_drop(move || child.kill().expect("kill pebble"));
    println!("pebble started");

    let pebble_client_config = pem_to_client_config(
        File::open("tests/test-with-pebble/pebble.minica.pem")
            .context("reading pebble dir root certificate file")?,
    )
    .context("creating client config for pebble")?;

    let pebble_client = trillium_client::client(trillium_rustls::RustlsConfig::new(
        pebble_client_config.clone(),
        trillium_smol::ClientConfig::new().with_nodelay(true),
    ));
    let pebble_root = smol::block_on(async {
        anyhow::Result::<_>::Ok(
            pebble_client
                .get("https://localhost:15000/roots/0")
                .into_future()
                .await
                .context("pebble root request")?
                .response_body()
                .read_bytes()
                .await
                .context("pebble root response")?,
        )
    })?;
    println!("Got pebble root certificate");

    let acme_cache_path = tempdir.path().join("acme-cache-dir");
    let pebble_client_config = Arc::new(pebble_client_config);
    let acme_config = || {
        AcmeConfig::new(["domain.example"])
            .contact_push("mailto:admin@example.org")
            .client_tls_config(pebble_client_config.clone())
            .directory("https://127.0.0.1:14000/dir")
            .cache(DirCache::new(acme_cache_path.clone()))
    };

    let (acceptor, future) = trillium_acme::new(acme_config());

    const HELLO: &str = "Hello TLS!";
    let server_handle = trillium_smol::config()
        .with_port(5001)
        .with_nodelay()
        .with_acceptor(acceptor)
        .spawn(|conn: trillium::Conn| async move { conn.ok(HELLO) });

    let future = server_handle.swansong().interrupt(future);
    server_handle.runtime().spawn(future);

    retry_loop(|| match std::fs::read_dir(&acme_cache_path) {
        Ok(dir) => Ok(dir
            .into_iter()
            .collect::<std::io::Result<Vec<std::fs::DirEntry>>>()
            .context("acme cache dir read")?
            .into_iter()
            .any(|entry| {
                entry
                    .file_name()
                    .into_string()
                    .expect("acme cache dir entries must be UTF-8")
                    .starts_with("cached_cert_")
            })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).context("acme cache dir open"),
    })
    .context("waiting for rustls-acme to store signed certificate in cache")?;
    println!("Certificate challenge complete");

    let client_config = pem_to_client_config(&pebble_root[..])
        .context("creating client config for trillium-acme server")?;
    let client = trillium_client::client(trillium_rustls::RustlsConfig::new(
        client_config,
        TestTcpConnector("localhost".to_string(), 5001),
    ));
    let response = smol::block_on(async {
        anyhow::Result::<_>::Ok(
            client
                .get("https://domain.example/")
                .into_future()
                .await
                .context("request / from trillium-acme server")?
                .response_body()
                .read_string()
                .await
                .context("response to / from trillium-acme server")?,
        )
    })?;

    assert_eq!(response, HELLO);
    println!("Got expected response from trillium-acme server");

    server_handle.shut_down().block();

    // Serve again with a TLS configuration that requires a client certificate. This server shares
    // the first one's ACME cache, and listens on the port that pebble validates challenges on.
    let client_identity = rcgen::generate_simple_self_signed(["client.example".to_string()])
        .context("generating client certificate")?;
    let client_certificate = client_identity.cert.der().clone();
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(client_certificate.clone())
        .context("client certificate as root")?;

    let (acceptor, future) = trillium_acme::new_with_server_config(acme_config(), |resolver| {
        let verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
            .build()
            .expect("client certificate verifier");
        let mut server_config = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver);
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        server_config
    });

    const CLIENT_CERTIFICATE_MATCHED: &str = "client certificate matched";
    let expected_certificate = client_certificate.clone();
    let server_handle = trillium_smol::config()
        .with_port(5001)
        .with_nodelay()
        .with_acceptor(acceptor)
        .spawn(move |conn: trillium::Conn| {
            let matched = conn
                .peer_certificates()
                .is_some_and(|chain| chain.end_entity() == &*expected_certificate);
            async move {
                conn.ok(if matched {
                    CLIENT_CERTIFICATE_MATCHED
                } else {
                    "no matching client certificate"
                })
            }
        });

    let future = server_handle.swansong().interrupt(future);
    server_handle.runtime().spawn(future);

    let client_key =
        rustls_pki_types::PrivatePkcs8KeyDer::from(client_identity.signing_key.serialize_der());
    let client_config = ClientConfig::builder()
        .with_root_certificates(
            pem_to_root_store(&pebble_root[..])
                .context("creating root store for trillium-acme server")?,
        )
        .with_client_auth_cert(vec![client_certificate], client_key.into())
        .context("creating client config with a client certificate")?;
    let client = trillium_client::client(trillium_rustls::RustlsConfig::new(
        client_config,
        TestTcpConnector("localhost".to_string(), 5001),
    ));
    retry_loop(|| {
        smol::block_on(async {
            // Connections fail until the server has loaded its certificate from the cache.
            let Ok(mut conn) = client.get("https://domain.example/").into_future().await else {
                return Ok(false);
            };
            let response = conn
                .response_body()
                .read_string()
                .await
                .context("response to / from trillium-acme server with client certificate")?;
            if response != CLIENT_CERTIFICATE_MATCHED {
                bail!("unexpected response: {response}");
            }
            Ok(true)
        })
    })
    .context("waiting for trillium-acme server to report the client certificate")?;
    println!("trillium-acme server saw the client certificate");

    server_handle.shut_down().block();
    Ok(())
}
