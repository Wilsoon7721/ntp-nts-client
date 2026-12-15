//! Test-only PKI and a local NTS-KE server.
//!
//! All keys and certificates are generated at test time with `rcgen`; no
//! production or fixture certificates live in the repository. The server
//! binds only to 127.0.0.1 and never touches the network or the Windows store.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::nts_ke::{self, TrustContext, record_type};

/// A certificate authority plus its private key, for issuing test leaves.
pub struct TestCa {
    params: CertificateParams,
    key: KeyPair,
    pub cert_der: Vec<u8>,
    pub pem: String,
}

pub struct TestLeaf {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl TestCa {
    pub fn new() -> Self {
        let key = KeyPair::generate().expect("generate CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2099, 1, 1);
        let cert = params.self_signed(&key).expect("self-sign CA");
        Self {
            cert_der: cert.der().to_vec(),
            pem: cert.pem(),
            params,
            key,
        }
    }

    pub fn trust(&self) -> TrustContext {
        TrustContext::private_ca(vec![self.cert_der.clone()]).expect("valid test CA")
    }

    /// Issues a server certificate valid for `sans` (DNS names or IP literals).
    pub fn issue(&self, sans: &[&str], not_before: i32, not_after: i32) -> TestLeaf {
        let mut params = CertificateParams::new(
            sans.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .expect("leaf params");
        params.not_before = date_time_ymd(not_before, 1, 1);
        params.not_after = date_time_ymd(not_after, 1, 1);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().expect("generate leaf key");
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).expect("sign leaf");
        TestLeaf {
            cert_der: cert.der().to_vec(),
            key_der: key.serialize_der(),
        }
    }

    pub fn issue_default(&self, sans: &[&str]) -> TestLeaf {
        self.issue(sans, 2020, 2099)
    }
}

impl TestLeaf {
    fn server_config(&self) -> ServerConfig {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
            )
            .expect("server certificate and key");
        config.alpn_protocols = vec![nts_ke::ALPN.to_vec()];
        config
    }
}

/// Starts a one-shot localhost NTS-KE server with a valid response.
///
/// Returns the port and the server thread. The thread accepts exactly one
/// connection and exits, including when the client rejects the certificate.
pub fn spawn_ke_server(leaf: &TestLeaf) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test KE server");
    let port = listener.local_addr().expect("local addr").port();
    let config = Arc::new(leaf.server_config());
    let handle = thread::spawn(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return;
        };
        let conn = match ServerConnection::new(config) {
            Ok(conn) => conn,
            Err(_) => return,
        };
        let mut tls = StreamOwned::new(conn, tcp);
        let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tls.sock.set_write_timeout(Some(Duration::from_secs(10)));
        let _ = (|| -> std::io::Result<()> {
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock)?;
            }
            let mut request = vec![0u8; nts_ke::build_request().len()];
            tls.read_exact(&mut request)?;
            let mut response = Vec::new();
            nts_ke::Record::new(
                true,
                record_type::NEXT_PROTOCOL,
                nts_ke::PROTOCOL_NTPV4.to_be_bytes().to_vec(),
            )
            .encode(&mut response);
            nts_ke::Record::new(
                false,
                record_type::AEAD_ALGORITHM,
                nts_ke::AEAD_AES_SIV_CMAC_256.to_be_bytes().to_vec(),
            )
            .encode(&mut response);
            nts_ke::Record::new(
                false,
                record_type::NEW_COOKIE,
                vec![0x42; 32],
            )
            .encode(&mut response);
            nts_ke::Record::new(true, record_type::END_OF_MESSAGE, vec![])
                .encode(&mut response);
            tls.write_all(&response)?;
            tls.flush()?;
            tls.conn.send_close_notify();
            let _ = tls.flush();
            Ok(())
        })();
    });
    (port, handle)
}
