#![forbid(unsafe_code)]
//! TLS-only explicit connection to the local Managed development service.
use kryptolith_core::ManagedKeyProvider;
use kryptolith_crypto::Key;
use reqwest::{
    blocking::{Client, Response},
    redirect::Policy,
    tls::Version,
    Certificate, Method, Url,
};
use std::{
    io::{self, Read},
    path::Path,
    time::Duration,
};
use zeroize::Zeroizing;

pub struct ManagedClient {
    http: Client,
    base: Url,
    token: Zeroizing<String>,
    server_id: [u8; 16],
}

fn fail(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}
fn transport(_: reqwest::Error) -> io::Error {
    fail("TLS connection or request failed; verify server, CA, hostname and availability")
}

impl ManagedClient {
    pub fn connect(base: &str, ca: &Path, token: Zeroizing<String>) -> io::Result<Self> {
        let mut client = Self::transport_only(base, ca, token)?;
        let response = client.request(Method::GET, "/api/v1/server-id")?;
        let mut value = Vec::new();
        response.take(33).read_to_end(&mut value)?;
        if value.len() != 32 || hex::decode_to_slice(&value, &mut client.server_id).is_err() {
            return Err(fail("Invalid server identity response"));
        }
        Ok(client)
    }
    fn transport_only(base: &str, ca: &Path, token: Zeroizing<String>) -> io::Result<Self> {
        let base = Url::parse(base).map_err(|_| fail("Invalid server URL"))?;
        let loopback = match base.host_str() {
            Some("localhost") => true,
            Some(host) => host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false),
            None => false,
        };
        if base.scheme() != "https"
            || !loopback
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
        {
            return Err(fail(
                "Use an explicit HTTPS loopback origin with no path or credentials (local lab)",
            ));
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        if token.len() != 64 || hex::decode_to_slice(&*token, &mut raw[..]).is_err() {
            return Err(fail("Invalid token format"));
        }
        let cert = Certificate::from_pem(&std::fs::read(ca)?).map_err(transport)?;
        let http = Client::builder()
            .use_rustls_tls()
            .min_tls_version(Version::TLS_1_3)
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(transport)?;
        Ok(Self {
            http,
            base,
            token,
            server_id: [0; 16],
        })
    }

    fn request(&self, method: Method, path: &str) -> io::Result<Response> {
        self.request_body(method, path, None)
    }
    fn request_body(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> io::Result<Response> {
        let endpoint = self.base.join(path).map_err(|_| fail("Invalid API path"))?;
        let mut request = self
            .http
            .request(method, endpoint)
            .bearer_auth(&*self.token);
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(body);
        }
        let response = request.send().map_err(transport)?;
        if !response.status().is_success() {
            let code = response.status().as_u16();
            return Err(io::Error::new(
                if matches!(code, 401 | 403 | 404) {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::Other
                },
                format!("Managed server denied or failed request (HTTP {code})"),
            ));
        }
        Ok(response)
    }

    fn request_key(&self, path: &str) -> io::Result<Key> {
        let mut response = self.request(Method::POST, path)?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        response.read_exact(&mut bytes[..])?;
        let mut tail = [0u8; 1];
        if response.read(&mut tail)? != 0 {
            return Err(fail("Invalid key response length"));
        }
        Ok(Key::from_secret(bytes))
    }

    /// Online authorization requires a fresh authenticated TLS request and exact license digest.
    pub fn verify_online_license(
        &self,
        path: &Path,
        public: &Path,
        product: &str,
        subject: &str,
    ) -> io::Result<kryptolith_integrity::VerifiedLicense> {
        let v = kryptolith_integrity::verify_claims(
            path,
            public,
            product,
            subject,
            kryptolith_integrity::Mode::Online,
        )?;
        if v.claims.server != self.server_id {
            return Err(fail("License is bound to another server"));
        }
        let response = self.request(
            Method::GET,
            &format!(
                "/api/v1/licenses/{}/{}",
                hex::encode(v.claims.id),
                hex::encode(v.digest)
            ),
        )?;
        if response.status() != reqwest::StatusCode::NO_CONTENT {
            return Err(fail("Invalid online license authorization response"));
        }
        Ok(v)
    }

    /// Device-bound authorization: verify issuer claims, challenge, sign with selected key, live proof.
    pub fn verify_bound_online(
        &self,
        path: &Path,
        public: &Path,
        product: &str,
        subject: &str,
        signer: &dyn kryptolith_device::DeviceSigner,
    ) -> io::Result<kryptolith_integrity::VerifiedLicense> {
        let v = kryptolith_integrity::inspect_bound_claims(
            path,
            public,
            product,
            subject,
            kryptolith_integrity::Mode::Online,
            signer.public(),
        )?;
        if v.claims.server != self.server_id {
            return Err(fail("License is bound to another server"));
        }
        let base = format!(
            "/api/v2/device-licenses/{}/{}",
            hex::encode(v.claims.id),
            hex::encode(v.digest)
        );
        let mut response = self.request(Method::POST, &format!("{base}/challenge"))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(fail("Invalid device challenge response"));
        }
        let mut nonce = [0u8; 32];
        response.read_exact(&mut nonce)?;
        if response.read(&mut [0u8; 1])? != 0 {
            return Err(fail("Invalid challenge length"));
        }
        let t = kryptolith_device::ProofTranscript {
            online: true,
            server: self.server_id,
            license: v.claims.id,
            digest: v.digest,
            device: signer.public().id(),
            nonce,
        };
        let sig = signer.sign_proof(&t)?;
        signer.public().verify(&t.encode(), &sig)?;
        let response = self.request_body(
            Method::POST,
            &format!("{base}/proof/{}", hex::encode(nonce)),
            Some(sig.to_vec()),
        )?;
        if response.status() != reqwest::StatusCode::NO_CONTENT
            || kryptolith_integrity::now()? >= v.claims.expires
        {
            return Err(fail("Device proof denied or license expired"));
        }
        Ok(v)
    }

    pub fn grant(&self, id: [u8; 16], subject: &str) -> io::Result<()> {
        self.change(id, subject, "grant")
    }
    pub fn revoke(&self, id: [u8; 16], subject: &str) -> io::Result<()> {
        self.change(id, subject, "revoke")
    }

    fn change(&self, id: [u8; 16], subject: &str, action: &str) -> io::Result<()> {
        if subject.is_empty()
            || subject.len() > 32
            || !subject
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(fail("Invalid user ID"));
        }
        self.request(
            Method::POST,
            &format!("/api/v1/containers/{}/{action}/{subject}", hex::encode(id)),
        )?;
        Ok(())
    }
}
impl ManagedKeyProvider for ManagedClient {
    fn server_id(&self) -> [u8; 16] {
        self.server_id
    }
    fn create(&self, id: [u8; 16]) -> io::Result<Key> {
        self.request_key(&format!("/api/v1/containers/{}", hex::encode(id)))
    }
    fn commit(&self, id: [u8; 16]) -> io::Result<()> {
        self.request(
            Method::POST,
            &format!("/api/v1/containers/{}/commit", hex::encode(id)),
        )?;
        Ok(())
    }
    fn access(&self, id: [u8; 16]) -> io::Result<Key> {
        self.request_key(&format!(
            "/api/v1/containers/{}/key-access",
            hex::encode(id)
        ))
    }
}

/// Administrative TLS client; never calls file-key endpoints.
pub struct KmsClient(ManagedClient);
impl KmsClient {
    pub fn connect(base: &str, ca: &Path, token: Zeroizing<String>) -> io::Result<Self> {
        Ok(Self(ManagedClient::transport_only(base, ca, token)?))
    }
    fn json<T: serde::de::DeserializeOwned>(&self, method: Method, path: &str) -> io::Result<T> {
        let response = self.0.request(method, path)?;
        let mut bytes = Vec::new();
        response
            .take((kryptolith_kms::MAX_RESPONSE + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > kryptolith_kms::MAX_RESPONSE {
            return Err(fail("KMS response too large"));
        }
        serde_json::from_slice(&bytes).map_err(|_| fail("Invalid KMS response"))
    }
    pub fn status(&self) -> io::Result<kryptolith_kms::Status> {
        self.json(Method::GET, "/api/v3/kms/status")
    }
    pub fn audit(&self) -> io::Result<kryptolith_kms::AuditReport> {
        self.json(Method::GET, "/api/v3/kms/audit")
    }
    pub fn rotate(&self, expected: i64) -> io::Result<kryptolith_kms::Rotation> {
        if !(1..kryptolith_kms::MAX_VERSIONS).contains(&expected) {
            return Err(fail("Invalid expected key version"));
        }
        self.json(Method::POST, &format!("/api/v3/kms/rotate/{expected}"))
    }
}
