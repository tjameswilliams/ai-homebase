//! A passkey written in software, and as much of a browser as the gateway's
//! pages need: an ECDSA P-256 key that signs what a browser and a security
//! key would. The gateway is given nothing a real one would not send it.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// A software passkey
// ---------------------------------------------------------------------------

pub fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

/// A CBOR byte string.
fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = match bytes.len() {
        n if n < 24 => vec![0x40 | n as u8],
        n if n < 256 => vec![0x58, n as u8],
        n => vec![0x59, (n >> 8) as u8, n as u8],
    };
    out.extend_from_slice(bytes);
    out
}

/// A CBOR text string shorter than 24 bytes.
fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = vec![0x60 | text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

pub const PRESENT: u8 = 0x01;
pub const VERIFIED: u8 = 0x04;
const ATTESTED: u8 = 0x40;

pub struct Passkey {
    pub key: EcdsaKeyPair,
    pub id: Vec<u8>,
    /// The address its browser believes the page is at.
    pub origin: String,
}

impl Passkey {
    pub fn new(origin: &str) -> Self {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref()).unwrap();
        let mut id = vec![0u8; 32];
        aws_lc_rs::rand::fill(&mut id).unwrap();
        Self {
            key,
            id,
            origin: origin.to_owned(),
        }
    }

    fn rp_id_hash(&self) -> Vec<u8> {
        let host = self.origin.split("://").nth(1).unwrap();
        sha256(host.split(':').next().unwrap().as_bytes())
    }

    fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    /// What `navigator.credentials.create` hands the page.
    pub fn create(&self, asked: &Value) -> Value {
        let challenge = asked["publicKey"]["challenge"].as_str().unwrap();
        let client_data = self.client_data("webauthn.create", challenge);

        // The public key, as a COSE key: EC2, ES256, P-256, x, y.
        let point = self.key.public_key().as_ref();
        assert_eq!((point.len(), point[0]), (65, 4));
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cose.extend(cbor_bytes(&point[1..33]));
        cose.push(0x22);
        cose.extend(cbor_bytes(&point[33..]));

        let mut auth_data = self.rp_id_hash();
        auth_data.push(PRESENT | VERIFIED | ATTESTED);
        auth_data.extend([0u8; 4]); // signature counter
        auth_data.extend([0u8; 16]); // no authenticator model
        auth_data.extend((self.id.len() as u16).to_be_bytes());
        auth_data.extend(&self.id);
        auth_data.extend(cose);

        let mut attestation = vec![0xa3];
        attestation.extend(cbor_text("fmt"));
        attestation.extend(cbor_text("none"));
        attestation.extend(cbor_text("attStmt"));
        attestation.push(0xa0);
        attestation.extend(cbor_text("authData"));
        attestation.extend(cbor_bytes(&auth_data));

        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(&attestation),
                "clientDataJSON": b64(&client_data),
                "transports": null,
            },
        })
    }

    /// What `navigator.credentials.get` hands the page.
    pub fn assert_with(&self, asked: &Value, flags: u8) -> Value {
        let challenge = asked["publicKey"]["challenge"].as_str().unwrap();
        let client_data = self.client_data("webauthn.get", challenge);
        let mut auth_data = self.rp_id_hash();
        auth_data.push(flags);
        auth_data.extend([0u8; 4]);
        let mut signed = auth_data.clone();
        signed.extend(sha256(&client_data));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&auth_data),
                "clientDataJSON": b64(&client_data),
                "signature": b64(signature.as_ref()),
                "userHandle": null,
            },
        })
    }

    pub fn assert(&self, asked: &Value) -> Value {
        self.assert_with(asked, PRESENT | VERIFIED)
    }

    /// The same passkey, as a page at another address would get it to sign.
    pub fn at(&self, origin: &str) -> Self {
        Self {
            key: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                self.key.to_pkcs8v1().unwrap().as_ref(),
            )
            .unwrap(),
            id: self.id.clone(),
            origin: origin.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// A browser, as far as these pages need one
// ---------------------------------------------------------------------------

/// The gateway is reached at its numeric address; a link it hands out names
/// the address the passkeys belong to. Both lead to the same listener.
pub struct Browser {
    pub base: String,
    pub http: reqwest::Client,
}

impl Browser {
    pub fn new(base: String) -> Self {
        Self {
            base,
            http: reqwest::Client::new(),
        }
    }

    pub fn path(link: &str) -> &str {
        let after = link.split("://").nth(1).unwrap();
        &after[after.find('/').unwrap()..]
    }

    pub async fn get(&self, link: &str) -> (u16, String, reqwest::header::HeaderMap) {
        let response = self
            .http
            .get(format!("{}{}", self.base, Self::path(link)))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, response.text().await.unwrap(), headers)
    }

    pub async fn post(&self, link: &str, step: &str, body: &Value) -> (u16, Value) {
        let response = self
            .http
            .post(format!("{}{}/{step}", self.base, Self::path(link)))
            .json(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Approve a change as the page's script does.
    pub async fn approve(&self, link: &str, passkey: &Passkey) -> (u16, Value) {
        let (status, asked) = self.post(link, "begin", &json!({})).await;
        assert_eq!(status, 200, "{asked}");
        assert_eq!(asked["publicKey"]["userVerification"], "required");
        self.post(link, "finish", &passkey.assert(&asked)).await
    }

    /// Enrol a passkey as the page's script does.
    pub async fn enrol(&self, link: &str, passkey: &Passkey) -> (u16, Value) {
        let (status, asked) = self.post(link, "begin", &json!({})).await;
        assert_eq!(status, 200, "{asked}");
        self.post(link, "finish", &passkey.create(&asked)).await
    }
}
