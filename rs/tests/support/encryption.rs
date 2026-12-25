//! Independent local-provider crypto for integrated wire tests (fixed test-only keys).
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use k256::elliptic_curve::sec1::ToSec1Point;
use nearai_inference_sdk::SigningAlgo;
use sha2::{Digest, Sha256, Sha512};

fn derived(shared: &[u8], algo: SigningAlgo) -> [u8; 32] {
    let mut key = [0; 32];
    hkdf::Hkdf::<Sha256>::new(None, shared)
        .expand(
            match algo {
                SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
                SigningAlgo::Ed25519 => b"ed25519_encryption",
                SigningAlgo::Ecdsa => b"ecdsa_encryption",
            },
            &mut key,
        )
        .unwrap();
    key
}
pub fn decrypt_request(cipher: &str, algo: SigningAlgo, reply_public: &str) -> String {
    let mut public = hex::decode(reply_public).unwrap();
    if algo == SigningAlgo::Ecdsa && public.len() == 64 {
        public.insert(0, 4);
    }
    let mut aad = b"nearai-e2ee-request-v3".to_vec();
    aad.push(if algo == SigningAlgo::Ecdsa { 1 } else { 2 });
    aad.extend(public);
    aad.extend_from_slice(b"\0messages[].content");
    let cipher = hex::decode(cipher).unwrap();
    let plain = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
        SigningAlgo::Ed25519 => {
            let scalar: [u8; 32] = Sha512::digest([7; 32])[..32].try_into().unwrap();
            let secret = x25519_dalek::StaticSecret::from(scalar);
            let public: [u8; 32] = cipher[..32].try_into().unwrap();
            let shared = secret.diffie_hellman(&public.into());
            XChaCha20Poly1305::new((&derived(shared.as_bytes(), algo)).into())
                .decrypt(
                    cipher[32..56].into(),
                    Payload {
                        msg: &cipher[56..],
                        aad: &aad,
                    },
                )
                .unwrap()
        }
        SigningAlgo::Ecdsa => {
            let secret = k256::SecretKey::from_slice(&[7; 32]).unwrap();
            let public = k256::PublicKey::from_sec1_bytes(&cipher[..65]).unwrap();
            let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
            Aes256Gcm::new((&derived(shared.raw_secret_bytes(), algo)).into())
                .decrypt(
                    cipher[65..77].into(),
                    Payload {
                        msg: &cipher[77..],
                        aad: &aad,
                    },
                )
                .unwrap()
        }
    };
    String::from_utf8(plain).unwrap()
}
pub fn encrypt_response(public: &str, algo: SigningAlgo) -> String {
    let public = hex::decode(public).unwrap();
    let mut out = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
        SigningAlgo::Ed25519 => {
            let public = curve25519_dalek::edwards::CompressedEdwardsY(public.try_into().unwrap())
                .decompress()
                .unwrap()
                .to_montgomery();
            let secret = x25519_dalek::StaticSecret::from([3; 32]);
            let shared = secret.diffie_hellman(&public.to_bytes().into());
            let nonce = [2; 24];
            let cipher = XChaCha20Poly1305::new((&derived(shared.as_bytes(), algo)).into())
                .encrypt((&nonce).into(), b"Hello".as_slice())
                .unwrap();
            let mut out = x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec();
            out.extend(nonce);
            out.extend(cipher);
            out
        }
        SigningAlgo::Ecdsa => {
            let mut bytes = vec![4];
            bytes.extend(public);
            let public = k256::PublicKey::from_sec1_bytes(&bytes).unwrap();
            let secret = k256::SecretKey::from_slice(&[3; 32]).unwrap();
            let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
            let nonce = [2; 12];
            let cipher = Aes256Gcm::new((&derived(shared.raw_secret_bytes(), algo)).into())
                .encrypt((&nonce).into(), b"Hello".as_slice())
                .unwrap();
            let mut out = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
            out.extend(nonce);
            out.extend(cipher);
            out
        }
    };
    hex::encode(std::mem::take(&mut out))
}
pub fn ecdsa_identity(seed: u8) -> (String, String) {
    let secret = k256::SecretKey::from_slice(&[seed; 32]).unwrap();
    let public = secret.public_key().to_sec1_point(false);
    (
        hex::encode(&sha3::Keccak256::digest(&public.as_bytes()[1..])[12..]),
        hex::encode(&public.as_bytes()[1..]),
    )
}
pub fn ecdsa_signature(text: &str, seed: u8) -> String {
    let secret = k256::ecdsa::SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
    let mut message = format!("\x19Ethereum Signed Message:\n{}", text.len()).into_bytes();
    message.extend(text.as_bytes());
    let (sig, id) = secret.sign_prehash_recoverable(&sha3::Keccak256::digest(message));
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(u8::from(id) + 27);
    hex::encode(bytes)
}

// A fixed Ed25519 test model opens one request and seals a non-streaming embedding list.
pub fn embedding_response(cipher: &str, reply_public: &str, result: &[u8]) -> String {
    let reply = hex::decode(reply_public).unwrap();
    let cipher = hex::decode(cipher).unwrap();
    let scalar: [u8; 32] = Sha512::digest([7; 32])[..32].try_into().unwrap();
    let secret = x25519_dalek::StaticSecret::from(scalar);
    let public: [u8; 32] = cipher[..32].try_into().unwrap();
    let shared = secret.diffie_hellman(&public.into());
    let key = derived(shared.as_bytes(), SigningAlgo::Ed25519);
    let mut aad = b"nearai-e2ee-request-v4\x02".to_vec();
    aad.extend(&reply);
    aad.extend(b"\0/v1/embeddings\0vendor/model\0\0");
    let frame = XChaCha20Poly1305::new((&key).into())
        .decrypt(
            cipher[32..56].into(),
            Payload {
                msg: &cipher[56..],
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(frame[0], 4);
    let nonce = &frame[9..25];
    let len = u32::from_be_bytes(frame[25..29].try_into().unwrap()) as usize;
    let input: serde_json::Value = serde_json::from_slice(&frame[29..29 + len]).unwrap();
    assert_eq!(
        input,
        serde_json::json!({"model":"vendor/model","input":[[1,2]],"dimensions":2})
    );

    let salt = [1_u8; 16];
    let mut info = b"nearai-e2ee-response-key-v4\x02".to_vec();
    info.extend(&reply);
    info.push(0);
    info.extend(nonce);
    let mut key = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(&info, &mut key)
        .unwrap();
    let mut aad = b"nearai-e2ee-response-v4\x02".to_vec();
    aad.extend(reply);
    aad.push(0);
    aad.extend(nonce);
    aad.push(0);
    aad.extend(salt);
    aad.extend(b"\0/v1/embeddings\0\0\0\x01\0");
    aad.extend(0_u64.to_be_bytes());
    aad.push(1);
    let mut payload = (result.len() as u32).to_be_bytes().to_vec();
    payload.extend(result);
    payload.resize(payload.len().next_multiple_of(64), 0);
    let iv = [2_u8; 24];
    let body = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&iv).into(),
            Payload {
                msg: &payload,
                aad: &aad,
            },
        )
        .unwrap();
    hex::encode([salt.as_slice(), &iv, &body].concat())
}

// Open a v4 request with the fixture model and authenticate the image response to the same route.
pub fn image_response(cipher: &str, reply_public: &str, result: &[u8]) -> String {
    let cipher = hex::decode(cipher).unwrap();
    let reply = hex::decode(reply_public).unwrap();
    let seed: [u8; 32] = Sha512::digest([7; 32])[..32].try_into().unwrap();
    let public: [u8; 32] = cipher[..32].try_into().unwrap();
    let shared = x25519_dalek::StaticSecret::from(seed).diffie_hellman(&public.into());
    let key = derived(shared.as_bytes(), SigningAlgo::Ed25519);
    let mut aad = b"nearai-e2ee-request-v4\x02".to_vec();
    aad.extend(&reply);
    aad.extend(b"\0/v1/images/generations\0vendor/model\0\0");
    let request = XChaCha20Poly1305::new((&key).into())
        .decrypt(
            cipher[32..56].into(),
            Payload {
                msg: &cipher[56..],
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(request[0], 4);
    let nonce = &request[9..25];
    let len = u32::from_be_bytes(request[25..29].try_into().unwrap()) as usize;
    let body: serde_json::Value = serde_json::from_slice(&request[29..29 + len]).unwrap();
    assert_eq!(body, super::image_request_body());

    let salt = [1_u8; 16];
    let mut info = b"nearai-e2ee-response-key-v4\x02".to_vec();
    info.extend(&reply);
    info.push(0);
    info.extend(nonce);
    let mut key = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(&info, &mut key)
        .unwrap();
    let mut aad = b"nearai-e2ee-response-v4\x02".to_vec();
    aad.extend(reply);
    aad.push(0);
    aad.extend(nonce);
    aad.push(0);
    aad.extend(salt);
    aad.extend(b"\0/v1/images/generations\0\0\0\x01\0");
    aad.extend(0_u64.to_be_bytes());
    aad.push(1);
    let mut payload = (result.len() as u32).to_be_bytes().to_vec();
    payload.extend(result);
    payload.resize(payload.len().next_multiple_of(64), 0);
    let iv = [2_u8; 24];
    let ciphertext = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&iv).into(),
            Payload {
                msg: &payload,
                aad: &aad,
            },
        )
        .unwrap();
    hex::encode([salt.as_slice(), &iv, &ciphertext].concat())
}
