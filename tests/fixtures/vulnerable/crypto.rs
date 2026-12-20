// Intentionally vulnerable fixture: classical public-key crypto + weak hash.
use rsa::RsaPrivateKey;
use x25519_dalek::StaticSecret;

fn legacy() {
    let _key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048);
    let _secret = StaticSecret::random();
    let _digest = sha1::Sha1::new();
    let _old = md5::compute(b"data");
}
