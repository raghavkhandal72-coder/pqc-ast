// Deliberately vulnerable sample.
use rsa::RsaPrivateKey;
use x25519_dalek::StaticSecret;

pub fn make_keys() {
    let _rsa = RsaPrivateKey::new(&mut rand::thread_rng(), 2048);
    let _x = StaticSecret::random_from_rng(rand::thread_rng());
}
