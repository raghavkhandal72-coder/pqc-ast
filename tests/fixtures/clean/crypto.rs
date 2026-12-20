// Clean fixture: post-quantum + strong classical crypto.
use ml_kem::MlKem768;
use sha2::Sha256;

fn modern() {
    let _kem = MlKem768::generate();
    let _digest = Sha256::new();
    let _cipher = Aes256Gcm::new();
    let _signer = MlDsa65::signing_key();
}
