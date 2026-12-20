//! `--suggest-fix` migration snippets.
//!
//! Snippets are *guidance pseudocode* in the finding's language flavour,
//! naming the target algorithms and the shape of the replacement call.
//! They are deliberately not claimed to be drop-in code: library APIs for
//! ML-KEM/ML-DSA still differ per ecosystem, and key management, wire
//! formats, and peer negotiation are the hard part of any real migration.

/// Migration category a rule's algorithm falls into, if a fix applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FixKind {
    /// Key establishment → hybrid X25519 + ML-KEM-768.
    KeyExchange,
    /// Signatures → ML-DSA (SLH-DSA alternative).
    Signature,
    /// RSA/EC-curve: used for both; show both targets.
    DualUse,
    /// Weak symmetric cipher/mode → AEAD.
    Symmetric,
    /// Weak hash → SHA-256+ (Argon2id for passwords).
    Hash,
}

fn fix_kind(algorithm: &str) -> Option<FixKind> {
    Some(match algorithm {
        "ECDH" | "X25519" | "X448" | "Diffie-Hellman" => FixKind::KeyExchange,
        "ECDSA" | "Ed25519" | "DSA" => FixKind::Signature,
        "RSA" | "EC (NIST curve)" => FixKind::DualUse,
        "DES" | "3DES" | "RC4" | "ECB mode" | "Blowfish" | "AES-128" => FixKind::Symmetric,
        "MD5" | "MD4" | "SHA-1" => FixKind::Hash,
        _ => return None,
    })
}

/// Language-specific guidance snippet for one finding, or `None` when the
/// algorithm needs no migration (post-quantum / strong classical).
pub fn suggested_fix(algorithm: &str, language: &str) -> Option<String> {
    let kind = fix_kind(algorithm)?;
    let (comment, body): (&str, String) = match (kind, language) {
        (FixKind::KeyExchange, "rust") => (
            "//",
            "let (ciphertext, shared) = ml_kem_768::encapsulate(&peer_public_key)?;\n\
             let hybrid_secret = combine(x25519_shared, shared); // X25519MLKEM768"
                .into(),
        ),
        (FixKind::KeyExchange, "python") => (
            "#",
            "ciphertext, shared = ml_kem_768.encapsulate(peer_public_key)\n\
             hybrid_secret = combine(x25519_shared, shared)  # X25519MLKEM768"
                .into(),
        ),
        (FixKind::KeyExchange, "go") => (
            "//",
            "ciphertext, shared, err := mlkem768.Encapsulate(peerPublicKey)\n\
             hybridSecret := combine(x25519Shared, shared) // X25519MLKEM768"
                .into(),
        ),
        (FixKind::KeyExchange, "java") => (
            "//",
            "var kem = KeyEncapsulation.getInstance(\"ML-KEM-768\");\n\
             var hybridSecret = combine(x25519Shared, kem.encapsulate(peerPublicKey));"
                .into(),
        ),
        (FixKind::KeyExchange, "csharp") => (
            "//",
            "var (ciphertext, shared) = MlKem768.Encapsulate(peerPublicKey);\n\
             var hybridSecret = Combine(x25519Shared, shared); // X25519MLKEM768"
                .into(),
        ),
        (FixKind::KeyExchange, "swift") => (
            "//",
            "import CryptoKit // Apple platforms: negotiate X25519MLKEM768 where available\n\
             let (ciphertext, shared) = try mlKem768.encapsulate(peerPublicKey)\n\
             let hybridSecret = combine(x25519Shared, shared) // hybrid KEM, FIPS 203"
                .into(),
        ),
        (FixKind::KeyExchange, _) => (
            "//",
            "const { ciphertext, shared } = await mlKem768.encapsulate(peerPublicKey);\n\
             const hybridSecret = combine(x25519Shared, shared); // X25519MLKEM768"
                .into(),
        ),
        (FixKind::Signature, "rust") => (
            "//",
            "let signature = ml_dsa_65::sign(&signing_key, message)?; // FIPS 204\n\
             ml_dsa_65::verify(&verifying_key, message, &signature)?;"
                .into(),
        ),
        (FixKind::Signature, "python") => (
            "#",
            "signature = ml_dsa_65.sign(signing_key, message)  # FIPS 204\n\
             ml_dsa_65.verify(verifying_key, message, signature)"
                .into(),
        ),
        (FixKind::Signature, "go") => (
            "//",
            "signature, err := mldsa65.Sign(signingKey, message) // FIPS 204\n\
             err = mldsa65.Verify(verifyingKey, message, signature)"
                .into(),
        ),
        (FixKind::Signature, "java") => (
            "//",
            "var signer = Signature.getInstance(\"ML-DSA-65\"); // FIPS 204\n\
             signer.initSign(privateKey); signer.update(message);\n\
             byte[] signature = signer.sign();"
                .into(),
        ),
        (FixKind::Signature, "csharp") => (
            "//",
            "var signature = MlDsa65.Sign(signingKey, message); // FIPS 204\n\
             MlDsa65.Verify(verifyingKey, message, signature);"
                .into(),
        ),
        (FixKind::Signature, "swift") => (
            "//",
            "let signature = try mlDsa65.sign(signingKey, message) // FIPS 204\n\
             try mlDsa65.verify(verifyingKey, message, signature)"
                .into(),
        ),
        (FixKind::Signature, _) => (
            "//",
            "const signature = await mlDsa65.sign(signingKey, message); // FIPS 204\n\
             await mlDsa65.verify(verifyingKey, message, signature);"
                .into(),
        ),
        (FixKind::DualUse, _) => {
            // Recurse into the two concrete targets in the same language.
            let kex = suggested_fix("ECDH", language)?;
            let sig = suggested_fix("ECDSA", language)?;
            return Some(format!(
                "{algorithm} is used for both key establishment and signatures — migrate each use:\n\
                 key establishment:\n{kex}\nsignatures:\n{sig}"
            ));
        }
        (FixKind::Symmetric, "rust") => (
            "//",
            "let cipher = Aes256Gcm::new(&key); // or ChaCha20Poly1305\n\
             let ciphertext = cipher.encrypt(nonce, plaintext)?; // AEAD: unique nonce per message"
                .into(),
        ),
        (FixKind::Symmetric, "python") => (
            "#",
            "cipher = AESGCM(key_256)  # or ChaCha20Poly1305(key)\n\
             ciphertext = cipher.encrypt(nonce, plaintext, aad)  # unique nonce per message"
                .into(),
        ),
        (FixKind::Symmetric, "go") => (
            "//",
            "block, _ := aes.NewCipher(key256)\n\
             gcm, _ := cipher.NewGCM(block) // AES-256-GCM AEAD\n\
             ciphertext := gcm.Seal(nil, nonce, plaintext, aad)"
                .into(),
        ),
        (FixKind::Symmetric, "java") => (
            "//",
            "var cipher = Cipher.getInstance(\"AES/GCM/NoPadding\"); // AES-256-GCM\n\
             cipher.init(Cipher.ENCRYPT_MODE, key256, new GCMParameterSpec(128, nonce));"
                .into(),
        ),
        (FixKind::Symmetric, "csharp") => (
            "//",
            "using var aes = new AesGcm(key256); // AES-256-GCM AEAD\n\
             aes.Encrypt(nonce, plaintext, ciphertext, tag);"
                .into(),
        ),
        (FixKind::Symmetric, "swift") => (
            "//",
            "import CryptoKit\n\
             let sealed = try AES.GCM.seal(plaintext, using: key256) // AES-256-GCM AEAD\n\
             // or ChaChaPoly.seal(plaintext, using: key)"
                .into(),
        ),
        (FixKind::Symmetric, _) => (
            "//",
            "const cipher = createCipheriv(\"aes-256-gcm\", key, nonce); // AEAD\n\
             // or ChaCha20-Poly1305 where the platform offers it"
                .into(),
        ),
        (FixKind::Hash, "rust") => (
            "//",
            "let digest = Sha256::digest(data); // SHA-384/512 for larger margin\n\
             // passwords: Argon2id with a unique salt, never a bare hash"
                .into(),
        ),
        (FixKind::Hash, "python") => (
            "#",
            "digest = hashlib.sha256(data).digest()\n\
             # passwords: Argon2id (argon2-cffi) with a unique salt"
                .into(),
        ),
        (FixKind::Hash, "go") => (
            "//",
            "digest := sha256.Sum256(data)\n\
             // passwords: argon2.IDKey(password, salt, time, memory, threads, keyLen)"
                .into(),
        ),
        (FixKind::Hash, "java") => (
            "//",
            "var digest = MessageDigest.getInstance(\"SHA-256\").digest(data);\n\
             // passwords: Argon2id via a vetted library, unique salt"
                .into(),
        ),
        (FixKind::Hash, "csharp") => (
            "//",
            "var digest = SHA256.HashData(data);\n\
             // passwords: Argon2id via a vetted library, unique salt"
                .into(),
        ),
        (FixKind::Hash, "swift") => (
            "//",
            "import CryptoKit\n\
             let digest = SHA256.hash(data: data) // replaces CC_MD5 / CC_SHA1\n\
             // passwords: Argon2id via a vetted library, unique salt"
                .into(),
        ),
        (FixKind::Hash, _) => (
            "//",
            "const digest = createHash(\"sha256\").update(data).digest();\n\
             // passwords: Argon2id with a unique salt, never a bare hash"
                .into(),
        ),
    };
    Some(format!(
        "{comment} guidance snippet (not drop-in — adapt to your library):\n{body}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_exchange_suggests_hybrid_ml_kem() {
        for lang in [
            "rust",
            "python",
            "javascript",
            "typescript",
            "go",
            "java",
            "csharp",
            "swift",
        ] {
            let fix = suggested_fix("ECDH", lang).unwrap();
            assert!(
                fix.to_ascii_lowercase().replace('-', "").contains("mlkem")
                    || fix.contains("ml_kem"),
                "{lang}: {fix}"
            );
            assert!(fix.contains("768"), "{lang}: {fix}");
            assert!(fix.contains("not drop-in"), "{lang}: {fix}");
        }
    }

    #[test]
    fn signatures_suggest_ml_dsa() {
        assert!(suggested_fix("ECDSA", "rust")
            .unwrap()
            .contains("ml_dsa_65"));
        assert!(suggested_fix("Ed25519", "java")
            .unwrap()
            .contains("ML-DSA-65"));
    }

    #[test]
    fn rsa_covers_both_uses() {
        let fix = suggested_fix("RSA", "python").unwrap();
        assert!(fix.contains("ml_kem_768"));
        assert!(fix.contains("ml_dsa_65"));
    }

    #[test]
    fn weak_symmetric_and_hash_suggest_aead_and_sha256() {
        assert!(suggested_fix("DES", "go").unwrap().contains("AES-256-GCM"));
        assert!(suggested_fix("ECB mode", "javascript")
            .unwrap()
            .contains("aes-256-gcm"));
        let hash = suggested_fix("MD5", "python").unwrap();
        assert!(hash.contains("sha256") && hash.contains("Argon2id"));
    }

    #[test]
    fn strong_and_pq_need_no_fix() {
        assert!(suggested_fix("ML-KEM", "rust").is_none());
        assert!(suggested_fix("AES-256", "rust").is_none());
        assert!(suggested_fix("SHA-256", "python").is_none());
    }
}
