//! Real zero-knowledge attested CBOM via Groth16 (arkworks, BN254).
//!
//! Statement proved: "I know 16 private leaf field elements (derived
//! from the per-file CBOM leaf hashes, zero-padded) whose MiMC Merkle
//! root equals the public root" — without revealing the leaves.
//!
//! Honest scope: this is a Groth16 SNARK over a circuit-friendly
//! MiMC hash, NOT a zkVM (RISC Zero/SP1 toolchain installation was
//! attempted and blocked in the build environment by TLS/proxy
//! certificate failures; see docs/DESIGN.md) and NOT a proof about
//! the SHA-256 Merkle root used by `--attest-cbom` — the ZK root is
//! a separate MiMC root over the same leaf hashes. The Groth16
//! trusted setup is generated locally per attestation; production
//! use needs a multi-party ceremony (the setup randomness here could
//! forge proofs, so treat this as a verifiable-commitment demo with
//! real ZK soundness/zero-knowledge properties, not production PKI).

#[cfg(not(feature = "zk"))]
use anyhow::Result;

#[cfg(not(feature = "zk"))]
pub fn zk_attest(_leaves: &[String]) -> Result<String> {
    anyhow::bail!("this binary was built without the `zk` feature; rebuild with `--features zk`")
}

#[cfg(not(feature = "zk"))]
pub fn zk_verify(_json: &str) -> Result<bool> {
    anyhow::bail!("this binary was built without the `zk` feature; rebuild with `--features zk`")
}

#[cfg(feature = "zk")]
pub use imp::{zk_attest, zk_verify};

#[cfg(feature = "zk")]
mod imp {
    use anyhow::{Context, Result};
    use ark_bn254::{Bn254, Fr};
    use ark_ff::PrimeField;
    use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
    use ark_relations::r1cs::{
        ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
    };
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
    use ark_snark::SNARK;
    use sha2::{Digest, Sha256};

    pub const DEPTH: usize = 4;
    pub const LEAVES: usize = 1 << DEPTH;
    const MIMC_ROUNDS: usize = 91;

    fn mimc_constants() -> Vec<Fr> {
        (0..MIMC_ROUNDS)
            .map(|i| {
                let mut h = Sha256::new();
                h.update(b"pqc-ast-mimc-constant");
                h.update((i as u64).to_le_bytes());
                Fr::from_le_bytes_mod_order(&h.finalize())
            })
            .collect()
    }

    fn mimc_native(mut x: Fr, constants: &[Fr]) -> Fr {
        for c in constants {
            let t = x + c;
            x = t * t * t;
        }
        x
    }

    fn hash_pair_native(a: Fr, b: Fr, constants: &[Fr]) -> Fr {
        mimc_native(mimc_native(a, constants) + b, constants)
    }

    pub fn leaf_to_field(leaf_hex: &str) -> Fr {
        let mut h = Sha256::new();
        h.update(b"pqc-ast-zk-leaf");
        h.update(leaf_hex.as_bytes());
        Fr::from_le_bytes_mod_order(&h.finalize())
    }

    pub fn pad_leaves(leaves: &[String]) -> Vec<Fr> {
        let mut out: Vec<Fr> = leaves
            .iter()
            .take(LEAVES)
            .map(|l| leaf_to_field(l))
            .collect();
        while out.len() < LEAVES {
            out.push(Fr::from(0u64));
        }
        out
    }

    pub fn merkle_root_native(leaves: &[Fr]) -> Fr {
        let constants = mimc_constants();
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|p| hash_pair_native(p[0], p[1], &constants))
                .collect();
        }
        level[0]
    }

    #[derive(Clone)]
    struct MerkleCircuit {
        leaves: Vec<Fr>,
        root: Fr,
    }

    type Valued = (LinearCombination<Fr>, Fr);

    fn mimc_gadget(
        cs: &ConstraintSystemRef<Fr>,
        input: Valued,
        constants: &[Fr],
    ) -> Result<Valued, SynthesisError> {
        let (mut x, mut x_val) = input;
        for c in constants {
            let mut t = x;
            t += (*c, Variable::One);
            let t_val = x_val + c;
            let t2_val = t_val * t_val;
            let t2 = cs.new_witness_variable(|| Ok(t2_val))?;
            cs.enforce_constraint(t.clone(), t.clone(), t2.into())?;
            let t3_val = t2_val * t_val;
            let t3 = cs.new_witness_variable(|| Ok(t3_val))?;
            cs.enforce_constraint(t2.into(), t, t3.into())?;
            x = t3.into();
            x_val = t3_val;
        }
        Ok((x, x_val))
    }

    fn hash_pair_gadget(
        cs: &ConstraintSystemRef<Fr>,
        a: Valued,
        b: Valued,
        constants: &[Fr],
    ) -> Result<Valued, SynthesisError> {
        let (s_lc, s_val) = mimc_gadget(cs, a, constants)?;
        let input = (&s_lc + &b.0, s_val + b.1);
        mimc_gadget(cs, input, constants)
    }

    impl ConstraintSynthesizer<Fr> for MerkleCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let constants = mimc_constants();
            let root_var = cs.new_input_variable(|| Ok(self.root))?;
            let mut level: Vec<Valued> = Vec::new();
            for leaf in &self.leaves {
                let v = cs.new_witness_variable(|| Ok(*leaf))?;
                level.push((v.into(), *leaf));
            }
            while level.len() > 1 {
                let mut next = Vec::new();
                for pair in level.chunks(2) {
                    next.push(hash_pair_gadget(
                        &cs,
                        pair[0].clone(),
                        pair[1].clone(),
                        &constants,
                    )?);
                }
                level = next;
            }
            // computed root == public root
            cs.enforce_constraint(level[0].0.clone(), Variable::One.into(), root_var.into())?;
            Ok(())
        }
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn from_hex(s: &str) -> Result<Vec<u8>> {
        anyhow::ensure!(s.len() % 2 == 0, "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("bad hex"))
            .collect()
    }

    pub fn zk_attest(leaves: &[String]) -> Result<String> {
        anyhow::ensure!(
            leaves.len() <= LEAVES,
            "ZK attestation supports at most {LEAVES} leaves (depth {DEPTH}); got {}",
            leaves.len()
        );
        let field_leaves = pad_leaves(leaves);
        let root = merkle_root_native(&field_leaves);
        let circuit = MerkleCircuit {
            leaves: field_leaves,
            root,
        };
        let mut rng = rand::thread_rng();
        let (pk, _vk): (ProvingKey<Bn254>, VerifyingKey<Bn254>) =
            Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut rng)
                .map_err(|e| anyhow::anyhow!("groth16 setup failed: {e:?}"))?;
        let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng)
            .map_err(|e| anyhow::anyhow!("groth16 prove failed: {e:?}"))?;
        let mut proof_bytes = Vec::new();
        proof.serialize_compressed(&mut proof_bytes)?;
        let mut vk_bytes = Vec::new();
        pk.vk.serialize_compressed(&mut vk_bytes)?;
        Ok(serde_json::json!({
            "scheme": "groth16",
            "curve": "bn254",
            "hash": "mimc-91 (sha256-derived constants)",
            "statement": "knowledge of private CBOM leaf hashes whose MiMC Merkle root equals public_root",
            "depth": DEPTH,
            "leaf_count": leaves.len(),
            "padded_leaves": LEAVES,
            "public_root": root.to_string(),
            "proof_hex": to_hex(&proof_bytes),
            "proof_bytes": proof_bytes.len(),
            "verifying_key_hex": to_hex(&vk_bytes),
            "setup_note": "locally generated trusted setup; production requires a ceremony",
            "not_a_zkvm": true,
        })
        .to_string())
    }

    pub fn zk_verify(json: &str) -> Result<bool> {
        let v: serde_json::Value = serde_json::from_str(json).context("invalid zk JSON")?;
        let root_str = v["public_root"].as_str().context("missing public_root")?;
        let root: Fr = root_str.parse().map_err(|_| anyhow::anyhow!("bad root"))?;
        let proof_bytes = from_hex(v["proof_hex"].as_str().context("missing proof_hex")?)?;
        let vk_bytes = from_hex(
            v["verifying_key_hex"]
                .as_str()
                .context("missing verifying_key_hex")?,
        )?;
        let proof = Proof::<Bn254>::deserialize_compressed(&proof_bytes[..])
            .map_err(|e| anyhow::anyhow!("bad proof: {e:?}"))?;
        let vk = VerifyingKey::<Bn254>::deserialize_compressed(&vk_bytes[..])
            .map_err(|e| anyhow::anyhow!("bad vk: {e:?}"))?;
        let pvk = Groth16::<Bn254>::process_vk(&vk)
            .map_err(|e| anyhow::anyhow!("process vk failed: {e:?}"))?;
        Groth16::<Bn254>::verify_with_processed_vk(&pvk, &[root], &proof)
            .map_err(|e| anyhow::anyhow!("verify error: {e:?}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn groth16_prove_verify_and_tamper_fails() {
            let leaves: Vec<String> = (0..5).map(|i| format!("leaf-hash-{i}")).collect();
            let json = zk_attest(&leaves).unwrap();
            assert!(zk_verify(&json).unwrap(), "honest proof must verify");
            // Tamper public root -> verification must fail.
            let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
            v["public_root"] = serde_json::Value::String("12345".to_string());
            assert!(!zk_verify(&v.to_string()).unwrap());
            // Leaves are not in the proof JSON.
            assert!(!json.contains("leaf-hash-0"));
        }

        #[test]
        fn native_root_deterministic() {
            let leaves = pad_leaves(&["a".to_string(), "b".to_string()]);
            assert_eq!(merkle_root_native(&leaves), merkle_root_native(&leaves));
            let other = pad_leaves(&["a".to_string(), "c".to_string()]);
            assert_ne!(merkle_root_native(&leaves), merkle_root_native(&other));
        }
    }
}
