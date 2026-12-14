//! Cross-checks the verifiers against independent implementations:
//! `fips204` for ML-DSA-44 and `fn-dsa` 0.3 (original-Falcon mode) for
//! Falcon-512. Each case checks acceptance, then rejection after tampering.

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON,
};
use pq_verify::{falcon512, mldsa44};
use rand_core::OsRng;

#[test]
fn mldsa44_accepts_fips204_signatures_and_rejects_tampering() {
    for round in 0..8u8 {
        let (pk, sk) = ml_dsa_44::KG::try_keygen().unwrap();
        let pk = pk.into_bytes();
        let msg = [round; 77];
        let ctx: &[u8] = if round % 2 == 0 { b"" } else { b"solana-pq-multisig" };
        let sig = sk.try_sign(&msg, ctx).unwrap();
        assert_eq!(pk.len(), mldsa44::PUBLIC_KEY_LEN);
        assert_eq!(sig.len(), mldsa44::SIGNATURE_LEN);

        assert_eq!(mldsa44::verify(&pk, &msg, ctx, &sig), Ok(()));

        // Same result with a stored A_hat.
        let tr = mldsa44::compute_tr(&pk);
        let t1 = mldsa44::compute_t1_ntt(&pk).unwrap();
        let a = mldsa44::compute_a_hat(&pk[..32]);
        let prepared = mldsa44::Prepared { rho: &pk[..32], tr: &tr, t1_ntt: &t1, a_hat: Some(&a) };
        assert_eq!(mldsa44::verify_prepared(prepared, &[&msg[..10], &msg[10..]], ctx, &sig), Ok(()));

        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(mldsa44::verify(&pk, &bad_msg, ctx, &sig).is_err());
        assert!(mldsa44::verify(&pk, &msg, b"other", &sig).is_err());
        for at in [0usize, 40, 1000, 2335] {
            let mut bad = sig;
            bad[at] ^= 0x10;
            assert!(mldsa44::verify(&pk, &msg, ctx, &bad).is_err(), "flip at {at}");
        }
        let mut bad_pk = pk;
        bad_pk[100] ^= 1;
        assert!(mldsa44::verify(&bad_pk, &msg, ctx, &sig).is_err());
    }
}

fn falcon_keypair() -> (Vec<u8>, Vec<u8>) {
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sk, &mut vk);
    (sk, vk)
}

fn falcon_sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut sk = SigningKeyStandard::decode(sk).unwrap();
    let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
    sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, msg, &mut sig);
    sig
}

#[test]
fn falcon512_accepts_fn_dsa_signatures_and_rejects_tampering() {
    for round in 0..8u8 {
        let (sk, vk) = falcon_keypair();
        assert_eq!(vk.len(), falcon512::PUBLIC_KEY_LEN);
        let msg = vec![round; 50 + round as usize];
        let sig = falcon_sign(&sk, &msg);
        assert_eq!(sig.len(), falcon512::SIGNATURE_PADDED_LEN);

        assert_eq!(falcon512::verify(&vk, &msg, &sig), Ok(()));
        let h = falcon512::prepare(&vk).unwrap();
        assert_eq!(falcon512::verify_prepared(&h, &[&msg[..3], &msg[3..]], &sig), Ok(()));

        // The compressed (unpadded) form verifies too.
        let end = sig.iter().rposition(|&b| b != 0).unwrap() + 1;
        assert_eq!(falcon512::verify(&vk, &msg, &sig[..end]), Ok(()));

        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert!(falcon512::verify(&vk, &bad_msg, &sig).is_err());
        for at in [0usize, 5, 60, 300] {
            let mut bad = sig.clone();
            bad[at] ^= 0x04;
            assert!(falcon512::verify(&vk, &msg, &bad).is_err(), "flip at {at}");
        }
        let (_, other_vk) = falcon_keypair();
        assert!(falcon512::verify(&other_vk, &msg, &sig).is_err());
    }
}
