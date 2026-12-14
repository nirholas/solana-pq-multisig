//! Member keys on disk. Ed25519 keys use the `solana-keygen` JSON format;
//! post-quantum keys are JSON with hex `public` and `secret` fields.
//! Files are written with mode 0600.

use crate::solana::Keypair;
use anyhow::{anyhow, Context, Result};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer as _};
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
    SigningKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON,
};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn write_private(path: &Path, contents: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_or_create_ed25519(path: &Path) -> Result<Keypair> {
    if path.exists() {
        let v: Vec<u8> = serde_json::from_str(&fs::read_to_string(path)?)
            .with_context(|| format!("{} is not a keypair JSON file", path.display()))?;
        return Keypair::from_bytes(&v);
    }
    let kp = Keypair::generate();
    write_private(path, &serde_json::to_string(&kp.to_bytes().to_vec())?)?;
    Ok(kp)
}

pub struct PqKeypair {
    pub public: Vec<u8>,
    secret: Vec<u8>,
}

fn load_pq(path: &Path) -> Result<Option<PqKeypair>> {
    if !path.exists() {
        return Ok(None);
    }
    let v: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    let field = |k: &str| -> Result<Vec<u8>> {
        Ok(hex::decode(v[k].as_str().ok_or_else(|| anyhow!("{} has no {k}", path.display()))?)?)
    };
    Ok(Some(PqKeypair { public: field("public")?, secret: field("secret")? }))
}

fn save_pq(path: &Path, scheme: &str, kp: &PqKeypair) -> Result<()> {
    let v = json!({"scheme": scheme, "public": hex::encode(&kp.public), "secret": hex::encode(&kp.secret)});
    write_private(path, &serde_json::to_string_pretty(&v)?)
}

pub fn load_or_create_falcon(path: &Path) -> Result<PqKeypair> {
    if let Some(kp) = load_pq(path)? {
        return Ok(kp);
    }
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sk, &mut vk);
    let kp = PqKeypair { public: vk, secret: sk };
    save_pq(path, "falcon-512", &kp)?;
    Ok(kp)
}

pub fn load_or_create_mldsa(path: &Path) -> Result<PqKeypair> {
    if let Some(kp) = load_pq(path)? {
        return Ok(kp);
    }
    let (pk, sk) = ml_dsa_44::KG::try_keygen().map_err(|e| anyhow!(e))?;
    let kp = PqKeypair { public: pk.into_bytes().to_vec(), secret: sk.into_bytes().to_vec() };
    save_pq(path, "ml-dsa-44", &kp)?;
    Ok(kp)
}

/// Falcon-512 signature, round-3 Falcon hashing, padded 666-byte encoding.
pub fn falcon_sign(kp: &PqKeypair, msg: &[u8]) -> Result<Vec<u8>> {
    let mut sk = SigningKeyStandard::decode(&kp.secret).ok_or(anyhow!("bad Falcon secret key"))?;
    let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
    sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, msg, &mut sig);
    Ok(sig)
}

pub fn mldsa_sign(kp: &PqKeypair, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let bytes: [u8; ml_dsa_44::SK_LEN] =
        kp.secret.as_slice().try_into().map_err(|_| anyhow!("bad ML-DSA secret key length"))?;
    let sk = ml_dsa_44::PrivateKey::try_from_bytes(bytes).map_err(|e| anyhow!(e))?;
    Ok(sk.try_sign(msg, ctx).map_err(|e| anyhow!(e))?.to_vec())
}
