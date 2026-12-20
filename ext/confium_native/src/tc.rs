//! Confium::TC — threshold cryptography surface for Ruby.
//!
//! Phase 1D-1 + 1D-2 scope: real P-256 Shamir secret sharing + keypair
//! generation + single-party sign + threshold ElGamal-P256 (encapsulate
//! / partial_decrypt / aggregate_partials). Multi-party FROST/CMP20/GG18
//! session orchestration lands in Phase 1D-3.

use confium_tc_elgamal_p256::{
    aggregate_partials, encapsulate, partial_decrypt,
    Ciphertext as ElGamalCiphertext, DecryptionShare, PartialDecryption,
    PublicKey as ElGamalPublicKey,
};
use confium_tc_frost_p256::{
    generate_keypair, public_key_for,
    scalar::{scalar_from_bytes, scalar_to_bytes},
    shamir::{recover_secret, split_secret, Share},
    sign_message,
    Keypair,
};
use confium_tc_cmp20::inprocess as cmp20_inprocess;
use confium_tc_gg18::inprocess as gg18_inprocess;
use magnus::{function, method, DataTypeFunctions, Error, Module, RHash, Ruby, TryConvert, TypedData, Value};
use p256::Scalar;

use crate::util::{bytes_from_value, bytes_to_rstring, threshold_error};

#[derive(TypedData, DataTypeFunctions)]
#[magnus(class = "Confium::TC::FrostP256::Share", size)]
pub struct ShareWrap {
    pub x: u32,
    pub y_bytes: Vec<u8>,
}

impl ShareWrap {
    fn x(&self) -> u32 {
        self.x
    }

    fn y_bytes(&self) -> Result<magnus::RString, Error> {
        let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
        Ok(bytes_to_rstring(&ruby, &self.y_bytes))
    }
}

fn split_secret_into_shares(
    secret_bytes: Value,
    threshold: u32,
    party_count: u32,
) -> Result<magnus::RArray, Error> {
    let bytes = bytes_from_value(secret_bytes)?;
    if bytes.len() != 32 {
        return Err(crate::util::arg_error(format!("secret must be exactly 32 bytes, got {}", bytes.len()),
        ));
    }
    let secret_arr: [u8; 32] = bytes.as_slice().try_into().unwrap();
    let secret = scalar_from_bytes(&secret_arr).ok_or_else(|| {
        crate::util::arg_error("secret is not a valid P-256 scalar (reduce mod n failed)",
        )
    })?;
    let shares: Vec<Share> = split_secret(&secret, threshold, party_count);
    let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
    let result = ruby.ary_new_capa(shares.len());
    for s in shares {
        result.push(ruby.obj_wrap(ShareWrap {
            x: s.x,
            y_bytes: scalar_to_bytes(&s.y).to_vec(),
        }))?;
    }
    Ok(result)
}

fn recover(shares_value: Value) -> Result<magnus::RString, Error> {
    let arr = magnus::RArray::try_convert(shares_value)?;
    let mut shares: Vec<Share> = Vec::with_capacity(arr.len());
    for v in arr.into_iter() {
        let h: RHash = RHash::try_convert(v)?;
        let x: u32 = h.fetch::<_, u32>("x")?;
        let y_value: Value = h.fetch::<_, Value>("y")?;
        let y_bytes = bytes_from_value(y_value)?;
        if y_bytes.len() != 32 {
            return Err(crate::util::arg_error(format!("share y must be 32 bytes, got {}", y_bytes.len()),
            ));
        }
        let y_arr: [u8; 32] = y_bytes.as_slice().try_into().unwrap();
        let y = scalar_from_bytes(&y_arr).ok_or_else(|| {
            crate::util::arg_error("share y is not a valid P-256 scalar")
        })?;
        shares.push(Share { x, y });
    }
    let refs: Vec<&Share> = shares.iter().collect();
    let secret = recover_secret(&refs)
        .map_err(|e| crate::util::runtime(e.to_string()))?;
    let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
    Ok(bytes_to_rstring(&ruby, scalar_to_bytes(&secret).as_ref()))
}

fn keypair(ruby: &Ruby) -> Result<RHash, Error> {
    let kp = generate_keypair();
    let result = ruby.hash_new();
    let signing_bytes = kp.to_signing_key().to_bytes();
    let verifying_bytes = kp.to_verifying_key().to_sec1_bytes();
    result.aset("private_key", bytes_to_rstring(ruby, &signing_bytes))?;
    result.aset("public_key", bytes_to_rstring(ruby, &verifying_bytes))?;
    Ok(result)
}

fn sign(private_key_bytes: Value, message: Value) -> Result<RHash, Error> {
    let pk_bytes = bytes_from_value(private_key_bytes)?;
    let msg = bytes_from_value(message)?;
    if pk_bytes.len() != 32 {
        return Err(crate::util::arg_error(format!("private key must be 32 bytes, got {}", pk_bytes.len()),
        ));
    }
    let pk_arr: [u8; 32] = pk_bytes.as_slice().try_into().unwrap();
    let secret = scalar_from_bytes(&pk_arr).ok_or_else(|| {
        crate::util::arg_error("private key not a valid P-256 scalar")
    })?;
    let kp = Keypair {
        secret_scalar: secret,
        public_key: public_key_for(&secret),
    };
    let signed = match sign_message(&kp, &msg) {
        Ok(s) => s,
        Err(e) => {
            crate::audit::fire_event(
                "tc_frost_p256_sign",
                "failure",
                Some("FROST-P256"),
                Some(&msg),
                Some(&e.to_string()),
            );
            return Err(crate::util::crypto_error(e.to_string(), "FrostP256.sign", "ecdsa-p256"));
        }
    };
    crate::audit::fire_event(
        "tc_frost_p256_sign",
        "success",
        Some("FROST-P256"),
        Some(&msg),
        None,
    );
    let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
    let result = ruby.hash_new();
    result.aset("der", bytes_to_rstring(&ruby, &signed.der_bytes))?;
    result.aset("fixed", bytes_to_rstring(&ruby, &signed.fixed_bytes))?;
    Ok(result)
}



// ===== ElGamal-P256 threshold encryption (KEM-style) =====

fn elgamal_encapsulate(ruby: &Ruby, public_key_bytes: Value) -> Result<RHash, Error> {
    let bytes = bytes_from_value(public_key_bytes)?;
    let pk = ElGamalPublicKey { bytes };
    let (ciphertext, shared_secret) = encapsulate(&pk)
        .map_err(|e| crate::util::crypto_error(e.to_string(), "ElGamalP256.encapsulate", "elgamal-p256"))?;
    let result = ruby.hash_new();
    let ct_hash = ruby.hash_new();
    ct_hash.aset("c1", bytes_to_rstring(ruby, &ciphertext.c1))?;
    ct_hash.aset("c2", bytes_to_rstring(ruby, &ciphertext.c2))?;
    result.aset("ciphertext", ct_hash)?;
    result.aset("shared_secret", bytes_to_rstring(ruby, &shared_secret))?;
    Ok(result)
}

fn elgamal_partial_decrypt(party_index: u32, share_bytes: Value, ciphertext_value: Value) -> Result<RHash, Error> {
    let share_b = bytes_from_value(share_bytes)?;
    let ct_hash: RHash = RHash::try_convert(ciphertext_value)?;
    let c1_value: Value = ct_hash.fetch::<_, Value>("c1")?;
    let c2_value: Value = ct_hash.fetch::<_, Value>("c2")?;
    let ciphertext = ElGamalCiphertext {
        c1: bytes_from_value(c1_value)?,
        c2: bytes_from_value(c2_value)?,
    };
    let share = DecryptionShare {
        party_index,
        bytes: share_b,
    };
    let partial = partial_decrypt(&share, &ciphertext)
        .map_err(|e| crate::util::crypto_error(e.to_string(), "ElGamalP256.partial_decrypt", "elgamal-p256"))?;
    let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
    let result = ruby.hash_new();
    result.aset("party_index", partial.party_index)?;
    result.aset("bytes", bytes_to_rstring(&ruby, &partial.bytes))?;
    Ok(result)
}

fn elgamal_aggregate(partials_value: Value, threshold: u32, ciphertext_value: Value) -> Result<magnus::RString, Error> {
    let arr = magnus::RArray::try_convert(partials_value)?;
    let mut partials: Vec<PartialDecryption> = Vec::with_capacity(arr.len());
    for v in arr.into_iter() {
        let h: RHash = RHash::try_convert(v)?;
        let party_index: u32 = h.fetch::<_, u32>("party_index")?;
        let bytes_value: Value = h.fetch::<_, Value>("bytes")?;
        partials.push(PartialDecryption {
            party_index,
            bytes: bytes_from_value(bytes_value)?,
        });
    }
    let ct_hash: RHash = RHash::try_convert(ciphertext_value)?;
    let c1_value: Value = ct_hash.fetch::<_, Value>("c1")?;
    let c2_value: Value = ct_hash.fetch::<_, Value>("c2")?;
    let ciphertext = ElGamalCiphertext {
        c1: bytes_from_value(c1_value)?,
        c2: bytes_from_value(c2_value)?,
    };
    let shared = aggregate_partials(&partials, threshold, &ciphertext)
        .map_err(|e| crate::util::crypto_error(e.to_string(), "ElGamalP256.aggregate_partials", "elgamal-p256"))?;
    let ruby = Ruby::get().map_err(|e| crate::util::runtime(e.to_string()))?;
    Ok(bytes_to_rstring(&ruby, &shared))
}

pub fn init(ruby: &Ruby, parent: magnus::RModule) -> Result<(), Error> {
    let tc = parent.define_module("TC")?;
    let frost = tc.define_module("FrostP256")?;
    frost.define_module_function("split_secret", function!(split_secret_into_shares, 3))?;
    frost.define_module_function("recover_secret", function!(recover, 1))?;
    frost.define_module_function("generate_keypair", function!(keypair, 0))?;
    frost.define_module_function("sign", function!(sign, 2))?;

    let share_class = frost.define_class("Share", ruby.class_object())?;
    share_class.define_method("x", method!(ShareWrap::x, 0))?;
    share_class.define_method("y_bytes", method!(ShareWrap::y_bytes, 0))?;

    let elgamal = tc.define_module("ElGamalP256")?;
    elgamal.define_module_function("encapsulate", function!(elgamal_encapsulate, 1))?;
    elgamal.define_module_function("partial_decrypt", function!(elgamal_partial_decrypt, 3))?;
    elgamal.define_module_function("aggregate_partials", function!(elgamal_aggregate, 3))?;

    // CMP20 / GG18 in-process threshold-ECDSA drivers.
    let cmp20 = tc.define_module("Cmp20")?;
    cmp20.define_module_function("keygen", function!(cmp20_keygen, 2))?;
    cmp20.define_module_function("sign", function!(cmp20_sign, 3))?;
    cmp20.define_module_function("verify", function!(cmp20_verify, -1))?;
    crate::tc_mta::init(ruby, &cmp20)?;

    let mldsa = tc.define_module("MlDsa")?;
    mldsa.define_module_function("verify", function!(mldsa_verify, -1))?;

    let gg18 = tc.define_module("Gg18")?;
    gg18.define_module_function("keygen", function!(gg18_keygen, 2))?;
    gg18.define_module_function("sign", function!(gg18_sign, 3))?;

    // Touch Scalar to silence unused-import warnings if any.
    let _: Option<Scalar> = None;

    Ok(())
}

// ===== CMP20 in-process keygen / sign =====

fn cmp20_keygen(ruby: &Ruby, threshold: u32, party_count: u32) -> Result<RHash, Error> {
    let kg = match cmp20_inprocess::keygen(threshold, party_count as usize) {
        Ok(k) => k,
        Err(e) => {
            let msg = e.to_string();
            crate::audit::fire_event(
                "tc_cmp20_keygen",
                "failure",
                Some("CMP20-ECDSA-P256"),
                None,
                Some(&msg),
            );
            return Err(threshold_error(msg, "Cmp20.keygen", party_count as usize, threshold as usize));
        }
    };
    crate::audit::fire_event(
        "tc_cmp20_keygen",
        "success",
        Some("CMP20-ECDSA-P256"),
        None,
        None,
    );
    let result = ruby.hash_new();
    let shares_arr = ruby.ary_new_capa(kg.shares.len());
    for s in kg.shares {
        shares_arr.push(bytes_to_rstring(ruby, &s))?;
    }
    result.aset("shares", shares_arr)?;
    result.aset("public_key", bytes_to_rstring(ruby, &kg.public_key))?;
    Ok(result)
}

fn cmp20_sign(
    ruby: &Ruby,
    shares_value: Value,
    threshold: u32,
    message_value: Value,
) -> Result<magnus::RString, Error> {
    let arr = magnus::RArray::try_convert(shares_value)?;
    let mut share_bytes: Vec<Vec<u8>> = Vec::with_capacity(arr.len());
    for v in arr.into_iter() {
        let s = bytes_from_value(v)?;
        share_bytes.push(s);
    }
    let supplied = share_bytes.len();
    let msg = bytes_from_value(message_value)?;
    let sig = match cmp20_inprocess::sign(&share_bytes, threshold, &msg) {
        Ok(s) => s,
        Err(e) => {
            let human = e.to_string();
            crate::audit::fire_event(
                "tc_cmp20_sign",
                "failure",
                Some("CMP20-ECDSA-P256"),
                Some(&msg),
                Some(&human),
            );
            return Err(threshold_error(human, "Cmp20.sign", supplied, threshold as usize));
        }
    };
    crate::audit::fire_event(
        "tc_cmp20_sign",
        "success",
        Some("CMP20-ECDSA-P256"),
        Some(&msg),
        None,
    );
    Ok(bytes_to_rstring(ruby, &sig))
}

fn cmp20_verify(args: &[Value]) -> Result<bool, Error> {
    let parsed = magnus::scan_args::scan_args::<(Value, Value, Value), (Option<String>,), (), (), (), ()>(args)?;
    let (pk_val, msg_val, sig_val) = parsed.required;
    let curve = parsed.optional.0.unwrap_or_else(|| "P-256".to_string());
    let pk = bytes_from_value(pk_val)?;
    let msg = bytes_from_value(msg_val)?;
    let sig = bytes_from_value(sig_val)?;

    match curve.trim().to_ascii_uppercase().as_str() {
        "P-256" | "P256" => {
            use p256_ecdsa::ecdsa::signature::Verifier as _;
            let Ok(vk) = p256_ecdsa::ecdsa::VerifyingKey::from_sec1_bytes(&pk) else {
                return Ok(false);
            };
            let Ok(sig) = p256_ecdsa::ecdsa::Signature::from_slice(&sig) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &sig).is_ok())
        }
        "P-384" | "P384" => {
            use p384::ecdsa::signature::Verifier as _;
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&pk) else {
                return Ok(false);
            };
            let Ok(sig) = p384::ecdsa::Signature::from_slice(&sig) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &sig).is_ok())
        }
        "P-521" | "P521" => {
            use p521::ecdsa::signature::Verifier as _;
            let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(&pk) else {
                return Ok(false);
            };
            let Ok(sig) = p521::ecdsa::Signature::from_slice(&sig) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &sig).is_ok())
        }
        "BP512" | "bp512" | "BRAINPOOLP512R1" | "brainpoolP512r1" | "CMP20-ECDSA-BP512" => {
            use confium_bp512::ecdsa::signature::Verifier as _;
            let Ok(vk) = confium_bp512::ecdsa::VerifyingKey::from_sec1_bytes(&pk) else {
                return Ok(false);
            };
            let Ok(sig) = confium_bp512::ecdsa::Signature::from_slice(&sig) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &sig).is_ok())
        }
        "SECP256K1" | "CMP20-ECDSA-SECP256K1" => {
            use k256::ecdsa::signature::Verifier as _;
            let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(&pk) else {
                return Ok(false);
            };
            let Ok(sig) = k256::ecdsa::Signature::from_slice(&sig) else {
                return Ok(false);
            };
            Ok(vk.verify(&msg, &sig).is_ok())
        }
        other => Err(crate::util::arg_error(format!(
            "unknown curve {other:?}: expected P-256, P-384, P-521, brainpoolP512r1, or secp256k1"
        ))),
    }
}

fn verify_mldsa_set<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk_enc) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&vk_enc);
    let Ok(sig_enc) = ml_dsa::EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(msg, &[], &sig)
}

fn mldsa_verify(args: &[Value]) -> Result<bool, Error> {
    let parsed = magnus::scan_args::scan_args::<(Value, Value, Value), (Option<String>,), (), (), (), ()>(args)?;
    let (pk_val, msg_val, sig_val) = parsed.required;
    let params = parsed.optional.0.unwrap_or_else(|| "ML-DSA-65".to_string());
    let pk = bytes_from_value(pk_val)?;
    let msg = bytes_from_value(msg_val)?;
    let sig = bytes_from_value(sig_val)?;

    match params.trim().to_ascii_uppercase().as_str() {
        "ML-DSA-44" => Ok(verify_mldsa_set::<ml_dsa::MlDsa44>(&pk, &msg, &sig)),
        "ML-DSA-65" => Ok(verify_mldsa_set::<ml_dsa::MlDsa65>(&pk, &msg, &sig)),
        "ML-DSA-87" => Ok(verify_mldsa_set::<ml_dsa::MlDsa87>(&pk, &msg, &sig)),
        other => Err(crate::util::arg_error(format!(
            "unknown ML-DSA parameter set {other:?}: expected ML-DSA-44, ML-DSA-65, or ML-DSA-87"
        ))),
    }
}

// ===== GG18 in-process keygen / sign =====

fn gg18_keygen(ruby: &Ruby, threshold: u32, party_count: u32) -> Result<RHash, Error> {
    let kg = match gg18_inprocess::keygen(threshold, party_count as usize) {
        Ok(k) => k,
        Err(e) => {
            let msg = e.to_string();
            crate::audit::fire_event(
                "tc_gg18_keygen",
                "failure",
                Some("GG18-ECDSA-P256"),
                None,
                Some(&msg),
            );
            return Err(threshold_error(msg, "Gg18.keygen", party_count as usize, threshold as usize));
        }
    };
    crate::audit::fire_event(
        "tc_gg18_keygen",
        "success",
        Some("GG18-ECDSA-P256"),
        None,
        None,
    );
    let result = ruby.hash_new();
    let shares_arr = ruby.ary_new_capa(kg.shares.len());
    for s in kg.shares {
        shares_arr.push(bytes_to_rstring(ruby, &s))?;
    }
    result.aset("shares", shares_arr)?;
    result.aset("public_key", bytes_to_rstring(ruby, &kg.public_key))?;
    Ok(result)
}

fn gg18_sign(
    ruby: &Ruby,
    shares_value: Value,
    threshold: u32,
    message_value: Value,
) -> Result<magnus::RString, Error> {
    let arr = magnus::RArray::try_convert(shares_value)?;
    let mut share_bytes: Vec<Vec<u8>> = Vec::with_capacity(arr.len());
    for v in arr.into_iter() {
        let s = bytes_from_value(v)?;
        share_bytes.push(s);
    }
    let supplied = share_bytes.len();
    let msg = bytes_from_value(message_value)?;
    let sig = match gg18_inprocess::sign(&share_bytes, threshold, &msg) {
        Ok(s) => s,
        Err(e) => {
            let human = e.to_string();
            crate::audit::fire_event(
                "tc_gg18_sign",
                "failure",
                Some("GG18-ECDSA-P256"),
                Some(&msg),
                Some(&human),
            );
            return Err(threshold_error(human, "Gg18.sign", supplied, threshold as usize));
        }
    };
    crate::audit::fire_event(
        "tc_gg18_sign",
        "success",
        Some("GG18-ECDSA-P256"),
        Some(&msg),
        None,
    );
    Ok(bytes_to_rstring(ruby, &sig))
}
