// The two post-quantum signatures every payment needs: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205),
// both in their plain ("pure") form with an empty context, the form the chain signs with.
// These come from the fips204 and fips205 crates, which share no code with the JavaScript node's library.
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes as _, Verifier as _};

use crate::block::{Keys, Payment, HASH_KEY, HASH_SIG, LATTICE_KEY, LATTICE_SIG};

pub fn lattice_verify(key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; LATTICE_KEY]>::try_from(key), <[u8; LATTICE_SIG]>::try_from(signature)) else {
        return false;
    };
    match ml_dsa_65::PublicKey::try_from_bytes(key) {
        Ok(key) => key.verify(message, &signature, context),
        Err(_) => false,
    }
}

// The internal form (ACVP "internal" cases): the message is already M' as FIPS 204 defines it.
#[allow(deprecated)]
pub fn lattice_verify_internal(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; LATTICE_KEY]>::try_from(key), <[u8; LATTICE_SIG]>::try_from(signature)) else {
        return false;
    };
    match ml_dsa_65::PublicKey::try_from_bytes(key) {
        Ok(key) => ml_dsa_65::_internal_verify(&key, message, &signature, &[]),
        Err(_) => false,
    }
}

pub fn hash_verify(key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (<[u8; HASH_KEY]>::try_from(key), <[u8; HASH_SIG]>::try_from(signature)) else {
        return false;
    };
    match slh_dsa_sha2_128s::PublicKey::try_from_bytes(&key) {
        Ok(key) => key.verify(message, &signature, context),
        Err(_) => false,
    }
}

// True only if both signatures are valid for these keys.
pub fn check_payment(payment: &Payment, keys: &Keys) -> bool {
    lattice_verify(&keys.lattice, &payment.message, &payment.lattice_sig, &[])
        && hash_verify(&keys.hash, &payment.message, &payment.hash_sig, &[])
}
