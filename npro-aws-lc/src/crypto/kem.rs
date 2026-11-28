//! ML-KEM (FIPS 203).

use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use npro_gencrypto::{Error, Kem, KemAlg, KeyError, Zeroizing};

use super::{AwsLc, put};

const REJECTED: Error = Error::Key(KeyError::Rejected);

/// aws-lc-rs' name for a parameter set.
const fn alg(alg: KemAlg) -> &'static kem::Algorithm {
    match alg {
        KemAlg::MlKem512 => &kem::ML_KEM_512,
        KemAlg::MlKem768 => &kem::ML_KEM_768,
        KemAlg::MlKem1024 => &kem::ML_KEM_1024,
    }
}

/// A shared secret out of aws-lc-rs' box, which wipes its own.
fn secret(shared: &kem::SharedSecret) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
    let mut out = Zeroizing::new([0u8; KemAlg::SHARED_SECRET_LEN]);
    if shared.as_ref().len() != out.len() {
        return Err(Error::Failed);
    }
    out.copy_from_slice(shared.as_ref());
    Ok(out)
}

impl Kem for AwsLc {
    fn kem_generate(&self, a: KemAlg, ek: &mut [u8], dk: &mut [u8]) -> Result<(), Error> {
        if ek.len() < a.encapsulation_key_len() || dk.len() < a.decapsulation_key_len() {
            return Err(Error::BufferTooSmall);
        }
        let key = DecapsulationKey::generate(alg(a)).map_err(|_| Error::Failed)?;
        let public = key
            .encapsulation_key()
            .and_then(|k| k.key_bytes())
            .map_err(|_| Error::Failed)?;
        let private = key.key_bytes().map_err(|_| Error::Failed)?;
        put(ek, public.as_ref())?;
        put(dk, private.as_ref())?;
        Ok(())
    }

    fn kem_encapsulate(
        &self,
        a: KemAlg,
        ek: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        if ciphertext.len() < a.ciphertext_len() {
            return Err(Error::BufferTooSmall);
        }
        let key = EncapsulationKey::new(alg(a), ek).map_err(|_| REJECTED)?;
        let (sent, shared) = key.encapsulate().map_err(|_| Error::Failed)?;
        put(ciphertext, sent.as_ref())?;
        secret(&shared)
    }

    fn kem_decapsulate(
        &self,
        a: KemAlg,
        dk: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        // a ciphertext of the right length always decapsulates, to
        // something the sender does not have if it was not made for this
        // key; one of another length is no ciphertext
        if ciphertext.len() != a.ciphertext_len() {
            return Err(Error::Length);
        }
        // and a key that is not what FIPS 203 7.3 checks one to be is
        // refused, here or when it is used
        let key = DecapsulationKey::new(alg(a), dk).map_err(|_| REJECTED)?;
        let shared = key
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| REJECTED)?;
        secret(&shared)
    }
}
