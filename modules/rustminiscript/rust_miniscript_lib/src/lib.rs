use std::fmt;
use std::str::{FromStr, Utf8Error};

use miniscript::bitcoin::hashes::{hash160, ripemd160, sha256};
use miniscript::bitcoin::secp256k1;
use miniscript::descriptor::ShInner;
use miniscript::hash256;
use miniscript::miniscript::types::Base;
use miniscript::{
    Descriptor, DescriptorPublicKey, Miniscript, MiniscriptKey, ScriptContext, Segwitv0, Tap,
};

unsafe fn slice_to_str<'a>(data: *const u8, len: usize) -> Result<&'a str, Utf8Error> {
    if len == 0 || data.is_null() {
        return Ok("");
    }
    let slice = std::slice::from_raw_parts(data, len);
    std::str::from_utf8(slice)
}

/// Dummy key type used to fuzz Miniscript expression parsing.
///
/// Bitcoin Core's `ParserContext` maps keys from 1-2 hex characters (e.g. "0".."ff")
/// to a fixed table of 256 dummy keys, normalizing single-digit hex keys ("8" -> "08").
/// This DummyKey reproduces the exact key resolution, normalization, and duplicate-key
/// semantics of Bitcoin Core.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DummyKey(pub u8);

impl fmt::Display for DummyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DummyKeyError;

impl fmt::Display for DummyKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid dummy key")
    }
}

impl std::error::Error for DummyKeyError {}

impl FromStr for DummyKey {
    type Err = DummyKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.len() != 1 && bytes.len() != 2 {
            return Err(DummyKeyError);
        }
        for &b in bytes {
            if !b.is_ascii_hexdigit() {
                return Err(DummyKeyError);
            }
        }
        let val = u8::from_str_radix(s, 16).map_err(|_| DummyKeyError)?;
        Ok(DummyKey(val))
    }
}

impl MiniscriptKey for DummyKey {
    type Sha256 = sha256::Hash;
    type Hash256 = hash256::Hash;
    type Ripemd160 = ripemd160::Hash;
    type Hash160 = hash160::Hash;

    fn is_uncompressed(&self) -> bool {
        false
    }

    fn is_x_only_key(&self) -> bool {
        false
    }

    fn num_der_paths(&self) -> usize {
        0
    }
}

/// Port of the `sanity_check` methods removed upstream in rust-miniscript
/// f7756f5. Upstream now validates only taproot leaves against the sane
/// parameters at parse time, and those parameters skip the resource limit
/// check, so keep applying the old checks to every descriptor. The base type
/// check restores the old parse-time rejection of non-B top-level scripts,
/// e.g. `wsh(v:pk(..))`, which upstream no longer does outside taproot.
fn ms_sanity_check<Pk: MiniscriptKey, Ctx: ScriptContext>(ms: &Miniscript<Pk, Ctx>) -> bool {
    ms.ty.corr.base == Base::B
        && ms.non_malleable_and_requires_sig()
        && ms.is_non_malleable()
        && ms.within_resource_limits()
        && !ms.has_repeated_keys()
        && !ms.has_mixed_timelocks()
}

fn sanity_check(desc: &Descriptor<DescriptorPublicKey>) -> bool {
    match desc {
        Descriptor::Bare(bare) => ms_sanity_check(bare.as_inner()),
        Descriptor::Pkh(_) => true,
        Descriptor::Wpkh(wpkh) => !wpkh.as_inner().is_uncompressed(),
        Descriptor::Wsh(wsh) => ms_sanity_check(wsh.as_inner()),
        Descriptor::Sh(sh) => match sh.as_inner() {
            ShInner::Wsh(wsh) => ms_sanity_check(wsh.as_inner()),
            ShInner::Wpkh(wpkh) => !wpkh.as_inner().is_uncompressed(),
            ShInner::Ms(ms) => ms_sanity_check(ms),
        },
        Descriptor::Tr(tr) => tr.leaves().all(|leaf| ms_sanity_check(leaf.miniscript())),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_miniscript_descriptor_parse(data: *const u8, len: usize) -> bool {
    let Ok(desc) = slice_to_str(data, len) else {
        return false;
    };

    let secp = &secp256k1::Secp256k1::signing_only();
    match Descriptor::<DescriptorPublicKey>::parse_descriptor(secp, desc) {
        Err(_) => false,
        Ok((d, _)) => sanity_check(&d),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_miniscript_miniscript_parse(data: *const u8, len: usize) -> bool {
    let Ok(desc) = slice_to_str(data, len) else {
        return false;
    };

    if let Ok(ms) = Miniscript::<DummyKey, Segwitv0>::from_str_insane(desc) {
        if ms_sanity_check(&ms) {
            return true;
        }
    }

    if let Ok(ms) = Miniscript::<DummyKey, Tap>::from_str_insane(desc) {
        if ms_sanity_check(&ms) {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sane_miniscript() {
        unsafe {
            assert!(rust_miniscript_miniscript_parse("pk(02)".as_ptr(), 6));
            assert!(rust_miniscript_miniscript_parse("pk(8)".as_ptr(), 5));
            assert!(rust_miniscript_miniscript_parse(
                "and_v(v:pk(01),pk(02))".as_ptr(),
                22
            ));
            assert!(rust_miniscript_miniscript_parse(
                "and_v(v:pk(01),older(1))".as_ptr(),
                24
            ));
            // Tapscript multi_a
            assert!(rust_miniscript_miniscript_parse(
                "multi_a(1,01,02)".as_ptr(),
                16
            ));
        }
    }

    #[test]
    fn test_insane_miniscript_rejected() {
        unsafe {
            assert!(!rust_miniscript_miniscript_parse("older(1)".as_ptr(), 8));
            assert!(!rust_miniscript_miniscript_parse("after(1)".as_ptr(), 8));
            assert!(!rust_miniscript_miniscript_parse(
                "sha256(1111111111111111111111111111111111111111111111111111111111111111)".as_ptr(),
                71
            ));
        }
    }

    #[test]
    fn test_duplicate_keys_rejected() {
        unsafe {
            assert!(!rust_miniscript_miniscript_parse(
                "and_v(v:pk(01),pk(01))".as_ptr(),
                22
            ));
            assert!(!rust_miniscript_miniscript_parse(
                "and_v(v:pk(8),pk(08))".as_ptr(),
                21
            ));
        }
    }

    #[test]
    fn test_invalid_key_formats_rejected() {
        unsafe {
            assert!(!rust_miniscript_miniscript_parse("pk(0*2)".as_ptr(), 7));
            assert!(!rust_miniscript_miniscript_parse("pkh(099)".as_ptr(), 8));
            assert!(!rust_miniscript_miniscript_parse(
                "sha256(212)".as_ptr(),
                11
            ));
            assert!(!rust_miniscript_miniscript_parse("pk(+1)".as_ptr(), 6));
            assert!(!rust_miniscript_miniscript_parse("pk(g)".as_ptr(), 5));
            assert!(!rust_miniscript_miniscript_parse("pk(100)".as_ptr(), 7));
        }
    }

    #[test]
    fn test_embedded_nul_rejected() {
        // C-string parsing previously truncated input at the first NUL byte,
        // causing "pk(02)\0junk" to be parsed as "pk(02)" and erroneously accepted.
        let input = b"pk(02)\0junk";
        unsafe {
            assert!(!rust_miniscript_miniscript_parse(
                input.as_ptr(),
                input.len()
            ));
        }
    }
}
