//! AI-written tests for extended keys. A submodule of `src/xkeys.rs`.

use super::*;
use crate::enc::TESTNET;

/// BIP-32 test vector 1, master xprv.
const VECTOR_1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

#[test]
fn xpriv_serde_round_trips() {
    let xpriv = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let json = serde_json::to_string(&xpriv).unwrap();
    assert!(json.starts_with("\"zprv"), "{json}");
    let back: XPriv = serde_json::from_str(&json).unwrap();
    assert_eq!(back, xpriv);
}

#[test]
fn xpub_serde_round_trips() {
    let xpub = XPriv::root_from_seed(&[7u8; 32], None)
        .unwrap()
        .verify_key();
    let json = serde_json::to_string(&xpub).unwrap();
    assert!(json.starts_with("\"zpub"), "{json}");
    let back: XPub = serde_json::from_str(&json).unwrap();
    assert_eq!(back, xpub);
}

#[test]
fn equality_ignores_network() {
    let a = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let mut b = a.clone();
    b.set_network(&TESTNET);
    assert_eq!(a, b);
    assert_eq!(a.verify_key(), b.verify_key());
    let (ia, ib): (&XKeyInfo, &XKeyInfo) = (a.as_ref(), b.as_ref());
    assert_eq!(ia, ib);
}

#[test]
fn testnet_xpriv_serde_round_trips_losslessly() {
    let mut xpriv = XPriv::root_from_seed(&[7u8; 32], Some(Hint::Legacy)).unwrap();
    xpriv.set_network(&TESTNET);
    let json = serde_json::to_string(&xpriv).unwrap();
    assert!(json.starts_with("\"tprv"), "{json}");
    let back: XPriv = serde_json::from_str(&json).unwrap();
    assert_eq!(serde_json::to_string(&back).unwrap(), json);
    let info: &XKeyInfo = back.as_ref();
    assert_eq!(info.network, &TESTNET);
}

#[test]
fn xpriv_parses_from_str() {
    let xpriv: XPriv = VECTOR_1_XPRV.parse().unwrap();
    assert_eq!(xpriv.to_base58().as_str(), VECTOR_1_XPRV);
}

#[test]
fn keys_deserialize_from_owned_string_sources() {
    let xpriv = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let xpub = xpriv.verify_key();
    // `from_value` hands the visitor owned strings; `from_reader` hands it transient ones.
    let priv_value = serde_json::to_value(&xpriv).unwrap();
    let pub_value = serde_json::to_value(xpub).unwrap();
    assert_eq!(serde_json::from_value::<XPriv>(priv_value).unwrap(), xpriv);
    assert_eq!(serde_json::from_value::<XPub>(pub_value).unwrap(), xpub);
    let priv_bytes = serde_json::to_vec(&xpriv).unwrap();
    let pub_bytes = serde_json::to_vec(&xpub).unwrap();
    assert_eq!(
        serde_json::from_reader::<_, XPriv>(&priv_bytes[..]).unwrap(),
        xpriv
    );
    assert_eq!(
        serde_json::from_reader::<_, XPub>(&pub_bytes[..]).unwrap(),
        xpub
    );
}

/// BIP-32 caps the tree at depth 255.
const MAX_DEPTH: u8 = u8::MAX;

fn xpriv_at_depth(depth: u8) -> XPriv {
    let mut xpriv = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    xpriv.xkey_info.depth = depth;
    xpriv
}

#[test]
fn derive_child_reaches_max_depth() {
    let xpriv = xpriv_at_depth(MAX_DEPTH - 1);
    let xpub = xpriv.verify_key();

    let child_xpriv = xpriv.derive_child(0).unwrap();
    let child_xpub = xpub.derive_child(0).unwrap();

    assert_eq!(child_xpriv.xkey_info.depth, MAX_DEPTH);
    assert_eq!(child_xpriv.xkey_info.parent, xpriv.fingerprint());
    assert_eq!(child_xpriv.verify_key(), child_xpub);
}

#[test]
fn derive_child_past_max_depth_fails() {
    let xpriv = xpriv_at_depth(MAX_DEPTH);
    let xpub = xpriv.verify_key();

    assert!(matches!(
        xpriv.derive_child(0),
        Err(Bip32Error::MaxDepthExceeded)
    ));
    assert!(matches!(
        xpriv.derive_child(BIP32_HARDEN),
        Err(Bip32Error::MaxDepthExceeded)
    ));
    assert!(matches!(
        xpub.derive_child(0),
        Err(Bip32Error::MaxDepthExceeded)
    ));
}

#[test]
fn derive_path_longer_than_max_depth_fails() {
    let root = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let max_path = [0u32; MAX_DEPTH as usize];
    let too_long_path = [0u32; MAX_DEPTH as usize + 1];

    assert_eq!(
        root.derive_path(&max_path[..]).unwrap().xkey_info.depth,
        MAX_DEPTH
    );
    assert!(matches!(
        root.derive_path(&too_long_path[..]),
        Err(Bip32Error::MaxDepthExceeded)
    ));
    assert!(matches!(
        root.verify_key().derive_path(&too_long_path[..]),
        Err(Bip32Error::MaxDepthExceeded)
    ));
}
