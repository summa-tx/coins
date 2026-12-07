//! AI-written tests for extended key encoding. A submodule of `src/enc.rs`.

use super::*;
use crate::xkeys::Parent;

#[test]
fn mainnet_versions_match_bip32_49_84() {
    assert_eq!(MAINNET.priv_version(Hint::Legacy), 0x0488_ADE4);
    assert_eq!(MAINNET.priv_version(Hint::Compatibility), 0x049d_7878);
    assert_eq!(MAINNET.priv_version(Hint::SegWit), 0x04b2_430c);
    assert_eq!(MAINNET.pub_version(Hint::Legacy), 0x0488_B21E);
    assert_eq!(MAINNET.pub_version(Hint::Compatibility), 0x049d_7cb2);
    assert_eq!(MAINNET.pub_version(Hint::SegWit), 0x04b2_4746);
}

#[test]
fn testnet_versions_match_bip32_49_84() {
    assert_eq!(TESTNET.priv_version(Hint::Legacy), 0x0435_8394);
    assert_eq!(TESTNET.priv_version(Hint::Compatibility), 0x044a_4e28);
    assert_eq!(TESTNET.priv_version(Hint::SegWit), 0x045f_18bc);
    assert_eq!(TESTNET.pub_version(Hint::Legacy), 0x0435_87CF);
    assert_eq!(TESTNET.pub_version(Hint::Compatibility), 0x044a_5262);
    assert_eq!(TESTNET.pub_version(Hint::SegWit), 0x045f_1cf6);
}

#[test]
fn hint_lookups_invert_version_lookups() {
    for network in [&MAINNET, &TESTNET] {
        for hint in [Hint::Legacy, Hint::Compatibility, Hint::SegWit] {
            assert_eq!(network.priv_hint(network.priv_version(hint)), Some(hint));
            assert_eq!(network.pub_hint(network.pub_version(hint)), Some(hint));
            assert_eq!(network.priv_hint(network.pub_version(hint)), None);
            assert_eq!(network.pub_hint(network.priv_version(hint)), None);
        }
    }
    assert_eq!(MAINNET.priv_hint(0xDEAD_BEEF), None);
    assert_eq!(MAINNET.priv_hint(TESTNET.priv_version(Hint::Legacy)), None);
}

/// BIP-32 test vector 1, master xprv.
const VECTOR_1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
/// BIP-32 test vector 1, master xpub.
const VECTOR_1_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

/// Base58check-encode an arbitrary payload, for building malformed inputs.
fn b58check(payload: &[u8]) -> String {
    let digest = Hash256::digest(payload);
    let mut data = payload.to_vec();
    data.extend_from_slice(&digest[..4]);
    bs58::encode(&data).into_string()
}

/// Re-encode a base58check key with its four version bytes replaced.
fn with_version(s: &str, version: u32) -> String {
    let mut bytes = decode_key_payload(s).unwrap();
    bytes[..4].copy_from_slice(&version.to_be_bytes());
    encode_key_payload(&bytes).to_string()
}

#[test]
fn decode_key_payload_rejects_short_input() {
    for len in 0..4 {
        let s = bs58::encode(vec![1u8; len]).into_string();
        assert!(
            matches!(decode_key_payload(&s), Err(Bip32Error::BadPayloadLength)),
            "len {len}"
        );
    }
}

#[test]
fn decode_key_payload_rejects_bad_checksum() {
    let mut s = VECTOR_1_XPRV.to_string();
    let last = s.pop().unwrap();
    s.push(if last == '1' { '2' } else { '1' });
    assert!(matches!(
        decode_key_payload(&s),
        Err(Bip32Error::BadB58Checksum)
    ));
}

#[test]
fn key_payload_round_trips() {
    let payload = [0x5au8; SERIALIZED_LEN];
    let encoded = encode_key_payload(&payload);
    assert_eq!(*decode_key_payload(&encoded).unwrap(), payload);

    // Leading zero bytes become leading '1's; the fixed-length decode must restore them.
    let zeros = [0u8; SERIALIZED_LEN];
    let encoded = encode_key_payload(&zeros);
    assert!(encoded.starts_with("1111"), "{}", *encoded);
    assert_eq!(*decode_key_payload(&encoded).unwrap(), zeros);
}

#[test]
fn every_known_prefix_round_trips() {
    for network in [&MAINNET, &TESTNET] {
        for hint in [Hint::Legacy, Hint::Compatibility, Hint::SegWit] {
            let mut xpriv = XPriv::root_from_seed(&[7u8; 32], Some(hint)).unwrap();
            xpriv.set_network(network);
            let s = xpriv.to_base58();
            assert_eq!(
                decode_key_payload(&s).unwrap()[..4],
                network.priv_version(hint).to_be_bytes()
            );
            let back = XPriv::from_base58(&s).unwrap();
            let info: &XKeyInfo = back.as_ref();
            assert_eq!(back, xpriv);
            assert_eq!(info.hint, hint);
            assert_eq!(info.network, network);

            let xpub = xpriv.verify_key();
            let s = xpub.to_base58();
            assert_eq!(
                decode_key_payload(&s).unwrap()[..4],
                network.pub_version(hint).to_be_bytes()
            );
            let back = XPub::from_base58(&s).unwrap();
            let info: &XKeyInfo = back.as_ref();
            assert_eq!(back, xpub);
            assert_eq!(info.hint, hint);
            assert_eq!(info.network, network);
        }
    }
}

#[test]
fn testnet_prefix_is_recognized_and_preserved() {
    let tprv = with_version(VECTOR_1_XPRV, TESTNET.priv_legacy);
    let parsed = XPriv::from_base58(&tprv).unwrap();
    let info: &XKeyInfo = parsed.as_ref();
    assert_eq!(info.network, &TESTNET);
    assert_eq!(info.hint, Hint::Legacy);
    assert_eq!(parsed, XPriv::from_base58(VECTOR_1_XPRV).unwrap());
    assert_eq!(parsed.to_base58().as_str(), tprv);
}

#[test]
fn strict_parse_rejects_the_other_network() {
    assert!(matches!(
        XPriv::from_base58_with(VECTOR_1_XPRV, &[&TESTNET]),
        Err(Bip32Error::BadXPrivVersionBytes(_))
    ));
    let tprv = with_version(VECTOR_1_XPRV, TESTNET.priv_legacy);
    assert!(matches!(
        XPriv::from_base58_with(&tprv, &[&MAINNET]),
        Err(Bip32Error::BadXPrivVersionBytes(_))
    ));
    assert!(XPriv::from_base58_with(&tprv, &[&TESTNET]).is_ok());

    assert!(matches!(
        XPub::from_base58_with(VECTOR_1_XPUB, &[&TESTNET]),
        Err(Bip32Error::BadXPubVersionBytes(_))
    ));
    let tpub = with_version(VECTOR_1_XPUB, TESTNET.pub_legacy);
    assert!(matches!(
        XPub::from_base58_with(&tpub, &[&MAINNET]),
        Err(Bip32Error::BadXPubVersionBytes(_))
    ));
    assert!(XPub::from_base58_with(&tpub, &[&TESTNET]).is_ok());
}

#[test]
fn unknown_prefix_is_rejected_with_its_bytes() {
    let s = with_version(VECTOR_1_XPRV, 0xDEAD_BEEF);
    assert!(matches!(
        XPriv::from_base58(&s),
        Err(Bip32Error::BadXPrivVersionBytes([0xde, 0xad, 0xbe, 0xef]))
    ));
    let s = with_version(VECTOR_1_XPUB, 0xDEAD_BEEF);
    assert!(matches!(
        XPub::from_base58(&s),
        Err(Bip32Error::BadXPubVersionBytes([0xde, 0xad, 0xbe, 0xef]))
    ));
}

#[test]
fn pub_prefix_into_priv_parser_and_back_are_rejected() {
    assert!(matches!(
        XPriv::from_base58(VECTOR_1_XPUB),
        Err(Bip32Error::BadXPrivVersionBytes(_))
    ));
    assert!(matches!(
        XPub::from_base58(VECTOR_1_XPRV),
        Err(Bip32Error::BadXPubVersionBytes(_))
    ));
}

#[test]
fn network_survives_derivation_and_verify_key() {
    let mut root = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    root.set_network(&TESTNET);
    let child = root.derive_child(0).unwrap();
    let child_pub = child.verify_key();
    let pub_child = root.verify_key().derive_child(0).unwrap();
    let infos: [&XKeyInfo; 3] = [child.as_ref(), child_pub.as_ref(), pub_child.as_ref()];
    for info in infos {
        assert_eq!(info.network, &TESTNET);
    }
}

#[test]
fn truncated_input_is_an_io_error() {
    let bytes = decode_key_payload(VECTOR_1_XPRV).unwrap();
    for len in [0, 3, 4, 45, 77] {
        assert!(
            matches!(XPriv::read(&mut &bytes[..len]), Err(Bip32Error::IoError(_))),
            "len {len}"
        );
    }
    let bytes = decode_key_payload(VECTOR_1_XPUB).unwrap();
    for len in [0, 3, 4, 45, 77] {
        assert!(
            matches!(XPub::read(&mut &bytes[..len]), Err(Bip32Error::IoError(_))),
            "len {len}"
        );
    }
}

#[test]
fn nonzero_padding_is_rejected() {
    let mut bytes = decode_key_payload(VECTOR_1_XPRV).unwrap();
    bytes[45] = 1;
    assert!(matches!(
        XPriv::read(&mut &bytes[..]),
        Err(Bip32Error::BadPadding(1))
    ));
}

#[test]
fn read_consumes_exactly_one_key() {
    let xpriv = XPriv::from_base58(VECTOR_1_XPRV).unwrap();
    let xpub = xpriv.verify_key();
    let mut buf = Vec::new();
    assert_eq!(xpriv.write(&mut buf).unwrap(), 78);
    assert_eq!(xpub.write(&mut buf).unwrap(), 78);
    let mut cursor = &buf[..];
    assert_eq!(XPriv::read(&mut cursor).unwrap(), xpriv);
    assert_eq!(XPub::read(&mut cursor).unwrap(), xpub);
    assert!(cursor.is_empty());
}

const OTHER: NetworkVersions = NetworkVersions {
    priv_legacy: 0x1111_1111,
    priv_compatibility: 0x2222_2222,
    priv_segwit: 0x3333_3333,
    pub_legacy: 0x4444_4444,
    pub_compatibility: 0x5555_5555,
    pub_segwit: 0x6666_6666,
};

fn other_xpriv<'de, D: serde::Deserializer<'de>>(d: D) -> Result<XPriv, D::Error> {
    deserialize_xpriv(d, &[&OTHER])
}

fn other_xpub<'de, D: serde::Deserializer<'de>>(d: D) -> Result<XPub, D::Error> {
    deserialize_xpub(d, &[&OTHER])
}

fn other_derived_xpriv<'de, D: serde::Deserializer<'de>>(d: D) -> Result<DerivedXPriv, D::Error> {
    deserialize_derived_xpriv(d, &[&OTHER])
}

fn other_derived_xpub<'de, D: serde::Deserializer<'de>>(d: D) -> Result<DerivedXPub, D::Error> {
    deserialize_derived_xpub(d, &[&OTHER])
}

#[derive(serde::Deserialize)]
struct Holder {
    #[serde(deserialize_with = "other_xpriv")]
    xpriv: XPriv,
    #[serde(deserialize_with = "other_xpub")]
    xpub: XPub,
    #[serde(deserialize_with = "other_derived_xpriv")]
    derived_xpriv: DerivedXPriv,
    #[serde(deserialize_with = "other_derived_xpub")]
    derived_xpub: DerivedXPub,
}

fn holder_json(key: &DerivedXPriv) -> serde_json::Value {
    let xpriv: &XPriv = key.as_ref();
    let key_pub = key.verify_key();
    let xpub: &XPub = key_pub.as_ref();
    serde_json::json!({
        "xpriv": xpriv.to_base58().as_str(),
        "xpub": xpub.to_base58(),
        "derived_xpriv": key,
        "derived_xpub": &key_pub,
    })
}

#[test]
fn helpers_accept_their_network() {
    let mut key = DerivedXPriv::root_from_seed(&[7u8; 32], None).unwrap();
    key.set_network(&OTHER);
    let holder: Holder = serde_json::from_str(&holder_json(&key).to_string()).unwrap();
    let infos: [&XKeyInfo; 4] = [
        holder.xpriv.as_ref(),
        holder.xpub.as_ref(),
        holder.derived_xpriv.as_ref(),
        holder.derived_xpub.as_ref(),
    ];
    for info in infos {
        assert_eq!(info.network, &OTHER);
    }
    assert_eq!(
        serde_json::to_string(&holder.derived_xpriv).unwrap(),
        serde_json::to_string(&key).unwrap()
    );
}

#[test]
fn helpers_reject_mainnet() {
    let key = DerivedXPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let json = holder_json(&key);
    // Each helper is driven on its own, since a combined holder stops at the first error.
    for (field, expected) in [
        ("xpriv", "xpriv version bytes"),
        ("xpub", "xpub version bytes"),
        ("derived_xpriv", "xpriv version bytes"),
        ("derived_xpub", "xpub version bytes"),
    ] {
        let input = json[field].to_string();
        let mut de = serde_json::Deserializer::from_str(&input);
        let err = match field {
            "xpriv" => deserialize_xpriv(&mut de, &[&OTHER]).err(),
            "xpub" => deserialize_xpub(&mut de, &[&OTHER]).err(),
            "derived_xpriv" => deserialize_derived_xpriv(&mut de, &[&OTHER]).err(),
            _ => deserialize_derived_xpub(&mut de, &[&OTHER]).err(),
        }
        .unwrap_or_else(|| panic!("{field}: mainnet key must be rejected"));
        let msg = err.to_string();
        assert!(msg.contains("don't match any network"), "{field}: {msg}");
        assert!(msg.contains(expected), "{field}: {msg}");
    }
}

#[test]
fn from_base58_rejects_wrong_payload_length() {
    let xprv = decode_key_payload(VECTOR_1_XPRV).unwrap().to_vec();
    let xpub = decode_key_payload(VECTOR_1_XPUB).unwrap().to_vec();
    let short = |b: &[u8]| b58check(&b[..77]);
    let long = |b: &[u8]| b58check(&[b, &[0u8]].concat());
    for s in [short(&xprv), long(&xprv)] {
        assert!(
            matches!(XPriv::from_base58(&s), Err(Bip32Error::BadPayloadLength)),
            "xpriv blind: {s}"
        );
        assert!(
            matches!(
                XPriv::from_base58_with(&s, &[&MAINNET]),
                Err(Bip32Error::BadPayloadLength)
            ),
            "xpriv strict: {s}"
        );
    }
    for s in [short(&xpub), long(&xpub)] {
        assert!(
            matches!(XPub::from_base58(&s), Err(Bip32Error::BadPayloadLength)),
            "xpub blind: {s}"
        );
        assert!(
            matches!(
                XPub::from_base58_with(&s, &[&MAINNET]),
                Err(Bip32Error::BadPayloadLength)
            ),
            "xpub strict: {s}"
        );
    }
}

#[test]
fn helpers_accept_owned_string_sources() {
    let mut key = DerivedXPriv::root_from_seed(&[7u8; 32], None).unwrap();
    key.set_network(&OTHER);
    let json = holder_json(&key);
    // `from_value` hands the visitor owned strings; `from_reader` hands it transient ones.
    // Neither can satisfy a borrowed `&str`.
    let from_value: Holder = serde_json::from_value(json.clone()).unwrap();
    let bytes = json.to_string().into_bytes();
    let from_reader: Holder = serde_json::from_reader(&bytes[..]).unwrap();
    for holder in [from_value, from_reader] {
        let infos: [&XKeyInfo; 4] = [
            holder.xpriv.as_ref(),
            holder.xpub.as_ref(),
            holder.derived_xpriv.as_ref(),
            holder.derived_xpub.as_ref(),
        ];
        for info in infos {
            assert_eq!(info.network, &OTHER);
        }
        assert_eq!(
            serde_json::to_string(&holder.derived_xpriv).unwrap(),
            serde_json::to_string(&key).unwrap()
        );
    }
}

#[test]
fn strict_parse_accepts_any_listed_network() {
    let listed: &[&NetworkVersions] = &[&OTHER, &TESTNET];

    let tprv = with_version(VECTOR_1_XPRV, TESTNET.priv_legacy);
    let parsed = XPriv::from_base58_with(&tprv, listed).unwrap();
    let info: &XKeyInfo = parsed.as_ref();
    assert_eq!(info.network, &TESTNET);
    assert!(matches!(
        XPriv::from_base58_with(VECTOR_1_XPRV, listed),
        Err(Bip32Error::BadXPrivVersionBytes(_))
    ));
    assert!(matches!(
        XPriv::from_base58_with(&tprv, &[]),
        Err(Bip32Error::BadXPrivVersionBytes(_))
    ));

    let tpub = with_version(VECTOR_1_XPUB, TESTNET.pub_legacy);
    let parsed = XPub::from_base58_with(&tpub, listed).unwrap();
    let info: &XKeyInfo = parsed.as_ref();
    assert_eq!(info.network, &TESTNET);
    assert!(matches!(
        XPub::from_base58_with(VECTOR_1_XPUB, listed),
        Err(Bip32Error::BadXPubVersionBytes(_))
    ));
    assert!(matches!(
        XPub::from_base58_with(&tpub, &[]),
        Err(Bip32Error::BadXPubVersionBytes(_))
    ));
}

#[test]
fn helpers_accept_any_listed_network() {
    fn either_xpriv<'de, D: serde::Deserializer<'de>>(d: D) -> Result<XPriv, D::Error> {
        deserialize_xpriv(d, &[&OTHER, &TESTNET])
    }

    #[derive(serde::Deserialize)]
    struct Pair {
        #[serde(deserialize_with = "either_xpriv")]
        a: XPriv,
        #[serde(deserialize_with = "either_xpriv")]
        b: XPriv,
    }

    let mut on_other = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    on_other.set_network(&OTHER);
    let mut on_testnet = XPriv::root_from_seed(&[8u8; 32], None).unwrap();
    on_testnet.set_network(&TESTNET);
    let json = serde_json::json!({
        "a": on_other.to_base58().as_str(),
        "b": on_testnet.to_base58().as_str(),
    })
    .to_string();
    let pair: Pair = serde_json::from_str(&json).unwrap();
    let (a, b): (&XKeyInfo, &XKeyInfo) = (pair.a.as_ref(), pair.b.as_ref());
    assert_eq!(a.network, &OTHER);
    assert_eq!(b.network, &TESTNET);

    // Mainnet is not on the list.
    let json = serde_json::json!({ "a": VECTOR_1_XPRV, "b": VECTOR_1_XPRV }).to_string();
    assert!(serde_json::from_str::<Pair>(&json).is_err());
}

/// BIP-32 test vector 5: invalid extended keys, each with the reason the spec
/// gives. Every one must be rejected whether parsed as an xpriv or an xpub.
const BIP32_VECTOR_5: [(&str, &str); 16] = [
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
        "pubkey version / prvkey mismatch",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
        "prvkey version / pubkey mismatch",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
        "invalid pubkey prefix 04",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
        "invalid prvkey prefix 04",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
        "invalid pubkey prefix 01",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
        "invalid prvkey prefix 01",
    ),
    (
        "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
        "zero depth with non-zero parent fingerprint",
    ),
    (
        "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
        "zero depth with non-zero parent fingerprint",
    ),
    (
        "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
        "zero depth with non-zero index",
    ),
    (
        "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
        "zero depth with non-zero index",
    ),
    (
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
        "unknown extended key version",
    ),
    (
        "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
        "unknown extended key version",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
        "private key 0 not in 1..n-1",
    ),
    (
        "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
        "private key n not in 1..n-1",
    ),
    (
        "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
        "invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007",
    ),
    (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
        "invalid checksum",
    ),
];

#[test]
fn bip32_vector_5_keys_are_rejected() {
    let accepted: Vec<_> = BIP32_VECTOR_5
        .iter()
        .filter(|(key, _)| XPriv::from_base58(key).is_ok() || XPub::from_base58(key).is_ok())
        .collect();
    assert!(accepted.is_empty(), "accepted invalid keys: {accepted:#?}");
}

#[test]
fn depth_zero_with_non_zero_parent_or_index_names_the_cause() {
    for (key, reason) in BIP32_VECTOR_5 {
        if !reason.starts_with("zero depth") {
            continue;
        }
        let err = if key.starts_with("xprv") {
            XPriv::from_base58(key).err()
        } else {
            XPub::from_base58(key).err()
        };
        assert!(
            matches!(err, Some(Bip32Error::BadRootKeyDetails)),
            "{reason}: got {err:?}"
        );
    }
}

/// A depth-0 key with zero parent and index still parses, including the
/// BIP-328 synthetic root shape.
#[test]
fn depth_zero_root_still_parses() {
    let xpriv = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let xpub = xpriv.verify_key();
    let parsed_priv = XPriv::from_base58(&xpriv.to_base58()).unwrap();
    let parsed_pub = XPub::from_base58(&xpub.to_base58()).unwrap();
    assert_eq!(parsed_priv.to_base58(), xpriv.to_base58());
    assert_eq!(parsed_pub.to_base58(), xpub.to_base58());

    let synthetic = XPub::musig2_synthetic_root(*xpub.as_ref());
    let parsed = XPub::from_base58(&synthetic.to_base58()).unwrap();
    assert!(parsed.is_musig2_synthetic_root());
}

/// Keys below the root keep any parent fingerprint and index.
#[test]
fn non_zero_depth_keeps_parent_and_index() {
    let root = XPriv::root_from_seed(&[7u8; 32], None).unwrap();
    let child = root.derive_child(0x8000_0005).unwrap();
    let parsed = XPriv::from_base58(&child.to_base58()).unwrap();
    assert_eq!(parsed.to_base58(), child.to_base58());
    let parsed_pub = XPub::from_base58(&child.verify_key().to_base58()).unwrap();
    assert_eq!(parsed_pub.to_base58(), child.verify_key().to_base58());
}
