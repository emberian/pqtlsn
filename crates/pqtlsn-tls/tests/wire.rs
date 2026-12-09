use pqtlsn_tls::client::build_client_hello;
use pqtlsn_tls::groups::NamedGroup;
use pqtlsn_tls::wire::{parse_extension_list, Cursor};

fn ch_body() -> Vec<u8> {
    let share = vec![7u8; NamedGroup::MlKem1024.client_key_share_len()];
    let random = [3u8; 32];
    let msg = build_client_hello(
        "example.com",
        NamedGroup::MlKem1024,
        &share,
        &random,
        &[9u8; 32],
        &[b"http/1.1".to_vec()],
    )
    .unwrap();
    assert_eq!(msg[0], 1);
    let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
    assert_eq!(len + 4, msg.len());
    msg[4..].to_vec()
}

#[test]
fn client_hello_is_exactly_one_group_and_one_matching_share() {
    let body = ch_body();
    let mut r = Cursor::new(&body);
    r.take(2).unwrap();
    r.take(32).unwrap();
    let sid_len = r.u8().unwrap() as usize;
    r.take(sid_len).unwrap();
    let suites = r.vec16().unwrap();
    assert!(suites.windows(2).any(|w| w == [0x13, 0x02]));
    assert!(suites.windows(2).any(|w| w == [0x13, 0x03]));
    assert!(suites.windows(2).any(|w| w == [0x13, 0x01]));
    assert_eq!(r.vec8().unwrap(), &[0]);
    let exts = r.vec16().unwrap().to_vec();
    assert!(r.finish().is_ok());
    let mut ext_body = (exts.len() as u16).to_be_bytes().to_vec();
    ext_body.extend_from_slice(&exts);
    let parsed = parse_extension_list(&ext_body).unwrap();
    let mut group_lists = 0;
    let mut share_lists = 0;
    for (ty, data) in parsed {
        if ty == 10 {
            group_lists += 1;
            let mut g = Cursor::new(&data);
            let list = g.vec16().unwrap();
            assert_eq!(list, &0x0202u16.to_be_bytes());
            assert!(g.finish().is_ok());
        }
        if ty == 51 {
            share_lists += 1;
            let mut s = Cursor::new(&data);
            let entries = s.vec16().unwrap();
            assert_eq!(&entries[..2], &0x0202u16.to_be_bytes());
            let share_len = u16::from_be_bytes(entries[2..4].try_into().unwrap()) as usize;
            assert_eq!(share_len, NamedGroup::MlKem1024.client_key_share_len());
            assert_eq!(entries.len(), 4 + share_len);
        }
    }
    assert_eq!((group_lists, share_lists), (1, 1));
}

#[test]
fn hybrid_rfc10024_wire_lengths_are_exact() {
    assert_eq!(NamedGroup::X25519MlKem768.client_key_share_len(), 1184 + 32);
    assert_eq!(NamedGroup::X25519MlKem768.server_key_share_len(), 1088 + 32);
    assert_eq!(NamedGroup::MlKem1024.client_key_share_len(), 1568);
    assert_eq!(NamedGroup::MlKem1024.server_key_share_len(), 1568);
    assert_eq!(NamedGroup::X25519MlKem768.code(), 0x11ec);
    assert_eq!(NamedGroup::MlKem1024.code(), 0x0202);
}
