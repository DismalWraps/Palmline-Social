// SPDX-License-Identifier: GPL-3.0-or-later
//! Property tests over every decoder a stranger's bytes reach: hub frames,
//! bundles, identities, base64url, tickets. None may panic; whatever
//! decodes must encode back to the same bytes.

use palmline_social_proto::ticket::Ticket;
use palmline_social_proto::{BIND_BYTES, Bundle, ChallengeRange, Frame, HubIdentity, from_base64url, kind};
use proptest::prelude::*;

fn kind_byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        Just(kind::DATA),
        Just(kind::BIND),
        Just(kind::BIND_OK),
        Just(kind::BIND_ERR),
        Just(kind::REBIND),
        Just(kind::PING),
        Just(kind::PONG),
        Just(kind::CLOSED),
        Just(kind::CHALLENGE),
        Just(kind::ATTEST),
        any::<u8>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn frames_never_panic_and_decoded_frames_re_encode(k in kind_byte(), rest in proptest::collection::vec(any::<u8>(), 0..1500)) {
        let mut bytes = vec![k];
        bytes.extend_from_slice(&rest);
        if let Ok(frame) = Frame::decode(&bytes) {
            let again = frame.encode();
            match frame {
                // A BIND's padding is not kept.
                Frame::Bind { .. } => prop_assert_eq!(again.len(), BIND_BYTES),
                _ => prop_assert_eq!(&again, &bytes),
            }
        }
    }

    #[test]
    fn binds_of_any_ticket_round_trip(ticket in proptest::collection::vec(any::<u8>(), 1..=256), version in any::<u8>()) {
        let f = Frame::Bind { version, ticket: &ticket };
        let bytes = f.encode();
        prop_assert_eq!(Frame::decode(&bytes), Ok(f));
    }

    #[test]
    fn challenges_round_trip(nonce in any::<[u8; 32]>(), ranges in proptest::collection::vec((0u8..=1, any::<u64>(), 1u32..=65536), 1..=8)) {
        let ranges: Vec<ChallengeRange> = ranges.into_iter().map(|(module, offset, len)| ChallengeRange { module, offset, len }).collect();
        let f = Frame::Challenge { nonce, ranges };
        let bytes = f.encode();
        prop_assert_eq!(Frame::decode(&bytes), Ok(f));
    }

    #[test]
    fn bundles_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..3000)) {
        let _ = Bundle::decode(&bytes);
        let mut magic = b"PLMT\x01".to_vec();
        magic.extend_from_slice(&bytes);
        let _ = Bundle::decode(&magic);
    }

    #[test]
    fn identities_never_panic(bytes in proptest::collection::vec(any::<u8>(), 256..=256)) {
        let mut d = [0u8; 256];
        d.copy_from_slice(&bytes);
        let _ = HubIdentity::from_user_data(&d);
        d[..5].copy_from_slice(b"PLMI\x01");
        if let Some(id) = HubIdentity::from_user_data(&d) {
            prop_assert_eq!(HubIdentity::from_user_data(&id.to_user_data()), Some(id));
        }
    }

    #[test]
    fn base64url_never_panics(text in ".{0,200}") {
        let _ = from_base64url(&text);
    }

    #[test]
    fn tickets_never_panic(bytes in proptest::collection::vec(any::<u8>(), 100..130)) {
        let _ = Ticket::parse(&bytes);
    }
}
