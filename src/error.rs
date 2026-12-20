// SPDX-License-Identifier: MIT

use netlink_packet_core::NetlinkMessage;
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::WireguardMessage;

/// Kind of a [WireguardError].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    Bug,
    NetlinkError,
    DecodeError,
    /// Invalid key, should be base64 encoded of [u8; 32]
    InvalidKey,
    /// Invalid input from the caller, e.g. missing required property
    InvalidInput,
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Bug => "bug",
                Self::NetlinkError => "netlink_error",
                Self::DecodeError => "decode_error",
                Self::InvalidKey => "invalid_key",
                Self::InvalidInput => "invalid_input",
            }
        )
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct WireguardError {
    pub kind: ErrorKind,
    pub msg: String,
    pub netlink_msg: Option<NetlinkMessage<GenlMessage<WireguardMessage>>>,
}

impl std::fmt::Display for WireguardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(nl_msg) = self.netlink_msg.as_ref() {
            write!(
                f,
                "{}: {}, netlink message: {:?}",
                self.kind, self.msg, nl_msg
            )
        } else {
            write!(f, "{}: {}", self.kind, self.msg)
        }
    }
}

impl std::error::Error for WireguardError {}

impl WireguardError {
    /// Create a new [WireguardError].
    ///
    /// Key material is replaced with zeros in `netlink_msg`, so that keys
    /// which the kernel echoed back can not end up in logs.
    pub fn new(
        kind: ErrorKind,
        msg: String,
        netlink_msg: Option<NetlinkMessage<GenlMessage<WireguardMessage>>>,
    ) -> Self {
        Self {
            kind,
            msg,
            netlink_msg: netlink_msg.map(|mut netlink_msg| {
                crate::redact::redact_message(&mut netlink_msg);
                netlink_msg
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        Emitable, ErrorMessage, NetlinkHeader, NetlinkPayload,
    };
    use netlink_packet_wireguard::{
        WireguardAttribute, WireguardCmd, WireguardIfName, WireguardPeer,
        WireguardPeerAttribute, WireguardPresharedKey, WireguardPrivateKey,
        WireguardPublicKey,
    };

    use super::*;

    const PRIVATE_KEY: [u8; 32] = [0x7b; 32];
    const PRESHARED_KEY: [u8; 32] = [0x5a; 32];
    const PUBLIC_KEY: [u8; 32] = [0x11; 32];

    fn request_message() -> WireguardMessage {
        WireguardMessage::new(
            WireguardCmd::SetDevice,
            vec![
                WireguardAttribute::IfName(
                    WireguardIfName::new("wg0").unwrap(),
                ),
                WireguardAttribute::PrivateKey(WireguardPrivateKey::new(
                    PRIVATE_KEY,
                )),
                WireguardAttribute::Peers(vec![WireguardPeer::new(
                    0,
                    vec![
                        WireguardPeerAttribute::PublicKey(
                            WireguardPublicKey::new(PUBLIC_KEY),
                        ),
                        WireguardPeerAttribute::PresharedKey(
                            WireguardPresharedKey::new(PRESHARED_KEY),
                        ),
                    ],
                )]),
            ],
        )
    }

    /// Assert that all keys of `attributes` are zeroed and report whether
    /// a private and a preshared key was found.
    fn assert_redacted(attributes: &[WireguardAttribute]) -> (bool, bool) {
        let mut has_private_key = false;
        let mut has_preshared_key = false;
        for attribute in attributes {
            match attribute {
                WireguardAttribute::PrivateKey(key) => {
                    has_private_key = true;
                    assert_eq!(key.as_bytes(), &[0u8; 32]);
                }
                WireguardAttribute::Peers(peers) => {
                    for peer in peers {
                        for attribute in &peer.attributes {
                            if let WireguardPeerAttribute::PresharedKey(key) =
                                attribute
                            {
                                has_preshared_key = true;
                                assert_eq!(key.as_bytes(), &[0u8; 32]);
                            }
                        }
                    }
                }
                _ => (),
            }
        }
        (has_private_key, has_preshared_key)
    }

    #[test]
    fn keys_are_redacted_from_request_messages() {
        let err = WireguardError::new(
            ErrorKind::NetlinkError,
            "test".to_string(),
            Some(NetlinkMessage::from(GenlMessage::from_payload(
                request_message(),
            ))),
        );

        let stored = err.netlink_msg.as_ref().expect("no netlink message");
        let NetlinkPayload::InnerMessage(genl_msg) = &stored.payload else {
            panic!("unexpected payload {:?}", stored.payload);
        };
        assert_eq!(assert_redacted(&genl_msg.payload.attributes), (true, true));
    }

    #[test]
    fn echoed_requests_are_dropped() {
        // The kernel echoes the raw request in its error reply.
        let message = request_message();
        let mut raw = vec![0u8; 16 + 4];
        // `cmd` and `version` of the generic netlink header.
        raw[16] = 1;
        raw[17] = 1;
        message.emit(&mut raw).unwrap();

        let error_message = ErrorMessage::new(-22, raw, Vec::new());

        let err = WireguardError::new(
            ErrorKind::NetlinkError,
            "test".to_string(),
            Some(NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Error(error_message),
            )),
        );

        let stored = err.netlink_msg.as_ref().expect("no netlink message");
        let NetlinkPayload::Error(error_message) = &stored.payload else {
            panic!("unexpected payload {:?}", stored.payload);
        };
        // The raw copy of the request is dropped instead of being redacted
        // in place, a key can not be missed that way.
        assert!(error_message.original_request.is_empty());
        assert!(!format!("{err:?}").contains(&hex(&PRIVATE_KEY)));
        assert!(!format!("{err:?}").contains(&hex(&PRESHARED_KEY)));
    }

    fn hex(key: &[u8]) -> String {
        key.iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<String>>()
            .join(", ")
    }
}
