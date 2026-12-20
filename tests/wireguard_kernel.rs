// SPDX-License-Identifier: MIT

//! Integration tests exercising the kernel WireGuard API.
//!
//! These tests need `CAP_NET_ADMIN` and the `wireguard` kernel module, they
//! create and remove a temporary wireguard interface. Therefore they are
//! `#[ignore]`d by default. Build the test binary as an unprivileged user
//! and run it as root, for example:
//!
//! ```bash
//! cargo test --test wireguard_kernel --no-run
//! sudo ./target/debug/deps/wireguard_kernel-* --ignored --nocapture
//! ```

use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
};

use base64::prelude::{Engine, BASE64_STANDARD};
use futures_util::StreamExt;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_wireguard::{
    WireguardAttribute, WireguardCmd, WireguardIfName, WireguardMessage,
    WireguardPeer, WireguardPeerAttribute, WireguardPresharedKey,
    WireguardPrivateKey, WireguardPublicKey,
};
use nl_wireguard::{
    WireguardHandle, WireguardIpAddress, WireguardParsed, WireguardPeerParsed,
};

/// Interface used by `get_by_name_result_can_be_applied_again()`.
const IFACE_NAME: &str = "nlwgtest0";

/// Interface used by `set_configuration_larger_than_a_single_message()`.
/// Every test uses its own interface so that they can run in parallel.
const LARGE_IFACE_NAME: &str = "nlwgtest1";

/// Interface used by `remove_peer_removes_only_the_selected_peer()`.
const REMOVE_IFACE_NAME: &str = "nlwgtest2";

/// Base64 encoded public key of a throwaway peer.
const PEER_PUBLIC_KEY: &str = "8bdQrVLqiw3ZoHCucNh1YfH0iCWuyStniRr8t7H24Fk=";

/// Base64 encoded public key of the peer which outlives the peer holding
/// [`PEER_PUBLIC_KEY`].
const OTHER_PEER_PUBLIC_KEY: &str =
    "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";

/// Base64 encoded private key of the throwaway device.
const DEVICE_PRIVATE_KEY: &str = "6LTHiAM4vgKEgi5vm30f/EBIEWFDmySkTc9EWCcIqEs=";

/// Base64 encoded preshared key of the throwaway peer.
const PRESHARED_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// An interface which the test does not create.
const MISSING_IFACE_NAME: &str = "nlwgtest-missing";

/// Test wireguard interface which is removed on drop.
struct TestIface(&'static str);

impl TestIface {
    fn create(name: &'static str) -> Self {
        let _ = Command::new("ip").args(["link", "del", name]).status();
        run("ip", &["link", "add", name, "type", "wireguard"]);
        run("ip", &["link", "set", name, "up"]);
        Self(name)
    }
}

impl Drop for TestIface {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", self.0]).status();
    }
}

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("failed to run `{program}`: {e}"));
    assert!(status.success(), "command `{program} {args:?}` failed");
}

async fn connect() -> WireguardHandle {
    let (connection, handle, _) =
        nl_wireguard::new_connection().expect("failed to open netlink socket");
    tokio::spawn(connection);
    handle
}

fn key_bytes(key: &str) -> Vec<u8> {
    BASE64_STANDARD.decode(key).expect("invalid base64 key")
}

fn key_array(key: &str) -> [u8; 32] {
    let mut array = [0u8; 32];
    array.copy_from_slice(&key_bytes(key));
    array
}

/// Render bytes the way `Debug` renders a `[u8; 32]` or a `Vec<u8>`.
fn byte_list(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| byte.to_string())
        .collect::<Vec<String>>()
        .join(", ")
}

fn peer_with_allowed_ips(count: u32) -> WireguardPeerParsed {
    let mut peer = WireguardPeerParsed::default();
    peer.public_key = Some(PEER_PUBLIC_KEY.to_string());
    peer.allowed_ips = Some(
        (0..count)
            .map(|i| WireguardIpAddress {
                ip_addr: IpAddr::V4(Ipv4Addr::new(
                    10,
                    213,
                    (i / 256) as u8,
                    (i % 256) as u8,
                )),
                prefix_length: 32,
                flags: None,
            })
            .collect(),
    );
    peer
}

fn peer_with_allowed_ip(
    public_key: &str,
    ip_addr: IpAddr,
) -> WireguardPeerParsed {
    let mut peer = WireguardPeerParsed::default();
    peer.public_key = Some(public_key.to_string());
    peer.allowed_ips = Some(vec![WireguardIpAddress {
        ip_addr,
        prefix_length: 32,
        flags: None,
    }]);
    peer
}

fn allowed_ip_count(config: &WireguardParsed) -> usize {
    config
        .peers
        .iter()
        .flatten()
        .map(|peer| peer.allowed_ips.iter().flatten().count())
        .sum()
}

fn large_config() -> WireguardParsed {
    let mut config = WireguardParsed::default();
    config.iface_name = Some(LARGE_IFACE_NAME.to_string());
    config.private_key = Some(DEVICE_PRIVATE_KEY.to_string());
    config.flags =
        Some(vec![nl_wireguard::WireguardParsedDeviceFlags::ReplacePeers]);
    config.peers = Some(vec![peer_with_allowed_ips(5_000)]);
    config
}

#[tokio::test]
#[ignore = "needs root and the wireguard kernel module"]
async fn set_configuration_larger_than_a_single_message() {
    let _iface = TestIface::create(LARGE_IFACE_NAME);
    let mut handle = connect().await;

    // Applying this configuration used to panic inside the netlink encoder
    // because one netlink attribute can not exceed 64 KiB.
    handle
        .set(large_config())
        .await
        .expect("failed to apply config");

    let parsed = handle
        .get_by_name(LARGE_IFACE_NAME)
        .await
        .expect("failed to get config");
    // The kernel split the peer over several messages, they have to be
    // coalesced into one peer.
    assert_eq!(parsed.peers.as_ref().map(Vec::len), Some(1));
    assert_eq!(allowed_ip_count(&parsed), 5_000);
}

#[tokio::test]
#[ignore = "needs root and the wireguard kernel module"]
async fn get_by_name_result_can_be_applied_again() {
    let _iface = TestIface::create(IFACE_NAME);
    let mut handle = connect().await;

    let mut peer = WireguardPeerParsed::default();
    peer.public_key = Some(PEER_PUBLIC_KEY.to_string());
    peer.allowed_ips = Some(vec![WireguardIpAddress {
        ip_addr: IpAddr::V4(Ipv4Addr::new(10, 213, 0, 1)),
        prefix_length: 32,
        flags: None,
    }]);

    let mut config = WireguardParsed::default();
    config.iface_name = Some(IFACE_NAME.to_string());
    config.private_key = Some(DEVICE_PRIVATE_KEY.to_string());
    config.peers = Some(vec![peer]);
    handle.set(config).await.expect("failed to apply config");

    let parsed = handle
        .get_by_name(IFACE_NAME)
        .await
        .expect("failed to get config");
    assert_eq!(parsed.peers.as_ref().map(Vec::len), Some(1));

    // `parsed` holds both the interface name and index, the kernel rejects
    // a request carrying both with `-EBADR`.
    handle
        .set(parsed)
        .await
        .expect("failed to apply the parsed config");
}

#[tokio::test]
#[ignore = "needs root and the wireguard kernel module"]
async fn keys_are_not_reported_in_errors() {
    let mut handle = connect().await;

    // The low level API applies a message directly to a missing interface,
    // so the error carries the rejected request with its secret keys.
    let message = WireguardMessage::new(
        WireguardCmd::SetDevice,
        vec![
            WireguardAttribute::IfName(
                WireguardIfName::new(MISSING_IFACE_NAME).unwrap(),
            ),
            WireguardAttribute::PrivateKey(WireguardPrivateKey::new(
                key_array(DEVICE_PRIVATE_KEY),
            )),
            WireguardAttribute::Peers(vec![WireguardPeer::new(
                0,
                vec![
                    WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
                        key_array(PEER_PUBLIC_KEY),
                    )),
                    WireguardPeerAttribute::PresharedKey(
                        WireguardPresharedKey::new(key_array(PRESHARED_KEY)),
                    ),
                ],
            )]),
        ],
    );

    let mut stream = handle
        .request(NLM_F_REQUEST | NLM_F_ACK, message)
        .await
        .expect("failed to send the request");
    let err = stream
        .next()
        .await
        .expect("the kernel did not reply")
        .expect_err("the kernel should reject the missing interface");
    let report = format!("{err:?}");

    // The reported request proves the kernel rejected this message.
    assert!(report.contains(&byte_list(&key_bytes(PEER_PUBLIC_KEY))));
    // The keys are redacted.
    assert!(!report.contains(&byte_list(&key_bytes(DEVICE_PRIVATE_KEY))));
    assert!(!report.contains(&byte_list(&key_bytes(PRESHARED_KEY))));
}

#[tokio::test]
#[ignore = "needs root and the wireguard kernel module"]
async fn remove_peer_removes_only_the_selected_peer() {
    let _iface = TestIface::create(REMOVE_IFACE_NAME);
    let mut handle = connect().await;

    let mut config = WireguardParsed::default();
    config.iface_name = Some(REMOVE_IFACE_NAME.to_string());
    config.private_key = Some(DEVICE_PRIVATE_KEY.to_string());
    config.peers = Some(vec![
        peer_with_allowed_ip(
            PEER_PUBLIC_KEY,
            IpAddr::V4(Ipv4Addr::new(10, 213, 1, 1)),
        ),
        peer_with_allowed_ip(
            OTHER_PEER_PUBLIC_KEY,
            IpAddr::V4(Ipv4Addr::new(10, 213, 1, 2)),
        ),
    ]);
    handle.set(config).await.expect("failed to apply config");

    handle
        .remove_peer(REMOVE_IFACE_NAME, PEER_PUBLIC_KEY)
        .await
        .expect("failed to remove the peer");

    let parsed = handle
        .get_by_name(REMOVE_IFACE_NAME)
        .await
        .expect("failed to get config");
    let peers = parsed.peers.as_ref().expect("no peer parsed");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].public_key.as_deref(), Some(OTHER_PEER_PUBLIC_KEY));
    // The allowed IP of the removed peer is gone as well.
    assert_eq!(allowed_ip_count(&parsed), 1);

    // Removing a peer which the device does not hold is not an error and
    // leaves the other peers alone.
    handle
        .remove_peer(REMOVE_IFACE_NAME, PEER_PUBLIC_KEY)
        .await
        .expect("removing a missing peer should not fail");
    let parsed = handle
        .get_by_name(REMOVE_IFACE_NAME)
        .await
        .expect("failed to get config");
    assert_eq!(parsed.peers.as_ref().map(Vec::len), Some(1));

    // Several peers are removed by one request when their removal entries
    // are applied together.
    let mut config = WireguardParsed::default();
    config.iface_name = Some(REMOVE_IFACE_NAME.to_string());
    config.peers = Some(vec![peer_with_allowed_ip(
        PEER_PUBLIC_KEY,
        IpAddr::V4(Ipv4Addr::new(10, 213, 1, 1)),
    )]);
    handle.set(config).await.expect("failed to apply config");

    let mut config = WireguardParsed::default();
    config.iface_name = Some(REMOVE_IFACE_NAME.to_string());
    config.peers = Some(vec![
        WireguardPeerParsed::remove(PEER_PUBLIC_KEY),
        WireguardPeerParsed::remove(OTHER_PEER_PUBLIC_KEY),
    ]);
    handle
        .set(config)
        .await
        .expect("failed to remove the peers");

    let parsed = handle
        .get_by_name(REMOVE_IFACE_NAME)
        .await
        .expect("failed to get config");
    assert_eq!(parsed.peers.iter().flatten().count(), 0);
}
