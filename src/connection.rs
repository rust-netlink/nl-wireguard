// SPDX-License-Identifier: MIT

use genetlink::{GenetlinkError, RawGenlMessage};
use netlink_proto::{Connection, NetlinkUnsolicitedStream};
use netlink_sys::AsyncSocket;

use crate::WireguardHandle;

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> Result<
    (
        Connection<RawGenlMessage>,
        WireguardHandle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    GenetlinkError,
> {
    new_connection_with_socket()
}

#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> Result<
    (
        Connection<RawGenlMessage, S>,
        WireguardHandle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    GenetlinkError,
>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) = genetlink::new_connection_with_socket()?;
    // The kernel reports the result of a dump in the message which ends the
    // dump, forward it so that a failed dump is not silently truncated.
    conn.set_forward_done(true);
    Ok((conn, WireguardHandle::new(handle), messages))
}
