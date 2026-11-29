//! [ArceOS](https://github.com/rcore-os/arceos) network module.
//!
//! It provides unified networking primitives for TCP/UDP/ICMP communication
//! using various underlying network stacks. Currently, only [smoltcp] is
//! supported.
//!
//! # Organization
//!
//! - [`TcpSocket`]: A TCP socket that provides POSIX-like APIs.
//! - [`UdpSocket`]: A UDP socket that provides POSIX-like APIs.
//! - [`IcmpSocket`]: An IPv4 ICMP raw socket.
//! - [`dns_query`]: Function for DNS query.
//!
//! # Cargo Features
//!
//! - `smoltcp`: Use [smoltcp] as the underlying network stack. This is enabled
//!   by default.
//!
//! [smoltcp]: https://github.com/smoltcp-rs/smoltcp

#![no_std]

#[macro_use]
extern crate log;
extern crate alloc;

cfg_if::cfg_if! {
    if #[cfg(feature = "smoltcp")] {
        mod smoltcp_impl;
        use smoltcp_impl as net_impl;
    }
}

pub use self::net_impl::{run_tcp_endpoint_concurrency_checks, TcpLinger, TcpSocket};
pub use smoltcp::socket::tcp::{CongestionControl, TcpInfo};
pub use self::net_impl::UdpSocket;
pub use self::net_impl::IcmpSocket;
pub use self::net_impl::{
    NET_WAIT_QUEUE, SocketPollRegistration, add_membership, dns_query, from_core_sockaddr,
    interface_ipv4_address, interface_mac_address, into_core_sockaddr, is_local_ip, poll_interfaces,
    readiness_stats_delta, readiness_stats_snapshot, record_readiness_interface_poll,
    record_socket_readiness_visit,
    ReadinessStats,
};
pub use self::net_impl::{bench_receive, bench_transmit};
pub use smoltcp::time::Duration;
pub use smoltcp::wire::{IpAddress as IpAddr, IpEndpoint as SocketAddr, Ipv4Address as Ipv4Addr, Ipv6Address as Ipv6Addr};

use driver::{prelude::*, AxDeviceContainer};

/// Initializes the network subsystem by NIC devices.
pub fn init_network(mut net_devs: AxDeviceContainer<AxNetDevice>) {
    info!("Initialize network subsystem...");

    let dev = net_devs.take_one().expect("No NIC device found!");
    info!("  use NIC 0: {:?}", dev.device_name());
    net_impl::init(dev);
}

static HAVE_SIGNALS_CALLBACK: spin::Once<fn() -> bool> = spin::Once::new();

pub fn register_have_signals_callback(f: fn() -> bool) {
    HAVE_SIGNALS_CALLBACK.call_once(|| f);
}

pub fn current_have_signals() -> bool {
    HAVE_SIGNALS_CALLBACK.get().map(|f| f()).unwrap_or(false)
}
