//! Socket option syscalls.
//!
//! Exposes getsockopt/setsockopt support for SO_REUSEADDR, SO_LINGER, TCP_NODELAY,
//! TCP_INFO, and other standard socket configuration options.

use core::sync::atomic::Ordering;
use axerrno::LinuxError;
use kernel_log::*;
use super::get_socket;
use process::socket::SocketInner;

use crate::impls::utils::{
    read_user_bytes, read_user_value, write_user_bytes, write_user_bytes_partial, write_user_value,
};

const TCP_INFO_LEN: usize = 104;

fn put_tcp_info_u32(bytes: &mut [u8; TCP_INFO_LEN], offset: usize, value: usize) {
    let value = u32::try_from(value).unwrap_or(u32::MAX);
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

fn put_tcp_info_u32_raw(bytes: &mut [u8; TCP_INFO_LEN], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

fn encode_tcp_info(info: net::TcpInfo) -> [u8; TCP_INFO_LEN] {
    // This is the Linux 104-byte prefix. Values with no smoltcp source remain
    // zero, including tcpi_retrans, while the fields below carry live values.
    let mut bytes = [0u8; TCP_INFO_LEN];
    bytes[0] = info.state;
    // tcpi_retransmits is the current RTO backoff count. It is distinct from
    // tcpi_retrans, which would require a per-segment retransmission counter.
    bytes[2] = info.retransmits.min(u8::MAX as u32) as u8;
    put_tcp_info_u32_raw(&mut bytes, 8, info.rto_ms.saturating_mul(1_000));
    put_tcp_info_u32(&mut bytes, 16, info.snd_mss);
    put_tcp_info_u32(&mut bytes, 20, info.rcv_mss);
    put_tcp_info_u32(&mut bytes, 24, info.unacked);
    // tcpi_retrans is unavailable because smoltcp does not count segments.
    put_tcp_info_u32_raw(&mut bytes, 68, info.rtt_ms.saturating_mul(1_000));
    put_tcp_info_u32_raw(&mut bytes, 72, info.rttvar_ms.saturating_mul(1_000));
    put_tcp_info_u32_raw(&mut bytes, 80, info.snd_cwnd_segments());
    put_tcp_info_u32(&mut bytes, 84, info.snd_mss);
    put_tcp_info_u32(&mut bytes, 96, info.recv_space);
    // smoltcp tracks this as a cumulative retransmitted-segment count.
    put_tcp_info_u32_raw(&mut bytes, 100, info.total_retrans);
    bytes
}

#[derive(Copy, Clone, Default, Debug)]
#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

#[derive(Copy, Clone, Default, Debug)]
#[repr(C)]
struct Linger {
    l_onoff: i32,
    l_linger: i32,
}

pulse_user_abi::impl_user_abi_struct! {
    for Linger, size = 8 => {
        l_onoff: i32,
        l_linger: i32,
    }
}

pulse_user_abi::impl_user_abi_struct! {
    for TimeVal, size = 16 => {
        tv_sec: i64,
        tv_usec: i64,
    }
}

#[derive(Copy, Clone, Default, Debug)]
#[repr(C)]
struct TpacketReq {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
}

pulse_user_abi::impl_user_abi_struct! {
    for TpacketReq, size = 16 => {
        tp_block_size: u32,
        tp_block_nr: u32,
        tp_frame_size: u32,
        tp_frame_nr: u32,
    }
}

#[derive(Copy, Clone, Default, Debug)]
#[repr(C)]
struct TpacketReq3 {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
    tp_retire_blk_tov: u32,
    tp_sizeof_priv: u32,
    tp_feature_req_word: u32,
}

pulse_user_abi::impl_user_abi_struct! {
    for TpacketReq3, size = 28 => {
        tp_block_size: u32,
        tp_block_nr: u32,
        tp_frame_size: u32,
        tp_frame_nr: u32,
        tp_retire_blk_tov: u32,
        tp_sizeof_priv: u32,
        tp_feature_req_word: u32,
    }
}

fn socket_buffer_capacity(socket: &SocketInner, receive: bool) -> Result<usize, LinuxError> {
    match socket {
        SocketInner::Tcp(socket) => Ok(if receive {
            socket.recv_buffer_capacity()
        } else {
            socket.send_buffer_capacity()
        }),
        SocketInner::Udp(socket) => Ok(if receive {
            socket.recv_buffer_capacity()
        } else {
            socket.send_buffer_capacity()
        }),
        _ => Err(LinuxError::EOPNOTSUPP),
    }
}

fn set_socket_buffer_capacity(
    socket: &SocketInner,
    receive: bool,
    capacity: usize,
) -> Result<(), LinuxError> {
    let result = match socket {
        SocketInner::Tcp(socket) => {
            if receive {
                socket.set_recv_buffer_capacity(capacity)
            } else {
                socket.set_send_buffer_capacity(capacity)
            }
        }
        SocketInner::Udp(socket) => {
            if receive {
                socket.set_recv_buffer_capacity(capacity)
            } else {
                socket.set_send_buffer_capacity(capacity)
            }
        }
        _ => return Err(LinuxError::EOPNOTSUPP),
    };
    result.map_err(|error| LinuxError::from(error.canonicalize()))
}

fn write_int_sockopt(optval: usize, optlen: usize, value: i32) -> Result<(), LinuxError> {
    let length: u32 = read_user_value(optlen)?;
    if length < core::mem::size_of::<i32>() as u32 {
        return Err(LinuxError::EINVAL);
    }
    write_user_value(optval, &value)?;
    let length = core::mem::size_of::<i32>() as u32;
    write_user_value(optlen, &length)
}

fn socket_timeout_ticks(socket: &SocketInner, receive: bool) -> u64 {
    match socket {
        SocketInner::Tcp(socket) => {
            if receive {
                socket.rcv_timeout()
            } else {
                socket.snd_timeout()
            }
        }
        SocketInner::Udp(socket) => {
            if receive {
                socket.rcv_timeout()
            } else {
                socket.snd_timeout()
            }
        }
        SocketInner::Icmp(socket) => {
            if receive {
                socket.rcv_timeout()
            } else {
                socket.snd_timeout()
            }
        }
        SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => 0,
    }
}

fn timeout_timeval(socket: &SocketInner, receive: bool) -> TimeVal {
    let nanos = hal::time::ticks_to_nanos(socket_timeout_ticks(socket, receive));
    TimeVal {
        tv_sec: (nanos / 1_000_000_000) as i64,
        tv_usec: ((nanos % 1_000_000_000) / 1_000) as i64,
    }
}

fn write_timeval_sockopt(optval: usize, optlen: usize, value: &TimeVal) -> Result<(), LinuxError> {
    let requested: u32 = read_user_value(optlen)?;
    let mut bytes = [0u8; core::mem::size_of::<TimeVal>()];
    bytes[..8].copy_from_slice(&value.tv_sec.to_ne_bytes());
    bytes[8..].copy_from_slice(&value.tv_usec.to_ne_bytes());
    let copied = core::cmp::min(requested as usize, bytes.len());
    if copied != 0 {
        write_user_bytes(optval, &bytes[..copied])?;
    }
    let returned = copied as u32;
    write_user_value(optlen, &returned)
}

fn read_timeout_timeval(optval: usize, optlen: usize) -> Result<u64, LinuxError> {
    if optlen < core::mem::size_of::<TimeVal>() {
        return Err(LinuxError::EINVAL);
    }
    let value: TimeVal = read_user_value(optval)?;
    if value.tv_usec < 0 || value.tv_usec >= 1_000_000 {
        return Err(LinuxError::EDOM);
    }
    if value.tv_sec < 0 {
        return Ok(0);
    }
    let seconds = u64::try_from(value.tv_sec).map_err(|_| LinuxError::EINVAL)?;
    let nanos = seconds
        .checked_mul(1_000_000_000)
        .and_then(|nanos| nanos.checked_add((value.tv_usec as u64) * 1_000))
        .ok_or(LinuxError::EINVAL)?;
    Ok(hal::time::nanos_to_ticks(nanos))
}

fn write_int_sockopt_prefix(optval: usize, optlen: usize, value: i32) -> Result<(), LinuxError> {
    let requested: u32 = read_user_value(optlen)?;
    let value_bytes = value.to_ne_bytes();
    let to_copy = core::cmp::min(requested as usize, value_bytes.len());
    write_user_bytes(optval, &value_bytes[..to_copy])?;
    let copied_len = to_copy as u32;
    write_user_value(optlen, &copied_len)
}

pub fn sys_getsockopt(
    fd: usize,
    level: usize,
    optname: usize,
    optval: usize,
    optlen: usize,
) -> isize {
    debug!("sys_getsockopt: fd={fd}, level={level}, optname={optname}");
    let socket = match get_socket(fd) {
        Ok(s) => s,
        Err(e) => return -(e.code() as isize),
    };

    if level == 0 {
        // IPPROTO_IP
        match optname {
            1 | 10 | 11 => {
                // IP_TOS, IP_MTU_DISCOVER, IP_RECVERR
                debug!("sys_getsockopt: level IPPROTO_IP, optname {optname} (stub success)");
                let val: i32 = 0;
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            _ => {}
        }
    } else if level == 1 {
        // SOL_SOCKET
        match optname {
            13 => {
                // SO_LINGER
                let len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                let linger = match &socket.inner {
                    SocketInner::Tcp(s) => s.linger(),
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                let value = Linger {
                    l_onoff: if linger.enabled { 1 } else { 0 },
                    l_linger: linger.timeout_secs.min(i32::MAX as u32) as i32,
                };
                let mut bytes = [0u8; core::mem::size_of::<Linger>()];
                bytes[..4].copy_from_slice(&value.l_onoff.to_ne_bytes());
                bytes[4..].copy_from_slice(&value.l_linger.to_ne_bytes());
                let copy_len = core::cmp::min(len as usize, bytes.len());
                if copy_len > 0 {
                    let copied = match write_user_bytes_partial(optval, &bytes[..copy_len]) {
                        Ok(n) => n,
                        Err(e) => return -(e.code() as isize),
                    };
                    if copied != copy_len {
                        return -(LinuxError::EFAULT.code() as isize);
                    }
                }
                let returned_len = copy_len as u32;
                if let Err(e) = write_user_value(optlen, &returned_len) {
                    return -(e.code() as isize);
                }
                return 0;
            }
            2 => {
                // SO_REUSEADDR
                let reuse = match &socket.inner {
                    SocketInner::Tcp(s) => s.is_reuse_addr(),
                    SocketInner::Udp(s) => s.is_reuse_addr(),
                    SocketInner::Icmp(_) => false,
                    SocketInner::Local(_) => false,
                    SocketInner::Packet(_) => false,
                    SocketInner::Netlink(_) => false,
                };
                let val: i32 = if reuse { 1 } else { 0 };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            7 | 8 => {
                // SO_SNDBUF, SO_RCVBUF. Return the current queue capacity.
                let receive = optname == 8;
                let value = match socket_buffer_capacity(&socket.inner, receive)
                    .and_then(|capacity| i32::try_from(capacity).map_err(|_| LinuxError::EINVAL))
                {
                    Ok(value) => value,
                    Err(error) => return -(error.code() as isize),
                };
                if let Err(error) = write_int_sockopt(optval, optlen, value) {
                    return -(error.code() as isize);
                }
                return 0;
            }
            9 | 6 | 5 | 15 | 32 | 33 => {
                // SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE, SO_REUSEPORT,
                // SO_SNDBUFFORCE, SO_RCVBUFFORCE
                let val: i32 = 0; // Default disabled/false
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            4 => {
                // SO_ERROR
                let val: i32 = match &socket.inner {
                    SocketInner::Tcp(s) if s.is_connecting() => match s.try_connect_poll() {
                        Ok(_) => 0,
                        Err(e) => LinuxError::from(e.canonicalize()).code(),
                    },
                    _ => 0,
                };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            20 | 21 => {
                // SO_RCVTIMEO, SO_SNDTIMEO
                let val = timeout_timeval(&socket.inner, optname == 20);
                if let Err(e) = write_timeval_sockopt(optval, optlen, &val) {
                    return -(e.code() as isize);
                }
                return 0;
            }
            10 => {
                // SO_OOBINLINE
                let val: i32 = 0; // Default disabled/false
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            _ => {}
        }
    } else if level == 6 {
        // IPPROTO_TCP
        match optname {
            1 => {
                // TCP_NODELAY
                let val: i32 = match &socket.inner {
                    SocketInner::Tcp(s) => {
                        if !s.nagle_enabled() {
                            1
                        } else {
                            0
                        }
                    }
                    SocketInner::Udp(_) | SocketInner::Icmp(_) | SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            2 => {
                // TCP_MAXSEG
                let value = match &socket.inner {
                    SocketInner::Tcp(s) => match i32::try_from(s.tcp_info().snd_mss) {
                        Ok(value) => value,
                        Err(_) => return -(LinuxError::EINVAL.code() as isize),
                    },
                    SocketInner::Udp(_)
                    | SocketInner::Icmp(_)
                    | SocketInner::Local(_)
                    | SocketInner::Packet(_)
                    | SocketInner::Netlink(_) => {
                        return -(LinuxError::EOPNOTSUPP.code() as isize)
                    }
                };
                if let Err(error) = write_int_sockopt_prefix(optval, optlen, value) {
                    return -(error.code() as isize);
                }
                return 0;
            }
            11 => {
                // TCP_INFO
                let len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                let info = match &socket.inner {
                    SocketInner::Tcp(s) => s.tcp_info(),
                    SocketInner::Udp(_)
                    | SocketInner::Icmp(_)
                    | SocketInner::Local(_)
                    | SocketInner::Packet(_)
                    | SocketInner::Netlink(_) => {
                        return -(LinuxError::EOPNOTSUPP.code() as isize)
                    }
                };
                let bytes = encode_tcp_info(info);
                let to_copy = core::cmp::min(len as usize, TCP_INFO_LEN);
                if let Err(error) = write_user_bytes(optval, &bytes[..to_copy]) {
                    return -(error.code() as isize);
                }
                let copied_len = to_copy as u32;
                if let Err(error) = write_user_value(optlen, &copied_len) {
                    return -(error.code() as isize);
                }
                return 0;
            }
            13 => {
                // TCP_CONGESTION
                let name = match &socket.inner {
                    SocketInner::Tcp(s) => s.congestion_control_name(),
                    SocketInner::Udp(_)
                    | SocketInner::Icmp(_)
                    | SocketInner::Local(_)
                    | SocketInner::Packet(_)
                    | SocketInner::Netlink(_) => {
                        return -(LinuxError::EOPNOTSUPP.code() as isize)
                    }
                };
                let len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                let mut encoded = [0u8; 16];
                let name_bytes = name.as_bytes();
                let encoded_len = name_bytes.len() + 1;
                encoded[..name_bytes.len()].copy_from_slice(name_bytes);
                let to_copy = core::cmp::min(len as usize, encoded_len);
                if let Err(error) = write_user_bytes(optval, &encoded[..to_copy]) {
                    return -(error.code() as isize);
                }
                let copied_len = to_copy as u32;
                if let Err(error) = write_user_value(optlen, &copied_len) {
                    return -(error.code() as isize);
                }
                return 0;
            }
            _ => {}
        }
    } else if level == 41 {
        // IPPROTO_IPV6
        match optname {
            26 => {
                // IPV6_V6ONLY
                let val: i32 = 1; // Default to dual-stack off (IPv6 only)
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            _ => {}
        }
    } else if level == 263 {
        // SOL_PACKET
        match optname {
            10 => {
                // PACKET_VERSION
                let val = match &socket.inner {
                    SocketInner::Packet(p) => p.version.load(Ordering::Acquire) as i32,
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            12 => {
                // PACKET_RESERVE
                let val = match &socket.inner {
                    SocketInner::Packet(p) => p.reserve.load(Ordering::Acquire) as i32,
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            15 => {
                // PACKET_VNET_HDR
                let val = match &socket.inner {
                    SocketInner::Packet(p) => if p.has_vnet_hdr.load(Ordering::Acquire) { 1i32 } else { 0i32 },
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                if let Err(e) = write_user_value(optval, &val) {
                    return -(e.code() as isize);
                }
                let mut len: u32 = match read_user_value(optlen) {
                    Ok(l) => l,
                    Err(e) => return -(e.code() as isize),
                };
                if len >= 4 {
                    len = 4;
                    if let Err(e) = write_user_value(optlen, &len) {
                        return -(e.code() as isize);
                    }
                }
                return 0;
            }
            _ => {}
        }
    }

    debug!("sys_getsockopt (unsupported) <= fd: {fd}, level: {level}, optname: {optname}");
    let err = match level {
        0 | 1 | 6 | 41 | 263 => LinuxError::ENOPROTOOPT,
        _ => LinuxError::EOPNOTSUPP,
    };
    -(err.code() as isize)
}

pub fn sys_setsockopt(
    fd: usize,
    level: usize,
    optname: usize,
    optval: usize,
    optlen: usize,
) -> isize {
    debug!("sys_setsockopt: fd={fd}, level={level}, optname={optname}");
    let socket = match get_socket(fd) {
        Ok(s) => s,
        Err(e) => return -(e.code() as isize),
    };

    if level == 1 {
        // SOL_SOCKET
        match optname {
            13 => {
                // SO_LINGER
                if optlen < core::mem::size_of::<Linger>() {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let value: Linger = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                let socket = match &socket.inner {
                    SocketInner::Tcp(s) => s,
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                };
                let seconds = if value.l_onoff == 0 {
                    0
                } else {
                    value.l_linger.max(0) as u32
                };
                socket.set_linger(value.l_onoff != 0, seconds);
                return 0;
            }
            2 => {
                // SO_REUSEADDR
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                let reuse = val != 0;
                match &socket.inner {
                    SocketInner::Tcp(s) => s.set_reuse_addr(reuse),
                    SocketInner::Udp(s) => s.set_reuse_addr(reuse),
                    SocketInner::Icmp(_) => {}
                    SocketInner::Local(_) => {}
                    SocketInner::Packet(_) => {}
                    SocketInner::Netlink(_) => {}
                }
                return 0;
            }
            7 | 8 => {
                // SO_SNDBUF, SO_RCVBUF.
                if optlen < core::mem::size_of::<i32>() {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let requested: i32 = match read_user_value(optval) {
                    Ok(value) => value,
                    Err(error) => return -(error.code() as isize),
                };
                let capacity = match usize::try_from(requested)
                    .ok()
                    .and_then(|value| value.checked_mul(2))
                {
                    Some(value) if value > 0 => value,
                    _ => return -(LinuxError::EINVAL.code() as isize),
                };
                let receive = optname == 8;
                if let Err(error) = set_socket_buffer_capacity(&socket.inner, receive, capacity) {
                    return -(error.code() as isize);
                }
                return 0;
            }
            9 | 6 | 5 | 15 | 32 | 33 => {
                // SO_KEEPALIVE, SO_BROADCAST, SO_DONTROUTE, SO_REUSEPORT,
                // SO_SNDBUFFORCE, SO_RCVBUFFORCE
                return 0;
            }
            20 | 21 => {
                // SO_RCVTIMEO, SO_SNDTIMEO
                let ticks = match read_timeout_timeval(optval, optlen) {
                    Ok(ticks) => ticks,
                    Err(e) => return -(e.code() as isize),
                };
                match &socket.inner {
                    SocketInner::Tcp(s) => {
                        if optname == 20 {
                            s.set_rcv_timeout(ticks);
                        } else {
                            s.set_snd_timeout(ticks);
                        }
                    }
                    SocketInner::Udp(s) => {
                        if optname == 20 {
                            s.set_rcv_timeout(ticks);
                        } else {
                            s.set_snd_timeout(ticks);
                        }
                    }
                    SocketInner::Icmp(s) => {
                        if optname == 20 {
                            s.set_rcv_timeout(ticks);
                        } else {
                            s.set_snd_timeout(ticks);
                        }
                    }
                    SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => {}
                }
                return 0;
            }
            10 => {
                // SO_OOBINLINE
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let _val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                return 0;
            }
            _ => {}
        }
    } else if level == 6 {
        // IPPROTO_TCP
        match optname {
            1 => {
                // TCP_NODELAY
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                let nodelay = val != 0;
                match &socket.inner {
                    SocketInner::Tcp(s) => {
                        if let Err(e) = s.set_nagle_enabled(!nodelay) {
                            return -(LinuxError::from(e.canonicalize()).code() as isize);
                        }
                    }
                    SocketInner::Udp(_) | SocketInner::Icmp(_) | SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
                return 0;
            }
            2 => {
                // TCP_MAXSEG
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let _val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                return 0;
            }
            13 => {
                // TCP_CONGESTION
                if optlen == 0 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let read_len = core::cmp::min(optlen, 32);
                let mut encoded = [0u8; 32];
                if let Err(error) = read_user_bytes(optval, &mut encoded[..read_len]) {
                    return -(error.code() as isize);
                }
                let name_len = encoded[..read_len]
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(read_len);
                let name = match core::str::from_utf8(&encoded[..name_len]) {
                    Ok(name) if !name.is_empty() => name,
                    _ => return -(LinuxError::EINVAL.code() as isize),
                };
                match &socket.inner {
                    SocketInner::Tcp(s) => match s.set_congestion_control(name) {
                        Ok(()) => {}
                        Err(error) => {
                            return -(LinuxError::from(error.canonicalize()).code() as isize)
                        }
                    },
                    SocketInner::Udp(_)
                    | SocketInner::Icmp(_)
                    | SocketInner::Local(_)
                    | SocketInner::Packet(_)
                    | SocketInner::Netlink(_) => {
                        return -(LinuxError::EOPNOTSUPP.code() as isize)
                    }
                }
                return 0;
            }
            _ => {}
        }
    } else if level == 0 {
        // IPPROTO_IP
        match optname {
            42 | 45 => {
                // MCAST_JOIN_GROUP (42), MCAST_LEAVE_GROUP (45)
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let mut gr_buf = alloc::vec![0u8; optlen];
                if let Err(e) = crate::impls::utils::read_user_bytes(optval, &mut gr_buf) {
                    return -(e.code() as isize);
                }

                match &socket.inner {
                    SocketInner::Tcp(s) => {
                        let mut groups = s.multicast_groups.lock();
                        if optname == 42 {
                            if !groups.contains(&gr_buf) {
                                groups.push(gr_buf);
                            }
                            return 0;
                        } else {
                            if let Some(pos) = groups.iter().position(|x| x == &gr_buf) {
                                groups.remove(pos);
                                return 0;
                            } else {
                                return -(LinuxError::EADDRNOTAVAIL.code() as isize);
                            }
                        }
                    }
                    SocketInner::Udp(s) => {
                        let mut groups = s.multicast_groups.lock();
                        if optname == 42 {
                            if !groups.contains(&gr_buf) {
                                groups.push(gr_buf);
                            }
                            return 0;
                        } else {
                            if let Some(pos) = groups.iter().position(|x| x == &gr_buf) {
                                groups.remove(pos);
                                return 0;
                            } else {
                                return -(LinuxError::EADDRNOTAVAIL.code() as isize);
                            }
                        }
                    }
                    SocketInner::Icmp(_) | SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
            }
            2 => {
                // IP_TTL
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let ttl: i32 = match read_user_value(optval) {
                    Ok(value) => value,
                    Err(e) => return -(e.code() as isize),
                };
                if !(1..=255).contains(&ttl) {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                match &socket.inner {
                    SocketInner::Udp(s) => s.set_socket_ttl(ttl as u8),
                    SocketInner::Icmp(s) => s.set_socket_ttl(ttl as u8),
                    SocketInner::Tcp(_) | SocketInner::Local(_) | SocketInner::Packet(_) | SocketInner::Netlink(_) => {
                        return -(LinuxError::EOPNOTSUPP.code() as isize);
                    }
                }
                return 0;
            }
            1 | 10 | 11 => {
                // IP_TOS (1), IP_MTU_DISCOVER (10), IP_RECVERR (11)
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let _val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                return 0;
            }
            _ => {}
        }
    } else if level == 41 {
        // IPPROTO_IPV6
        match optname {
            1 => {
                // IPV6_ADDRFORM: convert IPv6 socket to IPv4
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                if val != 2 /* AF_INET */ {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                // Update socket domain to AF_INET
                socket.domain.store(2, Ordering::Release);
                debug!("setsockopt: IPV6_ADDRFORM -> AF_INET");
                return 0;
            }
            26 => {
                // IPV6_V6ONLY
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                debug!("setsockopt: IPV6_V6ONLY set to {val}");
                return 0;
            }
            _ => {}
        }
    } else if level == 263 {
        // SOL_PACKET
        match optname {
            10 => {
                // PACKET_VERSION
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                if val != 0 && val != 1 && val != 2 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                match &socket.inner {
                    SocketInner::Packet(p) => {
                        if p.rx_ring_active.load(Ordering::Acquire) || p.tx_ring_active.load(Ordering::Acquire) {
                            return -(LinuxError::EBUSY.code() as isize);
                        }
                        p.version.store(val as u32, Ordering::Release);
                    }
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
                return 0;
            }
            12 => {
                // PACKET_RESERVE
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: u32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                if val > i32::MAX as u32 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                match &socket.inner {
                    SocketInner::Packet(p) => {
                        if p.rx_ring_active.load(Ordering::Acquire) || p.tx_ring_active.load(Ordering::Acquire) {
                            return -(LinuxError::EBUSY.code() as isize);
                        }
                        p.reserve.store(val, Ordering::Release);
                    }
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
                return 0;
            }
            15 => {
                // PACKET_VNET_HDR
                if optlen < 4 {
                    return -(LinuxError::EINVAL.code() as isize);
                }
                let val: i32 = match read_user_value(optval) {
                    Ok(v) => v,
                    Err(e) => return -(e.code() as isize),
                };
                match &socket.inner {
                    SocketInner::Packet(p) => {
                        if p.rx_ring_active.load(Ordering::Acquire) || p.tx_ring_active.load(Ordering::Acquire) {
                            return -(LinuxError::EBUSY.code() as isize);
                        }
                        p.has_vnet_hdr.store(val != 0, Ordering::Release);
                    }
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
                return 0;
            }
            5 | 6 => {
                // PACKET_RX_RING (5) / PACKET_TX_RING (6)
                match &socket.inner {
                    SocketInner::Packet(p) => {
                        let has_vnet_hdr = p.has_vnet_hdr.load(Ordering::Acquire);
                        let version = p.version.load(Ordering::Acquire);
                        if has_vnet_hdr && version < 2 {
                            return -(LinuxError::EINVAL.code() as isize);
                        }

                        if optlen == 0 {
                            return -(LinuxError::EINVAL.code() as isize);
                        }

                        if version == 2 {
                            // TPACKET_V3
                            if optlen < core::mem::size_of::<TpacketReq3>() {
                                return -(LinuxError::EINVAL.code() as isize);
                            }
                            let req: TpacketReq3 = match read_user_value(optval) {
                                Ok(r) => r,
                                Err(e) => return -(e.code() as isize),
                            };
                            if req.tp_block_nr > 0 {
                                if req.tp_block_size == 0 || req.tp_block_size % 4096 != 0 {
                                    return -(LinuxError::EINVAL.code() as isize);
                                }
                                if req.tp_sizeof_priv >= req.tp_block_size {
                                    return -(LinuxError::EINVAL.code() as isize);
                                }
                                if req.tp_sizeof_priv > 0x7fffffff {
                                    return -(LinuxError::EINVAL.code() as isize);
                                }
                                if optname == 5 {
                                    p.rx_ring_active.store(true, Ordering::Release);
                                } else {
                                    p.tx_ring_active.store(true, Ordering::Release);
                                }
                            } else {
                                if optname == 5 {
                                    p.rx_ring_active.store(false, Ordering::Release);
                                } else {
                                    p.tx_ring_active.store(false, Ordering::Release);
                                }
                            }
                        } else {
                            // TPACKET_V1 / TPACKET_V2
                            if optlen < core::mem::size_of::<TpacketReq>() {
                                return -(LinuxError::EINVAL.code() as isize);
                            }
                            let req: TpacketReq = match read_user_value(optval) {
                                Ok(r) => r,
                                Err(e) => return -(e.code() as isize),
                            };
                            if req.tp_block_nr > 0 {
                                if req.tp_block_size == 0 || req.tp_block_size % 4096 != 0 {
                                    return -(LinuxError::EINVAL.code() as isize);
                                }
                                if optname == 5 {
                                    p.rx_ring_active.store(true, Ordering::Release);
                                } else {
                                    p.tx_ring_active.store(true, Ordering::Release);
                                }
                            } else {
                                if optname == 5 {
                                    p.rx_ring_active.store(false, Ordering::Release);
                                } else {
                                    p.tx_ring_active.store(false, Ordering::Release);
                                }
                            }
                        }
                        return 0;
                    }
                    _ => return -(LinuxError::EOPNOTSUPP.code() as isize),
                }
            }
            _ => {}
        }
    }

    debug!(
        "sys_setsockopt (stub) <= fd: {fd}, level: {level}, optname: {optname} — returning \
         ENOPROTOOPT"
    );
    -(LinuxError::ENOPROTOOPT.code() as isize)
}
