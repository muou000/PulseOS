use alloc::sync::Arc;
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering},
};

use axerrno::{AxError, AxResult, ax_err, ax_err_type};
use io::{PollState, Read, Write};
use poll::{IoEvents, Pollable};
use sync::Mutex;
use smoltcp::{
    iface::SocketHandle,
    socket::tcp::{self, ConnectError, State},
    wire::{IpEndpoint, IpListenEndpoint},
};
use spin::{Once, RwLock};

use super::{
    LISTEN_TABLE, SOCKET_SET, SocketPollRegistration, SocketSetWrapper, SocketWaitQueues,
    TCP_RX_BUF_LEN, TCP_TX_BUF_LEN,
    addr::{UNSPECIFIED_ENDPOINT, from_core_sockaddr, into_core_sockaddr, is_unspecified},
    block_on_socket_io, deadline_from_ticks, register_wait_queue, schedule_poll, socket_deadline,
    unregister_wait_queue,
};

// State transitions:
// CLOSED -(connect)-> BUSY -> CONNECTING -> CONNECTED -(shutdown)-> BUSY -> CLOSED
//       |
//       |-(listen)-> BUSY -> LISTENING -(shutdown)-> BUSY -> CLOSED
//       |
//        -(bind)-> BUSY -> CLOSED
const STATE_CLOSED: u8 = 0;
const STATE_BUSY: u8 = 1;
const STATE_CONNECTING: u8 = 2;
const STATE_CONNECTED: u8 = 3;
const STATE_LISTENING: u8 = 4;

#[derive(Clone, Copy)]
struct BufferSizes {
    recv: Option<usize>,
    send: Option<usize>,
}

impl BufferSizes {
    const fn idle() -> Self {
        Self {
            recv: None,
            send: None,
        }
    }
}

const fn local_addr_is_available(state: u8) -> bool {
    matches!(
        state,
        STATE_CLOSED | STATE_CONNECTING | STATE_CONNECTED | STATE_LISTENING
    )
}

/// A TCP socket that provides POSIX-like APIs.
///
/// - [`connect`] is for TCP clients.
/// - [`bind`], [`listen`], and [`accept`] are for TCP servers.
/// - Other methods are for both TCP clients and servers.
///
/// [`connect`]: TcpSocket::connect
/// [`bind`]: TcpSocket::bind
/// [`listen`]: TcpSocket::listen
/// [`accept`]: TcpSocket::accept
/// Endpoints associated with a TCP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketEndpoints {
    local: IpEndpoint,
    peer: IpEndpoint,
}

impl SocketEndpoints {
    const fn new(local: IpEndpoint, peer: IpEndpoint) -> Self {
        Self { local, peer }
    }
}

/// The shared TCP close policy configured by `SO_LINGER`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpLinger {
    pub enabled: bool,
    pub timeout_secs: u32,
}

pub struct TcpSocket {
    state: AtomicU8,
    handle: SocketHandle,
    endpoints: RwLock<SocketEndpoints>,
    nonblock: AtomicBool,
    reuse_addr: AtomicBool,
    linger_onoff: AtomicBool,
    linger_secs: AtomicU32,
    // Shared with the listen table so each SYN can copy the current setting.
    listener_nagle: Once<Arc<AtomicBool>>,
    rcv_timeout: AtomicU64,
    snd_timeout: AtomicU64,
    buffer_sizes: Mutex<BufferSizes>,
    pub multicast_groups: Mutex<alloc::vec::Vec<alloc::vec::Vec<u8>>>,
    wait_queues: Arc<SocketWaitQueues>,
}

impl TcpSocket {
    /// Creates a new TCP socket.
    pub fn new() -> Self {
        let handle = SOCKET_SET.add(SocketSetWrapper::new_tcp_socket());
        let wait_queues = Arc::new(SocketWaitQueues::new());
        register_wait_queue(handle, wait_queues.clone());
        Self {
            state: AtomicU8::new(STATE_CLOSED),
            handle,
            endpoints: RwLock::new(SocketEndpoints::new(
                UNSPECIFIED_ENDPOINT,
                UNSPECIFIED_ENDPOINT,
            )),
            nonblock: AtomicBool::new(false),
            reuse_addr: AtomicBool::new(false),
            linger_onoff: AtomicBool::new(false),
            linger_secs: AtomicU32::new(0),
            listener_nagle: Once::new(),
            rcv_timeout: AtomicU64::new(0),
            snd_timeout: AtomicU64::new(0),
            buffer_sizes: Mutex::new(BufferSizes::idle()),
            multicast_groups: Mutex::new(alloc::vec::Vec::new()),
            wait_queues,
        }
    }

    /// Creates a new TCP socket that is already connected.
    const fn new_connected(
        handle: SocketHandle,
        local_addr: IpEndpoint,
        peer_addr: IpEndpoint,
        wait_queues: Arc<SocketWaitQueues>,
    ) -> Self {
        Self {
            state: AtomicU8::new(STATE_CONNECTED),
            handle,
            endpoints: RwLock::new(SocketEndpoints::new(local_addr, peer_addr)),
            nonblock: AtomicBool::new(false),
            reuse_addr: AtomicBool::new(false),
            linger_onoff: AtomicBool::new(false),
            linger_secs: AtomicU32::new(0),
            listener_nagle: Once::new(),
            rcv_timeout: AtomicU64::new(0),
            snd_timeout: AtomicU64::new(0),
            buffer_sizes: Mutex::new(BufferSizes::idle()),
            multicast_groups: Mutex::new(alloc::vec::Vec::new()),
            wait_queues,
        }
    }

    /// Returns the bound or automatically assigned local address and port.
    ///
    /// The address remains queryable while a nonblocking connection is in
    /// progress because `connect` has already assigned its local endpoint.
    #[inline]
    pub fn local_addr(&self) -> AxResult<SocketAddr> {
        let ep = self.endpoints.read();
        if local_addr_is_available(self.get_state()) {
            Ok(into_core_sockaddr(ep.local))
        } else {
            Err(AxError::NotConnected)
        }
    }

    /// Returns the remote address and port, or
    /// [`Err(NotConnected)`](AxError::NotConnected) if not connected.
    #[inline]
    pub fn peer_addr(&self) -> AxResult<SocketAddr> {
        let ep = self.endpoints.read();
        match self.get_state() {
            STATE_CONNECTED | STATE_LISTENING => {
                Ok(into_core_sockaddr(ep.peer))
            }
            _ => Err(AxError::NotConnected),
        }
    }

    /// Returns whether this socket is in nonblocking mode.
    #[inline]
    pub fn is_nonblocking(&self) -> bool {
        self.nonblock.load(Ordering::Acquire)
    }

    /// Moves this TCP stream into or out of nonblocking mode.
    ///
    /// This will result in `read`, `write`, `recv` and `send` operations
    /// becoming nonblocking, i.e., immediately returning from their calls.
    /// If the IO operation is successful, `Ok` is returned and no further
    /// action is required. If the IO operation could not be completed and needs
    /// to be retried, an error with kind  [`Err(WouldBlock)`](AxError::WouldBlock) is
    /// returned.
    #[inline]
    pub fn set_nonblocking(&self, nonblocking: bool) {
        self.nonblock.store(nonblocking, Ordering::Release);
    }

    /// Returns whether this socket is in reuse address mode.
    #[inline]
    pub fn is_reuse_addr(&self) -> bool {
        self.reuse_addr.load(Ordering::Acquire)
    }

    /// Moves this TCP socket into or out of reuse address mode.
    ///
    /// When a socket is bound, the `SO_REUSEADDR` option allows multiple sockets to be bound to the
    /// same address if they are bound to different local addresses. This option must be set before
    /// calling `bind`.
    #[inline]
    pub fn set_reuse_addr(&self, reuse_addr: bool) {
        self.reuse_addr.store(reuse_addr, Ordering::Release);
    }

    /// Returns the configured `SO_LINGER` mode and timeout in seconds.
    #[inline]
    pub fn linger(&self) -> TcpLinger {
        TcpLinger {
            enabled: self.linger_onoff.load(Ordering::Acquire),
            timeout_secs: self.linger_secs.load(Ordering::Acquire),
        }
    }

    /// Configures the `SO_LINGER` mode and timeout in seconds.
    #[inline]
    pub fn set_linger(&self, onoff: bool, seconds: u32) {
        self.linger_secs.store(seconds, Ordering::Release);
        self.linger_onoff.store(onoff, Ordering::Release);
    }

    /// Returns the send timeout of this TCP socket.
    #[inline]
    pub fn snd_timeout(&self) -> u64 {
        self.snd_timeout.load(Ordering::Acquire)
    }

    /// Sets the send timeout of this TCP socket.
    #[inline]
    pub fn set_snd_timeout(&self, timeout: u64) {
        self.snd_timeout.store(timeout, Ordering::Release);
    }

    /// Returns the receive timeout of this TCP socket.
    #[inline]
    pub fn rcv_timeout(&self) -> u64 {
        self.rcv_timeout.load(Ordering::Acquire)
    }

    /// Sets the receive timeout of this TCP socket.
    #[inline]
    pub fn set_rcv_timeout(&self, timeout: u64) {
        self.rcv_timeout.store(timeout, Ordering::Release);
    }

    /// Connects to the given address and port.
    ///
    /// The local port is generated automatically.
    pub fn connect(&self, remote_addr: SocketAddr) -> AxResult {
        self.connect_inner(remote_addr)
    }

    fn begin_connect_common(&self, remote_addr: SocketAddr) -> AxResult<()> {
        self.update_state(STATE_CLOSED, STATE_CONNECTING, || {
            let handle = self.handle;
            self.grow_buffers()?;

            let remote_endpoint = from_core_sockaddr(remote_addr);
            let mut bound_endpoint = self.bound_endpoint()?;
            let iface = if remote_addr.ip().is_loopback() {
                super::LOOPBACK.get().unwrap()
            } else {
                debug!("Use eth net");
                &super::ETH0.iface
            };

            if bound_endpoint.addr.is_none() {
                let iface_lock = iface.lock();
                if let Some(cidr) = iface_lock.ip_addrs().iter().find(|c| {
                    matches!(
                        (remote_endpoint.addr, c.address()),
                        (
                            smoltcp::wire::IpAddress::Ipv4(_),
                            smoltcp::wire::IpAddress::Ipv4(_)
                        ) | (
                            smoltcp::wire::IpAddress::Ipv6(_),
                            smoltcp::wire::IpAddress::Ipv6(_)
                        )
                    )
                }) {
                    bound_endpoint.addr = Some(cidr.address());
                }
            }

            debug!("bound endpoint: {:?}", bound_endpoint);
            debug!("remote endpoint: {:?}", remote_endpoint);
            debug!("Temporarily net bridge used");

            let mut iface_lock = iface.lock();
            let (local_endpoint, remote_endpoint) = SOCKET_SET
                .with_socket_mut::<tcp::Socket, _, _>(handle, |socket| {
                    socket
                        .connect(iface_lock.context(), remote_endpoint, bound_endpoint)
                        .or_else(|e| match e {
                            ConnectError::InvalidState => {
                                ax_err!(BadState, "socket connect() failed")
                            }
                            ConnectError::Unaddressable => {
                                ax_err!(ConnectionRefused, "socket connect() failed")
                            }
                        })?;
                    Ok::<(IpEndpoint, IpEndpoint), AxError>((
                        socket.local_endpoint().unwrap(),
                        socket.remote_endpoint().unwrap(),
                    ))
                })?;
            drop(iface_lock);

            let mut ep = self.endpoints.write();
            ep.local = local_endpoint;
            ep.peer = remote_endpoint;
            self.set_state(STATE_CONNECTING);
            drop(ep);
            Ok(())
        })
        .unwrap_or_else(|_| ax_err!(AlreadyExists, "socket connect() failed: already connected"))
    }

    fn connect_inner(&self, remote_addr: SocketAddr) -> AxResult {
        self.begin_connect_common(remote_addr)?;

        schedule_poll();

        // HACK: yield() to let server to listen
        task::yield_now();

        // Here our state must be `CONNECTING`, and only one thread can run here.
        if self.is_nonblocking() {
            Err(AxError::WouldBlock)
        } else {
            let result = self.block_on(IoEvents::OUT, socket_deadline(self.snd_timeout()), || {
                debug!(
                    "TcpSocket::connect: polling connect state={:?}",
                    self.get_state()
                );
                let PollState { writable, .. } = self.poll_connect()?;
                if !writable {
                    Err(AxError::WouldBlock)
                } else if self.get_state() == STATE_CONNECTED {
                    debug!("TcpSocket::connect: established");
                    Ok(())
                } else {
                    ax_err!(ConnectionRefused, "socket connect() failed")
                }
            });

            if result == Err(AxError::TimedOut) {
                debug!("TcpSocket::connect: timed out");
                let handle = self.handle;
                SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(handle, |socket| socket.abort());
                self.reset_endpoints_and_close();
            }
            result
        }
    }

    /// Initiates a TCP connection without blocking or mutating socket nonblocking flags.
    ///
    /// Returns `Ok(true)` if the connection is already established, `Ok(false)` while
    /// handshake is in progress, or an error if initiation/handshake fails immediately.
    pub fn try_connect_begin(&self, remote_addr: SocketAddr) -> AxResult<bool> {
        self.begin_connect_common(remote_addr)?;
        schedule_poll();
        self.try_connect_poll()
    }

    /// Polls an in-progress non-blocking TCP connection attempt without blocking.
    ///
    /// Returns `Ok(true)` once established, `Ok(false)` while still connecting, or
    /// `Err(ConnectionRefused)` if the handshake failed or was reset.
    pub fn try_connect_poll(&self) -> AxResult<bool> {
        SOCKET_SET.poll_interfaces();
        match self.get_state() {
            STATE_CONNECTED => return Ok(true),
            STATE_CLOSED => return ax_err!(ConnectionRefused, "socket connect() failed"),
            STATE_CONNECTING => {}
            _ => return ax_err!(InvalidInput, "socket connect() failed: invalid state"),
        }
        let PollState { writable, .. } = self.poll_connect()?;
        if !writable {
            Ok(false)
        } else if self.get_state() == STATE_CONNECTED {
            Ok(true)
        } else {
            ax_err!(ConnectionRefused, "socket connect() failed")
        }
    }

    /// Binds an unbound socket to the given address and port.
    ///
    /// If the given port is 0, it generates one automatically.
    ///
    /// It's must be called before [`listen`](Self::listen) and
    /// [`accept`](Self::accept).
    pub fn bind(&self, mut local_addr: SocketAddr) -> AxResult {
        self.update_state(STATE_CLOSED, STATE_CLOSED, || {
            // TODO: check addr is available
            if local_addr.port() == 0 {
                local_addr.set_port(get_ephemeral_port()?);
            }
            let old = self.endpoints.read().local;
            if old != UNSPECIFIED_ENDPOINT {
                return ax_err!(InvalidInput, "socket bind() failed: already bound");
            }
            let local_endpoint = from_core_sockaddr(local_addr);
            let port = if local_endpoint.port != 0 {
                local_endpoint.port
            } else {
                get_ephemeral_port()?
            };
            assert_ne!(port, 0);
            let addr = if !is_unspecified(local_endpoint.addr) {
                Some(local_endpoint.addr)
            } else {
                None
            };
            let bound_endpoint = IpListenEndpoint { addr, port };

            let handle = self.handle;
            SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(handle, |socket| {
                socket.set_bound_endpoint(bound_endpoint);
            });

            if !self.is_reuse_addr() {
                SOCKET_SET.bind_check(local_endpoint.addr, local_endpoint.port, Some(handle))?;
            }

            let mut ep = self.endpoints.write();
            ep.local = from_core_sockaddr(local_addr);
            self.set_state(STATE_CLOSED);
            drop(ep);
            Ok(())
        })
        .unwrap_or_else(|_| ax_err!(InvalidInput, "socket bind() failed: already bound"))
    }

    /// Starts listening on the bound address and port.
    ///
    /// It's must be called after [`bind`](Self::bind) and before
    /// [`accept`](Self::accept).
    pub fn listen(&self) -> AxResult {
        self.update_state(STATE_CLOSED, STATE_LISTENING, || {
            let bound_endpoint = self.bound_endpoint()?;
            let nagle_enabled = SOCKET_SET.with_socket::<tcp::Socket, _, _>(self.handle, |socket| {
                self.listener_nagle
                    .call_once(|| Arc::new(AtomicBool::new(socket.nagle_enabled())))
                    .clone()
            });
            LISTEN_TABLE.listen(bound_endpoint, nagle_enabled, self.wait_queues.clone())?;
            let mut ep = self.endpoints.write();
            ep.local.port = bound_endpoint.port;
            self.set_state(STATE_LISTENING);
            drop(ep);
            let handle = self.handle;
            unregister_wait_queue(handle);
            debug!("TCP socket listening on {}", bound_endpoint);
            Ok(())
        })
        .unwrap_or(Ok(())) // ignore simultaneous `listen`s.
    }

    /// Accepts a new connection.
    ///
    /// This function will block the calling thread until a new TCP connection
    /// is established. When established, a new [`TcpSocket`] is returned.
    ///
    /// It's must be called after [`bind`](Self::bind) and [`listen`](Self::listen).
    pub fn accept(&self) -> AxResult<TcpSocket> {
        if !self.is_listening() {
            return ax_err!(InvalidInput, "socket accept() failed: not listen");
        }

        let local_port = self.endpoints.read().local.port;
        debug!("TcpSocket::accept: port={}", local_port);
        self.block_on(
            IoEvents::IN,
            socket_deadline(self.rcv_timeout()),
            || self.accept_once_locked(local_port),
        )
    }

    fn accept_once_locked(&self, local_port: u16) -> AxResult<TcpSocket> {
        match LISTEN_TABLE.accept(local_port) {
            Ok((handle, (local_addr, peer_addr))) => {
                let configured = *self.buffer_sizes.lock();
                let result = if configured.recv.is_some() || configured.send.is_some() {
                    SOCKET_SET.resize_tcp_socket(
                        handle,
                        configured.recv.unwrap_or(TCP_RX_BUF_LEN),
                        configured.send.unwrap_or(TCP_TX_BUF_LEN),
                    )
                } else {
                    SOCKET_SET.grow_tcp_socket(handle)
                };
                if let Err(error) = result {
                    SOCKET_SET.remove_and_unregister(handle);
                    return Err(error);
                }
                debug!("TCP socket accepted a new connection {}", peer_addr);
                let wait_queues = Arc::new(SocketWaitQueues::new());
                register_wait_queue(handle, wait_queues.clone());
                let child = TcpSocket::new_connected(
                    handle,
                    local_addr,
                    peer_addr,
                    wait_queues,
                );
                *child.buffer_sizes.lock() = configured;
                let linger = self.linger();
                child.set_linger(linger.enabled, linger.timeout_secs);
                Ok(child)
            }
            Err(e) => Err(e),
        }
    }

    /// Attempts to accept one pending connection without blocking or mutating socket state.
    pub fn try_accept(&self) -> AxResult<TcpSocket> {
        if !self.is_listening() {
            return ax_err!(InvalidInput, "socket accept() failed: not listen");
        }
        SOCKET_SET.poll_interfaces();
        let local_port = self.endpoints.read().local.port;
        self.accept_once_locked(local_port)
    }

    /// Close the connection.
    pub fn shutdown(&self) -> AxResult {
        // stream
        self.update_state(STATE_CONNECTED, STATE_CLOSED, || {
            let handle = self.handle;
            SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(handle, |socket| {
                debug!("TCP socket {}: shutting down", handle);
                socket.close();
            });
            self.reset_endpoints_and_close();
            SOCKET_SET.poll_interfaces();
            self.notify_wait_queues(IoEvents::IN | IoEvents::OUT | IoEvents::HUP);
            Ok(())
        })
        .unwrap_or(Ok(()))?;

        // listener
        self.update_state(STATE_LISTENING, STATE_CLOSED, || {
            let local_port = self.endpoints.read().local.port;
            LISTEN_TABLE.unlisten(local_port);
            self.reset_endpoints_and_close();
            let handle = self.handle;
            register_wait_queue(handle, self.wait_queues.clone());
            SOCKET_SET.poll_interfaces();
            self.notify_wait_queues(IoEvents::IN | IoEvents::OUT | IoEvents::HUP);
            Ok(())
        })
        .unwrap_or(Ok(()))?;

        // ignore for other states
        Ok(())
    }

    /// Close the transmit half of the tcp socket.
    /// It will call `close()` on smoltcp::socket::tcp::Socket. It should send FIN to remote half.
    ///
    /// This function is for shutdown(fd, SHUT_WR) syscall.
    ///
    /// It won't change TCP state.
    /// It won't affect unconnected sockets (listener).
    pub fn close(&self) {
        SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(self.handle, |socket| socket.close());
        SOCKET_SET.poll_interfaces();
        self.notify_wait_queues(IoEvents::IN | IoEvents::OUT | IoEvents::HUP);
    }

    fn recv_once_raw(handle: SocketHandle, buf: &mut [u8], peek: bool) -> AxResult<usize> {
        let result = SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(handle, |socket| {
            if socket.recv_queue() > 0 || socket.is_reset() {
                let res = if peek {
                    socket.peek_slice(buf)
                } else {
                    socket.recv_slice(buf)
                };
                res.map_err(|error| match error {
                    tcp::RecvError::Reset => {
                        ax_err_type!(ConnectionReset, "socket recv() failed: connection reset")
                    }
                    _ => ax_err_type!(BadState, "socket recv() failed"),
                })
            } else if !socket.is_active() || !socket.may_recv() {
                Ok(0)
            } else {
                Err(AxError::WouldBlock)
            }
        });
        // Consuming data opens the receive window. The peer may be waiting for
        // our window update, with no incoming packet to wake the poller.
        if !peek && result.as_ref().is_ok_and(|len| *len != 0) {
            schedule_poll();
        }
        result
    }

    /// Attempts to receive data once without blocking or mutating `self.nonblock`.
    pub fn try_recv(&self, buf: &mut [u8]) -> AxResult<usize> {
        self.try_recv_inner(buf, false)
    }

    /// Attempts to peek received data without consuming it or mutating `self.nonblock`.
    pub fn try_peek(&self, buf: &mut [u8]) -> AxResult<usize> {
        self.try_recv_inner(buf, true)
    }

    fn wait_connect_if_connecting(&self, deadline: Option<hal::time::TimeValue>) -> AxResult {
        if self.is_connecting() {
            if self.is_nonblocking() {
                if !self.try_connect_poll()? {
                    return Err(AxError::WouldBlock);
                }
            } else {
                self.block_on(IoEvents::OUT, deadline, || match self.try_connect_poll()? {
                    true => Ok(()),
                    false => Err(AxError::WouldBlock),
                })?;
            }
        }
        Ok(())
    }

    fn try_recv_inner(&self, buf: &mut [u8], peek: bool) -> AxResult<usize> {
        if self.is_connecting() && !self.try_connect_poll()? {
            return Err(AxError::WouldBlock);
        }
        if !self.is_connected() {
            return ax_err!(NotConnected, "socket recv() failed");
        }
        SOCKET_SET.poll_interfaces();
        Self::recv_once_raw(self.handle, buf, peek)
    }

    /// Receives data from the socket, stores it in the given buffer.
    pub fn recv(&self, buf: &mut [u8]) -> AxResult<usize> {
        let deadline = socket_deadline(self.rcv_timeout());
        self.wait_connect_if_connecting(deadline)?;
        if !self.is_connected() {
            return ax_err!(NotConnected, "socket recv() failed");
        }

        let handle = self.handle;
        self.block_on(IoEvents::IN, deadline, || {
            Self::recv_once_raw(handle, buf, false)
        })
    }

    /// Receives data from the socket, stores it in the given buffer.
    ///
    /// It will return [`Err(Timeout)`](AxError::Timeout) if expired.
    pub fn recv_timeout(&self, buf: &mut [u8], ticks: u64) -> AxResult<usize> {
        let deadline = Some(deadline_from_ticks(ticks));
        self.wait_connect_if_connecting(deadline)?;
        if !self.is_connected() {
            return ax_err!(NotConnected, "socket recv() failed");
        }

        let handle = self.handle;
        self.block_on(IoEvents::IN, deadline, || {
            Self::recv_once_raw(handle, buf, false)
        })
    }

    fn send_once_raw(handle: SocketHandle, buf: &[u8]) -> AxResult<usize> {
        let result = SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(handle, |socket| {
            if !socket.is_active() || !socket.may_send() {
                ax_err!(BrokenPipe, "socket send() failed")
            } else if socket.can_send() {
                let len = socket
                    .send_slice(buf)
                    .map_err(|_| ax_err_type!(BadState, "socket send() failed"))?;
                Ok(len)
            } else {
                Err(AxError::WouldBlock)
            }
        });
        if result.as_ref().is_ok_and(|len| *len != 0) {
            schedule_poll();
        }
        result
    }

    /// Attempts to transmit data once without blocking or mutating `self.nonblock`.
    pub fn try_send(&self, buf: &[u8]) -> AxResult<usize> {
        if self.is_connecting() && !self.try_connect_poll()? {
            return Err(AxError::WouldBlock);
        }
        if !self.is_connected() {
            return ax_err!(BrokenPipe, "socket send() failed");
        }
        SOCKET_SET.poll_interfaces();
        Self::send_once_raw(self.handle, buf)
    }

    /// Transmits data in the given buffer.
    pub fn send(&self, buf: &[u8]) -> AxResult<usize> {
        let deadline = socket_deadline(self.snd_timeout());
        self.wait_connect_if_connecting(deadline)?;
        if !self.is_connected() {
            return ax_err!(BrokenPipe, "socket send() failed");
        }

        let handle = self.handle;
        self.block_on(IoEvents::OUT, deadline, || {
            Self::send_once_raw(handle, buf)
        })
    }
    pub fn poll(&self) -> AxResult<PollState> {
        match self.get_state() {
            STATE_CONNECTING => self.poll_connect(),
            STATE_CONNECTED => self.poll_stream(),
            STATE_LISTENING => self.poll_listener(),
            _ => Ok(PollState {
                readable: true,
                writable: true,
            }),
        }
    }
}

impl Pollable for TcpSocket {
    fn poll(&self) -> IoEvents {
        match self.get_state() {
            STATE_CONNECTING => {
                let res = self.poll_connect().unwrap_or(PollState {
                    readable: false,
                    writable: false,
                });
                let mut events = IoEvents::empty();
                if res.writable {
                    events |= IoEvents::OUT;
                }
                events
            }
            STATE_CONNECTED => {
                let res = self.poll_stream().unwrap_or(PollState {
                    readable: false,
                    writable: false,
                });
                let mut events = IoEvents::empty();
                if res.readable {
                    events |= IoEvents::IN;
                }
                if res.writable {
                    events |= IoEvents::OUT;
                }
                events
            }
            STATE_LISTENING => {
                let res = self.poll_listener().unwrap_or(PollState {
                    readable: false,
                    writable: false,
                });
                let mut events = IoEvents::empty();
                if res.readable {
                    events |= IoEvents::IN;
                }
                events
            }
            _ => IoEvents::IN | IoEvents::OUT,
        }
    }

    fn register(&self, context: &mut core::task::Context<'_>, events: IoEvents) {
        self.wait_queues.register(context, events);
    }
}

impl TcpSocket {
    /// To set the nagle algorithm enabled or not.
    pub fn set_nagle_enabled(&self, enabled: bool) -> AxResult {
        SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(self.handle, |socket| {
            socket.set_nagle_enabled(enabled);
            if let Some(nagle) = self.listener_nagle.get() {
                nagle.store(enabled, Ordering::Relaxed);
            }
        });
        Ok(())
    }

    /// To get the nagle algorithm enabled or not.
    pub fn nagle_enabled(&self) -> bool {
        SOCKET_SET.with_socket::<tcp::Socket, _, _>(self.handle, |socket| socket.nagle_enabled())
    }

    /// To get the socket and call the given function.
    ///
    /// If the socket is not connected, it will return None.
    ///
    /// Or it will return the result of the given function.
    pub fn with_socket<R>(&self, f: impl FnOnce(Option<&tcp::Socket>) -> R) -> R {
        SOCKET_SET.with_socket::<tcp::Socket, _, _>(self.handle, |socket| f(Some(socket)))
    }

    /// To get the mutable socket and call the given function.
    ///
    /// If the socket is not connected, it will return None.
    ///
    /// Or it will return the result of the given function.
    pub fn with_socket_mut<R>(&self, f: impl FnOnce(Option<&mut tcp::Socket>) -> R) -> R {
        SOCKET_SET.with_socket_mut::<tcp::Socket, _, _>(self.handle, |socket| f(Some(socket)))
    }

    /// Return the live TCP metrics exposed by `TCP_INFO`.
    pub fn tcp_info(&self) -> tcp::TcpInfo {
        self.with_socket(|socket| socket.map(|socket| socket.tcp_info()))
            .expect("TCP socket handle must remain registered")
    }

    /// Return the current congestion controller name.
    pub fn congestion_control_name(&self) -> &'static str {
        self.with_socket(|socket| socket.map(|socket| socket.congestion_control().name()))
            .expect("TCP socket handle must remain registered")
    }

    /// Select a congestion controller by its Linux socket option name.
    pub fn set_congestion_control(&self, name: &str) -> AxResult {
        let control = tcp::CongestionControl::from_name(name)
            .ok_or_else(|| ax_err_type!(InvalidInput, "unsupported TCP congestion controller"))?;
        self.with_socket_mut(|socket| {
            socket
                .expect("TCP socket handle must remain registered")
                .set_congestion_control(control)
        });
        Ok(())
    }

    pub fn recv_queue(&self) -> usize {
        self.with_socket(|socket| socket.map(|s| s.recv_queue()).unwrap_or(0))
    }

    pub fn recv_buffer_capacity(&self) -> usize {
        self.with_socket(|socket| socket.map(|s| s.recv_capacity()).unwrap_or(0))
    }

    pub fn send_buffer_capacity(&self) -> usize {
        self.with_socket(|socket| socket.map(|s| s.send_capacity()).unwrap_or(0))
    }

    pub fn set_recv_buffer_capacity(&self, capacity: usize) -> AxResult {
        let mut configured = self.buffer_sizes.lock();
        let send_capacity = self.send_buffer_capacity();
        SOCKET_SET.resize_tcp_socket(self.handle, capacity, send_capacity)?;
        configured.recv = Some(capacity);
        Ok(())
    }

    pub fn set_send_buffer_capacity(&self, capacity: usize) -> AxResult {
        let mut configured = self.buffer_sizes.lock();
        let recv_capacity = self.recv_buffer_capacity();
        SOCKET_SET.resize_tcp_socket(self.handle, recv_capacity, capacity)?;
        configured.send = Some(capacity);
        Ok(())
    }

    fn grow_buffers(&self) -> AxResult {
        let configured = *self.buffer_sizes.lock();
        let recv_capacity = configured.recv.unwrap_or(TCP_RX_BUF_LEN);
        let send_capacity = configured.send.unwrap_or(TCP_TX_BUF_LEN);
        if configured.recv.is_some() || configured.send.is_some() {
            SOCKET_SET.resize_tcp_socket(self.handle, recv_capacity, send_capacity)
        } else {
            SOCKET_SET.grow_tcp_socket(self.handle)
        }
    }

    /// Returns the wait queue for this socket.
    pub fn get_wait_queue(&self) -> &task::WaitQueue {
        &self.wait_queues.any
    }

    /// Registers an RAII per-socket waker on this socket's readiness wait queues.
    pub fn register_poll_waker(
        &self,
        waker: &core::task::Waker,
        events: IoEvents,
    ) -> SocketPollRegistration {
        self.wait_queues.register_owned(waker, events)
    }

    /// Returns the read readiness wait queue for this socket.
    pub fn read_wait_queue(&self) -> &task::WaitQueue {
        &self.wait_queues.read
    }

    /// Returns the write readiness wait queue for this socket.
    pub fn write_wait_queue(&self) -> &task::WaitQueue {
        &self.wait_queues.write
    }

    /// Wakes waiters on this socket's wait queues matching `events`.
    pub fn notify_wait_queues(&self, events: IoEvents) {
        self.wait_queues.notify(events);
    }

    /// Returns `true` when an established TCP connection has been torn down in both directions.
    pub fn is_hup(&self) -> bool {
        self.get_state() == STATE_CONNECTED
            && SOCKET_SET.with_socket::<tcp::Socket, _, _>(self.handle, |socket| {
                !socket.is_active() || (!socket.may_recv() && !socket.may_send())
            })
    }
}

/// Private methods
impl TcpSocket {
    #[inline]
    fn get_state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    #[inline]
    fn set_state(&self, state: u8) {
        self.state.store(state, Ordering::Release);
    }

    /// Update the state of the socket atomically.
    ///
    /// If the current state is `expect`, it first changes the state to `STATE_BUSY`,
    /// then calls the given function. If the function returns `Ok`, it changes the
    /// state to `new`, otherwise it changes the state back to `expect`.
    ///
    /// It returns `Ok` if the current state is `expect`, otherwise it returns
    /// the current state in `Err`.
    fn update_state<F, T>(&self, expect: u8, new: u8, f: F) -> Result<AxResult<T>, u8>
    where
        F: FnOnce() -> AxResult<T>,
    {
        match self
            .state
            .compare_exchange(expect, STATE_BUSY, Ordering::Acquire, Ordering::Acquire)
        {
            Ok(_) => {
                let res = f();
                if res.is_ok() {
                    self.set_state(new);
                } else {
                    self.set_state(expect);
                }
                Ok(res)
            }
            Err(old) => Err(old),
        }
    }

    #[inline]
    fn reset_endpoints_and_close(&self) {
        let mut ep = self.endpoints.write();
        ep.local = UNSPECIFIED_ENDPOINT;
        ep.peer = UNSPECIFIED_ENDPOINT;
        self.set_state(STATE_CLOSED);
        drop(ep);
    }

    #[inline]
    /// Whether the socket is in the connecting handshake state.
    pub fn is_connecting(&self) -> bool {
        self.get_state() == STATE_CONNECTING
    }

    #[inline]
    /// Whether the socket is connected.
    pub fn is_connected(&self) -> bool {
        self.get_state() == STATE_CONNECTED
    }

    #[inline]
    /// Whether the socket is closed.
    pub fn is_closed(&self) -> bool {
        self.get_state() == STATE_CLOSED
    }

    #[inline]
    fn is_listening(&self) -> bool {
        self.get_state() == STATE_LISTENING
    }

    fn bound_endpoint(&self) -> AxResult<IpListenEndpoint> {
        let local_addr = self.endpoints.read().local;
        let port = if local_addr.port != 0 {
            local_addr.port
        } else {
            get_ephemeral_port()?
        };
        assert_ne!(port, 0);
        let addr = if !is_unspecified(local_addr.addr) {
            Some(local_addr.addr)
        } else {
            None
        };
        Ok(IpListenEndpoint { addr, port })
    }

    fn poll_connect(&self) -> AxResult<PollState> {
        let handle = self.handle;
        enum ConnectStatus {
            SynSent,
            Established(IpEndpoint),
            Failed,
        }
        let status =
            SOCKET_SET.with_socket::<tcp::Socket, _, _>(handle, |socket| match socket.state() {
                State::SynSent => ConnectStatus::SynSent, // wait for connection
                State::Established
                | State::FinWait1
                | State::FinWait2
                | State::TimeWait
                | State::CloseWait
                | State::LastAck
                | State::Closing => {
                    ConnectStatus::Established(socket.remote_endpoint().unwrap())
                }
                _ => ConnectStatus::Failed,
            });

        let writable = match status {
            ConnectStatus::SynSent => false,
            ConnectStatus::Established(remote) => {
                self.set_state(STATE_CONNECTED); // connected
                debug!("TCP socket {}: connected to {}", handle, remote);
                true
            }
            ConnectStatus::Failed => {
                self.reset_endpoints_and_close();
                true
            }
        };
        Ok(PollState {
            readable: false,
            writable,
        })
    }

    fn poll_stream(&self) -> AxResult<PollState> {
        let handle = self.handle;
        SOCKET_SET.with_socket::<tcp::Socket, _, _>(handle, |socket| {
            Ok(PollState {
                readable: !socket.may_recv() || socket.can_recv(),
                writable: !socket.may_send() || socket.can_send(),
            })
        })
    }

    fn poll_listener(&self) -> AxResult<PollState> {
        let local_port = self.endpoints.read().local.port;
        Ok(PollState {
            readable: LISTEN_TABLE.can_accept(local_port)?,
            writable: false,
        })
    }

    /// Block the current thread until the given function completes or fails.
    ///
    /// If the socket is non-blocking, it calls the function once and returns
    /// immediately. Otherwise, it may call the function multiple times if it
    /// returns [`Err(WouldBlock)`](AxError::WouldBlock).
    fn block_on<F, T>(
        &self,
        events: IoEvents,
        deadline: Option<hal::time::TimeValue>,
        mut f: F,
    ) -> AxResult<T>
    where
        F: FnMut() -> AxResult<T>,
    {
        block_on_socket_io(
            self.wait_queues.queue(events),
            self.is_nonblocking(),
            deadline,
            || {
                #[cfg(feature = "monolithic")]
                if crate::current_have_signals() {
                    return Err(AxError::Interrupted);
                }

                SOCKET_SET.poll_interfaces();
                f()
            },
        )
    }
}

impl Read for TcpSocket {
    fn read(&mut self, buf: &mut [u8]) -> AxResult<usize> {
        self.recv(buf)
    }
}

impl Write for TcpSocket {
    fn write(&mut self, buf: &[u8]) -> AxResult<usize> {
        self.send(buf)
    }

    fn flush(&mut self) -> AxResult {
        Err(AxError::Unsupported)
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if self.is_listening() {
            LISTEN_TABLE.unlisten(self.endpoints.read().local.port);
        }
        SOCKET_SET.close_tcp(self.handle, self.linger());
        // A poll registration can outlive the last file reference.
        self.notify_wait_queues(IoEvents::IN | IoEvents::OUT | IoEvents::HUP);
    }
}

/// Controls how a TCP socket is detached after the last application reference closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClosingMode {
    /// Preserve the historical asynchronous graceful close behavior.
    Default,
    /// Gracefully close, then abort when the finite linger deadline expires.
    Linger(core::time::Duration),
    /// Abort immediately, retaining the handle long enough to dispatch the RST.
    Abortive,
}

/// A TCP connection whose last application reference has been dropped.
/// Its queued bytes and FIN can still need acknowledgements or retransmission.
pub(super) struct ClosingTcp {
    pub(super) handle: SocketHandle,
    pub(super) deadline: hal::time::TimeValue,
    state: tcp::State,
    unacked: usize,
    rearm_on_progress: bool,
    complete_on_fin_ack: bool,
}

impl ClosingTcp {
    pub(super) fn new(
        handle: SocketHandle,
        socket: &mut tcp::Socket,
        now: hal::time::TimeValue,
        mode: ClosingMode,
    ) -> Self {
        let state = socket.state();
        socket.discard_time_wait_buffers();
        // CLOSED with a peer still has a reset to dispatch. Bound that last
        // attempt as well, since the route or device may have disappeared.
        let (timeout, rearm_on_progress, complete_on_fin_ack) = match mode {
            ClosingMode::Default => (
                core::time::Duration::from_secs(if state == tcp::State::Closed { 1 } else { 60 }),
                true,
                false,
            ),
            ClosingMode::Linger(timeout) => (timeout, false, true),
            ClosingMode::Abortive => (core::time::Duration::from_secs(1), false, false),
        };
        Self {
            handle,
            deadline: now + timeout,
            state,
            unacked: socket.send_queue(),
            rearm_on_progress,
            complete_on_fin_ack,
        }
    }

    /// Advance the detached close and return true when the handle can be removed.
    pub(super) fn poll_close(
        &mut self,
        socket: &mut tcp::Socket,
        now: hal::time::TimeValue,
    ) -> bool {
        let fin_acknowledged = self.complete_on_fin_ack
            && socket.send_queue() == 0
            && matches!(socket.state(), tcp::State::FinWait2 | tcp::State::TimeWait);
        if socket.remote_endpoint().is_none() || fin_acknowledged {
            return true;
        }
        if self.rearm_on_progress
            && (self.state != socket.state() || self.unacked != socket.send_queue())
        {
            // Even a slow reader can keep draining while its ACKs advance.
            *self = Self::new(self.handle, socket, now, ClosingMode::Default);
        } else if now >= self.deadline {
            if self.state == tcp::State::Closed {
                return true;
            }
            socket.abort();
            self.state = tcp::State::Closed;
            self.unacked = socket.send_queue();
            self.deadline = now + core::time::Duration::from_secs(1);
            self.rearm_on_progress = false;
            self.complete_on_fin_ack = false;
        }
        false
    }
}

fn get_ephemeral_port() -> AxResult<u16> {
    const PORT_START: u16 = 0xc000;
    const PORT_END: u16 = 0xffff;
    static CURR: Mutex<u16> = Mutex::new(PORT_START);

    let mut curr = CURR.lock();
    let mut tries = 0;
    // TODO: more robust
    while tries <= PORT_END - PORT_START {
        let port = *curr;
        if *curr == PORT_END {
            *curr = PORT_START;
        } else {
            *curr += 1;
        }
        if LISTEN_TABLE.can_listen(port)
            && SOCKET_SET
                .bind_check(super::addr::UNSPECIFIED_IP, port, None)
                .is_ok()
        {
            return Ok(port);
        }
        tries += 1;
    }
    ax_err!(AddrInUse, "no avaliable ports!")
}

/// Concurrency regression tests for `TcpSocket` endpoint synchronization.
///
/// Exercises concurrent address queries during connect failure/timeout and shutdown.
pub fn run_tcp_endpoint_concurrency_checks() -> Result<(), &'static str> {
    if !SOCKET_SET.is_inited() {
        info!("[TCP_CONCURRENCY] Network subsystem not initialized; skipping tcp concurrency checks.");
        return Ok(());
    }

    info!("[TCP_CONCURRENCY] Starting TcpSocket endpoint concurrency regression checks...");

    // 1. Concurrent address queries during shutdown
    {
        let local_ep = IpEndpoint::new(smoltcp::wire::IpAddress::v4(127, 0, 0, 1), 12345);
        let peer_ep = IpEndpoint::new(smoltcp::wire::IpAddress::v4(127, 0, 0, 1), 8080);
        let handle = SOCKET_SET.add(SocketSetWrapper::new_tcp_socket());
        let wait_queues = Arc::new(SocketWaitQueues::new());
        register_wait_queue(handle, wait_queues.clone());
        let sock = Arc::new(TcpSocket::new_connected(handle, local_ep, peer_ep, wait_queues));

        let done_shutdown = Arc::new(AtomicBool::new(false));
        let started_shutdown = Arc::new(AtomicBool::new(false));

        let sock_reader = sock.clone();
        let done_flag = done_shutdown.clone();
        let started_flag = started_shutdown.clone();
        task::spawn(move || {
            started_flag.store(true, Ordering::Release);
            while !done_flag.load(Ordering::Acquire) {
                if let Ok(peer) = sock_reader.peer_addr() {
                    assert_eq!(peer.port(), 8080, "peer port must never be torn or 0 while reported connected");
                }
                if let Ok(local) = sock_reader.local_addr() {
                    let p = local.port();
                    assert!(p == 12345 || p == 0, "local port must be 12345 or 0, got {}", p);
                }
                core::hint::spin_loop();
            }
        });

        while !started_shutdown.load(Ordering::Acquire) {
            task::yield_now();
        }

        // Perform concurrent shutdown
        sock.shutdown().map_err(|_| "shutdown failed")?;

        done_shutdown.store(true, Ordering::Release);
        for _ in 0..10 {
            task::yield_now();
        }

        assert_eq!(sock.peer_addr(), Err(AxError::NotConnected), "peer_addr must be NotConnected after shutdown");
        assert_eq!(sock.local_addr().map_err(|_| "local_addr failed")?.port(), 0, "local_addr must be 0 after shutdown");
    }

    // 2. Concurrent address queries during connect failure and timeout cleanup
    {
        let sock = Arc::new(TcpSocket::new());
        // Set short send timeout (10 ms) to exercise connect's actual timeout path
        sock.set_snd_timeout(10);

        let done_fail = Arc::new(AtomicBool::new(false));
        let started_fail = Arc::new(AtomicBool::new(false));

        let sock_reader = sock.clone();
        let done_flag = done_fail.clone();
        let started_flag = started_fail.clone();
        task::spawn(move || {
            started_flag.store(true, Ordering::Release);
            while !done_flag.load(Ordering::Acquire) {
                // During connect failure and timeout cleanup, peer_addr must NEVER succeed
                assert_eq!(
                    sock_reader.peer_addr(),
                    Err(AxError::NotConnected),
                    "peer_addr must be NotConnected during connect attempt/failure"
                );
                if let Ok(local) = sock_reader.local_addr() {
                    let _p = local.port();
                    // Port should be valid or 0, no memory corruption
                }
                core::hint::spin_loop();
            }
        });

        while !started_fail.load(Ordering::Acquire) {
            task::yield_now();
        }

        // Initiate connection to an unreachable target, exercising the connect failure / timeout branch
        let unreachable_target = SocketAddr::from(([127, 0, 0, 1], 65534));
        let _ = sock.connect(unreachable_target);

        done_fail.store(true, Ordering::Release);
        for _ in 0..10 {
            task::yield_now();
        }

        assert_eq!(sock.peer_addr(), Err(AxError::NotConnected), "peer_addr must be NotConnected after connect failure/timeout");
        assert_eq!(sock.local_addr().map_err(|_| "local_addr failed")?.port(), 0, "local_addr must be 0 after cleanup");
    }

    info!("[TCP_CONCURRENCY] All TcpSocket endpoint concurrency regression checks PASSED!");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        STATE_BUSY, STATE_CLOSED, STATE_CONNECTED, STATE_CONNECTING, STATE_LISTENING,
        local_addr_is_available, SocketEndpoints, TcpSocket,
    };
    use crate::smoltcp_impl::addr::UNSPECIFIED_ENDPOINT;

    #[test]
    fn local_address_is_visible_after_connect_assigns_an_endpoint() {
        assert!(local_addr_is_available(STATE_CLOSED));
        assert!(local_addr_is_available(STATE_CONNECTING));
        assert!(local_addr_is_available(STATE_CONNECTED));
        assert!(local_addr_is_available(STATE_LISTENING));
        assert!(!local_addr_is_available(STATE_BUSY));
    }

    #[test]
    fn tcp_socket_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TcpSocket>();
    }

    #[test]
    fn socket_endpoints_equality_and_copy() {
        let ep = SocketEndpoints::new(UNSPECIFIED_ENDPOINT, UNSPECIFIED_ENDPOINT);
        let ep2 = ep;
        assert_eq!(ep, ep2);
    }
}
