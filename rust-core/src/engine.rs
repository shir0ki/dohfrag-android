use crate::config::NativeConfig;
use crate::doh::DohClient;
use crate::tls;
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::io::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};
use tokio::sync::{mpsc, Mutex, Semaphore};

pub trait EngineCallbacks: Send + Sync + 'static {
    fn log(&self, level: i32, msg: &str);
    fn on_doh_query(&self);
    fn on_fragment(&self);
    fn on_active_tcp(&self, count: i32);
}

pub const LOG_INFO: i32 = 0;
pub const LOG_SUCCESS: i32 = 1;
pub const LOG_WARN: i32 = 2;
pub const LOG_ERROR: i32 = 3;

pub async fn run_engine(
    tun_fd: RawFd,
    config: Arc<RwLock<NativeConfig>>,
    cb: Arc<dyn EngineCallbacks>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let (stack, runner, udp_socket, tcp_listener) = match StackBuilder::default()
        .mtu(1500)
        .stack_buffer_size(1024)
        .tcp_buffer_size(512)
        .udp_buffer_size(512)
        .enable_tcp(true)
        .enable_udp(true)
        .build()
    {
        Ok(parts) => parts,
        Err(e) => {
            cb.log(LOG_ERROR, &format!("Rust netstack 初始化失败: {e}"));
            return;
        }
    };

    if let Some(runner) = runner {
        tokio::spawn(runner);
    }

    // Duplicate tun_fd so reader and writer OS threads can operate concurrently without locking each other
    let read_fd = unsafe { libc::dup(tun_fd) };
    let write_fd = unsafe { libc::dup(tun_fd) };
    if read_fd < 0 || write_fd < 0 {
        cb.log(LOG_ERROR, "dup(tun_fd) 失败");
        if read_fd >= 0 { unsafe { libc::close(read_fd); } }
        if write_fd >= 0 { unsafe { libc::close(write_fd); } }
        return;
    }

    // Ensure blocking I/O on our duplicated TUN FDs so read() waits cleanly for packets
    unsafe {
        let rflags = libc::fcntl(read_fd, libc::F_GETFL);
        if rflags >= 0 && (rflags & libc::O_NONBLOCK) != 0 {
            libc::fcntl(read_fd, libc::F_SETFL, rflags & !libc::O_NONBLOCK);
        }
        let wflags = libc::fcntl(write_fd, libc::F_GETFL);
        if wflags >= 0 && (wflags & libc::O_NONBLOCK) != 0 {
            libc::fcntl(write_fd, libc::F_SETFL, wflags & !libc::O_NONBLOCK);
        }
    }

    // Wakeup pipe so the blocking TUN reader thread exits within <1ms on shutdown and releases read_fd immediately
    let mut wake_fds = [-1i32; 2];
    if unsafe { libc::pipe(wake_fds.as_mut_ptr()) } != 0 {
        cb.log(LOG_ERROR, "pipe() 创建失败");
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return;
    }
    let wake_rx = wake_fds[0];
    let wake_tx = wake_fds[1];
    let stop_flag = Arc::new(AtomicBool::new(false));
    let reader_stop = stop_flag.clone();

    let (mut stack_sink, mut stack_stream) = stack.split();
    let (tun_in_tx, mut tun_in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(512);

    // Poll-driven TUN reader thread: 0% idle CPU, instant <1ms exit on shutdown (prevents zombie tun0)
    let reader_thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        let mut pfds = [
            libc::pollfd {
                fd: read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_rx,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        loop {
            if reader_stop.load(Ordering::Acquire) {
                break;
            }
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                break;
            }
            if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                break;
            }
            if (pfds[0].revents & libc::POLLIN) != 0 {
                let n = unsafe {
                    libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n > 0 {
                    if tun_in_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                        break;
                    }
                } else if n == 0 {
                    break;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted
                        || err.kind() == std::io::ErrorKind::WouldBlock
                    {
                        continue;
                    }
                    break;
                }
            }
        }
        unsafe {
            libc::close(read_fd);
            libc::close(wake_rx);
        }
    });

    // Blocking TUN writer thread
    let writer_thread = std::thread::spawn(move || {
        use std::io::{ErrorKind, Write};
        let mut file = unsafe { std::fs::File::from_raw_fd(write_fd) };
        while let Some(pkt) = tun_out_rx.blocking_recv() {
            loop {
                match file.write_all(&pkt) {
                    Ok(()) => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(_) => return,
                }
            }
        }
    });

    // Pump TUN -> smoltcp
    let pump_in = tokio::spawn(async move {
        while let Some(pkt) = tun_in_rx.recv().await {
            if stack_sink.send(pkt).await.is_err() {
                break;
            }
        }
    });

    // Pump smoltcp -> TUN
    let pump_out = tokio::spawn(async move {
        while let Some(pkt_res) = stack_stream.next().await {
            if let Ok(pkt) = pkt_res {
                if tun_out_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        }
    });

    let active_tcp = Arc::new(AtomicI32::new(0));
    let tcp_permits = Arc::new(Semaphore::new(512));
    let doh_client = Arc::new(DohClient::new());

    // Periodically sync active TCP count to Kotlin UI (max 2 JNI calls/sec instead of per-connection)
    let stats_ticker = {
        let active = active_tcp.clone();
        let cb_stats = cb.clone();
        tokio::spawn(async move {
            let mut last = -1;
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            loop {
                interval.tick().await;
                let cur = active.load(Ordering::Relaxed).max(0);
                if cur != last {
                    last = cur;
                    cb_stats.on_active_tcp(cur);
                }
            }
        })
    };

    // TCP listener task
    let tcp_task = if let Some(mut listener) = tcp_listener {
        let cfg = config.clone();
        let cb_tcp = cb.clone();
        let active = active_tcp.clone();
        let permits = tcp_permits.clone();
        Some(tokio::spawn(async move {
            while let Some((mut client_stream, _local_addr, remote_addr)) = listener.next().await {
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    // Too many concurrent TCP sessions; drop excess SYN storm gracefully
                    continue;
                };
                let cfg_c = cfg.clone();
                let cb_c = cb_tcp.clone();
                let active_c = active.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp_stream(&mut client_stream, remote_addr, cfg_c, cb_c, active_c).await;
                });
            }
        }))
    } else {
        None
    };

    // UDP handler task (DNS 53 -> uniform DoH, UDP 443 -> QUIC/H3, other UDP)
    let udp_task = if let Some(udp) = udp_socket {
        let cfg = config.clone();
        let cb_udp = cb.clone();
        let doh = doh_client.clone();
        Some(tokio::spawn(async move {
            let (mut udp_read, udp_write) = udp.split();
            let udp_write = Arc::new(Mutex::new(udp_write));
            let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), Arc<TokioUdpSocket>>>> =
                Arc::new(Mutex::new(HashMap::new()));

            while let Some((data, local_addr, remote_addr)) = udp_read.next().await {
                if remote_addr.port() == 53 {
                    let doh_c = doh.clone();
                    let cfg_c = cfg.clone();
                    let cb_c = cb_udp.clone();
                    let writer = udp_write.clone();
                    tokio::spawn(async move {
                        let doh_url = cfg_c.read().map(|c| c.doh_url.clone()).unwrap_or_default();
                        match doh_c.resolve(&doh_url, &data).await {
                            Ok((resp, domain, ms)) => {
                                cb_c.on_doh_query();
                                if ms > 0 {
                                    cb_c.log(LOG_INFO, &format!("DoH {domain} ({ms}ms)"));
                                }
                                let mut w = writer.lock().await;
                                let _ = w.send((resp, remote_addr, local_addr)).await;
                            }
                            Err(err) => {
                                cb_c.log(LOG_WARN, &format!("DoH 失败: {err}"));
                            }
                        }
                    });
                    continue;
                }

                let block_quic = cfg.read().map(|c| c.block_quic).unwrap_or(false);
                if block_quic && remote_addr.port() == 443 {
                    continue;
                }

                let key = (local_addr, remote_addr);
                let existing = {
                    let map = sessions.lock().await;
                    map.get(&key).cloned()
                };

                if let Some(sock) = existing {
                    let _ = sock.send_to(&data, remote_addr).await;
                } else {
                    let bind_addr = if remote_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                    if let Ok(sock) = TokioUdpSocket::bind(bind_addr).await {
                        let sock = Arc::new(sock);
                        let _ = sock.send_to(&data, remote_addr).await;
                        {
                            let mut map = sessions.lock().await;
                            map.insert(key, sock.clone());
                        }
                        let writer = udp_write.clone();
                        let sessions_c = sessions.clone();
                        let idle_secs = if remote_addr.port() == 443 { 60 } else { 20 };
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 2048];
                            loop {
                                match tokio::time::timeout(
                                    Duration::from_secs(idle_secs),
                                    sock.recv_from(&mut buf),
                                )
                                .await
                                {
                                    Ok(Ok((n, _from))) if n > 0 => {
                                        let mut w = writer.lock().await;
                                        if w.send((buf[..n].to_vec(), remote_addr, local_addr))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            let mut map = sessions_c.lock().await;
                            map.remove(&key);
                        });
                    }
                }
            }
        }))
    } else {
        None
    };

    cb.log(LOG_SUCCESS, "Rust (smoltcp + tokio) 双栈内核已启动");

    let _ = (&mut shutdown_rx).await;

    // Wake and join TUN reader/writer threads immediately so all dup'd tun_fd handles are closed cleanly
    stop_flag.store(true, Ordering::Release);
    unsafe {
        let b: u8 = 1;
        let _ = libc::write(wake_tx, &b as *const u8 as *const libc::c_void, 1);
        libc::close(wake_tx);
    }

    pump_in.abort();
    pump_out.abort();
    stats_ticker.abort();
    if let Some(t) = tcp_task { t.abort(); }
    if let Some(u) = udp_task { u.abort(); }
    let _ = tokio::task::spawn_blocking(move || {
        let _ = reader_thread.join();
        let _ = writer_thread.join();
    })
    .await;
    cb.on_active_tcp(0);
}

struct ActiveTcpGuard(Arc<AtomicI32>);

impl ActiveTcpGuard {
    fn new(counter: Arc<AtomicI32>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveTcpGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_tcp_stream(
    client_stream: &mut netstack_smoltcp::TcpStream,
    remote_addr: SocketAddr,
    config: Arc<RwLock<NativeConfig>>,
    cb: Arc<dyn EngineCallbacks>,
    active_tcp: Arc<AtomicI32>,
) {
    let mut remote_stream = match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(remote_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return,
    };
    let _ = remote_stream.set_nodelay(true);

    // Count only established connections (RAII guard guarantees decrement on any exit/abort)
    let _active_guard = ActiveTcpGuard::new(active_tcp);

    // Read first payload to inspect TLS ClientHello / SNI
    let mut first_buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(8), client_stream.read(&mut first_buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let first_payload = &first_buf[..n];

    let cfg_snapshot = match config.read() {
        Ok(c) => c.clone(),
        Err(_) => return,
    };

    let is_target_port = cfg_snapshot.target_ports.contains(&remote_addr.port());
    let is_tls_hello = tls::is_tls_client_hello(first_payload);
    let candidate = cfg_snapshot.fragment_enabled
        && is_target_port
        && (!cfg_snapshot.fragment_tls_only || is_tls_hello);

    let mut sent = false;
    if candidate {
        let sni_info = if is_tls_hello { tls::find_sni(first_payload) } else { None };
        let sni_host = sni_info.as_ref().map(|s| s.hostname.as_str());
        if let Some(matched) = cfg_snapshot.match_rule(sni_host) {
            let chunks = tls::fragment_payload(first_payload, &matched.profile, sni_info.as_ref());
            let target_label = sni_host
                .map(|s| s.to_string())
                .unwrap_or_else(|| remote_addr.to_string());
            let mode_tag = if matched.profile.use_tls_record_split && is_tls_hello {
                "TLS-Rec"
            } else {
                "TCP"
            };
            cb.on_fragment();
            cb.log(
                LOG_SUCCESS,
                &format!(
                    "[{}] {} 分片 {} ({}片 · {}B/{}ms)",
                    matched.category_name,
                    mode_tag,
                    target_label,
                    chunks.len(),
                    matched.profile.fragment_size,
                    matched.profile.fragment_delay_ms
                ),
            );
            for (idx, chunk) in chunks.iter().enumerate() {
                if remote_stream.write_all(chunk).await.is_err() {
                    return;
                }
                let _ = remote_stream.flush().await;
                if matched.profile.fragment_delay_ms > 0 && idx + 1 < chunks.len() {
                    tokio::time::sleep(Duration::from_millis(matched.profile.fragment_delay_ms)).await;
                }
            }
            sent = true;
        }
    }

    if !sent {
        if remote_stream.write_all(first_payload).await.is_err() {
            return;
        }
        let _ = remote_stream.flush().await;
    }

    // Idle timeout prevents half-open/abandoned sockets from piling up (keep FCM 5228 alive longer)
    let idle_secs = if remote_addr.port() == 5228 { 600 } else { 90 };
    relay_with_idle_timeout(client_stream, &mut remote_stream, Duration::from_secs(idle_secs)).await;
}

async fn relay_with_idle_timeout(
    client: &mut netstack_smoltcp::TcpStream,
    remote: &mut TcpStream,
    idle_timeout: Duration,
) {
    let mut c2r_buf = vec![0u8; 16384];
    let mut r2c_buf = vec![0u8; 16384];
    let mut client_eof = false;
    let mut remote_eof = false;

    loop {
        if client_eof && remote_eof {
            break;
        }
        let step = tokio::time::timeout(idle_timeout, async {
            tokio::select! {
                res = client.read(&mut c2r_buf), if !client_eof => {
                    match res {
                        Ok(0) => {
                            client_eof = true;
                            let _ = remote.shutdown().await;
                            true
                        }
                        Ok(n) => remote.write_all(&c2r_buf[..n]).await.is_ok(),
                        Err(_) => false,
                    }
                }
                res = remote.read(&mut r2c_buf), if !remote_eof => {
                    match res {
                        Ok(0) => {
                            remote_eof = true;
                            let _ = client.shutdown().await;
                            true
                        }
                        Ok(n) => client.write_all(&r2c_buf[..n]).await.is_ok(),
                        Err(_) => false,
                    }
                }
            }
        })
        .await;

        match step {
            Ok(true) => continue,
            _ => break,
        }
    }
}
