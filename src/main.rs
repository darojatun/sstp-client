use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::io::{AsRawFd, RawFd};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

static VERBOSE: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);

macro_rules! info {
    ($($a:tt)*) => { eprintln!($($a)*) };
}
macro_rules! vlog {
    ($($a:tt)*) => { if crate::VERBOSE.load(std::sync::atomic::Ordering::Relaxed) { eprintln!($($a)*); } };
}

mod mschap;
mod net;
mod proto;

type R<T> = Result<T, Box<dyn std::error::Error>>;

const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";

struct Args {
    host: String,
    port: u16,
    user: String,
    pass: String,
    insecure: bool,
    default_route: bool,
    mtu: u16,
    ifname: String,
    up: Option<String>,
    down: Option<String>,
    no_tun: bool,
    verbose: bool,
}

fn usage() {
    eprintln!(
        "sstp-client {} - tiny SSTP VPN client (userspace PPP, TUN interface)

USAGE:
  sstp-client -h <host[:port]> -u <user> -p <password> [options]

OPTIONS:
  -h, --host <host[:port]>   VPN server (IP or domain). Default port 443
  -P, --port <port>          Server port (alternative to host:port)
  -u, --user <name>          Username
  -p, --password <pass>      Password (or set SSTP_PASSWORD to keep it out of `ps`)
  -k, --insecure             Do not verify the server certificate (self-signed servers)
      --default-route        Send all traffic through the tunnel (adds a host route to the server)
      --mtu <n>              Tunnel MTU/MRU (default 1400)
      --ifname <name>        Interface name (default ppp0)
      --up <cmd>             Run `sh -c <cmd>` when the link is up
      --down <cmd>           Run `sh -c <cmd>` when the link goes down
                             (hooks get IFNAME LOCAL_IP PEER_IP DNS1 DNS2 MTU in the environment)
      --no-tun               Negotiate only, do not create the interface (debugging)
  -v, --verbose              Log PPP/SSTP packets
      --help                 This text",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        host: String::new(),
        port: 443,
        user: String::new(),
        pass: std::env::var("SSTP_PASSWORD").unwrap_or_default(),
        insecure: false,
        default_route: false,
        mtu: 1400,
        ifname: "ppp0".into(),
        up: None,
        down: None,
        no_tun: false,
        verbose: false,
    };
    let mut port_set = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut val = |name: &str| it.next().ok_or_else(|| format!("option {} needs a value", name));
        match arg.as_str() {
            "-h" | "--host" => a.host = val("-h")?,
            "-P" | "--port" => {
                a.port = val("-P")?.parse().map_err(|_| "invalid port".to_string())?;
                port_set = true;
            }
            "-u" | "--user" => a.user = val("-u")?,
            "-p" | "--password" => a.pass = val("-p")?,
            "-k" | "--insecure" => a.insecure = true,
            "--default-route" => a.default_route = true,
            "--mtu" => a.mtu = val("--mtu")?.parse().map_err(|_| "invalid MTU".to_string())?,
            "--ifname" => a.ifname = val("--ifname")?,
            "--up" => a.up = Some(val("--up")?),
            "--down" => a.down = Some(val("--down")?),
            "--no-tun" => a.no_tun = true,
            "-v" | "--verbose" => a.verbose = true,
            "--help" => {
                usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown option: {}", other)),
        }
    }
    if let Some((h, p)) = a.host.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(p) = p.parse::<u16>() {
                if !port_set {
                    a.port = p;
                }
                a.host = h.to_string();
            }
        }
    }
    if a.host.is_empty() {
        return Err("missing -h <host>".into());
    }
    if a.user.is_empty() {
        return Err("missing -u <user>".into());
    }
    if a.pass.is_empty() {
        return Err("missing -p <password>".into());
    }
    if !(576..=1500).contains(&a.mtu) {
        return Err("--mtu must be between 576 and 1500".into());
    }
    Ok(a)
}

// ------------------------------------------------------------------ TLS

#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _m: &[u8], _c: &CertificateDer<'_>, _d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(deprecated)]
fn tls_config(insecure: bool) -> R<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()?;
    Ok(if insecure {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        b.with_root_certificates(roots).with_no_client_auth()
    })
}

struct Tls {
    conn: ClientConnection,
    sock: TcpStream,
}

impl Tls {
    /// Read everything available from the socket; append decrypted bytes to `out`.
    /// Returns true on EOF.
    fn pump_in(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut tmp = [0u8; 4096];
        loop {
            match self.conn.read_tls(&mut self.sock) {
                Ok(0) => return Ok(true),
                Ok(_) => {
                    self.conn.process_new_packets().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    loop {
                        match self.conn.reader().read(&mut tmp) {
                            Ok(0) => return Ok(true),
                            Ok(n) => out.extend_from_slice(&tmp[..n]),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn pump_out(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(data)
    }
}

// -------------------------------------------------------------- helpers

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn uuid_string() -> String {
    let mut b = [0u8; 16];
    proto::rand_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{:02x}", x)).collect();
    format!("{}-{}-{}-{}-{}", h[0..4].concat(), h[4..6].concat(), h[6..8].concat(), h[8..10].concat(), h[10..16].concat())
}

fn run_hook(cmd: &Option<String>, ifname: &str, ip: &proto::IpInfo) {
    if let Some(c) = cmd {
        let st = Command::new("sh")
            .arg("-c")
            .arg(c)
            .env("IFNAME", ifname)
            .env("LOCAL_IP", net::fmt_ip(ip.local))
            .env("PEER_IP", net::fmt_ip(ip.peer))
            .env("DNS1", net::fmt_ip(ip.dns1))
            .env("DNS2", net::fmt_ip(ip.dns2))
            .env("MTU", ip.mtu.to_string())
            .status();
        if let Err(e) = st {
            info!("hook failed: {}", e);
        }
    }
}

struct HostRoute {
    dst: [u8; 4],
    gw: Option<[u8; 4]>,
    dev: String,
}

// ----------------------------------------------------------------- main

fn main() {
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}\n", e);
            usage();
            std::process::exit(2);
        }
    };
    VERBOSE.store(a.verbose, Ordering::Relaxed);
    unsafe {
        let h = on_signal as extern "C" fn(libc::c_int) as *const () as usize as libc::sighandler_t;
        libc::signal(libc::SIGINT, h);
        libc::signal(libc::SIGTERM, h);
    }
    match run(&a) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(1);
        }
    }
}

fn run(a: &Args) -> R<()> {
    // --- TCP
    let mut addrs: Vec<SocketAddr> = (a.host.as_str(), a.port).to_socket_addrs()?.collect();
    addrs.sort_by_key(|x| x.is_ipv6());
    let mut conn_res: Option<(TcpStream, SocketAddr)> = None;
    let mut last_err = String::from("no address");
    for ad in &addrs {
        match TcpStream::connect_timeout(ad, Duration::from_secs(10)) {
            Ok(s) => {
                conn_res = Some((s, *ad));
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let (mut sock, server) = conn_res.ok_or_else(|| format!("cannot connect to {}:{}: {}", a.host, a.port, last_err))?;
    let _ = sock.set_nodelay(true);
    info!("connected to {}", server);

    // --- TLS handshake (blocking)
    let cfg = Arc::new(tls_config(a.insecure)?);
    let sni = ServerName::try_from(a.host.clone())?;
    let mut conn = ClientConnection::new(cfg, sni)?;
    sock.set_read_timeout(Some(Duration::from_secs(15)))?;
    sock.set_write_timeout(Some(Duration::from_secs(15)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| {
            let hint = if a.insecure { "" } else { " (self-signed or wrong clock? try -k)" };
            format!("TLS handshake failed: {}{}", e, hint)
        })?;
    }
    let cert = conn.peer_certificates().and_then(|c| c.first()).ok_or("server sent no certificate")?;
    let cert_sha1 = mschap::sha1_digest(cert.as_ref());
    let cert_sha256 = mschap::sha256_digest(cert.as_ref());
    vlog!("TLS established: {:?} {:?}", conn.protocol_version(), conn.negotiated_cipher_suite().map(|c| c.suite()));

    sock.set_nonblocking(true)?;
    let sockfd = sock.as_raw_fd();
    let mut tls = Tls { conn, sock };

    // --- SSTP HTTP request
    let req = format!(
        "SSTP_DUPLEX_POST {} HTTP/1.1\r\nHost: {}\r\nSSTPCORRELATIONID: {{{}}}\r\nContent-Length: 18446744073709551615\r\n\r\n",
        SSTP_URI,
        a.host,
        uuid_string()
    );
    tls.send(req.as_bytes())?;

    let mut sess = proto::Session::new(proto::Config {
        username: a.user.clone(),
        password: a.pass.clone(),
        mtu: a.mtu,
        cert_sha1,
        cert_sha256,
    });

    let mut http_buf: Vec<u8> = Vec::new();
    let mut http_done = false;
    let t0 = Instant::now();
    let mut tun_fd: Option<RawFd> = None;
    let mut ip_info: Option<proto::IpInfo> = None;
    let mut host_route: Option<HostRoute> = None;
    let mut result: R<()> = Ok(());
    let mut tunbuf = vec![0u8; 4096];

    loop {
        if STOP.load(Ordering::SeqCst) {
            info!("stopping...");
            sess.disconnect();
            break;
        }

        if !sess.tx.is_empty() {
            let data = std::mem::take(&mut sess.tx);
            tls.send(&data)?;
        }
        tls.pump_out()?;

        let backpressure = tls.conn.wants_write();
        let mut fds = [
            libc::pollfd { fd: sockfd, events: libc::POLLIN | if backpressure { libc::POLLOUT } else { 0 }, revents: 0 },
            libc::pollfd { fd: if backpressure { -1 } else { tun_fd.unwrap_or(-1) }, events: libc::POLLIN, revents: 0 },
        ];
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            result = Err(io::Error::last_os_error().into());
            break;
        }

        // --- network -> session
        if fds[0].revents != 0 {
            let mut rx = Vec::new();
            let eof = match tls.pump_in(&mut rx) {
                Ok(e) => e,
                Err(e) => {
                    result = Err(format!("connection error: {}", e).into());
                    break;
                }
            };
            if !rx.is_empty() {
                if !http_done {
                    http_buf.extend_from_slice(&rx);
                    if let Some(pos) = find(&http_buf, b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&http_buf[..pos]).to_string();
                        let first = head.lines().next().unwrap_or("").to_string();
                        if first.split_whitespace().nth(1) != Some("200") {
                            result = Err(format!("server did not accept SSTP: \"{}\"", first).into());
                            break;
                        }
                        vlog!("HTTP: {}", first);
                        http_done = true;
                        let rest = http_buf[pos + 4..].to_vec();
                        sess.start();
                        if !rest.is_empty() {
                            sess.feed(&rest);
                        }
                    }
                } else {
                    sess.feed(&rx);
                }
            }
            if eof {
                result = Err("connection closed by server".into());
                break;
            }
        }
        if !http_done && t0.elapsed() > Duration::from_secs(15) {
            result = Err("no HTTP response from server (is this an SSTP port?)".into());
            break;
        }

        // --- session -> TUN
        if let Some(fd) = tun_fd {
            for pkt in sess.ip_out.drain(..) {
                unsafe { libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
            }
        } else {
            sess.ip_out.clear();
        }

        // --- TUN -> session
        if let Some(fd) = tun_fd {
            if fds[1].revents & libc::POLLIN != 0 {
                for _ in 0..64 {
                    let n = unsafe { libc::read(fd, tunbuf.as_mut_ptr() as *mut libc::c_void, tunbuf.len()) };
                    if n <= 0 {
                        break;
                    }
                    let pkt = &tunbuf[..n as usize];
                    if pkt[0] >> 4 == 4 {
                        sess.send_ip(pkt);
                    }
                }
            }
        }

        sess.tick();

        // --- events
        let events: Vec<proto::Event> = sess.events.drain(..).collect();
        let mut closed = false;
        for ev in events {
            match ev {
                proto::Event::IpUp(ip) => {
                    info!(
                        "IPCP up: local {} peer {} dns {} {} mtu {}",
                        net::fmt_ip(ip.local),
                        net::fmt_ip(ip.peer),
                        net::fmt_ip(ip.dns1),
                        net::fmt_ip(ip.dns2),
                        ip.mtu
                    );
                    if !a.no_tun {
                        match bring_up(a, &ip, server) {
                            Ok((fd, hr)) => {
                                tun_fd = Some(fd);
                                host_route = hr;
                                info!("{} is up", a.ifname);
                                run_hook(&a.up, &a.ifname, &ip);
                            }
                            Err(e) => {
                                result = Err(e);
                                closed = true;
                            }
                        }
                    }
                    ip_info = Some(ip);
                }
                proto::Event::Closed(why) => {
                    if !STOP.load(Ordering::SeqCst) {
                        result = Err(why.into());
                    }
                    closed = true;
                }
            }
        }
        if closed {
            break;
        }
    }

    // --- shutdown
    if !sess.tx.is_empty() {
        let data = std::mem::take(&mut sess.tx);
        let _ = tls.send(&data);
    }
    tls.conn.send_close_notify();
    let _ = tls.pump_out();
    if let Some(fd) = tun_fd {
        unsafe { libc::close(fd) };
        if let Some(ip) = &ip_info {
            run_hook(&a.down, &a.ifname, ip);
        }
    }
    if let Some(hr) = host_route {
        let _ = net::route_del(hr.dst, [255, 255, 255, 255], hr.gw, &hr.dev);
    }
    result
}

/// Create the TUN device, assign addresses and (optionally) install routes.
fn bring_up(a: &Args, ip: &proto::IpInfo, server: SocketAddr) -> R<(RawFd, Option<HostRoute>)> {
    if ip.local == [0; 4] {
        return Err("server did not assign an IP address".into());
    }
    let fd = net::open_tun(&a.ifname).map_err(|e| {
        format!("cannot create {} ({}). Is the tun module loaded (modprobe tun) and are you root?", a.ifname, e)
    })?;
    // A peer address of 0.0.0.0 makes no sense on a point-to-point link; use a placeholder.
    let peer = if ip.peer == [0; 4] { [ip.local[0], ip.local[1], ip.local[2], ip.local[3].wrapping_add(1)] } else { ip.peer };
    net::configure(&a.ifname, ip.local, peer, ip.mtu).map_err(|e| format!("configuring {}: {}", a.ifname, e))?;

    let mut hr = None;
    if a.default_route {
        let srv = match server.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => return Err("--default-route needs an IPv4 server address".into()),
        };
        let (gw, dev) = net::default_route(&a.ifname).ok_or("no existing default route found")?;
        net::route_add(srv, [255, 255, 255, 255], gw, &dev).map_err(|e| format!("host route to server: {}", e))?;
        hr = Some(HostRoute { dst: srv, gw, dev });
        net::route_add([0, 0, 0, 0], [128, 0, 0, 0], None, &a.ifname).map_err(|e| format!("route 0.0.0.0/1: {}", e))?;
        net::route_add([128, 0, 0, 0], [128, 0, 0, 0], None, &a.ifname).map_err(|e| format!("route 128.0.0.0/1: {}", e))?;
        info!("default route now goes through {}", a.ifname);
    }
    Ok((fd, hr))
}
