//! SSTP framing + a minimal userspace PPP client (LCP, PAP / MS-CHAPv2, IPCP).
//!
//! `Session` is a pure state machine: feed it bytes received from the TLS
//! stream, collect bytes to send from `tx`, and read `events` / `ip_out`.

use crate::mschap;
use std::io::Read;
use std::time::{Duration, Instant};

type Opt = (u8, Vec<u8>);

// SSTP message types
const MSG_CONNECT_REQUEST: u16 = 1;
const MSG_CONNECT_ACK: u16 = 2;
const MSG_CONNECT_NAK: u16 = 3;
const MSG_CONNECTED: u16 = 4;
const MSG_ABORT: u16 = 5;
const MSG_DISCONNECT: u16 = 6;
const MSG_DISCONNECT_ACK: u16 = 7;
const MSG_ECHO_REQUEST: u16 = 8;
const MSG_ECHO_RESPONSE: u16 = 9;

// SSTP attribute ids
const ATTR_ENCAP_PROTO: u8 = 1;
const ATTR_STATUS_INFO: u8 = 2;
const ATTR_CRYPTO_BINDING: u8 = 3;
const ATTR_CRYPTO_BINDING_REQ: u8 = 4;

// PPP protocols
const P_LCP: u16 = 0xc021;
const P_PAP: u16 = 0xc023;
const P_CHAP: u16 = 0xc223;
const P_IPCP: u16 = 0x8021;
const P_IP: u16 = 0x0021;

const LCP: usize = 0;
const IPCP: usize = 1;

pub struct Config {
    pub username: String,
    pub password: String,
    pub mtu: u16,
    pub cert_sha1: [u8; 20],
    pub cert_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct IpInfo {
    pub local: [u8; 4],
    pub peer: [u8; 4],
    pub dns1: [u8; 4],
    pub dns2: [u8; 4],
    pub mtu: u16,
}

#[derive(Debug)]
pub enum Event {
    IpUp(IpInfo),
    Closed(String),
}

struct Cp {
    proto: u16,
    opts: Vec<Opt>,
    id: u8,
    local_ok: bool,
    peer_ok: bool,
    open: bool,
    active: bool,
    sent_at: Option<Instant>,
    tries: u32,
    naks: u32,
}

impl Cp {
    fn new(proto: u16) -> Cp {
        Cp { proto, opts: vec![], id: 0, local_ok: false, peer_ok: false, open: false, active: false, sent_at: None, tries: 0, naks: 0 }
    }
}

enum Verdict {
    Ack,
    Nak(Vec<Opt>),
    Rej(Vec<Opt>),
}

pub struct Session {
    cfg: Config,
    pub tx: Vec<u8>,
    pub events: Vec<Event>,
    /// IP packets received from the peer, to be written to the TUN device.
    pub ip_out: Vec<Vec<u8>>,
    pub ip_up: bool,
    closed: bool,
    rxbuf: Vec<u8>,
    started: Instant,
    last_rx: Instant,
    last_echo: Instant,

    sha256: bool,
    nonce: [u8; 32],

    magic: u32,
    cps: [Cp; 2],
    next_id: u8,
    peer_mru: u16,
    auth_proto: u16,
    auth_naks: u32,
    authenticated: bool,
    chap_expected: Option<String>,
    chap_hlak: [u8; 32],
    peer_ip: [u8; 4],
}

pub fn rand_bytes(buf: &mut [u8]) {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    // Extremely unlikely fallback: time-based (only to avoid panicking).
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
    let mut x = t as u64 | 1;
    for b in buf.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
}

pub fn sstp_control(msg: u16, attrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&msg.to_be_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for (id, val) in attrs {
        body.push(0);
        body.push(*id);
        body.extend_from_slice(&((val.len() + 4) as u16).to_be_bytes());
        body.extend_from_slice(val);
    }
    let total = body.len() + 4;
    let mut p = vec![0x10, 0x01, ((total >> 8) & 0x0f) as u8, total as u8];
    p.extend_from_slice(&body);
    p
}

pub fn sstp_data(ppp: &[u8]) -> Vec<u8> {
    let total = ppp.len() + 4;
    let mut p = vec![0x10, 0x00, ((total >> 8) & 0x0f) as u8, total as u8];
    p.extend_from_slice(ppp);
    p
}

fn enc_opts(o: &[Opt]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v) in o {
        out.push(*t);
        out.push((v.len() + 2) as u8);
        out.extend_from_slice(v);
    }
    out
}

fn dec_opts(b: &[u8]) -> Option<Vec<Opt>> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if i + 2 > b.len() {
            return None;
        }
        let l = b[i + 1] as usize;
        if l < 2 || i + l > b.len() {
            return None;
        }
        v.push((b[i], b[i + 2..i + l].to_vec()));
        i += l;
    }
    Some(v)
}

fn parse_attrs(p: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    let mut i = 0;
    while i + 4 <= p.len() {
        let id = p[i + 1];
        let l = (((p[i + 2] & 0x0f) as usize) << 8) | p[i + 3] as usize;
        if l < 4 || i + l > p.len() {
            break;
        }
        v.push((id, p[i + 4..i + l].to_vec()));
        i += l;
    }
    v
}

fn opt_ip(opts: &[Opt], t: u8) -> [u8; 4] {
    opts.iter().find(|o| o.0 == t).and_then(|o| <[u8; 4]>::try_from(o.1.as_slice()).ok()).unwrap_or([0; 4])
}

fn set_opt(opts: &mut Vec<Opt>, t: u8, v: Vec<u8>) {
    if let Some(o) = opts.iter_mut().find(|o| o.0 == t) {
        o.1 = v;
    }
}

impl Session {
    pub fn new(cfg: Config) -> Session {
        let mut m = [0u8; 4];
        loop {
            rand_bytes(&mut m);
            if u32::from_be_bytes(m) != 0 {
                break;
            }
        }
        let now = Instant::now();
        Session {
            cfg,
            tx: Vec::new(),
            events: Vec::new(),
            ip_out: Vec::new(),
            ip_up: false,
            closed: false,
            rxbuf: Vec::new(),
            started: now,
            last_rx: now,
            last_echo: now,
            sha256: true,
            nonce: [0; 32],
            magic: u32::from_be_bytes(m),
            cps: [Cp::new(P_LCP), Cp::new(P_IPCP)],
            next_id: 1,
            peer_mru: 1500,
            auth_proto: 0,
            auth_naks: 0,
            authenticated: false,
            chap_expected: None,
            chap_hlak: [0; 32],
            peer_ip: [0; 4],
        }
    }

    // ---------------------------------------------------------------- SSTP

    /// Queue SSTP_MSG_CALL_CONNECT_REQUEST (encapsulated protocol = PPP).
    pub fn start(&mut self) {
        self.started = Instant::now();
        self.last_rx = self.started;
        let p = sstp_control(MSG_CONNECT_REQUEST, &[(ATTR_ENCAP_PROTO, vec![0x00, 0x01])]);
        self.tx.extend_from_slice(&p);
    }

    pub fn disconnect(&mut self) {
        if self.closed {
            return;
        }
        // Status Info: reserved(3) attrib-id(1) status(4)
        let p = sstp_control(MSG_DISCONNECT, &[(ATTR_STATUS_INFO, vec![0, 0, 0, 0, 0, 0, 0, 0])]);
        self.tx.extend_from_slice(&p);
    }

    fn close(&mut self, why: String) {
        if !self.closed {
            self.closed = true;
            self.events.push(Event::Closed(why));
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        if self.closed {
            return;
        }
        self.last_rx = Instant::now();
        self.rxbuf.extend_from_slice(data);
        loop {
            if self.closed || self.rxbuf.len() < 4 {
                break;
            }
            if self.rxbuf[0] != 0x10 {
                let b = self.rxbuf[0];
                self.close(format!("invalid SSTP packet (version byte 0x{:02x})", b));
                break;
            }
            let len = (((self.rxbuf[2] & 0x0f) as usize) << 8) | self.rxbuf[3] as usize;
            if len < 4 {
                self.close("invalid SSTP packet length".into());
                break;
            }
            if self.rxbuf.len() < len {
                break;
            }
            let pkt: Vec<u8> = self.rxbuf.drain(..len).collect();
            if pkt[1] & 1 == 1 {
                self.on_control(&pkt[4..]);
            } else {
                self.on_ppp(&pkt[4..]);
            }
        }
    }

    fn on_control(&mut self, p: &[u8]) {
        if p.len() < 4 {
            return;
        }
        let msg = u16::from_be_bytes([p[0], p[1]]);
        vlog!("SSTP <- control message {}", msg);
        match msg {
            MSG_CONNECT_ACK => {
                let attrs = parse_attrs(&p[4..]);
                match attrs.iter().find(|a| a.0 == ATTR_CRYPTO_BINDING_REQ && a.1.len() >= 36) {
                    Some((_, v)) => {
                        let mask = v[3];
                        self.nonce.copy_from_slice(&v[4..36]);
                        if mask & 0x02 != 0 {
                            self.sha256 = true;
                        } else if mask & 0x01 != 0 {
                            self.sha256 = false;
                        } else {
                            self.close(format!("server offered no usable hash protocol (0x{:02x})", mask));
                            return;
                        }
                    }
                    None => {
                        info!("warning: server sent no crypto binding request; continuing without a nonce");
                        self.sha256 = false;
                    }
                }
                self.start_lcp();
            }
            MSG_CONNECT_NAK => self.close("server rejected the call (CALL_CONNECT_NAK)".into()),
            MSG_ABORT => self.close("server aborted the call (CALL_ABORT)".into()),
            MSG_DISCONNECT => {
                let r = sstp_control(MSG_DISCONNECT_ACK, &[]);
                self.tx.extend_from_slice(&r);
                self.close("server disconnected the call".into());
            }
            MSG_DISCONNECT_ACK => self.close("disconnected".into()),
            MSG_ECHO_REQUEST => {
                let r = sstp_control(MSG_ECHO_RESPONSE, &[]);
                self.tx.extend_from_slice(&r);
            }
            _ => {}
        }
    }

    fn send_connected(&mut self) {
        let sha256 = self.sha256;
        let mut val = vec![0u8; 100];
        val[3] = if sha256 { 2 } else { 1 };
        val[4..36].copy_from_slice(&self.nonce);
        if sha256 {
            val[36..68].copy_from_slice(&self.cfg.cert_sha256);
        } else {
            val[36..56].copy_from_slice(&self.cfg.cert_sha1);
        }
        let mut pkt = sstp_control(MSG_CONNECTED, &[(ATTR_CRYPTO_BINDING, val)]);
        debug_assert_eq!(pkt.len(), 112);
        let key = mschap::cmk(&self.chap_hlak, sha256);
        let mac = mschap::cmac(&key, &pkt, sha256);
        pkt[80..80 + mac.len()].copy_from_slice(&mac);
        self.tx.extend_from_slice(&pkt);
        vlog!("SSTP -> CALL_CONNECTED (crypto binding, {})", if sha256 { "SHA256" } else { "SHA1" });
    }

    // ----------------------------------------------------------------- PPP

    fn send_ppp(&mut self, proto: u16, payload: &[u8]) {
        let mut f = Vec::with_capacity(payload.len() + 4);
        f.extend_from_slice(&[0xff, 0x03]);
        f.extend_from_slice(&proto.to_be_bytes());
        f.extend_from_slice(payload);
        let p = sstp_data(&f);
        self.tx.extend_from_slice(&p);
    }

    fn send_cp(&mut self, proto: u16, code: u8, id: u8, data: &[u8]) {
        let len = data.len() + 4;
        let mut p = vec![code, id, (len >> 8) as u8, len as u8];
        p.extend_from_slice(data);
        vlog!("PPP -> proto {:04x} code {} id {} len {}", proto, code, id, len);
        self.send_ppp(proto, &p);
    }

    fn new_id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn on_ppp(&mut self, frame: &[u8]) {
        let mut f = frame;
        if f.len() >= 2 && f[0] == 0xff && f[1] == 0x03 {
            f = &f[2..];
        }
        if f.is_empty() {
            return;
        }
        let (proto, payload) = if f[0] & 1 == 1 {
            (f[0] as u16, &f[1..])
        } else if f.len() >= 2 {
            (u16::from_be_bytes([f[0], f[1]]), &f[2..])
        } else {
            return;
        };
        match proto {
            P_LCP => self.cp_input(LCP, payload),
            P_PAP => self.pap_input(payload),
            P_CHAP => self.chap_input(payload),
            P_IPCP => {
                if self.authenticated {
                    self.cp_input(IPCP, payload)
                } else {
                    vlog!("PPP <- IPCP before authentication finished, dropped");
                }
            }
            P_IP => {
                if self.ip_up {
                    self.ip_out.push(payload.to_vec());
                }
            }
            p if p >= 0x8000 => {
                // Unknown NCP/CP (IPv6CP, CCP, ...): reject politely.
                vlog!("PPP <- unsupported protocol {:04x}, sending Protocol-Reject", p);
                if self.cps[LCP].open {
                    let mut d = p.to_be_bytes().to_vec();
                    d.extend_from_slice(&payload[..payload.len().min(64)]);
                    let id = self.new_id();
                    self.send_cp(P_LCP, 8, id, &d);
                }
            }
            _ => {}
        }
    }

    fn start_lcp(&mut self) {
        let mru = self.cfg.mtu;
        self.cps[LCP].opts = vec![(1, mru.to_be_bytes().to_vec()), (5, self.magic.to_be_bytes().to_vec())];
        self.send_conf_req(LCP, false);
    }

    fn send_conf_req(&mut self, k: usize, bump: bool) {
        if bump {
            self.cps[k].id = self.cps[k].id.wrapping_add(1);
        }
        let proto = self.cps[k].proto;
        let id = self.cps[k].id;
        let data = enc_opts(&self.cps[k].opts);
        self.cps[k].sent_at = Some(Instant::now());
        self.cps[k].tries += 1;
        self.cps[k].active = true;
        self.send_cp(proto, 1, id, &data);
    }

    fn resend_after_change(&mut self, k: usize) {
        self.cps[k].local_ok = false;
        self.cps[k].tries = 0;
        self.cps[k].naks += 1;
        if self.cps[k].naks > 20 {
            self.close("PPP negotiation does not converge".into());
            return;
        }
        self.send_conf_req(k, true);
    }

    fn cp_input(&mut self, k: usize, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        let code = d[0];
        let id = d[1];
        let len = (u16::from_be_bytes([d[2], d[3]]) as usize).min(d.len());
        if len < 4 {
            return;
        }
        let body = d[4..len].to_vec();
        let proto = self.cps[k].proto;
        vlog!("PPP <- proto {:04x} code {} id {} len {}", proto, code, id, len);
        match code {
            1 => self.conf_req(k, id, &body),
            2 => {
                if id == self.cps[k].id {
                    self.cps[k].local_ok = true;
                    self.cps[k].sent_at = None;
                    self.cps[k].tries = 0;
                    self.cp_check_open(k);
                }
            }
            3 => {
                if id == self.cps[k].id {
                    self.conf_nak(k, &body);
                }
            }
            4 => {
                if id == self.cps[k].id {
                    self.conf_rej(k, &body);
                }
            }
            5 => {
                self.send_cp(proto, 6, id, &[]);
                self.close("server terminated the PPP link".into());
            }
            6 => {}
            9 if k == LCP => {
                // Echo-Request -> Echo-Reply with our magic number
                let mut r = self.magic.to_be_bytes().to_vec();
                if body.len() > 4 {
                    r.extend_from_slice(&body[4..]);
                }
                self.send_cp(P_LCP, 10, id, &r);
            }
            7 | 8 | 10 | 11 => {}
            _ => {
                if k == LCP {
                    let mut r = d[..len.min(64)].to_vec();
                    r.truncate(64);
                    let nid = self.new_id();
                    self.send_cp(P_LCP, 7, nid, &r);
                }
            }
        }
    }

    fn conf_req(&mut self, k: usize, id: u8, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        let verdict = if k == LCP { self.lcp_decide(&opts) } else { self.ipcp_decide(&opts) };
        let proto = self.cps[k].proto;
        match verdict {
            Verdict::Ack => {
                self.send_cp(proto, 2, id, body);
                self.cps[k].peer_ok = true;
                self.cp_check_open(k);
            }
            Verdict::Nak(o) => {
                self.send_cp(proto, 3, id, &enc_opts(&o));
                self.cps[k].peer_ok = false;
            }
            Verdict::Rej(o) => {
                self.send_cp(proto, 4, id, &enc_opts(&o));
                self.cps[k].peer_ok = false;
            }
        }
    }

    fn lcp_decide(&mut self, opts: &[Opt]) -> Verdict {
        let mut rej = vec![];
        let mut nak = vec![];
        let mut auth = 0u16;
        let mut mru = None;
        for (t, v) in opts {
            match *t {
                1 if v.len() == 2 => mru = Some(u16::from_be_bytes([v[0], v[1]])),
                3 => {
                    if v.len() == 3 && v[0] == 0xc2 && v[1] == 0x23 && v[2] == 0x81 {
                        auth = P_CHAP;
                    } else if v.len() == 2 && v[0] == 0xc0 && v[1] == 0x23 && self.auth_naks >= 1 {
                        // Server insists on PAP after we asked for MS-CHAPv2.
                        auth = P_PAP;
                    } else {
                        self.auth_naks += 1;
                        if self.auth_naks > 6 {
                            self.close("server does not offer MS-CHAPv2 or PAP".into());
                        }
                        nak.push((3u8, vec![0xc2, 0x23, 0x81]));
                    }
                }
                5 if v.len() == 4 => {}
                _ => rej.push((*t, v.clone())),
            }
        }
        if !rej.is_empty() {
            Verdict::Rej(rej)
        } else if !nak.is_empty() {
            Verdict::Nak(nak)
        } else {
            self.auth_proto = auth;
            if let Some(m) = mru {
                self.peer_mru = m;
            }
            Verdict::Ack
        }
    }

    fn ipcp_decide(&mut self, opts: &[Opt]) -> Verdict {
        let mut rej = vec![];
        let mut ip = None;
        for (t, v) in opts {
            match *t {
                3 if v.len() == 4 => ip = Some([v[0], v[1], v[2], v[3]]),
                _ => rej.push((*t, v.clone())),
            }
        }
        if !rej.is_empty() {
            return Verdict::Rej(rej);
        }
        if let Some(i) = ip {
            self.peer_ip = i;
        }
        Verdict::Ack
    }

    fn conf_nak(&mut self, k: usize, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        for (t, v) in opts {
            if k == LCP {
                match t {
                    1 if v.len() == 2 => set_opt(&mut self.cps[k].opts, 1, v),
                    5 if v.len() == 4 => {
                        self.magic = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                        set_opt(&mut self.cps[k].opts, 5, v);
                    }
                    _ => {}
                }
            } else if matches!(t, 3 | 0x81 | 0x83) && v.len() == 4 {
                set_opt(&mut self.cps[k].opts, t, v);
            }
        }
        self.resend_after_change(k);
    }

    fn conf_rej(&mut self, k: usize, body: &[u8]) {
        let opts = match dec_opts(body) {
            Some(o) => o,
            None => return,
        };
        for (t, _) in opts {
            self.cps[k].opts.retain(|o| o.0 != t);
        }
        self.resend_after_change(k);
    }

    fn cp_check_open(&mut self, k: usize) {
        let c = &self.cps[k];
        if c.local_ok && c.peer_ok && !c.open {
            self.cps[k].open = true;
            if k == LCP {
                self.lcp_opened();
            } else {
                self.ipcp_opened();
            }
        }
    }

    fn lcp_opened(&mut self) {
        vlog!("LCP open (auth proto {:04x}, peer MRU {})", self.auth_proto, self.peer_mru);
        match self.auth_proto {
            P_PAP => {
                let u = self.cfg.username.clone().into_bytes();
                let p = self.cfg.password.clone().into_bytes();
                let mut d = vec![u.len() as u8];
                d.extend_from_slice(&u);
                d.push(p.len() as u8);
                d.extend_from_slice(&p);
                let id = self.new_id();
                self.send_cp(P_PAP, 1, id, &d);
            }
            P_CHAP => {} // wait for the server's challenge
            _ => {
                info!("note: server requested no authentication");
                self.on_authenticated([0u8; 32]);
            }
        }
    }

    fn pap_input(&mut self, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        match d[0] {
            2 => self.on_authenticated([0u8; 32]),
            3 => self.close("authentication failed (PAP rejected the credentials)".into()),
            _ => {}
        }
    }

    fn chap_input(&mut self, d: &[u8]) {
        if d.len() < 4 {
            return;
        }
        let code = d[0];
        let id = d[1];
        let len = (u16::from_be_bytes([d[2], d[3]]) as usize).min(d.len());
        if len < 4 {
            return;
        }
        let body = &d[4..len];
        match code {
            1 => {
                if body.len() < 17 || body[0] != 16 {
                    self.close("unsupported CHAP challenge (not MS-CHAPv2)".into());
                    return;
                }
                let mut auth = [0u8; 16];
                auth.copy_from_slice(&body[1..17]);
                let mut peer = [0u8; 16];
                rand_bytes(&mut peer);
                let r = mschap::mschapv2(&self.cfg.username, &self.cfg.password, &auth, &peer);
                let mut v = vec![49u8];
                v.extend_from_slice(&peer);
                v.extend_from_slice(&[0u8; 8]);
                v.extend_from_slice(&r.nt_response);
                v.push(0);
                v.extend_from_slice(self.cfg.username.as_bytes());
                self.chap_expected = Some(r.auth_response);
                self.chap_hlak = r.hlak;
                self.send_cp(P_CHAP, 2, id, &v);
            }
            3 => {
                let msg = String::from_utf8_lossy(body).to_string();
                let exp = self.chap_expected.clone();
                if let Some(exp) = exp {
                    match msg.find("S=") {
                        Some(p) => {
                            let got: String = msg[p + 2..].chars().take(40).collect();
                            if !got.eq_ignore_ascii_case(&exp) {
                                self.close("server's MS-CHAPv2 authenticator response is wrong".into());
                                return;
                            }
                        }
                        None => info!("warning: server sent no MS-CHAPv2 authenticator response"),
                    }
                }
                let h = self.chap_hlak;
                self.on_authenticated(h);
            }
            4 => {
                let msg = String::from_utf8_lossy(body).to_string();
                self.close(format!("authentication failed: {}", msg.trim()));
            }
            _ => {}
        }
    }

    fn on_authenticated(&mut self, hlak: [u8; 32]) {
        if self.authenticated {
            return;
        }
        self.authenticated = true;
        self.chap_hlak = hlak;
        info!("authentication OK");
        self.send_connected();
        self.cps[IPCP].opts = vec![(3, vec![0; 4]), (0x81, vec![0; 4]), (0x83, vec![0; 4])];
        self.send_conf_req(IPCP, false);
    }

    fn ipcp_opened(&mut self) {
        let o = &self.cps[IPCP].opts;
        let local = opt_ip(o, 3);
        let mtu = self.cfg.mtu.min(self.peer_mru).max(576);
        let info = IpInfo { local, peer: self.peer_ip, dns1: opt_ip(o, 0x81), dns2: opt_ip(o, 0x83), mtu };
        self.ip_up = true;
        self.events.push(Event::IpUp(info));
    }

    /// Wrap an IPv4 packet from the TUN device into PPP/SSTP.
    pub fn send_ip(&mut self, pkt: &[u8]) {
        if !self.ip_up || pkt.len() + 8 > 4095 {
            return;
        }
        self.send_ppp(P_IP, pkt);
    }

    /// Timers: retransmissions, negotiation timeout, keepalive.
    pub fn tick(&mut self) {
        if self.closed {
            return;
        }
        let now = Instant::now();
        for k in [LCP, IPCP] {
            let c = &self.cps[k];
            if c.active && !c.local_ok {
                if let Some(t) = c.sent_at {
                    if now.duration_since(t) >= Duration::from_secs(3) {
                        if c.tries >= 10 {
                            let n = if k == LCP { "LCP" } else { "IPCP" };
                            self.close(format!("no response to {} configure-request", n));
                            return;
                        }
                        self.send_conf_req(k, false);
                    }
                }
            }
        }
        if !self.ip_up && now.duration_since(self.started) > Duration::from_secs(60) {
            self.close("timed out while negotiating PPP".into());
            return;
        }
        let idle = now.duration_since(self.last_rx);
        if idle > Duration::from_secs(120) {
            self.close("timeout: nothing received from server".into());
        } else if idle > Duration::from_secs(30) && now.duration_since(self.last_echo) > Duration::from_secs(30) {
            let p = sstp_control(MSG_ECHO_REQUEST, &[]);
            self.tx.extend_from_slice(&p);
            self.last_echo = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config { username: "u".into(), password: "p".into(), mtu: 1400, cert_sha1: [7; 20], cert_sha256: [9; 32] }
    }

    #[test]
    fn connect_request_layout() {
        let mut s = Session::new(cfg());
        s.start();
        assert_eq!(s.tx, vec![0x10, 0x01, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01]);
    }

    #[test]
    fn echo_response_layout() {
        assert_eq!(sstp_control(MSG_ECHO_RESPONSE, &[]), vec![0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00]);
    }

    #[test]
    fn connected_packet_layout_and_mac() {
        for sha256 in [true, false] {
            let mut s = Session::new(cfg());
            s.sha256 = sha256;
            s.nonce = [0xab; 32];
            s.chap_hlak = [0x11; 32];
            s.send_connected();
            let p = s.tx.clone();
            assert_eq!(p.len(), 112);
            assert_eq!(&p[..8], &[0x10, 0x01, 0x00, 0x70, 0x00, 0x04, 0x00, 0x01]);
            assert_eq!(&p[8..12], &[0x00, 0x03, 0x00, 0x68]);
            assert_eq!(p[15], if sha256 { 2 } else { 1 });
            assert_eq!(&p[16..48], &[0xab; 32]);
            // Recompute the MAC with the field zeroed.
            let n = if sha256 { 32 } else { 20 };
            let mut z = p.clone();
            for b in z[80..112].iter_mut() {
                *b = 0;
            }
            let key = mschap::cmk(&[0x11; 32], sha256);
            let mac = mschap::cmac(&key, &z, sha256);
            assert_eq!(&p[80..80 + n], &mac[..]);
            assert!(p[80 + n..].iter().all(|b| *b == 0));
        }
    }

    #[test]
    fn options_roundtrip() {
        let o = vec![(1u8, vec![5, 120]), (5u8, vec![1, 2, 3, 4])];
        assert_eq!(dec_opts(&enc_opts(&o)).unwrap(), o);
        assert!(dec_opts(&[1, 1]).is_none());
        assert!(dec_opts(&[1, 9, 0]).is_none());
    }
}
