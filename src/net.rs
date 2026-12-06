//! TUN device, interface address and routing via plain ioctls (no iproute2 needed).

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;

const TUNSETIFF: libc::c_ulong = 0x400454ca;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const IFF_UP: u16 = 0x1;
const IFF_POINTOPOINT: u16 = 0x10;
const IFF_RUNNING: u16 = 0x40;

const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
const SIOCSIFADDR: libc::c_ulong = 0x8916;
const SIOCSIFDSTADDR: libc::c_ulong = 0x8918;
const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
const SIOCSIFMTU: libc::c_ulong = 0x8922;
const SIOCADDRT: libc::c_ulong = 0x890b;
const SIOCDELRT: libc::c_ulong = 0x890c;

const RTF_UP: u16 = 0x0001;
const RTF_GATEWAY: u16 = 0x0002;
const RTF_HOST: u16 = 0x0004;

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    data: [u8; 24],
}

fn ifreq(name: &str) -> IfReq {
    let mut r = IfReq { name: [0; 16], data: [0; 24] };
    let b = name.as_bytes();
    let n = b.len().min(15);
    r.name[..n].copy_from_slice(&b[..n]);
    r
}

fn ioctl(fd: RawFd, req: libc::c_ulong, arg: *mut libc::c_void) -> io::Result<()> {
    let r = unsafe { libc::ioctl(fd, req as _, arg) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Create (or attach to) a TUN interface named `name`. Returns a non-blocking fd.
pub fn open_tun(name: &str) -> io::Result<RawFd> {
    let path = CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut r = ifreq(name);
    r.data[0..2].copy_from_slice(&(IFF_TUN | IFF_NO_PI).to_ne_bytes());
    if let Err(e) = ioctl(fd, TUNSETIFF, &mut r as *mut _ as *mut libc::c_void) {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn sockaddr(ip: [u8; 4]) -> [u8; 24] {
    let mut d = [0u8; 24];
    d[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    d[4..8].copy_from_slice(&ip);
    d
}

struct Sock(RawFd);
impl Drop for Sock {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Assign local/peer address (/32 point-to-point), MTU, and bring the link up.
pub fn configure(name: &str, local: [u8; 4], peer: [u8; 4], mtu: u16) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let s = Sock(fd);

    let set_addr = |req: libc::c_ulong, ip: [u8; 4]| -> io::Result<()> {
        let mut r = ifreq(name);
        r.data = sockaddr(ip);
        ioctl(s.0, req, &mut r as *mut _ as *mut libc::c_void)
    };
    set_addr(SIOCSIFADDR, local)?;
    set_addr(SIOCSIFDSTADDR, peer)?;
    set_addr(SIOCSIFNETMASK, [255, 255, 255, 255])?;

    let mut r = ifreq(name);
    r.data[0..4].copy_from_slice(&(mtu as i32).to_ne_bytes());
    ioctl(s.0, SIOCSIFMTU, &mut r as *mut _ as *mut libc::c_void)?;

    let mut r = ifreq(name);
    ioctl(s.0, SIOCGIFFLAGS, &mut r as *mut _ as *mut libc::c_void)?;
    let mut fl = u16::from_ne_bytes([r.data[0], r.data[1]]);
    fl |= IFF_UP | IFF_POINTOPOINT | IFF_RUNNING;
    r.data[0..2].copy_from_slice(&fl.to_ne_bytes());
    ioctl(s.0, SIOCSIFFLAGS, &mut r as *mut _ as *mut libc::c_void)?;
    Ok(())
}

#[repr(C)]
struct RtEntry {
    pad1: libc::c_ulong,
    dst: libc::sockaddr_in,
    gateway: libc::sockaddr_in,
    genmask: libc::sockaddr_in,
    flags: libc::c_ushort,
    pad2: libc::c_short,
    pad3: libc::c_ulong,
    pad4: *mut libc::c_void,
    metric: libc::c_short,
    dev: *mut libc::c_char,
    mtu: libc::c_ulong,
    window: libc::c_ulong,
    irtt: libc::c_ushort,
}

fn sin(ip: [u8; 4]) -> libc::sockaddr_in {
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_addr.s_addr = u32::from_ne_bytes(ip);
    a
}

fn rt_op(req: libc::c_ulong, dst: [u8; 4], mask: [u8; 4], gw: Option<[u8; 4]>, dev: &str) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let s = Sock(fd);
    let cdev = CString::new(dev).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad dev"))?;
    let mut rt: RtEntry = unsafe { std::mem::zeroed() };
    rt.dst = sin(dst);
    rt.genmask = sin(mask);
    rt.flags = RTF_UP;
    if let Some(g) = gw {
        rt.gateway = sin(g);
        rt.flags |= RTF_GATEWAY;
    }
    if mask == [255, 255, 255, 255] {
        rt.flags |= RTF_HOST;
    }
    rt.dev = cdev.as_ptr() as *mut libc::c_char;
    ioctl(s.0, req, &mut rt as *mut _ as *mut libc::c_void)
}

pub fn route_add(dst: [u8; 4], mask: [u8; 4], gw: Option<[u8; 4]>, dev: &str) -> io::Result<()> {
    rt_op(SIOCADDRT, dst, mask, gw, dev)
}

pub fn route_del(dst: [u8; 4], mask: [u8; 4], gw: Option<[u8; 4]>, dev: &str) -> io::Result<()> {
    rt_op(SIOCDELRT, dst, mask, gw, dev)
}

/// Current IPv4 default route from /proc/net/route: (gateway or None if on-link, interface).
pub fn default_route(skip_dev: &str) -> Option<(Option<[u8; 4]>, String)> {
    let txt = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, Option<[u8; 4]>, String)> = None;
    for line in txt.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[0] == skip_dev {
            continue;
        }
        if f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if flags & 1 == 0 {
            continue;
        }
        let metric: u32 = f[6].parse().unwrap_or(0);
        let gw = u32::from_str_radix(f[2], 16).unwrap_or(0);
        let gw = if gw == 0 { None } else { Some(gw.to_ne_bytes()) };
        if best.as_ref().map_or(true, |b| metric < b.0) {
            best = Some((metric, gw, f[0].to_string()));
        }
    }
    best.map(|b| (b.1, b.2))
}

pub fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}
