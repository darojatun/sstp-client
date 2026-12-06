//! MS-CHAPv2 (RFC 2759), MPPE key derivation (RFC 3079) and the SSTP
//! crypto-binding key schedule (MS-SSTP 3.2.5.2).

use des::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use des::Des;
use hmac::{Hmac, Mac};
use md4::Md4;
use sha1::{Digest, Sha1};
use sha2::Sha256;

const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
const MPPE_MASTER: &[u8] = b"This is the MPPE Master Key";
const MAGIC_CLIENT_SEND: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const MAGIC_CLIENT_RECV: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

pub struct MsChapResult {
    pub nt_response: [u8; 24],
    /// Expected 40-char upper-case hex authenticator response (without "S=").
    pub auth_response: String,
    /// SSTP client HLAK = MasterSendKey | MasterReceiveKey.
    pub hlak: [u8; 32],
}

fn md4(data: &[u8]) -> [u8; 16] {
    let mut h = Md4::new();
    h.update(data);
    h.finalize().into()
}

fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02X}", x)).collect()
}

fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for u in password.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    md4(&utf16)
}

fn des_key(k: &[u8]) -> [u8; 8] {
    // 7 bytes -> 8 bytes with (ignored) parity bit positions.
    let mut o = [0u8; 8];
    o[0] = k[0] >> 1;
    o[1] = ((k[0] & 0x01) << 6) | (k[1] >> 2);
    o[2] = ((k[1] & 0x03) << 5) | (k[2] >> 3);
    o[3] = ((k[2] & 0x07) << 4) | (k[3] >> 4);
    o[4] = ((k[3] & 0x0f) << 3) | (k[4] >> 5);
    o[5] = ((k[4] & 0x1f) << 2) | (k[5] >> 6);
    o[6] = ((k[5] & 0x3f) << 1) | (k[6] >> 7);
    o[7] = k[6] & 0x7f;
    for b in o.iter_mut() {
        *b <<= 1;
    }
    o
}

fn challenge_response(challenge: &[u8; 8], pw_hash: &[u8; 16]) -> [u8; 24] {
    let mut z = [0u8; 21];
    z[..16].copy_from_slice(pw_hash);
    let mut out = [0u8; 24];
    for i in 0..3 {
        let key = des_key(&z[i * 7..i * 7 + 7]);
        let cipher = Des::new(GenericArray::from_slice(&key));
        let mut block = GenericArray::clone_from_slice(challenge);
        cipher.encrypt_block(&mut block);
        out[i * 8..i * 8 + 8].copy_from_slice(&block);
    }
    out
}

fn challenge_hash(peer: &[u8; 16], auth: &[u8; 16], user: &str) -> [u8; 8] {
    let d = sha1(&[peer, auth, user.as_bytes()]);
    let mut o = [0u8; 8];
    o.copy_from_slice(&d[..8]);
    o
}

fn asym_key(master: &[u8; 16], magic: &[u8]) -> [u8; 16] {
    let d = sha1(&[master, &[0u8; 40], magic, &[0xf2u8; 40]]);
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

pub fn mppe_master_key(pw_hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 16] {
    let hh = md4(pw_hash);
    let d = sha1(&[&hh, nt_response, MPPE_MASTER]);
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

/// Compute NT-Response, the expected authenticator response and the SSTP HLAK.
pub fn mschapv2(user: &str, password: &str, auth_chal: &[u8; 16], peer_chal: &[u8; 16]) -> MsChapResult {
    // The challenge hash uses the bare user name, without any DOMAIN\ prefix.
    let bare = user.rsplit('\\').next().unwrap_or(user);
    let pw_hash = nt_password_hash(password);
    let ch = challenge_hash(peer_chal, auth_chal, bare);
    let nt = challenge_response(&ch, &pw_hash);

    let hh = md4(&pw_hash);
    let d1 = sha1(&[&hh, &nt, MAGIC1]);
    let d2 = sha1(&[&d1, &ch, MAGIC2]);

    let master = mppe_master_key(&pw_hash, &nt);
    let send = asym_key(&master, MAGIC_CLIENT_SEND);
    let recv = asym_key(&master, MAGIC_CLIENT_RECV);
    let mut hlak = [0u8; 32];
    hlak[..16].copy_from_slice(&send);
    hlak[16..].copy_from_slice(&recv);

    MsChapResult { nt_response: nt, auth_response: hex_upper(&d2), hlak }
}

fn hmac(key: &[u8], data: &[u8], sha256: bool) -> Vec<u8> {
    if sha256 {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    } else {
        let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac key");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }
}

/// Compound MAC key: first block of PRF+(HLAK, "SSTP inner method derived CMK" | LEN | 0x01).
pub fn cmk(hlak: &[u8; 32], sha256: bool) -> Vec<u8> {
    let mut seed = b"SSTP inner method derived CMK".to_vec();
    let len: u16 = if sha256 { 32 } else { 20 };
    seed.extend_from_slice(&len.to_le_bytes());
    seed.push(1);
    hmac(hlak, &seed, sha256)
}

/// Compound MAC over the whole CALL_CONNECTED packet (CMAC field zeroed).
pub fn cmac(cmk: &[u8], packet: &[u8], sha256: bool) -> Vec<u8> {
    hmac(cmk, packet, sha256)
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1(&[data])
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn magic_lengths() {
        assert_eq!(MAGIC_CLIENT_SEND.len(), 84);
        assert_eq!(MAGIC_CLIENT_RECV.len(), 84);
        assert_eq!(MAGIC1.len(), 39);
        assert_eq!(MAGIC2.len(), 41);
    }

    // RFC 2759 section 9.2 test vectors.
    #[test]
    fn rfc2759_vectors() {
        let auth: [u8; 16] = h("5B5D7C7D7B3F2F3E3C2C602132262628").try_into().unwrap();
        let peer: [u8; 16] = h("21402324255E262A28295F2B3A337C7E").try_into().unwrap();
        assert_eq!(challenge_hash(&peer, &auth, "User").to_vec(), h("D02E4386BCE91226"));
        assert_eq!(nt_password_hash("clientPass").to_vec(), h("44EBBA8D5312B8D6114744 11F56989AE"));
        let r = mschapv2("User", "clientPass", &auth, &peer);
        assert_eq!(r.nt_response.to_vec(), h("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"));
        assert_eq!(r.auth_response, "407A5589115FD0D6209F510FE9C04566932CDA56");
    }

    // RFC 3079 section 3.5 master key for the same exchange.
    #[test]
    fn rfc3079_master_key() {
        let pw = nt_password_hash("clientPass");
        let nt: [u8; 24] = h("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF").try_into().unwrap();
        assert_eq!(mppe_master_key(&pw, &nt).to_vec(), h("FDECE3717A8C838CB388E527AE3CDD31"));
    }

    #[test]
    fn domain_prefix_is_ignored_for_hashing() {
        let a = [1u8; 16];
        let p = [2u8; 16];
        let x = mschapv2("User", "pw", &a, &p);
        let y = mschapv2("CORP\\User", "pw", &a, &p);
        assert_eq!(x.nt_response, y.nt_response);
    }
}
