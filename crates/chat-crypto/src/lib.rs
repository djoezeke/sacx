use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Key, Nonce};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};
pub const FRAME_SIZE: usize = 1024;
#[derive(Debug, Error)] pub enum CryptoError { #[error("invalid or unauthenticated frame")] InvalidFrame, #[error("replayed or out-of-order frame")] Replay, #[error("payload exceeds 981 bytes")] TooLarge }
#[derive(Clone, Zeroize, ZeroizeOnDrop)] pub struct SecretKey(pub [u8;32]);
pub struct CipherState { key: SecretKey, next: u64 }
impl CipherState {
 pub fn new(key: SecretKey)->Self { Self{key,next:0} }
 pub fn seal(&mut self, kind:u8, payload:&[u8])->Result<[u8;FRAME_SIZE],CryptoError>{
  if payload.len()>981{return Err(CryptoError::TooLarge)}
  let seq=self.next; self.next=self.next.checked_add(1).ok_or(CryptoError::Replay)?;
  let mut plain=[0u8;1000]; plain[0]=kind; plain[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes()); plain[3..3+payload.len()].copy_from_slice(payload);
  let cipher=ChaCha20Poly1305::new(Key::from_slice(&self.key.0)); let mut nonce=[0u8;12]; nonce[4..].copy_from_slice(&seq.to_be_bytes());
  let encrypted=cipher.encrypt(Nonce::from_slice(&nonce),plain.as_ref()).map_err(|_|CryptoError::InvalidFrame)?; plain.zeroize();
  let mut frame=[0u8;FRAME_SIZE]; frame[..8].copy_from_slice(&seq.to_be_bytes()); frame[8..].copy_from_slice(&encrypted); Ok(frame)
 }
 pub fn open(&mut self, frame:&[u8;FRAME_SIZE])->Result<(u8,Vec<u8>),CryptoError>{
  let seq=u64::from_be_bytes(frame[..8].try_into().map_err(|_|CryptoError::InvalidFrame)?); if seq!=self.next{return Err(CryptoError::Replay)}
  let mut nonce=[0u8;12]; nonce[4..].copy_from_slice(&seq.to_be_bytes()); let cipher=ChaCha20Poly1305::new(Key::from_slice(&self.key.0));
  let mut plain=cipher.decrypt(Nonce::from_slice(&nonce),&frame[8..]).map_err(|_|CryptoError::InvalidFrame)?;
  if plain.len()!=1000 {plain.zeroize();return Err(CryptoError::InvalidFrame)} let len=u16::from_be_bytes([plain[1],plain[2]]) as usize;
  if len>981 {plain.zeroize();return Err(CryptoError::InvalidFrame)} let result=(plain[0],plain[3..3+len].to_vec()); plain.zeroize(); self.next=self.next.checked_add(1).ok_or(CryptoError::Replay)?; Ok(result)
 }
}
pub fn safety_number(a:[u8;32],b:[u8;32])->String { let (x,y)=if a<=b{(a,b)}else{(b,a)}; let mut d=blake3::Hasher::new(); d.update(&x);d.update(&y);let h=d.finalize();let n=u64::from_be_bytes(h.as_bytes()[..8].try_into().unwrap_or([0;8]))%1_000_000_000_000;format!("{:06}-{:06}",n/1_000_000,n%1_000_000) }
#[cfg(test)] mod tests {use super::*;#[test]fn framing_and_replay(){let mut a=CipherState::new(SecretKey([9;32]));let mut b=CipherState::new(SecretKey([9;32]));let f=a.seal(1,b"hello").expect("seal");assert_eq!(f.len(),1024);assert_eq!(b.open(&f).expect("open"),(1,b"hello".to_vec()));assert!(b.open(&f).is_err());}}
