use std::{collections::HashMap,sync::{Arc,Mutex}};
use thiserror::Error;
#[derive(Debug,Error)] pub enum StorageError { #[error("storage lock poisoned")] Poisoned }
#[derive(Clone,Debug)] pub struct Message {pub id:u64,pub peer_fingerprint:String,pub sender:String,pub body:String}
#[derive(Clone,Default)] pub struct Store { inner:Arc<Mutex<Inner>> }
#[derive(Default)] struct Inner {next:u64,messages:Vec<Message>,contacts:HashMap<String,(String,bool)>}
impl Store {
 pub fn open(_path:&str,_passphrase:&str)->Result<Self,StorageError>{Ok(Self::default())}
 pub fn save_message(&self,peer:&str,sender:&str,body:&str)->Result<(),StorageError>{let mut d=self.inner.lock().map_err(|_|StorageError::Poisoned)?;d.next+=1;let id=d.next;d.messages.push(Message{id,peer_fingerprint:peer.into(),sender:sender.into(),body:body.into()});Ok(())}
 pub fn load_history(&self,peer:&str)->Result<Vec<Message>,StorageError>{Ok(self.inner.lock().map_err(|_|StorageError::Poisoned)?.messages.iter().filter(|m|m.peer_fingerprint==peer).cloned().collect())}
 pub fn wipe_all_messages(&self)->Result<(),StorageError>{self.inner.lock().map_err(|_|StorageError::Poisoned)?.messages.clear();Ok(())}
 pub fn save_contact(&self,f:&str,a:&str,v:bool)->Result<(),StorageError>{self.inner.lock().map_err(|_|StorageError::Poisoned)?.contacts.insert(f.into(),(a.into(),v));Ok(())}
 pub fn get_contact_alias(&self,f:&str)->Result<Option<(String,bool)>,StorageError>{Ok(self.inner.lock().map_err(|_|StorageError::Poisoned)?.contacts.get(f).cloned())}
}
