use chat_crypto::{CipherState,SecretKey,FRAME_SIZE};
use thiserror::Error;
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::{TcpListener,TcpStream},sync::mpsc};
#[derive(Debug,Error)] pub enum NetError {#[error("network I/O: {0}")]Io(#[from]std::io::Error),#[error("crypto: {0}")]Crypto(#[from]chat_crypto::CryptoError)}
#[derive(Debug,Clone)] pub enum NetCommand {Send(String),Burn(String),Close}
#[derive(Debug,Clone)] pub enum NetEvent {Connected,Message{burn:bool,body:String},Disconnected,Error(String)}
pub async fn listen(addr:&str,events:mpsc::Sender<NetEvent>,key:SecretKey)->Result<(),NetError>{let l=TcpListener::bind(addr).await?;loop{let(s,_)=l.accept().await?;let e=events.clone();let k=key.clone();tokio::spawn(async move{if let Err(x)=session(s,e.clone(),k).await{let _=e.send(NetEvent::Error(x.to_string())).await;}});}}
pub async fn connect(addr:&str,events:mpsc::Sender<NetEvent>,key:SecretKey)->Result<mpsc::Sender<NetCommand>,NetError>{let s=TcpStream::connect(addr).await?;s.set_nodelay(true)?;let(tx,rx)=mpsc::channel(64);tokio::spawn(async move{let _=session_with_commands(s,events,rx,key).await;});Ok(tx)}
async fn session(s:TcpStream,e:mpsc::Sender<NetEvent>,k:SecretKey)->Result<(),NetError>{let(_tx,rx)=mpsc::channel(1);session_with_commands(s,e,rx,k).await}
async fn session_with_commands(s:TcpStream,e:mpsc::Sender<NetEvent>,mut rx:mpsc::Receiver<NetCommand>,k:SecretKey)->Result<(),NetError>{let(mut r,mut w)=tokio::io::split(s);let mut txc=CipherState::new(k.clone());let mut rxc=CipherState::new(k);let _=e.send(NetEvent::Connected).await;loop{tokio::select!{c=rx.recv()=>match c{Some(NetCommand::Send(v))=>send(&mut w,&mut txc,1,v.as_bytes()).await?,Some(NetCommand::Burn(v))=>send(&mut w,&mut txc,2,v.as_bytes()).await?,_=>break},res=read(&mut r)=>{let f=res?;let(kind,p)=rxc.open(&f)?;if kind==1||kind==2{let _=e.send(NetEvent::Message{burn:kind==2,body:String::from_utf8_lossy(&p).into_owned()}).await;}}}}let _=e.send(NetEvent::Disconnected).await;Ok(())}
async fn send<W:tokio::io::AsyncWrite+Unpin>(w:&mut W,c:&mut CipherState,k:u8,p:&[u8])->Result<(),NetError>{w.write_all(&c.seal(k,p)?).await?;Ok(())}
async fn read<R:tokio::io::AsyncRead+Unpin>(r:&mut R)->Result<[u8;FRAME_SIZE],std::io::Error>{let mut f=[0;FRAME_SIZE];r.read_exact(&mut f).await?;Ok(f)}
