use std::{env, path::Path};
use yrl::{key_types::Authorized, keys, session::{self, REKEY_EVERY}, wire::Frame};
use tokio::net::{UnixListener, UnixStream};
const BIND: u8 = 240;
const ACK: u8 = 241;
fn start_time(pid: i32) -> anyhow::Result<String> {
    let stat=std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_,tail)=stat.rsplit_once(") ").ok_or_else(||anyhow::anyhow!("bad proc stat"))?;
    Ok(tail.split_whitespace().nth(19).ok_or_else(||anyhow::anyhow!("short proc stat"))?.to_string())
}
fn key(text: &str) -> Vec<u8> { hex::decode(text).expect("public hex") }
#[tokio::main(flavor="current_thread")]
async fn main() {
    let a: Vec<String> = env::args().collect();
    let result: anyhow::Result<()> = async {
        match a.get(1).map(String::as_str) {
            Some("gen") => {
                let kp = keys::init(Path::new(&a[2]))?;
                println!("{}", hex::encode(kp.public));
            }
            Some("server") => {
                let sock=&a[2]; let kp=keys::load(Path::new(&a[3]))?;
                let expected_uid: u32=a[5].parse()?;
                let expected_binding=&a[6];
                let binding_parts: Vec<_>=expected_binding.split('|').collect();
                let required_state=format!("OPEN|{}|{}",binding_parts[1],binding_parts[2].trim_start_matches("epoch="));
                let _=std::fs::remove_file(sock);
                let listener=UnixListener::bind(sock)?;
                std::fs::set_permissions(sock,std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
                let (mut stream,_)=listener.accept().await?;
                let cred=stream.peer_cred()?;
                if cred.uid()!=expected_uid { anyhow::bail!("wrong uid {}",cred.uid()) }
                let auth=[Authorized{public:key(&a[4]),label:"cp0-client".into(),rights:vec![]}];
                let (sec,_)=session::server_handshake(&mut stream,&kp,&auth,REKEY_EVERY).await.map_err(|_|anyhow::anyhow!("Noise refusal"))?;
                let msg=session::read_msg(&mut stream).await?;
                let frame=sec.open(&msg)?;
                if frame.kind!=BIND {anyhow::bail!("wrong bind frame")}
                let state=std::fs::read_to_string(&a[7])?;
                if state.trim()!=required_state {anyhow::bail!("serving state mismatch")}
                let binding=std::str::from_utf8(&frame.payload)?;
                let pid=cred.pid().ok_or_else(||anyhow::anyhow!("missing SO_PEERCRED pid"))?;
                let expected=format!("{}|pid={}|start={}|serving=G",expected_binding,pid,start_time(pid)?);
                if binding!=expected {anyhow::bail!("generation or process binding mismatch")}
                session::write_msg(&mut stream,&sec.seal(&Frame::new(ACK,0,frame.payload.clone()))?).await?;
                println!("PASS uid={} pid={} binding={}",cred.uid(),pid,binding);
            }
            Some("client") => {
                let mut stream=UnixStream::connect(&a[2]).await?;
                let kp=keys::load(Path::new(&a[3]))?;
                let sec=session::client_handshake(&mut stream,&kp,&key(&a[4]),REKEY_EVERY).await?;
                let binding=a[5].replace("%PID%",&std::process::id().to_string()).replace("%START%",&start_time(std::process::id() as i32)?);
                session::write_msg(&mut stream,&sec.seal(&Frame::new(BIND,0,binding.as_bytes().to_vec()))?).await?;
                let msg=session::read_msg(&mut stream).await?;
                let reply=sec.open(&msg)?;
                if reply.kind!=ACK || reply.payload!=binding.as_bytes() { anyhow::bail!("bad ACK") }
                println!("PASS client binding={}",binding);
            }
            _=>anyhow::bail!("usage: gen DIR | server SOCK DIR PEER_PUBLIC UID BINDING SERVING_FILE | client SOCK DIR PEER_PUBLIC BINDING"),
        }
        Ok(())
    }.await;
    if let Err(e)=result { eprintln!("FAIL {e}"); std::process::exit(1); }
}
