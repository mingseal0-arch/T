use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const HELPER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/orbsi-tunnel"));
pub struct Session {
    socket: Option<UnixStream>,
    authorization: Option<Child>,
}
impl Session {
    pub fn shutdown(mut self) {
        self.socket.take();
        if let Some(mut child) = self.authorization.take() {
            let _ = child.wait();
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.socket.take();
        if let Some(mut child) = self.authorization.take() {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn start(
    core: &Path,
    home: &Path,
    config: &Path,
    log: &Path,
    ipv6: bool,
) -> Result<Session, String> {
    start_inner(core, home, config, log, ipv6).map_err(|e| format!("无法建立 macOS TUN 连接：{e}"))
}
fn start_inner(
    core: &Path,
    home: &Path,
    config: &Path,
    log: &Path,
    ipv6: bool,
) -> std::io::Result<Session> {
    let tmp = tempfile::Builder::new()
        .prefix("orbsi-")
        .tempdir_in("/tmp")?;
    let helper = tmp.path().join("helper");
    fs::write(&helper, HELPER)?;
    let socket = tmp.path().join("control");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let args = [socket.as_path(), core, home, config, log].map(|p| quote(&p.to_string_lossy()));
    let [socket, core, home, config, log] = args;
    // Authorize the embedded helper only. Stage it privately and verify its bytes before exec.
    let command = format!(
        r#"set -eu
d=$(/usr/bin/mktemp -d /private/tmp/orbsi-root.XXXXXXXX)
trap '/bin/rm -rf "$d"' EXIT
/usr/bin/install -m 0500 {} "$d/helper"
cd "$d"
echo '{}  helper' | /usr/bin/shasum -a 256 -c - >/dev/null
./helper {socket} {} {core} {home} {config} {log} {}"#,
        quote(&helper.to_string_lossy()),
        format_args!("{:x}", Sha256::digest(HELPER)),
        std::process::id(),
        if ipv6 { "6" } else { "4" }
    );
    let child = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", "do shell script (item 1 of argv) with administrator privileges with prompt \"Orbsi 需要创建虚拟网卡并设置路由。\"", "-e", "end run", "--"])
        .arg(command).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let mut session = Session {
        socket: None,
        authorization: Some(child),
    };
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match listener.accept() {
            Ok((mut socket, _)) => {
                use std::os::fd::AsRawFd;
                let (mut uid, mut gid) = (0, 0);
                if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0
                    || uid != 0
                {
                    continue;
                }
                socket.set_read_timeout(Some(Duration::from_secs(10)))?;
                let mut ready = [0];
                socket.read_exact(&mut ready)?;
                if ready != *b"R" {
                    return Err(std::io::Error::other("虚拟网卡未就绪"));
                }
                session.socket = Some(socket);
                return Ok(session);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        }
        if session
            .authorization
            .as_mut()
            .unwrap()
            .try_wait()?
            .is_some()
        {
            return Err(std::io::Error::other("系统授权被取消，或虚拟网卡创建失败"));
        }
        if Instant::now() > deadline {
            if let Some(child) = session.authorization.as_mut() {
                let _ = child.kill();
            }
            return Err(std::io::Error::other("等待系统授权超时"));
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}
