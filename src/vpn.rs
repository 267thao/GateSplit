use std::net::SocketAddr;

#[cfg(test)]
use std::{
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    profile::{Mode, ProcessName, Profile},
    relay::{Relay, Transport},
    steering::Steering,
    wire::{RelayPing, Tunnel},
};

#[cfg(test)]
use crate::{
    adapter::{Adapter, MTU},
    routing::{self, PolicyApi},
};

pub struct Session {
    steering: Steering,
    pub transport: Transport,
    pub peer: SocketAddr,
    pub udp_ping: Option<RelayPing>,
}

impl Session {
    pub fn failure(&self) -> Option<String> {
        self.steering.failure()
    }

    pub fn disconnect(self) -> Result<(), String> {
        self.steering.disconnect()
    }
}

pub fn connect(
    profile: Profile,
    load_relay: impl FnOnce() -> Result<Relay, String>,
) -> Result<Session, String> {
    let own_process =
        ProcessName::from_path(&std::env::current_exe().map_err(|error| error.to_string())?)?;
    if profile.mode == Mode::Allow && profile.applications.contains(&own_process) {
        return Err("GateSplit's own relay connection needs the direct interface.".into());
    }
    let relay = load_relay()?;
    let transport = relay.transport;
    let (mut tunnel, lease) = Tunnel::connect(relay)?;
    let peer = tunnel.peer()?;
    let udp_ping = tunnel.start_udp_ping();
    Ok(Session {
        steering: Steering::start(profile, tunnel, lease.address)?,
        transport,
        peer,
        udp_ping,
    })
}

#[cfg(test)]
fn verify_policy(
    api: &PolicyApi,
    adapter: &Adapter,
    luid: u64,
    process: &ProcessName,
    source: Ipv4Addr,
) -> Result<(), String> {
    let error = |error| format!("Check Windows process routing. {error}");
    let reservation =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| error(err.to_string()))?;
    let port = reservation
        .local_addr()
        .map_err(|err| error(err.to_string()))?
        .port();
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 8), port);
    let _probe = routing::probe_policy(api, luid, process, destination)?;
    let timeout = Duration::from_secs(2);
    thread::scope(|scope| {
        let socket = thread::Builder::new()
            .spawn_scoped(scope, move || {
                TcpStream::connect_timeout(&destination.into(), timeout)
            })
            .map_err(|err| error(err.to_string()))?;
        let mut packet = [0; MTU];
        let mut observed = false;
        let deadline = Instant::now() + timeout + Duration::from_secs(2);
        while Instant::now() < deadline {
            let size = adapter.read(&mut packet)?;
            let header = usize::from(packet[0] & 15) * 4;
            if header >= 20
                && size >= header + 20
                && packet[9] == 6
                && packet[12..16] == source.octets()
                && packet[16..20] == destination.ip().octets()
                && packet[header + 2..header + 4] == port.to_be_bytes()
                && packet[header + 13] & 0x02 != 0
            {
                observed = true;
            }
            if size == 0 && socket.is_finished() {
                let result = socket
                    .join()
                    .map_err(|_| error("Probe stopped unexpectedly.".into()))?;
                if observed {
                    return Ok(());
                }
                let detail = match result {
                    Ok(_) => "The TCP probe connected without appearing on Wintun.".into(),
                    Err(err) => format!("The TCP probe did not reach Wintun: {err}"),
                };
                return Err(error(detail));
            }
            if size == 0 {
                thread::sleep(Duration::from_millis(10));
            }
        }
        Err(error("The TCP probe did not finish in time.".into()))
    })
    .map_err(|err| format!("{err} Split tunneling was not activated."))
}

#[cfg(test)]
type PacketWorker = (Arc<AtomicBool>, JoinHandle<Result<(), String>>);

#[cfg(test)]
fn start_packets(mut tunnel: Tunnel, adapter: Adapter) -> Result<PacketWorker, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = thread::Builder::new()
        .name("gatesplit-packets".into())
        .spawn(move || {
            let mut packet = [0; MTU];
            while !worker_stop.load(Ordering::Acquire) {
                for _ in 0..16 {
                    let bytes = adapter.read(&mut packet)?;
                    if bytes == 0 {
                        break;
                    }
                    tunnel.send(&packet[..bytes])?;
                }
                if let Some(packet) = tunnel.receive()? {
                    adapter.write(&packet)?;
                }
            }
            Ok(())
        })
        .map_err(|error| format!("Start the tunnel packet worker. {error}"))?;
    Ok((stop, worker))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Settings;
    use std::{fs, process::Command, time::Duration};

    #[test]
    #[ignore = "requires Wintun and an isolated, elevated Windows 11 24H2 host"]
    fn verifies_process_routing_before_activation() {
        use crate::relay::{Cipher, Lease};

        let api = PolicyApi::load().unwrap();
        let name = ProcessName::from_path(&std::env::current_exe().unwrap()).unwrap();
        let mut adapter = Adapter::open().unwrap();
        let address = Ipv4Addr::new(192, 0, 2, 54);
        let luid = adapter
            .configure(&Lease {
                address,
                prefix: 24,
                gateway: None,
                peer_id: None,
                cipher: Cipher::Aes128Gcm,
                exporter: true,
                keepalive: Default::default(),
            })
            .unwrap();
        verify_policy(&api, &adapter, luid, &name, address).unwrap();
    }

    #[test]
    #[ignore = "requires Wintun, administrator access, and a live relay profile"]
    fn carries_live_ipv4_traffic_through_wintun() {
        let path = std::env::var_os("GATESPLIT_TEST_PROFILE").expect("set GATESPLIT_TEST_PROFILE");
        let (tunnel, lease) = Tunnel::connect(Relay::load(Path::new(&path)).unwrap()).unwrap();
        let mut adapter = Adapter::open().unwrap();
        adapter.configure(&lease).unwrap();
        let (stop, worker) = start_packets(tunnel, adapter).unwrap();
        let probe = |source: Option<String>| {
            let mut command = Command::new("curl.exe");
            if let Some(source) = source {
                command.args(["--interface", &source]);
            }
            let output = command
                .args([
                    "--ipv4",
                    "--noproxy",
                    "*",
                    "--max-time",
                    "12",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "https://www.cloudflare.com/cdn-cgi/trace",
                ])
                .output()
                .unwrap();
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned());
            }
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("ip="))
                .map(str::to_owned)
                .ok_or_else(|| "No public IPv4 address in the response.".to_owned())
        };
        let direct = probe(None);
        let via_tunnel = probe(Some(lease.address.to_string()));
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert_ne!(direct.unwrap(), via_tunnel.unwrap());
    }

    #[test]
    #[ignore = "requires signed WinDivert, an isolated elevated host, and a live relay profile"]
    fn verifies_live_egress_in_both_modes() {
        verify_live_egress(
            &system_program("curl.exe"),
            |executable| http_egress(executable, &[]),
            connect_file,
        );
    }

    #[test]
    #[ignore = "requires signed WinDivert, an isolated elevated host, a relay, and HTTP/3 curl"]
    fn verifies_live_quic_egress_in_both_modes() {
        let curl = std::env::var_os("GATESPLIT_TEST_HTTP3_CURL")
            .expect("set GATESPLIT_TEST_HTTP3_CURL to an HTTP/3-enabled curl.exe");
        verify_live_egress(
            Path::new(&curl),
            |executable| http_egress(executable, &["--http3-only", "--ca-native"]),
            connect_file,
        );
    }

    #[test]
    #[ignore = "requires elevated WinDivert and a live relay profile"]
    fn verifies_scoped_https_egress() {
        verify_live_egress(
            &system_program("curl.exe"),
            |executable| {
                static PORT: std::sync::atomic::AtomicU16 =
                    std::sync::atomic::AtomicU16::new(43500);
                let port = PORT.fetch_add(1, Ordering::Relaxed);
                http_egress(executable, &["--local-port", &port.to_string()])
            },
            |profile, path| {
                let relay = crate::directory::RelayProfile::read(path)?.parse()?;
                let transport = relay.transport;
                let (tunnel, lease) = Tunnel::connect(relay)?;
                let peer = tunnel.peer()?;
                let scope =
                    "tcp and tcp.SrcPort >= 43500 and tcp.SrcPort <= 43507 and tcp.DstPort == 443";
                Ok(Session {
                    steering: Steering::start_scoped(profile, tunnel, lease.address, scope)?,
                    transport,
                    peer,
                    udp_ping: None,
                })
            },
        );
    }

    fn http_egress(executable: &Path, options: &[&str]) -> Result<Ipv4Addr, String> {
        let mut args = options.to_vec();
        args.extend([
            "--ipv4",
            "--noproxy",
            "*",
            "--max-time",
            "12",
            "--fail",
            "--silent",
            "--show-error",
            "https://www.cloudflare.com/cdn-cgi/trace",
        ]);
        probe(executable, &args)?
            .lines()
            .find_map(|line| line.strip_prefix("ip="))
            .and_then(|ip| ip.parse().ok())
            .ok_or_else(|| "The HTTPS egress endpoint returned no IPv4 address.".into())
    }

    #[test]
    #[ignore = "requires signed WinDivert, an isolated elevated host, and a live relay profile"]
    fn verifies_live_udp_egress_in_both_modes() {
        const RESOLVER: Ipv4Addr = Ipv4Addr::new(208, 67, 222, 222);
        verify_live_egress(
            &system_program("nslookup.exe"),
            |executable| {
                let output = probe(
                    executable,
                    &[
                        "-novc",
                        "-timeout=5",
                        "-retry=1",
                        "-type=A",
                        "myip.opendns.com.",
                        &RESOLVER.to_string(),
                    ],
                )?;

                output
                    .lines()
                    .filter_map(|line| line.split_whitespace().last()?.parse().ok())
                    .find(|&ip| ip != RESOLVER)
                    .ok_or_else(|| {
                        format!("The UDP egress endpoint returned no IPv4 address: {output}")
                    })
            },
            |profile, path| {
                let relay = Relay::load(path)?;
                let transport = relay.transport;
                let (tunnel, lease) = Tunnel::connect(relay)?;
                let peer = tunnel.peer()?;
                let scope = format!("udp and ip.DstAddr == {RESOLVER} and udp.DstPort == 53");
                Ok(Session {
                    steering: Steering::start_scoped(profile, tunnel, lease.address, &scope)?,
                    transport,
                    peer,
                    udp_ping: None,
                })
            },
        );
    }

    fn probe(executable: &Path, args: &[&str]) -> Result<String, String> {
        let output = Command::new(executable)
            .args(args)
            .output()
            .map_err(|error| error.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "{}: {} {}",
                output.status,
                stderr.trim(),
                stdout.trim()
            ));
        }
        Ok(stdout.into_owned())
    }

    fn system_program(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join(name)
    }

    fn connect_file(profile: Profile, path: &Path) -> Result<Session, String> {
        connect(profile, || Relay::load(path))
    }

    fn verify_live_egress(
        program: &Path,
        egress: impl Fn(&Path) -> Result<Ipv4Addr, String>,
        connect_test: impl Fn(Profile, &Path) -> Result<Session, String>,
    ) {
        let profile_path =
            std::env::var("GATESPLIT_TEST_PROFILE").expect("set GATESPLIT_TEST_PROFILE");
        let temp = std::env::temp_dir().join(format!("gatesplit-egress-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let named = temp.join("gatesplit-egress-listed.exe");
        let other = temp.join("other-gatesplit-egress-listed.exe");
        let result = (|| -> Result<(), String> {
            for path in [&named, &other] {
                fs::copy(program, path).map_err(|error| error.to_string())?;
            }
            let baseline = egress(&other).map_err(|error| format!("Direct baseline: {error}"))?;
            for mode in [Mode::Allow, Mode::Bypass] {
                let profile = Profile::new(&Settings {
                    profile_path: profile_path.clone(),
                    mode,
                    applications: vec![ProcessName::from_path(&named)?],
                })?;
                let session = connect_test(profile, Path::new(&profile_path))?;
                let listed = egress(&named);
                let unlisted = egress(&other);
                session.disconnect()?;
                let observed = (
                    listed.map_err(|error| format!("{mode:?}, listed process: {error}"))?
                        == baseline,
                    unlisted.map_err(|error| format!("{mode:?}, unlisted process: {error}"))?
                        == baseline,
                );
                if observed != (mode == Mode::Bypass, mode == Mode::Allow) {
                    return Err(format!(
                        "{mode:?}: listed process went direct: {}. Other process went direct: {}.",
                        observed.0, observed.1
                    ));
                }
                std::thread::sleep(Duration::from_millis(200));
                if egress(&other)? != baseline {
                    return Err("The direct route did not recover.".into());
                }
            }
            Ok(())
        })();
        for path in [&named, &other] {
            if path.exists() {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(temp).unwrap();
        result.unwrap();
    }
}
