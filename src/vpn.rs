use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

use crate::{
    adapter::{Adapter, MTU},
    profile::{Mode, ProcessName, Profile},
    relay::Relay,
    routing::{self, DirectRoutes, PolicyApi},
    wire::Tunnel,
};

pub struct Session {
    _routes: routing::Session,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), String>>>,
}

impl Session {
    pub fn running(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    pub fn disconnect(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        self.worker
            .take()
            .expect("active worker")
            .join()
            .map_err(|_| "The tunnel worker stopped unexpectedly.")?
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub fn connect(mut profile: Profile) -> Result<Session, String> {
    let api = PolicyApi::load()?;
    let own_process =
        ProcessName::from_path(&std::env::current_exe().map_err(|error| error.to_string())?)?;
    if profile.mode == Mode::Allow && profile.applications.contains(&own_process) {
        return Err("GateSplit's own relay connection needs the direct interface.".into());
    }
    if profile.mode == Mode::Bypass && !profile.applications.contains(&own_process) {
        profile.applications.push(own_process);
    }
    let relay = Relay::load(Path::new(&profile.profile_path))?;
    let direct = DirectRoutes::read();
    let (tunnel, lease) = Tunnel::connect(relay)?;
    let mut adapter = Adapter::open()?;
    let luid = adapter.configure(&lease)?;
    let routes = routing::apply(&api, &profile, luid, &direct)?;
    let (stop, worker) = start_packets(tunnel, adapter)?;
    Ok(Session {
        _routes: routes,
        stop,
        worker: Some(worker),
    })
}

type PacketWorker = (Arc<AtomicBool>, JoinHandle<Result<(), String>>);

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
    #[ignore = "requires Wintun, Windows 11 24H2, and a live relay profile"]
    fn verifies_live_egress_in_both_modes() {
        let profile_path =
            std::env::var("GATESPLIT_TEST_PROFILE").expect("set GATESPLIT_TEST_PROFILE");
        let temp = std::env::temp_dir().join(format!("gatesplit-egress-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let named = temp.join("gatesplit-egress-listed.exe");
        let other = temp.join("other-gatesplit-egress-listed.exe");
        let result = (|| -> Result<(), String> {
            let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/curl.exe");
            for path in [&named, &other] {
                fs::copy(&system, path).map_err(|error| error.to_string())?;
            }
            let egress = |executable: &Path| -> Result<String, String> {
                let output = Command::new(executable)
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
                    .map_err(|error| error.to_string())?;
                if !output.status.success() {
                    return Err(String::from_utf8_lossy(&output.stderr).into_owned());
                }
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .find_map(|line| line.strip_prefix("ip="))
                    .map(str::to_owned)
                    .ok_or_else(|| "The egress endpoint returned no IP address.".into())
            };
            let baseline = egress(&other).map_err(|error| format!("Direct baseline: {error}"))?;
            for mode in [Mode::Allow, Mode::Bypass] {
                let profile = Profile::new(&Settings {
                    profile_path: profile_path.clone(),
                    mode,
                    applications: vec![ProcessName::from_path(&named)?],
                })?;
                let session = connect(profile)?;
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
