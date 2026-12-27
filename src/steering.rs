use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    divert::Device,
    owners::{Decision, Owners},
    packet::{Nat, parse},
    profile::Profile,
    wire::Tunnel,
};

pub(crate) struct Steering {
    device: Arc<Device>,
    stop: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<String>>>,
    reader: Option<JoinHandle<Result<(), String>>>,
    worker: Option<JoinHandle<Result<(), String>>>,
}

fn dispatch<T>(
    decision: Decision,
    packet: T,
    tunnel: &mpsc::SyncSender<T>,
    direct: impl FnOnce(T) -> Result<(), String>,
) -> Result<(), String> {
    match decision {
        Decision::Direct => direct(packet),
        Decision::Unknown => Ok(()),
        // Never let a congested VPN block direct traffic or spill onto the direct route.
        Decision::Tunnel => match tunnel.try_send(packet) {
            Ok(()) | Err(mpsc::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::TrySendError::Disconnected(_)) => Err("VPN worker stopped.".into()),
        },
    }
}

impl Steering {
    pub(crate) fn start(
        profile: Profile,
        tunnel: Tunnel,
        address: Ipv4Addr,
    ) -> Result<Self, String> {
        let owners = Owners::new(profile)?;
        Self::start_on(
            Device::open(tunnel.relay_endpoints()?)?,
            owners,
            tunnel,
            address,
        )
    }

    #[cfg(test)]
    pub(crate) fn start_scoped(
        profile: Profile,
        tunnel: Tunnel,
        address: Ipv4Addr,
        scope: &str,
    ) -> Result<Self, String> {
        let filter = Device::routing_filter(tunnel.relay_endpoints()?);
        let device = Device::open_filter(&format!("({filter}) and ({scope})"))?;
        Self::start_on(device, Owners::new(profile)?, tunnel, address)
    }

    fn start_on(
        device: Arc<Device>,
        mut owners: Owners,
        tunnel: Tunnel,
        address: Ipv4Addr,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let fault = Arc::new(Mutex::new(None));
        let (sender, receiver) = mpsc::sync_channel(256);
        let mut connections = crate::connections::Connections::new();
        let reader = {
            let device = Arc::clone(&device);
            let stop = Arc::clone(&stop);
            let fault = Arc::clone(&fault);
            thread::Builder::new()
                .name("gatesplit-capture".into())
                .spawn(move || {
                    let result = (|| -> Result<(), String> {
                        let mut buffer = Vec::new();
                        while !stop.load(Ordering::Acquire) {
                            let Some(packet) = device.read(&mut buffer)? else {
                                break;
                            };
                            let Some(header) = parse(&packet.bytes) else {
                                continue;
                            };
                            let interface = packet.address.interface();
                            let decision = connections.resolve(
                                header.flow, interface, header.tcp_open, header.tcp_closed,
                                || owners.decide(header.flow, interface),
                            )?;
                            dispatch(decision, (packet, header), &sender, |(mut packet, _)| {
                                device.inject(&mut packet)
                            })?;
                        }
                        Ok(())
                    })();
                    if let Err(error) = &result {
                        record_failure(&fault, error);
                    }
                    result
                })
                .map_err(|error| format!("Start WinDivert capture. {error}"))?
        };
        let mut steering = Self {
            device,
            stop,
            fault,
            reader: Some(reader),
            worker: None,
        };
        let device = Arc::clone(&steering.device);
        let stop = Arc::clone(&steering.stop);
        let fault = Arc::clone(&steering.fault);
        steering.worker = Some(
            thread::Builder::new()
                .name("gatesplit-steering".into())
                .spawn(move || {
                    let result = (|| -> Result<(), String> {
                        let mut tunnel = Some(tunnel);
                        let mut nat = Nat::new(address);
                        while !stop.load(Ordering::Acquire) {
                            for _ in 0..64 {
                                let (mut packet, header) = match receiver.try_recv() {
                                    Ok(packet) => packet,
                                    Err(TryRecvError::Empty) => break,
                                    Err(TryRecvError::Disconnected)
                                        if stop.load(Ordering::Acquire) =>
                                    {
                                        return Ok(());
                                    }
                                    Err(TryRecvError::Disconnected) => {
                                        return Err("WinDivert packet capture stopped.".into());
                                    }
                                };
                                if let Some(active) = &mut tunnel
                                    && nat.outbound(&mut packet, header, Instant::now())
                                {
                                    device.checksum(&mut packet.bytes, &mut packet.address)?;
                                    if let Err(error) = active.send(&packet.bytes) {
                                        record_failure(&fault, &error);
                                        tunnel = None;
                                    }
                                }
                            }
                            if let Some(active) = &mut tunnel {
                                match active.receive() {
                                    Ok(Some(bytes)) => {
                                        if let Some(mut reply) = nat.inbound(bytes, Instant::now())
                                        {
                                            device.inject(&mut reply)?;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(error) => {


                                        record_failure(&fault, &error);
                                        tunnel = None;
                                    }
                                }
                            } else {
                                thread::sleep(Duration::from_millis(5));
                            }
                        }
                        Ok(())
                    })();
                    if let Err(error) = &result {
                        record_failure(&fault, error);
                    }
                    result
                })
                .map_err(|error| format!("Start the process routing worker. {error}"))?,
        );
        Ok(steering)
    }

    pub(crate) fn failure(&self) -> Option<String> {
        self.fault.lock().expect("fault lock").clone().or_else(|| {
            if self.reader.as_ref().is_some_and(JoinHandle::is_finished) {
                Some("The Windows packet capture stopped unexpectedly.".into())
            } else if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
                Some("The Windows routing worker stopped unexpectedly.".into())
            } else {
                None
            }
        })
    }

    pub(crate) fn disconnect(mut self) -> Result<(), String> {
        self.finish()
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.stop.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let shutdown = self.device.stop_receiving();
        let worker = join(self.worker.take(), "routing worker");
        let reader = join(self.reader.take(), "packet capture");
        reader.and(worker).and(shutdown).and(
            self.fault
                .lock()
                .expect("fault lock")
                .take()
                .map_or(Ok(()), Err),
        )
    }
}

fn record_failure(fault: &Mutex<Option<String>>, message: &str) {
    fault
        .lock()
        .expect("fault lock")
        .get_or_insert_with(|| message.to_owned());
}

impl Drop for Steering {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn join(worker: Option<JoinHandle<Result<(), String>>>, name: &str) -> Result<(), String> {
    match worker {
        Some(worker) => worker
            .join()
            .map_err(|_| format!("The {name} stopped unexpectedly."))?,
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::TUNNEL_MTU,
        profile::{Mode, ProcessName},
    };
    use std::{fs, net::UdpSocket, process::Command};

    #[test]
    fn direct_traffic_continues_when_tunnel_queue_is_full() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut direct = Vec::new();
        for (decision, id) in [
            (Decision::Tunnel, 1),
            (Decision::Tunnel, 2),
            (Decision::Unknown, 3),
            (Decision::Direct, 4),
        ] {
            dispatch(decision, id, &tx, |packet| {
                direct.push(packet);
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(direct, [4]);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [1]);
    }

    #[test]
    #[ignore = "child of the isolated WinDivert integration test"]
    fn divert_udp_probe_child() {
        let target = std::env::var("GATESPLIT_DIVERT_UDP_TARGET").unwrap();
        let expected = std::env::var("GATESPLIT_DIVERT_UDP_REPLY").unwrap();
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        socket.connect(target).unwrap();
        socket.send(b"probe!").unwrap();
        let mut bytes = [0; 32];
        let length = socket.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], expected.as_bytes());
    }

    #[test]
    #[ignore = "requires an isolated elevated host and a UDP fixture replying 'direct'"]
    fn divert_routes_selected_and_unselected_ipv4() {
        let target = std::env::var("GATESPLIT_DIVERT_UDP_TARGET")
            .expect("set GATESPLIT_DIVERT_UDP_TARGET to an IPv4 UDP lab fixture")
            .parse::<std::net::SocketAddrV4>()
            .unwrap();
        let folder = std::env::temp_dir().join(format!("gatesplit-divert-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let listed = folder.join("gatesplit-listed.exe");
        let unlisted = folder.join("other-gatesplit-listed.exe");
        let result = (|| -> Result<(), String> {
            for path in [&listed, &unlisted] {
                fs::copy(std::env::current_exe().unwrap(), path)
                    .map_err(|error| error.to_string())?;
            }
            let filter = format!(
                "outbound and ip.DstAddr == {} and udp.DstPort == {}",
                target.ip(),
                target.port()
            );
            for mode in [Mode::Allow, Mode::Bypass] {
                let mut owners = Owners::new(Profile {
                    mode,
                    applications: vec![ProcessName::from_path(&listed)?],
                })?;
                for (path, should_tunnel) in [
                    (&listed, mode == Mode::Allow),
                    (&unlisted, mode == Mode::Bypass),
                ] {
                    let device = Device::open_filter(&filter)?;
                    let capture = Arc::clone(&device);
                    let (send, receive) = mpsc::channel();
                    let reader = thread::spawn(move || {
                        let _ = send.send(capture.read(&mut Vec::with_capacity(TUNNEL_MTU)));
                    });
                    let mut child = Command::new(path)
                        .args([
                            "--ignored",
                            "--exact",
                            "steering::tests::divert_udp_probe_child",
                        ])
                        .env("GATESPLIT_DIVERT_UDP_TARGET", target.to_string())
                        .env(
                            "GATESPLIT_DIVERT_UDP_REPLY",
                            if should_tunnel { "tunnel" } else { "direct" },
                        )
                        .spawn()
                        .map_err(|error| error.to_string())?;
                    let probe = (|| -> Result<(), String> {
                        let mut packet = receive
                            .recv_timeout(Duration::from_secs(12))
                            .map_err(|error| format!("{mode:?}, packet capture: {error}"))??
                            .ok_or("No probe packet reached WinDivert.")?;
                        let header = parse(&packet.bytes).ok_or("Invalid UDP probe packet.")?;
                        let decision = owners.decide(header.flow, packet.address.interface())?;
                        match decision {
                            Decision::Tunnel if should_tunnel => {
                                let mut nat = Nat::new(Ipv4Addr::new(192, 0, 2, 54));
                                let now = Instant::now();
                                if !nat.outbound(&mut packet, header, now)
                                    || packet.bytes.len() != 34
                                {
                                    return Err("Could not translate the UDP probe.".into());
                                }

                                packet.bytes[12..20].rotate_left(4);
                                packet.bytes[20..24].rotate_left(2);
                                packet.bytes[28..].copy_from_slice(b"tunnel");
                                let mut returned = nat
                                    .inbound(packet.bytes, now)
                                    .ok_or("The translated UDP response did not match its flow.")?;
                                device.inject(&mut returned)?;
                            }
                            Decision::Direct if !should_tunnel => device.inject(&mut packet)?,
                            _ => {
                                return Err(format!(
                                    "{mode:?}: {:?} did not use the expected path.",
                                    path.file_name()
                                ));
                            }
                        }
                        Ok(())
                    })();
                    let shutdown = device.stop_receiving();
                    reader.join().map_err(|_| "The probe reader panicked.")?;
                    if probe.is_err() {
                        let _ = child.kill();
                    }
                    let status = child.wait().map_err(|error| error.to_string())?;
                    probe?;
                    shutdown?;
                    if !status.success() {
                        return Err(format!(
                            "{mode:?}: {:?} did not receive its UDP reply.",
                            path.file_name()
                        ));
                    }
                }
            }
            Ok(())
        })();
        fs::remove_dir_all(&folder).unwrap();
        result.unwrap();
    }
}
