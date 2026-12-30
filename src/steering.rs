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

type Reader = (Arc<Device>, JoinHandle<Result<(), String>>);

pub(crate) struct Steering {
    device: Arc<Device>,
    stop: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<String>>>,
    readers: Vec<Reader>,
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

// Keep draining WinDivert after a packet failure. An abandoned open handle
// would otherwise block every subsequent direct connection on this protocol.
fn forward_packet<T>(
    decision: Result<Decision, String>,
    packet: T,
    tunnel: &mpsc::SyncSender<T>,
    fault: &Mutex<Option<String>>,
    direct: impl FnOnce(T) -> Result<(), String>,
) {
    if let Err(error) = decision.and_then(|route| dispatch(route, packet, tunnel, direct)) {
        record_failure(fault, &error);
    }
}

impl Steering {
    pub(crate) fn start(
        profile: Profile,
        tunnel: Tunnel,
        address: Ipv4Addr,
    ) -> Result<Self, String> {
        Self::start_scoped(profile, tunnel, address, "true")
    }

    pub(crate) fn start_scoped(
        profile: Profile,
        tunnel: Tunnel,
        address: Ipv4Addr,
        scope: &str,
    ) -> Result<Self, String> {
        let filter = Device::routing_filter(tunnel.relay_endpoints()?);
        let filter = format!("({filter}) and ({scope})");
        let tcp = Device::open_filter(&format!("({filter}) and tcp"))?;
        let udp = Device::open_filter(&format!("({filter}) and !tcp"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let fault = Arc::new(Mutex::new(None));
        let (sender, receiver) = mpsc::sync_channel(256);
        let mut steering = Self {
            device: tcp.clone(),
            stop: stop.clone(),
            fault: fault.clone(),
            readers: Vec::new(),
            worker: None,
        };
        // UDP owner table scans must not stall TCP capture or reinjection.
        for (name, device, mut connections) in [
            (
                "tcp",
                tcp,
                crate::connections::Connections::new(crate::packet::Protocol::Tcp),
            ),
            (
                "udp",
                udp,
                crate::connections::Connections::new(crate::packet::Protocol::Udp),
            ),
        ] {
            let mut owners = Owners::new(profile.clone())?;
            let capture = device.clone();
            let sender = sender.clone();
            let stop = Arc::clone(&stop);
            let fault = Arc::clone(&fault);
            let reader = thread::Builder::new()
                .name(format!("gatesplit-{name}"))
                .spawn(move || {
                    let mut buffer = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        let packet = match device.read(&mut buffer) {
                            Ok(Some(packet)) => packet,
                            Ok(None) => break,
                            Err(error) => {
                                record_failure(&fault, &error);
                                thread::sleep(Duration::from_millis(10));
                                continue;
                            }
                        };
                        let Some(header) = parse(&packet.bytes) else {
                            continue;
                        };
                        let interface = packet.address.interface();
                        let decision = connections.resolve(
                            header.flow,
                            interface,
                            header.tcp_open,
                            header.tcp_closed,
                            || owners.decide(header.flow, interface),
                        );
                        forward_packet(
                            decision,
                            (packet, header),
                            &sender,
                            &fault,
                            |(mut packet, _)| device.inject(&mut packet),
                        );
                    }
                    Ok(())
                })
                .map_err(|error| format!("Start WinDivert capture. {error}"))?;
            steering.readers.push((capture, reader));
        }
        drop(sender);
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
                                if let Some(mut reset) = nat.stale_reset(&packet, header) {
                                    device.inject(&mut reset)?;
                                    continue;
                                }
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
            if self.readers.iter().any(|(_, reader)| reader.is_finished()) {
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
        let mut shutdown = Ok(());
        for (device, _) in &self.readers {
            shutdown = shutdown.and(device.stop_receiving());
        }
        let worker = join(self.worker.take(), "routing worker");
        let mut reader = Ok(());
        for (_, handle) in self.readers.drain(..) {
            reader = reader.and(join(Some(handle), "packet capture"));
        }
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
    fn failed_packets_and_closed_tunnel_do_not_stop_direct_traffic() {
        let (tx, rx) = mpsc::sync_channel(1);
        drop(rx);
        let fault = Mutex::new(None);
        let mut direct = Vec::new();
        for (route, id) in [
            (Ok(Decision::Direct), 1),
            (Err("lookup failed".into()), 2),
            (Ok(Decision::Tunnel), 3),
            (Ok(Decision::Unknown), 4),
            (Ok(Decision::Direct), 5),
        ] {
            forward_packet(route, id, &tx, &fault, |packet| {
                if packet == 1 {
                    return Err("send failed".into());
                }
                direct.push(packet);
                Ok(())
            });
        }
        assert_eq!(direct, [5]);
        assert_eq!(fault.into_inner().unwrap().as_deref(), Some("send failed"));
    }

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
