use crate::{
    divert::Device,
    owners::Decision,
    packet::{Flow, Protocol},
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

struct Watch {
    device: Arc<Device>,
    thread: JoinHandle<()>,
}

impl Watch {
    fn start(layer: i32, ports: Arc<[AtomicU32]>) -> Option<Self> {
        let device = Device::observe(layer).ok()?;
        let reader = device.clone();
        let thread = thread::Builder::new()
            .name(format!("gatesplit-events-{layer}"))
            .spawn(move || {
                while let Ok(Some(port)) = reader.next_port() {
                    ports[port as usize].fetch_add(1, Ordering::Relaxed);
                }
            })
            .ok()?;
        Some(Self { device, thread })
    }
}

struct Entry {
    decision: Decision,
    generation: u32,
    verified: Instant,
}

pub(crate) struct Connections {
    ports: Arc<[AtomicU32]>,
    watches: Vec<Watch>,
    entries: HashMap<(Flow, u32), Entry>,
}

impl Connections {
    pub(crate) fn new() -> Self {
        let ports: Arc<[AtomicU32]> = (0..65536).map(|_| AtomicU32::new(0)).collect();
        // FLOW = 2, SOCKET = 3. Only a verified Windows table lookup can grant a route.
        let watches = [2, 3]
            .into_iter()
            .filter_map(|layer| Watch::start(layer, ports.clone()))
            .collect();
        Self {
            ports,
            watches,
            entries: HashMap::new(),
        }
    }

    pub(crate) fn resolve(
        &mut self,
        flow: Flow,
        interface: u32,
        open: bool,
        closed: bool,
        lookup: impl FnOnce() -> Result<Decision, String>,
    ) -> Result<Decision, String> {
        if flow.protocol != Protocol::Tcp
            || self.watches.len() != 2
            || self.watches.iter().any(|w| w.thread.is_finished())
        {
            return lookup();
        }
        self.resolve_tcp(flow, interface, open, closed, lookup)
    }

    fn resolve_tcp(
        &mut self,
        flow: Flow,
        interface: u32,
        open: bool,
        closed: bool,
        lookup: impl FnOnce() -> Result<Decision, String>,
    ) -> Result<Decision, String> {
        let generation = self.ports[flow.local.port() as usize].load(Ordering::Relaxed);
        let key = (flow, interface);
        let now = Instant::now();
        if !open
            && !closed
            && let Some(entry) = self.entries.get(&key)
            && entry.generation == generation
            && now.duration_since(entry.verified) < Duration::from_secs(2)
        {
            return Ok(entry.decision);
        }
        self.entries.remove(&key);
        let decision = lookup()?;
        if !closed && !matches!(decision, Decision::Unknown) {
            if self.entries.len() >= 8192 {
                self.entries
                    .retain(|_, v| now.duration_since(v.verified) < Duration::from_secs(2));
                if self.entries.len() >= 8192 {
                    self.entries.clear();
                }
            }
            self.entries.insert(
                key,
                Entry {
                    decision,
                    generation,
                    verified: now,
                },
            );
        }
        Ok(decision)
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        for watch in self.watches.drain(..) {
            if watch.device.stop_receiving().is_ok() {
                let _ = watch.thread.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn revalidate_on_expiry_interface_change_and_close() {
        let mut cache = Connections {
            ports: vec![AtomicU32::new(0), AtomicU32::new(0)].into(),
            watches: vec![],
            entries: HashMap::new(),
        };
        let flow = Flow {
            protocol: Protocol::Tcp,
            local: "192.0.2.1:1".parse().unwrap(),
            remote: "192.0.2.2:443".parse().unwrap(),
        };
        cache
            .resolve_tcp(flow, 1, true, false, || Ok(Decision::Direct))
            .unwrap();
        assert!(matches!(
            cache.resolve_tcp(flow, 2, false, false, || Ok(Decision::Tunnel)),
            Ok(Decision::Tunnel)
        ));
        cache.entries.get_mut(&(flow, 1)).unwrap().verified -= Duration::from_secs(3);
        assert!(matches!(
            cache.resolve_tcp(flow, 1, false, false, || Ok(Decision::Tunnel)),
            Ok(Decision::Tunnel)
        ));
        assert!(matches!(
            cache.resolve(flow, 1, false, false, || Ok(Decision::Direct)),
            Ok(Decision::Direct)
        ));
        cache
            .resolve_tcp(flow, 1, false, true, || Ok(Decision::Direct))
            .unwrap();
        assert!(!cache.entries.contains_key(&(flow, 1)));
    }

    #[test]
    #[ignore = "requires elevated Windows and signed WinDivert"]
    fn live_connection_events_and_reuse() {
        let mut cache = Connections::new();
        assert_eq!(cache.watches.len(), 2);
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let flow = Flow {
            protocol: Protocol::Tcp,
            local: client.local_addr().unwrap(),
            remote: server.local_addr().unwrap(),
        };
        let port = flow.local.port() as usize;
        for _ in 0..100 {
            if cache.ports[port].load(Ordering::Relaxed) >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(cache.ports[port].load(Ordering::Relaxed) >= 2);
        assert!(cache.watches.iter().all(|w| !w.thread.is_finished()));
        cache
            .resolve(flow, 1, true, false, || Ok(Decision::Direct))
            .unwrap();
        for _ in 0..10000 {
            assert!(matches!(
                cache.resolve(flow, 1, false, false, || panic!("unexpected lookup")),
                Ok(Decision::Direct)
            ));
        }
        cache
            .resolve(flow, 1, true, false, || Ok(Decision::Tunnel))
            .unwrap();
        assert!(matches!(
            cache.resolve(flow, 1, false, false, || panic!()),
            Ok(Decision::Tunnel)
        ));
        cache.ports[port].fetch_add(1, Ordering::Relaxed);
        assert!(matches!(
            cache.resolve(flow, 1, false, false, || Ok(Decision::Unknown)),
            Ok(Decision::Unknown)
        ));
        assert!(cache.entries.is_empty());
    }
}
