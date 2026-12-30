use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use crate::divert::{Address, Packet};

pub(crate) const TUNNEL_MTU: usize = 1500;
const NAT_PORT_MIN: u16 = 49152;
const TCP_IDLE: Duration = Duration::from_secs(2 * 60 * 60);
const UDP_IDLE: Duration = Duration::from_secs(180);
const CLOSED_IDLE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Flow {
    pub(crate) protocol: Protocol,
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub(crate) flow: Flow,
    transport: usize,
    pub(crate) tcp_open: bool,
    pub(crate) tcp_closed: bool,
}

pub(crate) fn parse(bytes: &[u8]) -> Option<Header> {
    let (source, destination, mut start, mut protocol) = match bytes.first()? >> 4 {
        4 => {
            let header = bytes.get(..20)?;
            let start = usize::from(header[0] & 15) * 4;
            if start < 20
                || usize::from(word(header, 2)) != bytes.len()
                || word(header, 6) & 0x3fff != 0
            {
                return None;
            }
            (
                Ipv4Addr::from(<[u8; 4]>::try_from(&header[12..16]).ok()?).into(),
                Ipv4Addr::from(<[u8; 4]>::try_from(&header[16..20]).ok()?).into(),
                start,
                header[9],
            )
        }
        6 => {
            let header = bytes.get(..40)?;
            if usize::from(word(header, 4)) + 40 != bytes.len() {
                return None;
            }
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).ok()?).into(),
                Ipv6Addr::from(<[u8; 16]>::try_from(&header[24..40]).ok()?).into(),
                40,
                header[6],
            )
        }
        _ => return None,
    };
    for _ in 0..8 {
        match protocol {
            6 | 17 => break,
            0 | 43 | 60 if matches!(source, IpAddr::V6(_)) => {
                let ext = bytes.get(start..start + 2)?;
                protocol = ext[0];
                start += (usize::from(ext[1]) + 1) * 8;
            }
            _ => return None,
        }
    }
    let transport = bytes.get(start..)?;
    let (protocol, tcp_open, tcp_closed) = match protocol {
        6 => {
            let flags = *transport.get(13)?;
            let length = usize::from(transport[12] >> 4) * 4;
            if length < 20 || length > transport.len() {
                return None;
            }
            (Protocol::Tcp, flags & 0x12 == 0x02, flags & 0x05 != 0)
        }
        17 if transport.len() >= 8 && usize::from(word(transport, 4)) == transport.len() => {
            (Protocol::Udp, false, false)
        }
        _ => return None,
    };
    Some(Header {
        flow: Flow {
            protocol,
            local: SocketAddr::new(source, word(transport, 0)),
            remote: SocketAddr::new(destination, word(transport, 2)),
        },
        transport: start,
        tcp_open,
        tcp_closed,
    })
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn clamp_mss(bytes: &mut [u8], header: Header) {
    let tcp = &mut bytes[header.transport..];
    if tcp[13] & 0x02 == 0 {
        return;
    }
    let end = usize::from(tcp[12] >> 4) * 4;
    let mut i = 20;
    while i < end {
        match tcp[i] {
            0 => break,
            1 => i += 1,
            _ if i + 1 >= end => break,
            kind => {
                let len = usize::from(tcp[i + 1]);
                if len < 2 || i + len > end {
                    break;
                }
                if kind == 2 && len == 4 && word(tcp, i + 2) > 1360 {
                    tcp[i + 2..i + 4].copy_from_slice(&1360u16.to_be_bytes());
                }
                i += len;
            }
        }
    }
}

struct Binding {
    flow: Flow,
    address: Address,
    last_seen: Instant,
    closing: bool,
}

pub(crate) struct Nat {
    vpn: Ipv4Addr,
    next_port: u16,
    ports: HashMap<Flow, u16>,
    bindings: HashMap<u16, Binding>,
    next_cleanup: Instant,
}

impl Nat {
    pub(crate) fn new(vpn: Ipv4Addr) -> Self {
        Self {
            vpn,
            next_port: NAT_PORT_MIN,
            ports: HashMap::new(),
            bindings: HashMap::new(),
            next_cleanup: Instant::now(),
        }
    }

    fn expire(&mut self, now: Instant) {
        if now < self.next_cleanup {
            return;
        }
        self.next_cleanup = now + Duration::from_secs(10);
        self.bindings.retain(|_, binding| {
            let lifetime = match (binding.flow.protocol, binding.closing) {
                (Protocol::Tcp, true) => CLOSED_IDLE,
                (Protocol::Tcp, false) => TCP_IDLE,
                (Protocol::Udp, _) => UDP_IDLE,
            };
            if now.duration_since(binding.last_seen) >= lifetime {
                self.ports.remove(&binding.flow);
                false
            } else {
                true
            }
        });
    }

    // An established direct socket cannot migrate into a new NAT mapping.
    // Return a reset locally so the application can open a fresh connection.
    pub(crate) fn stale_reset(&self, packet: &Packet, header: Header) -> Option<Packet> {
        let flow = header.flow;
        if flow.protocol != Protocol::Tcp || !flow.local.is_ipv4() || self.ports.contains_key(&flow)
        {
            return None;
        }
        let tcp = &packet.bytes[header.transport..];
        if tcp[13] & 0x16 != 0x10 {
            return None;
        }
        let mut bytes = vec![0; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&packet.bytes[16..20]);
        bytes[16..20].copy_from_slice(&packet.bytes[12..16]);
        bytes[20..22].copy_from_slice(&tcp[2..4]);
        bytes[22..24].copy_from_slice(&tcp[..2]);
        bytes[24..28].copy_from_slice(&tcp[8..12]);
        bytes[32] = 0x50;
        bytes[33] = 4;
        Some(Packet {
            bytes,
            address: packet.address.inbound(),
        })
    }

    pub(crate) fn outbound(&mut self, packet: &mut Packet, header: Header, now: Instant) -> bool {
        if !header.flow.local.is_ipv4() || packet.bytes.len() > TUNNEL_MTU {
            return false;
        }
        self.expire(now);
        let port = match self.ports.get(&header.flow) {
            Some(&port) => port,
            None if header.flow.protocol == Protocol::Tcp && !header.tcp_open => return false,
            None => {
                let Some(port) = (NAT_PORT_MIN..=u16::MAX).find_map(|_| {
                    let port = self.next_port;
                    self.next_port = self.next_port.checked_add(1).unwrap_or(NAT_PORT_MIN);
                    (!self.bindings.contains_key(&port)).then_some(port)
                }) else {
                    return false;
                };
                self.ports.insert(header.flow, port);
                self.bindings.insert(
                    port,
                    Binding {
                        flow: header.flow,
                        address: packet.address,
                        last_seen: now,
                        closing: false,
                    },
                );
                port
            }
        };
        let binding = self.bindings.get_mut(&port).expect("paired NAT mapping");
        binding.address = packet.address;
        binding.last_seen = now;
        binding.closing = (binding.closing && !header.tcp_open) || header.tcp_closed;
        packet.bytes[12..16].copy_from_slice(&self.vpn.octets());
        packet.bytes[header.transport..header.transport + 2].copy_from_slice(&port.to_be_bytes());
        if header.flow.protocol == Protocol::Tcp {
            clamp_mss(&mut packet.bytes, header);
        }
        true
    }

    pub(crate) fn inbound(&mut self, mut bytes: Vec<u8>, now: Instant) -> Option<Packet> {
        let header = parse(&bytes)?;
        if header.flow.remote.ip() != IpAddr::V4(self.vpn) {
            return None;
        }
        self.expire(now);
        let binding = self.bindings.get_mut(&header.flow.remote.port())?;
        if header.flow.local != binding.flow.remote || header.flow.protocol != binding.flow.protocol
        {
            return None;
        }
        let IpAddr::V4(address) = binding.flow.local.ip() else {
            return None;
        };
        binding.last_seen = now;
        binding.closing |= header.tcp_closed;
        bytes[16..20].copy_from_slice(&address.octets());
        bytes[header.transport + 2..header.transport + 4]
            .copy_from_slice(&binding.flow.local.port().to_be_bytes());
        if header.flow.protocol == Protocol::Tcp {
            clamp_mss(&mut bytes, header);
        }
        Some(Packet {
            bytes,
            address: binding.address.inbound(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_only_unmapped_established_tcp() {
        let mut bytes = udp(
            (Ipv4Addr::LOCALHOST, 42000),
            (Ipv4Addr::new(192, 0, 2, 1), 443),
        );
        bytes.resize(40, 0);
        bytes[3] = 40;
        bytes[9] = 6;
        bytes[32] = 0x50;
        bytes[33] = 0x10;
        bytes[28..32].copy_from_slice(&1234u32.to_be_bytes());
        let mut p = Packet {
            bytes,
            address: Address::default(),
        };
        let mut nat = Nat::new(Ipv4Addr::LOCALHOST);
        let h = parse(&p.bytes).unwrap();
        let reset = nat.stale_reset(&p, h).unwrap();
        let reply = parse(&reset.bytes).unwrap();
        assert_eq!(reply.flow.local, h.flow.remote);
        assert_eq!(reply.flow.remote, h.flow.local);
        assert_eq!(reset.bytes[33], 4);
        assert_eq!(&reset.bytes[24..28], &1234u32.to_be_bytes());
        for flags in [4, 0x14, 2] {
            p.bytes[33] = flags;
            assert!(nat.stale_reset(&p, parse(&p.bytes).unwrap()).is_none());
        }
        let syn = parse(&p.bytes).unwrap();
        let mut original = p.bytes.clone();
        assert!(nat.outbound(&mut p, syn, Instant::now()));
        original[33] = 0x10;
        p.bytes = original;
        assert!(nat.stale_reset(&p, h).is_none());
    }

    fn udp(source: (Ipv4Addr, u16), target: (Ipv4Addr, u16)) -> Vec<u8> {
        let mut bytes = vec![0; 28];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&source.0.octets());
        bytes[16..20].copy_from_slice(&target.0.octets());
        bytes[20..22].copy_from_slice(&source.1.to_be_bytes());
        bytes[22..24].copy_from_slice(&target.1.to_be_bytes());
        bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
        bytes
    }

    #[test]
    fn translates_shared_ports_and_only_accepts_the_matching_peer() {
        let a = (Ipv4Addr::new(192, 0, 2, 1), 42000);
        let b = (Ipv4Addr::new(192, 0, 2, 2), 42000);
        let peer = (Ipv4Addr::new(198, 51, 100, 8), 443);
        let wrong_peer = (peer.0, 444);
        let vpn = Ipv4Addr::new(10, 0, 0, 1);
        let mut nat = Nat::new(vpn);
        let now = Instant::now();
        let mut translated_ports = Vec::new();
        for source in [a, b] {
            let mut packet = Packet {
                bytes: udp(source, peer),
                address: Address::default(),
            };
            let header = parse(&packet.bytes).unwrap();
            assert!(nat.outbound(&mut packet, header, now));
            let translated = parse(&packet.bytes).unwrap().flow.local;
            assert_eq!(translated.ip(), IpAddr::V4(vpn));
            translated_ports.push(translated.port());
            assert!(
                nat.inbound(udp(wrong_peer, (vpn, translated.port())), now)
                    .is_none()
            );
            let reply = nat
                .inbound(udp(peer, (vpn, translated.port())), now)
                .unwrap();
            assert_eq!(
                parse(&reply.bytes).unwrap().flow.remote,
                SocketAddr::new(source.0.into(), source.1)
            );
        }
        assert_ne!(translated_ports[0], translated_ports[1]);
        assert!(
            nat.inbound(udp(peer, (vpn, translated_ports[0])), now + UDP_IDLE)
                .is_none()
        );
    }
}
