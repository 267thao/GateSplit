use std::{
    collections::BTreeMap,
    io::{self, Cursor, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use rustls::ClientConnection;
use zeroize::Zeroizing;

use crate::{
    legacy::{self, CbcKey},
    relay::{Auth, Cipher, Lease, Relay, Transport},
};

type Outcome<T> = Result<T, String>;
const CONTROL: u8 = 4;
const ACK: u8 = 5;
const DATA: u8 = 6;
const RESET_CLIENT: u8 = 7;
const RESET_SERVER: u8 = 8;
const DATA_PEER: u8 = 9;
const MAX_FRAME: usize = 4096;
const MAX_MESSAGE: usize = 16_384;
const MAX_PACKET: usize = 1500;
const MAX_SEQUENCE: u32 = 1 << 24;
const CONTROL_WINDOW: u32 = 64;
const INITIAL_RETRY: Duration = Duration::from_secs(1);
const KEEPALIVE: &[u8] = b"\x2a\x18\x7b\xf3\x64\x1e\xb4\xcb\x07\xed\x2d\x0a\x98\x1f\xc7\x48";

struct Framed {
    socket: TcpStream,
    buffer: Vec<u8>,
}

impl Framed {
    fn send(&mut self, bytes: &[u8]) -> Outcome<()> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err("Tunnel frame exceeds the supported size.".into());
        }
        let mut frame = Vec::with_capacity(bytes.len() + 2);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(bytes);
        self.socket
            .write_all(&frame)
            .map_err(|error| format!("Write to the relay. {error}"))
    }

    fn next(&mut self) -> Outcome<Option<Vec<u8>>> {
        loop {
            if let Some(frame) = take_frame(&mut self.buffer)? {
                return Ok(Some(frame));
            }
            let mut read = [0; MAX_FRAME];
            match self.socket.read(&mut read) {
                Ok(0) => return Err("The relay closed the connection.".into()),
                Ok(size) => self.buffer.extend_from_slice(&read[..size]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("Read from the relay. {error}")),
            }
        }
    }
}

enum Wire {
    Tcp(Framed),
    Udp(UdpSocket),
}

impl Wire {
    fn connect(address: SocketAddr, transport: Transport) -> io::Result<Self> {
        let timeout = Duration::from_secs(5);
        match transport {
            Transport::Tcp => {
                let socket = TcpStream::connect_timeout(&address, timeout)?;
                socket.set_nodelay(true)?;
                socket.set_write_timeout(Some(timeout))?;
                Ok(Self::Tcp(Framed {
                    socket,
                    buffer: Vec::new(),
                }))
            }
            Transport::Udp => {
                let socket = UdpSocket::bind("0.0.0.0:0")?;
                socket.connect(address)?;
                socket.set_write_timeout(Some(timeout))?;
                Ok(Self::Udp(socket))
            }
        }
    }

    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        match self {
            Self::Tcp(wire) => wire.socket.set_read_timeout(Some(timeout)),
            Self::Udp(socket) => socket.set_read_timeout(Some(timeout)),
        }
    }

    fn send(&mut self, bytes: &[u8]) -> Outcome<()> {
        let socket = match self {
            Self::Tcp(wire) => return wire.send(bytes),
            Self::Udp(socket) => socket,
        };
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err("Tunnel datagram exceeds the supported size.".into());
        }
        match socket.send(bytes) {
            Ok(size) if size == bytes.len() => Ok(()),
            Ok(_) => Err("The relay datagram could not be sent in full.".into()),
            Err(error) => Err(format!("Send to the relay. {error}")),
        }
    }

    fn next(&mut self) -> Outcome<Option<Vec<u8>>> {
        match self {
            Self::Tcp(wire) => wire.next(),
            Self::Udp(socket) => {
                let mut bytes = [0; MAX_FRAME + 1];
                match socket.recv(&mut bytes) {
                    Ok(size) if (1..=MAX_FRAME).contains(&size) => Ok(Some(bytes[..size].to_vec())),
                    Ok(_) => Ok(None),
                    // Winsock reports an oversized datagram as WSAEMSGSIZE.
                    Err(error) if error.raw_os_error() == Some(10040) => Ok(None),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        Ok(None)
                    }
                    Err(error) => Err(format!("Receive from the relay. {error}")),
                }
            }
        }
    }
}

fn take_frame(buffer: &mut Vec<u8>) -> Outcome<Option<Vec<u8>>> {
    let Some(header) = buffer.get(..2) else {
        return Ok(None);
    };
    let length = u16::from_be_bytes(header.try_into().expect("two bytes")) as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err("The relay sent an invalid frame length.".into());
    }
    if buffer.len() < length + 2 {
        return Ok(None);
    }
    let bytes = buffer[2..length + 2].to_vec();
    buffer.drain(..length + 2);
    Ok(Some(bytes))
}

struct ControlFrame<'a> {
    opcode: u8,
    session: [u8; 8],
    ack_target: Option<[u8; 8]>,
    acknowledgments: &'a [u8],
    id: Option<u32>,
    payload: &'a [u8],
}

impl<'a> ControlFrame<'a> {
    fn parse(bytes: &'a [u8]) -> Outcome<Self> {
        let header = bytes.get(..10).ok_or("Truncated control frame.")?;
        let opcode = header[0] >> 3;
        if header[0] & 7 != 0 || !matches!(opcode, CONTROL | ACK | RESET_SERVER) {
            return Err(
                "The relay changed the control session or sent an unsupported opcode.".into(),
            );
        }
        let session = header[1..9].try_into().expect("eight bytes");
        let count = header[9] as usize;
        if count > 8 {
            return Err("Too many acknowledgments in a control frame.".into());
        }
        let offset = 10 + count * 4;
        let tail = bytes
            .get(offset..)
            .ok_or("Truncated acknowledgment list.")?;
        let acknowledgments = &bytes[10..offset];
        let (ack_target, tail) = if count > 0 {
            let target = tail.get(..8).ok_or("Missing acknowledgment session ID.")?;
            (Some(target.try_into().expect("eight bytes")), &tail[8..])
        } else {
            (None, tail)
        };
        if opcode == ACK {
            if count == 0 || !tail.is_empty() {
                return Err("Invalid acknowledgment frame.".into());
            }
            return Ok(Self {
                opcode,
                session,
                ack_target,
                acknowledgments,
                id: None,
                payload: &[],
            });
        }
        let id = tail.get(..4).ok_or("Missing control sequence number.")?;
        Ok(Self {
            opcode,
            session,
            ack_target,
            acknowledgments,
            id: Some(u32::from_be_bytes(id.try_into().expect("four bytes"))),
            payload: &tail[4..],
        })
    }
}

struct PendingControl {
    frame: Vec<u8>,
    retry_at: Instant,
    delay: Duration,
    probe: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum PingReading {
    Measuring,
    TimedOut,
    Milliseconds(u32),
}

pub(crate) type RelayPing = Arc<Mutex<PingReading>>;

struct ControlProbe {
    reading: RelayPing,
    next: Instant,
    pending: Option<(u32, Instant)>,
}

#[derive(Default)]
struct UdpControl {
    outgoing: BTreeMap<u32, PendingControl>,
    incoming: BTreeMap<u32, Vec<u8>>,
    probe: Option<ControlProbe>,
}

struct Control {
    client: [u8; 8],
    server: Option<[u8; 8]>,
    sent: u32,
    received: u32,
    tls: ClientConnection,
    application: Vec<u8>,
    udp: Option<UdpControl>,
}

impl Control {
    fn output(&mut self, transport: &mut Wire, opcode: u8, payload: &[u8]) -> Outcome<()> {
        let packet_id = self.sent;
        let next = packet_id
            .checked_add(1)
            .ok_or("Control sequence exhausted.")?;
        if self
            .udp
            .as_ref()
            .is_some_and(|udp| udp.outgoing.len() >= CONTROL_WINDOW as usize)
        {
            return Err("The relay has too many unacknowledged control messages.".into());
        }
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(opcode << 3);
        frame.extend_from_slice(&self.client);
        frame.push(0);
        frame.extend_from_slice(&packet_id.to_be_bytes());
        frame.extend_from_slice(payload);
        transport.send(&frame)?;
        self.sent = next;
        if let Some(udp) = &mut self.udp {
            udp.outgoing.insert(
                packet_id,
                PendingControl {
                    frame,
                    retry_at: Instant::now() + INITIAL_RETRY,
                    delay: INITIAL_RETRY,
                    probe: opcode == CONTROL && payload.is_empty(),
                },
            );
        }
        Ok(())
    }

    fn poll_probe(&mut self, transport: &mut Wire, now: Instant) {
        let Some(udp) = &mut self.udp else { return };
        let Some(probe) = &mut udp.probe else { return };
        if let Some((id, sent)) = probe.pending {
            if now.duration_since(sent) >= INITIAL_RETRY {
                *probe.reading.lock().expect("relay ping") = PingReading::TimedOut;
                probe.pending = None;
            } else if udp.outgoing.contains_key(&id) {
                return;
            }
        }
        if now < probe.next || !udp.outgoing.is_empty() {
            return;
        }
        probe.next = now + Duration::from_secs(5);
        let reading = Arc::clone(&probe.reading);
        let id = self.sent;
        // An empty control frame has a sequence number and is acknowledged
        // by the relay, but contributes no TLS bytes to the OpenVPN session.
        if self.output(transport, CONTROL, &[]).is_ok() {
            if let Some(probe) = self.udp.as_mut().and_then(|udp| udp.probe.as_mut()) {
                probe.pending = Some((id, now));
            }
        } else {
            *reading.lock().expect("relay ping") = PingReading::TimedOut;
        }
    }

    fn retransmit(&mut self, transport: &mut Wire, now: Instant) -> Outcome<()> {
        if let Some(udp) = &mut self.udp {
            for pending in udp.outgoing.values_mut() {
                if now >= pending.retry_at {
                    let sent = transport.send(&pending.frame);
                    if !pending.probe {
                        sent?;
                    }
                    pending.delay = (pending.delay * 2).min(Duration::from_secs(8));
                    pending.retry_at = now + pending.delay;
                }
            }
        }
        Ok(())
    }

    fn receive(&mut self, transport: &mut Wire, bytes: &[u8]) -> Outcome<()> {
        let datagram = self.udp.is_some();
        let frame = match ControlFrame::parse(bytes) {
            Ok(frame) => frame,
            Err(_) if datagram => return Ok(()),
            Err(error) => return Err(error),
        };
        let reset = frame.opcode == RESET_SERVER;
        if frame.ack_target.is_some_and(|target| target != self.client)
            || (reset && frame.id != Some(0))
            || match self.server {
                Some(server) => server != frame.session || (reset && !datagram),
                None => !reset,
            }
        {
            return if datagram {
                Ok(())
            } else {
                Err(
                    "The relay sent a control frame for a different session or unexpectedly reset."
                        .into(),
                )
            };
        }
        self.server = Some(frame.session);
        if let Some(udp) = &mut self.udp {
            if reset {
                udp.outgoing.remove(&0);
            }
            for id in frame.acknowledgments.as_chunks::<4>().0 {
                let id = u32::from_be_bytes(*id);
                udp.outgoing.remove(&id);
                if let Some(probe) = &mut udp.probe
                    && let Some((expected, sent)) = probe.pending
                    && id == expected
                {
                    probe.pending = None;
                    let elapsed = sent.elapsed();
                    *probe.reading.lock().expect("relay ping") = if elapsed < INITIAL_RETRY {
                        PingReading::Milliseconds(elapsed.as_millis() as u32)
                    } else {
                        PingReading::TimedOut
                    };
                }
            }
        }
        if let Some(id) = frame.id {
            if id > self.received {
                let Some(udp) = &mut self.udp else {
                    return Err("A relay control frame arrived out of order.".into());
                };
                if id - self.received >= CONTROL_WINDOW {
                    return Ok(());
                }
                udp.incoming
                    .entry(id)
                    .or_insert_with(|| frame.payload.to_vec());
            }
            let mut ack = Vec::with_capacity(22);
            ack.push(ACK << 3);
            ack.extend_from_slice(&self.client);
            ack.push(1);
            ack.extend_from_slice(&id.to_be_bytes());
            ack.extend_from_slice(&frame.session);
            transport.send(&ack)?;
            if id == self.received {
                self.advance(if reset { &[] } else { frame.payload })?;
                while let Some(payload) = self
                    .udp
                    .as_mut()
                    .and_then(|udp| udp.incoming.remove(&self.received))
                {
                    self.advance(&payload)?;
                }
            }
        }
        if self.server.is_some() {
            self.flush(transport)?;
        }
        Ok(())
    }

    fn advance(&mut self, bytes: &[u8]) -> Outcome<()> {
        self.received = self
            .received
            .checked_add(1)
            .ok_or("Control sequence exhausted.")?;
        let mut payload = Cursor::new(bytes);
        while (payload.position() as usize) < bytes.len() {
            let count = self
                .tls
                .read_tls(&mut payload)
                .map_err(|error| error.to_string())?;
            if count == 0 {
                return Err("TLS stopped accepting the relay's control data.".into());
            }
            self.tls
                .process_new_packets()
                .map_err(|error| format!("Relay TLS verification. {error}"))?;
            let mut block = [0; 1024];
            loop {
                let length = match self.tls.reader().read(&mut block) {
                    Ok(0) => break,
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(format!("Read authenticated relay data. {error}")),
                };
                self.application.extend_from_slice(&block[..length]);
                if self.application.len() > MAX_MESSAGE {
                    return Err("The relay sent excessive control data.".into());
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self, transport: &mut Wire) -> Outcome<()> {
        let mut tls = Vec::new();
        while self.tls.wants_write() {
            self.tls
                .write_tls(&mut tls)
                .map_err(|error| error.to_string())?;
        }
        for slice in tls.chunks(1200) {
            self.output(transport, CONTROL, slice)?;
        }
        Ok(())
    }

    fn write(&mut self, transport: &mut Wire, message: &[u8]) -> Outcome<()> {
        self.tls
            .writer()
            .write_all(message)
            .map_err(|error| error.to_string())?;
        self.flush(transport)
    }
}

struct PacketKey {
    cipher: aead::LessSafeKey,
    implicit: [u8; 8],
}

impl PacketKey {
    fn new(algorithm: &'static aead::Algorithm, key: &[u8], salt: &[u8]) -> Outcome<Self> {
        let key = aead::UnboundKey::new(algorithm, &key[..algorithm.key_len()])
            .map_err(|_| "The relay negotiated an invalid packet key.")?;
        Ok(Self {
            cipher: aead::LessSafeKey::new(key),
            implicit: salt[..8].try_into().expect("eight bytes"),
        })
    }

    fn nonce(&self, id: &[u8]) -> aead::Nonce {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(id);
        nonce[4..].copy_from_slice(&self.implicit);
        aead::Nonce::assume_unique_for_key(nonce)
    }
}

enum PacketKeys {
    Gcm {
        receive: PacketKey,
        send: Box<PacketKey>,
    },
    Cbc {
        receive: CbcKey,
        send: CbcKey,
    },
}

struct Data {
    keys: PacketKeys,
    peer: Option<[u8; 3]>,
    sent: u32,
    received: ReplayWindow,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ReplayWindow {
    highest: u32,
    seen: u128,
    reorder: bool,
}

impl ReplayWindow {
    fn fresh(self, sequence: u32) -> bool {
        if sequence > self.highest {
            return true;
        }
        let offset = self.highest - sequence;
        self.reorder && sequence != 0 && offset < u128::BITS && self.seen & (1 << offset) == 0
    }

    fn record(&mut self, sequence: u32) {
        if sequence > self.highest {
            self.seen = self.seen.checked_shl(sequence - self.highest).unwrap_or(0);
            self.highest = sequence;
        }
        self.seen |= 1 << (self.highest - sequence);
    }
}

impl Data {
    fn new(lease: &Lease, auth: Auth, material: &[u8; 256]) -> Outcome<Self> {
        let keys = match lease.cipher {
            cipher @ (Cipher::Aes128Cbc | Cipher::Aes256Cbc) => PacketKeys::Cbc {
                send: CbcKey::new(cipher, auth, &material[..128]),
                receive: CbcKey::new(cipher, auth, &material[128..]),
            },
            cipher @ (Cipher::Aes128Gcm | Cipher::Aes256Gcm) => {
                let algorithm = if cipher == Cipher::Aes128Gcm {
                    &aead::AES_128_GCM
                } else {
                    &aead::AES_256_GCM
                };
                PacketKeys::Gcm {
                    send: Box::new(PacketKey::new(
                        algorithm,
                        &material[..64],
                        &material[64..128],
                    )?),
                    receive: PacketKey::new(algorithm, &material[128..192], &material[192..])?,
                }
            }
        };
        Ok(Self {
            keys,
            peer: lease.peer_id,
            sent: 0,
            received: ReplayWindow::default(),
        })
    }

    fn seal(&mut self, payload: &[u8]) -> Outcome<Vec<u8>> {
        if payload.len() > MAX_PACKET || self.sent >= MAX_SEQUENCE {
            return Err("Tunnel packet size or key lifetime limit reached.".into());
        }
        self.sent += 1;
        let id = self.sent.to_be_bytes();
        let mut output = Vec::with_capacity(payload.len() + 24);
        let aad_offset = if let Some(peer) = self.peer {
            output.push(DATA_PEER << 3);
            output.extend_from_slice(&peer);
            0
        } else {
            output.push(DATA << 3);
            1
        };
        match &self.keys {
            PacketKeys::Gcm { send, .. } => {
                output.extend_from_slice(&id);
                let mut encrypted = payload.to_vec();
                let tag = send
                    .cipher
                    .seal_in_place_separate_tag(
                        send.nonce(&id),
                        aead::Aad::from(&output[aad_offset..]),
                        &mut encrypted,
                    )
                    .map_err(|_| "Failed to encrypt a tunnel packet.")?;
                output.extend_from_slice(tag.as_ref());
                output.extend_from_slice(&encrypted);
            }
            PacketKeys::Cbc { send, .. } => {
                output.extend_from_slice(&send.seal(self.sent, payload)?)
            }
        }
        Ok(output)
    }

    fn open(&mut self, bytes: &[u8]) -> Outcome<Option<Vec<u8>>> {
        let (aad_offset, header) = match bytes.first().copied() {
            Some(value) if value == DATA << 3 && self.peer.is_none() => (1, 1),
            Some(value)
                if value == DATA_PEER << 3
                    && self.peer.is_some_and(|peer| bytes.get(1..4) == Some(&peer)) =>
            {
                (0, 4)
            }
            _ => return Err("The relay sent a data frame for a different tunnel session.".into()),
        };
        let (sequence, plain) = match &self.keys {
            PacketKeys::Gcm { receive, .. } => {
                let header = header + 4;
                if !(header + 16..=header + 16 + MAX_PACKET).contains(&bytes.len()) {
                    return Err("The relay sent an invalid encrypted tunnel packet.".into());
                }
                let id = &bytes[header - 4..header];
                let sequence = u32::from_be_bytes(id.try_into().expect("four bytes"));
                if !self.received.fresh(sequence) {
                    return Ok(None);
                }
                let mut encrypted = bytes[header + 16..].to_vec();
                encrypted.extend_from_slice(&bytes[header..header + 16]);
                let plain = receive
                    .cipher
                    .open_in_place(
                        receive.nonce(id),
                        aead::Aad::from(&bytes[aad_offset..header]),
                        &mut encrypted,
                    )
                    .map_err(|_| "A tunnel packet failed authentication.")?;
                (sequence, plain.to_vec())
            }
            PacketKeys::Cbc { receive, .. } => receive.open(&bytes[header..])?,
        };
        if !self.received.fresh(sequence) {
            return Ok(None);
        }
        if sequence > MAX_SEQUENCE || plain.len() > MAX_PACKET {
            return Err("The relay exceeded a packet size or key lifetime limit.".into());
        }
        self.received.record(sequence);
        if plain == KEEPALIVE {
            return Ok(None);
        }
        match plain.first().map(|byte| byte >> 4) {
            Some(4) if plain.len() >= 20 => Ok(Some(plain)),
            _ => Ok(None),
        }
    }
}

fn exchange_message(
    credentials: bool,
    legacy: Option<Cipher>,
    transport: Transport,
) -> Outcome<Zeroizing<Vec<u8>>> {
    let mut message = Zeroizing::new(vec![0; 117]);
    message[4] = 2;
    SystemRandom::new()
        .fill(&mut message[5..])
        .map_err(|_| "Could not generate cryptographic randomness.")?;
    let protocol = match transport {
        Transport::Tcp => "TCPv4_CLIENT",
        Transport::Udp => "UDPv4",
    };
    let mut options = format!("V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto {protocol}");
    match legacy {
        Some(Cipher::Aes128Cbc) => {
            options.push_str(",cipher AES-128-CBC,keysize 128,key-method 2,tls-client")
        }
        Some(Cipher::Aes256Cbc) => {
            options.push_str(",cipher AES-256-CBC,keysize 256,key-method 2,tls-client")
        }
        _ => {}
    }
    for value in [
        options.as_str(),
        if credentials { "vpn" } else { "" },
        if credentials { "vpn" } else { "" },
        "IV_PROTO=10\nIV_PLAT=win\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n",
    ] {
        message.extend_from_slice(&((value.len() + 1) as u16).to_be_bytes());
        message.extend_from_slice(value.as_bytes());
        message.push(0);
    }
    Ok(message)
}

fn peer_exchange_extent(bytes: &[u8]) -> Outcome<Option<usize>> {
    let Some(prefix) = bytes.get(..71) else {
        return Ok(None);
    };
    if prefix[..5] != [0, 0, 0, 0, 2] {
        return Err("The relay sent an invalid data key exchange.".into());
    }
    let length = u16::from_be_bytes([prefix[69], prefix[70]]) as usize;
    if length == 0 || length > 2048 {
        return Err("The relay sent an invalid key exchange options field.".into());
    }
    Ok((bytes.len() >= 71 + length).then_some(71 + length))
}

pub struct Tunnel {
    wire: Wire,
    control: Control,
    data: Data,
    last_sent: Instant,
    last_received: Instant,
    ping_interval: Duration,
    receive_timeout: Duration,
}

impl Tunnel {
    pub(crate) fn start_udp_ping(&mut self) -> Option<RelayPing> {
        let udp = self.control.udp.as_mut()?;
        let reading = Arc::new(Mutex::new(PingReading::Measuring));
        udp.probe = Some(ControlProbe {
            reading: Arc::clone(&reading),
            next: Instant::now(),
            pending: None,
        });
        Some(reading)
    }

    #[cfg(windows)]
    pub(crate) fn peer(&self) -> Outcome<SocketAddr> {
        match &self.wire {
            Wire::Tcp(wire) => wire.socket.peer_addr(),
            Wire::Udp(socket) => socket.peer_addr(),
        }
        .map_err(|error| format!("Read the connected relay address. {error}"))
    }

    #[cfg(windows)]
    pub(crate) fn udp_endpoints(&self) -> Outcome<Option<(SocketAddr, SocketAddr)>> {
        match &self.wire {
            Wire::Tcp(_) => Ok(None),
            Wire::Udp(socket) => socket
                .local_addr()
                .and_then(|local| socket.peer_addr().map(|remote| Some((local, remote))))
                .map_err(|error| format!("Read the UDP relay socket addresses. {error}")),
        }
    }

    pub fn connect(relay: Relay) -> Outcome<(Self, Lease)> {
        let mut last_error = None;
        let mut connected = None;
        for address in relay.addresses()?.into_iter().take(3) {
            match Wire::connect(address, relay.transport) {
                Ok(wire) => {
                    connected = Some(wire);
                    break;
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        let mut wire = connected.ok_or_else(|| {
            last_error.map_or_else(
                || "The relay did not resolve to an address supported by this profile.".into(),
                |error| format!("Connect to the relay. {error}"),
            )
        })?;
        wire.set_read_timeout(Duration::from_millis(45))
            .map_err(|error| error.to_string())?;
        let mut client = [0; 8];
        SystemRandom::new()
            .fill(&mut client)
            .map_err(|_| "Could not create a relay session ID.")?;
        let tls =
            ClientConnection::new(relay.tls, relay.name).map_err(|error| error.to_string())?;
        let mut control = Control {
            client,
            server: None,
            sent: 0,
            received: 0,
            tls,
            application: Vec::new(),
            udp: (relay.transport == Transport::Udp).then(UdpControl::default),
        };
        control.output(&mut wire, RESET_CLIENT, &[])?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let exchange = exchange_message(relay.username_password, relay.legacy, relay.transport)?;
        let mut server_random = Zeroizing::new([0u8; 64]);
        let mut offered = false;
        let mut requested = false;
        let lease = loop {
            if Instant::now() > deadline {
                return Err("The relay timed out during authenticated tunnel setup.".into());
            }
            control.retransmit(&mut wire, Instant::now())?;
            if let Some(frame) = wire.next()?
                && !(relay.transport == Transport::Udp && matches!(frame[0] >> 3, DATA | DATA_PEER))
            {
                control.receive(&mut wire, &frame)?;
            }
            if control.server.is_some() && !control.tls.is_handshaking() && !offered {
                control.write(&mut wire, &exchange)?;
                offered = true;
            }
            if offered
                && !requested
                && let Some(size) = peer_exchange_extent(&control.application)?
            {
                server_random.copy_from_slice(&control.application[5..69]);
                control.application.drain(..size);
                control.write(&mut wire, b"PUSH_REQUEST\0")?;
                requested = true;
            }
            if requested {
                if control
                    .application
                    .windows(11)
                    .any(|bytes| bytes == b"AUTH_FAILED")
                {
                    return Err("The relay rejected the client authentication.".into());
                }
                if let Some(start) = control
                    .application
                    .windows(11)
                    .position(|bytes| bytes == b"PUSH_REPLY,")
                    && let Some(length) = control.application[start..]
                        .iter()
                        .position(|byte| *byte == 0)
                {
                    let message = std::str::from_utf8(&control.application[start..start + length])
                        .map_err(|_| "Invalid relay control message.")?;
                    let lease = Lease::parse(message, relay.legacy)?;
                    control.application.clear();
                    break lease;
                }
            }
        };
        let material = if lease.exporter {
            let mut material = Zeroizing::new([0u8; 256]);
            control
                .tls
                .export_keying_material(material.as_mut(), b"EXPORTER-OpenVPN-datakeys", None)
                .map_err(|error| format!("Derive the authenticated data channel keys. {error}"))?;
            material
        } else {
            legacy::keys(
                exchange[5..117].try_into().expect("client key source"),
                &server_random,
                &control.client,
                &control.server.ok_or("Missing relay session ID.")?,
            )
        };
        let mut data = Data::new(&lease, relay.auth, &material)?;
        data.received.reorder = relay.transport == Transport::Udp;
        wire.set_read_timeout(Duration::from_millis(5))
            .map_err(|error| format!("Configure the tunnel packet transport. {error}"))?;
        let now = Instant::now();
        Ok((
            Self {
                wire,
                control,
                data,
                last_sent: now,
                last_received: now,
                ping_interval: lease.keepalive.interval,
                receive_timeout: lease.keepalive.timeout,
            },
            lease,
        ))
    }

    pub fn send(&mut self, packet: &[u8]) -> Outcome<()> {
        self.wire.send(&self.data.seal(packet)?)?;
        self.last_sent = Instant::now();
        Ok(())
    }

    pub fn receive(&mut self) -> Outcome<Option<Vec<u8>>> {
        if self.last_received.elapsed() >= self.receive_timeout {
            return Err(format!(
                "No authenticated packets arrived from the relay for {} seconds.",
                self.receive_timeout.as_secs()
            ));
        }
        self.control.retransmit(&mut self.wire, Instant::now())?;
        self.control.poll_probe(&mut self.wire, Instant::now());
        if self.last_sent.elapsed() >= self.ping_interval {
            self.send(KEEPALIVE)?;
        }
        let Some(frame) = self.wire.next()? else {
            return Ok(None);
        };
        let packet = match frame[0] >> 3 {
            DATA | DATA_PEER => {
                let received = self.data.received;
                let packet = match self.data.open(&frame) {
                    Ok(packet) => packet,
                    Err(_) if self.control.udp.is_some() => return Ok(None),
                    Err(error) => return Err(error),
                };
                if self.data.received != received {
                    self.last_received = Instant::now();
                }
                packet
            }
            _ => {
                self.control.receive(&mut self.wire, &frame)?;
                while let Some(length) = self.control.application.iter().position(|byte| *byte == 0)
                {
                    let message = &self.control.application[..length];
                    if message == b"RESTART" || message.starts_with(b"RESTART,") {
                        return Err("The relay asked GateSplit to reconnect.".into());
                    }
                    if message == b"EXIT" {
                        return Err("The relay closed the VPN session.".into());
                    }
                    if message == b"AUTH_FAILED" || message.starts_with(b"AUTH_FAILED,") {
                        return Err("The relay rejected authentication for the VPN session.".into());
                    }
                    self.control.application.drain(..=length);
                }
                None
            }
        };
        Ok(packet)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::{ServerConfig, ServerConnection, pki_types::PrivatePkcs8KeyDer};
    use std::{net::TcpListener, sync::Arc, thread};

    #[test]
    fn negotiates_tls_and_preserves_bidirectional_packets_over_tcp() {
        tunnel_round_trip(Transport::Tcp);
    }

    #[test]
    fn negotiates_udp_despite_loss_and_reordering() {
        tunnel_round_trip(Transport::Udp);
    }

    fn tunnel_round_trip(protocol: Transport) {
        const PUSH: &str = "PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM,peer-id 1,key-derivation tls-ekm,ping 1,ping-restart 4";
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = cert.pem();
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        let tcp =
            (protocol == Transport::Tcp).then(|| TcpListener::bind(("127.0.0.1", 0)).unwrap());
        let udp = (protocol == Transport::Udp).then(|| UdpSocket::bind(("127.0.0.1", 0)).unwrap());
        let port = tcp
            .as_ref()
            .map_or_else(
                || udp.as_ref().unwrap().local_addr().unwrap(),
                |listener| listener.local_addr().unwrap(),
            )
            .port();
        let server = thread::spawn(move || {
            let mut transport = if let Some(listener) = tcp {
                let (socket, _) = listener.accept().unwrap();
                Wire::Tcp(Framed {
                    socket,
                    buffer: Vec::new(),
                })
            } else {
                let socket = udp.unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut dropped = [0; 128];
                let (count, peer) = socket.recv_from(&mut dropped).unwrap();
                assert_eq!(dropped[0], RESET_CLIENT << 3);
                let mut retried = [0; 128];
                assert_eq!(socket.recv_from(&mut retried).unwrap(), (count, peer));
                assert_eq!(dropped[..count], retried[..count]);
                socket.connect(peer).unwrap();
                Wire::Udp(socket)
            };
            transport.set_read_timeout(Duration::from_secs(5)).unwrap();
            let mut outgoing = 0u32;
            let mut control_frame = |code, payload: &[u8]| {
                let mut frame = vec![code << 3];
                frame.extend_from_slice(&[55; 8]);
                frame.push(0);
                frame.extend_from_slice(&outgoing.to_be_bytes());
                frame.extend_from_slice(payload);
                outgoing += 1;
                frame
            };
            if protocol == Transport::Tcp {
                let reset = transport.next().unwrap().unwrap();
                assert_eq!(reset[0], RESET_CLIENT << 3);
            }
            transport.send(&control_frame(RESET_SERVER, &[])).unwrap();
            let mut tls = ServerConnection::new(Arc::new(config)).unwrap();
            let start = Instant::now();
            let mut request = Vec::new();
            let mut exchanged = false;
            loop {
                assert!(start.elapsed() < Duration::from_secs(10));
                let frame = transport.next().unwrap().unwrap();
                if frame[0] >> 3 == ACK {
                    continue;
                }
                let frame = ControlFrame::parse(&frame).unwrap();
                if protocol == Transport::Udp {
                    let mut ack = vec![ACK << 3];
                    ack.extend_from_slice(&[55; 8]);
                    ack.push(1);
                    ack.extend_from_slice(&frame.id.unwrap().to_be_bytes());
                    ack.extend_from_slice(&frame.session);
                    transport.send(&ack).unwrap();
                }
                tls.read_tls(&mut Cursor::new(frame.payload)).unwrap();
                tls.process_new_packets().unwrap();
                let mut buffer = [0; 4096];
                if let Ok(bytes) = tls.reader().read(&mut buffer) {
                    request.extend_from_slice(&buffer[..bytes]);
                }
                if !exchanged && request.len() >= 117 {
                    assert_eq!(&request[..5], &[0, 0, 0, 0, 2]);
                    let mut reply = vec![0, 0, 0, 0, 2];
                    reply.extend_from_slice(&[23; 64]);
                    reply.extend_from_slice(&[0, 1, 0]);
                    tls.writer().write_all(&reply).unwrap();
                    request.clear();
                    exchanged = true;
                }
                let push = request.ends_with(b"PUSH_REQUEST\0");
                if push {
                    tls.writer().write_all(PUSH.as_bytes()).unwrap();
                    tls.writer().write_all(b"\0").unwrap();
                }
                let mut output = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut output).unwrap();
                }
                let mut frames: Vec<_> = output
                    .chunks(400)
                    .map(|part| control_frame(CONTROL, part))
                    .collect();
                if protocol == Transport::Udp {
                    frames.reverse();
                }
                for frame in frames {
                    transport.send(&frame).unwrap();
                }
                if push {
                    break;
                }
            }
            let lease = Lease::parse(PUSH, None).unwrap();
            let mut material = Zeroizing::new([0u8; 256]);
            tls.export_keying_material(material.as_mut(), b"EXPORTER-OpenVPN-datakeys", None)
                .unwrap();
            material.rotate_left(128);
            let mut data = Data::new(&lease, Auth::Sha1, &material).unwrap();
            let mut keepalive_received = false;
            loop {
                let input = transport.next().unwrap().unwrap();
                if input[0] >> 3 == ACK {
                    continue;
                }
                if input[0] >> 3 == CONTROL {
                    let probe = ControlFrame::parse(&input).unwrap();
                    assert!(probe.payload.is_empty());
                    let mut ack = vec![ACK << 3];
                    ack.extend_from_slice(&[55; 8]);
                    ack.push(1);
                    ack.extend_from_slice(&probe.id.unwrap().to_be_bytes());
                    ack.extend_from_slice(&probe.session);
                    transport.send(&ack).unwrap();
                    continue;
                }
                let previous = data.received;
                let Some(packet) = data.open(&input).unwrap() else {
                    keepalive_received |= previous != data.received;
                    continue;
                };
                assert!(keepalive_received);
                assert_eq!(packet.len(), 20);
                let first = data.seal(&packet).unwrap();
                if protocol == Transport::Udp {
                    let mut second_packet = packet.clone();
                    second_packet[19] = 1;
                    let second = data.seal(&second_packet).unwrap();
                    transport.send(&second).unwrap();
                    transport.send(&second).unwrap();
                }
                transport.send(&first).unwrap();
                break;
            }
        });
        let proto = if protocol == Transport::Udp {
            "udp4"
        } else {
            "tcp-client"
        };
        let input = format!("dev tun\nproto {proto}\nremote localhost {port}\n<ca>\n{pem}</ca>\n");
        let relay = Relay::parse(&input).unwrap();
        let (mut client, lease) = Tunnel::connect(relay).unwrap();
        assert_eq!(lease.peer_id, Some([0, 0, 1]));
        assert_eq!(lease.keepalive.interval, Duration::from_secs(1));
        assert_eq!(lease.keepalive.timeout, Duration::from_secs(4));
        let ping = client.start_udp_ping();
        client.last_sent = Instant::now() - Duration::from_secs(2);
        assert!(client.receive().unwrap().is_none());
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        client.send(&packet).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        if protocol == Transport::Udp {
            loop {
                assert!(Instant::now() < end);
                if let Some(received) = client.receive().unwrap() {
                    let mut expected = packet.clone();
                    expected[19] = 1;
                    assert_eq!(received, expected);
                    break;
                }
            }
        }
        loop {
            assert!(Instant::now() < end);
            if let Some(received) = client.receive().unwrap() {
                assert_eq!(received, packet);
                break;
            }
        }
        server.join().unwrap();
        if let Some(ping) = ping {
            assert!(matches!(
                *ping.lock().unwrap(),
                PingReading::Milliseconds(_)
            ));
        }
        client.last_received = Instant::now() - Duration::from_secs(5);
        assert_eq!(
            client.receive().unwrap_err(),
            "No authenticated packets arrived from the relay for 4 seconds."
        );
    }

    #[test]
    #[ignore = "requires a trusted TCP or UDP relay profile and internet access"]
    fn authenticates_to_a_live_relay() {
        let path = std::env::var_os("GATESPLIT_TEST_PROFILE").expect("set GATESPLIT_TEST_PROFILE");
        let relay = Relay::load(std::path::Path::new(&path)).unwrap();
        verify_live_dns(relay);
    }

    pub(crate) fn verify_live_dns(relay: Relay) {
        let (mut tunnel, lease) = Tunnel::connect(relay).unwrap();
        let ping = tunnel.start_udp_ping();
        assert!(!lease.address.is_unspecified());
        eprintln!(
            "Relay keepalive interval {}s, receive timeout {}s",
            lease.keepalive.interval.as_secs(),
            lease.keepalive.timeout.as_secs()
        );

        // Send a DNS query through the encrypted data channel without using a
        // virtual adapter. This distinguishes key agreement from packet interoperability.
        let dns = b"\x71\x24\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let remote = [1, 1, 1, 1];
        let port = 44053u16;
        let mut packet = vec![0u8; 28 + dns.len()];
        packet[0] = 0x45;
        packet[8] = 64;
        packet[9] = 17;
        let size = packet.len() as u16;
        packet[2..4].copy_from_slice(&size.to_be_bytes());
        packet[12..16].copy_from_slice(&lease.address.octets());
        packet[16..20].copy_from_slice(&remote);
        let mut checksum = packet[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_be_bytes(*word) as u32)
            .sum::<u32>();
        while checksum >> 16 != 0 {
            checksum = (checksum & 0xffff) + (checksum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
        packet[20..22].copy_from_slice(&port.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&((dns.len() + 8) as u16).to_be_bytes());
        packet[28..].copy_from_slice(dns);
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut sent = Instant::now() - Duration::from_secs(3);
        loop {
            assert!(
                Instant::now() < deadline,
                "The relay did not return the encrypted DNS response."
            );
            if sent.elapsed() >= Duration::from_secs(2) {
                tunnel.send(&packet).unwrap();
                sent = Instant::now();
            }
            if let Some(response) = tunnel.receive().unwrap() {
                let header = usize::from(response[0] & 15) * 4;
                if header >= 20
                    && response.len() >= header + 20
                    && response[9] == 17
                    && response[12..16] == remote
                    && response[16..20] == lease.address.octets()
                    && response[header + 2..header + 4] == port.to_be_bytes()
                    && response[header + 8..header + 10] == dns[..2]
                {
                    assert_ne!(response[header + 10] & 0x80, 0);
                    break;
                }
            }
        }
        if let Some(ping) = ping {
            let deadline = Instant::now() + Duration::from_secs(7);
            loop {
                if let PingReading::Milliseconds(ms) = *ping.lock().unwrap() {
                    eprintln!("Relay control-channel ping: {ms} ms");
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "The UDP relay did not acknowledge the ping."
                );
                let _ = tunnel.receive().unwrap();
            }
        }
        if let Ok(seconds) = std::env::var("GATESPLIT_TEST_SOAK_SECONDS") {
            let end = Instant::now() + Duration::from_secs(seconds.parse().unwrap());
            while Instant::now() < end {
                let _ = tunnel.receive().unwrap();
            }
        }
    }

    #[test]
    fn handles_partial_tcp_frames_and_rejects_invalid_lengths() {
        let mut buffer = vec![0, 3, 7];
        assert_eq!(take_frame(&mut buffer).unwrap(), None);
        buffer.extend_from_slice(&[8, 9, 0, 1, 4]);
        assert_eq!(take_frame(&mut buffer).unwrap(), Some(vec![7, 8, 9]));
        assert_eq!(take_frame(&mut buffer).unwrap(), Some(vec![4]));
        assert!(take_frame(&mut vec![255, 255]).is_err());
    }

    #[test]
    fn authenticates_frames_and_rejects_replays() {
        let lease = Lease {
            address: "10.8.0.2".parse().unwrap(),
            prefix: 24,
            gateway: None,
            peer_id: Some([0, 0, 3]),
            cipher: Cipher::Aes128Gcm,
            exporter: true,
            keepalive: Default::default(),
        };
        let mut data = Data::new(&lease, Auth::Sha1, &[7; 256]).unwrap();
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        let frame = data.seal(&packet).unwrap();
        let mut corrupt = frame.clone();
        corrupt[10] ^= 1;
        assert!(data.open(&corrupt).is_err());
        assert_eq!(data.open(&frame).unwrap(), Some(packet));
        assert_eq!(data.open(&frame).unwrap(), None);
    }
}
