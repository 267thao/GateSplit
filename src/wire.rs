use std::{
    io::{self, Cursor, Read, Write},
    net::TcpStream,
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
    relay::{Auth, Cipher, Lease, Relay},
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
                id: None,
                payload: &[],
            });
        }
        let id = tail.get(..4).ok_or("Missing control sequence number.")?;
        Ok(Self {
            opcode,
            session,
            ack_target,
            id: Some(u32::from_be_bytes(id.try_into().expect("four bytes"))),
            payload: &tail[4..],
        })
    }
}

struct Control {
    client: [u8; 8],
    server: Option<[u8; 8]>,
    sent: u32,
    received: u32,
    tls: ClientConnection,
    application: Vec<u8>,
}

impl Control {
    fn output(&mut self, transport: &mut Framed, opcode: u8, payload: &[u8]) -> Outcome<()> {
        let packet_id = self.sent;
        self.sent = packet_id
            .checked_add(1)
            .ok_or("Control sequence exhausted.")?;
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(opcode << 3);
        frame.extend_from_slice(&self.client);
        frame.push(0);
        frame.extend_from_slice(&packet_id.to_be_bytes());
        frame.extend_from_slice(payload);
        transport.send(&frame)
    }

    fn receive(&mut self, transport: &mut Framed, bytes: &[u8]) -> Outcome<()> {
        let frame = ControlFrame::parse(bytes)?;
        if frame.ack_target.is_some_and(|target| target != self.client) {
            return Err("The relay returned an acknowledgment for a different session.".into());
        }
        if frame.opcode == RESET_SERVER && self.server.is_none() {
            self.server = Some(frame.session);
        } else if self.server != Some(frame.session) || frame.opcode == RESET_SERVER {
            return Err("The relay unexpectedly reset the control session.".into());
        }
        if let Some(id) = frame.id {
            if id > self.received {
                return Err("A relay control frame arrived out of order.".into());
            }
            let mut ack = Vec::with_capacity(22);
            ack.push(ACK << 3);
            ack.extend_from_slice(&self.client);
            ack.push(1);
            ack.extend_from_slice(&id.to_be_bytes());
            ack.extend_from_slice(&frame.session);
            transport.send(&ack)?;
            if id == self.received {
                self.received = id.checked_add(1).ok_or("Control sequence exhausted.")?;
                if frame.opcode == CONTROL {
                    let mut payload = Cursor::new(frame.payload);
                    while (payload.position() as usize) < frame.payload.len() {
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
                                Err(error) => {
                                    return Err(format!("Read authenticated relay data. {error}"));
                                }
                            };
                            self.application.extend_from_slice(&block[..length]);
                            if self.application.len() > MAX_MESSAGE {
                                return Err("The relay sent excessive control data.".into());
                            }
                        }
                    }
                }
            }
        }
        if self.server.is_some() {
            self.flush(transport)?;
        }
        Ok(())
    }

    fn flush(&mut self, transport: &mut Framed) -> Outcome<()> {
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

    fn write(&mut self, transport: &mut Framed, message: &[u8]) -> Outcome<()> {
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
    received: u32,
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
            received: 0,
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
                if sequence <= self.received {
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
        if sequence <= self.received {
            return Ok(None);
        }
        if sequence > MAX_SEQUENCE || plain.len() > MAX_PACKET {
            return Err("The relay exceeded a packet size or key lifetime limit.".into());
        }
        self.received = sequence;
        if plain == KEEPALIVE {
            return Ok(None);
        }
        match plain.first().map(|byte| byte >> 4) {
            Some(4) if plain.len() >= 20 => Ok(Some(plain)),
            _ => Ok(None),
        }
    }
}

fn exchange_message(credentials: bool, legacy: Option<Cipher>) -> Outcome<Zeroizing<Vec<u8>>> {
    let mut message = Zeroizing::new(vec![0; 117]);
    message[4] = 2;
    SystemRandom::new()
        .fill(&mut message[5..])
        .map_err(|_| "Could not generate cryptographic randomness.")?;
    let options = match legacy {
        Some(Cipher::Aes128Cbc) => {
            "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto TCPv4_CLIENT,cipher AES-128-CBC,keysize 128,key-method 2,tls-client"
        }
        Some(Cipher::Aes256Cbc) => {
            "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto TCPv4_CLIENT,cipher AES-256-CBC,keysize 256,key-method 2,tls-client"
        }
        _ => "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto TCPv4_CLIENT",
    };
    for value in [
        options,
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
    wire: Framed,
    control: Control,
    data: Data,
    last_sent: Instant,
    last_received: Instant,
}

impl Tunnel {
    pub fn connect(relay: Relay) -> Outcome<(Self, Lease)> {
        let mut last_error = None;
        let mut socket = None;
        for address in relay.addresses()?.into_iter().take(3) {
            match TcpStream::connect_timeout(&address, Duration::from_secs(5)) {
                Ok(connected) => {
                    socket = Some(connected);
                    break;
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        let socket = socket
            .ok_or_else(|| format!("Connect to the relay. {}", last_error.unwrap_or_default()))?;
        socket
            .set_nodelay(true)
            .map_err(|error| error.to_string())?;
        socket
            .set_read_timeout(Some(Duration::from_millis(45)))
            .map_err(|error| error.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        let mut wire = Framed {
            socket,
            buffer: Vec::new(),
        };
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
        };
        control.output(&mut wire, RESET_CLIENT, &[])?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let exchange = exchange_message(relay.username_password, relay.legacy)?;
        let mut server_random = Zeroizing::new([0u8; 64]);
        let mut offered = false;
        let mut requested = false;
        let lease = loop {
            if Instant::now() > deadline {
                return Err("The relay timed out during authenticated tunnel setup.".into());
            }
            if let Some(frame) = wire.next()? {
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
        let data = Data::new(&lease, relay.auth, &material)?;
        wire.socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .map_err(|error| format!("Configure the tunnel packet transport. {error}"))?;
        let now = Instant::now();
        Ok((
            Self {
                wire,
                control,
                data,
                last_sent: now,
                last_received: now,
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
        if self.last_sent.elapsed() > Duration::from_secs(10) {
            self.send(KEEPALIVE)?;
        }
        if self.last_received.elapsed() > Duration::from_secs(90) {
            return Err("The relay stopped responding.".into());
        }
        let Some(frame) = self.wire.next()? else {
            return Ok(None);
        };
        let packet = match frame[0] >> 3 {
            DATA | DATA_PEER => {
                let received = self.data.received;
                let packet = self.data.open(&frame)?;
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
                    if message == b"EXIT" || message.starts_with(b"AUTH_FAILED") {
                        return Err("The relay ended the tunnel session.".into());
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
mod tests {
    use super::*;
    use rustls::{ServerConfig, ServerConnection, pki_types::PrivatePkcs8KeyDer};
    use std::{net::TcpListener, sync::Arc, thread};

    #[test]
    fn negotiates_tls_and_preserves_bidirectional_packets_over_tcp() {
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
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut transport = Framed {
                socket,
                buffer: Vec::new(),
            };
            let mut outgoing = 0u32;
            let mut send_control = |transport: &mut Framed, code, payload: &[u8]| {
                let mut frame = vec![code << 3];
                frame.extend_from_slice(&[55; 8]);
                frame.push(0);
                frame.extend_from_slice(&outgoing.to_be_bytes());
                frame.extend_from_slice(payload);
                transport.send(&frame).unwrap();
                outgoing += 1;
            };
            let reset = transport.next().unwrap().unwrap();
            assert_eq!(reset[0], RESET_CLIENT << 3);
            send_control(&mut transport, RESET_SERVER, &[]);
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
                    tls.writer().write_all(b"PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM,peer-id 1,key-derivation tls-ekm\0").unwrap();
                }
                let mut output = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut output).unwrap();
                }
                for part in output.chunks(1200) {
                    send_control(&mut transport, CONTROL, part);
                }
                if push {
                    break;
                }
            }
            let lease = Lease::parse("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM,peer-id 1,key-derivation tls-ekm", None).unwrap();
            let mut material = Zeroizing::new([0u8; 256]);
            tls.export_keying_material(material.as_mut(), b"EXPORTER-OpenVPN-datakeys", None)
                .unwrap();
            material.rotate_left(128);
            let mut data = Data::new(&lease, Auth::Sha1, &material).unwrap();
            loop {
                let input = transport.next().unwrap().unwrap();
                if input[0] >> 3 == ACK {
                    continue;
                }
                let packet = data.open(&input).unwrap().unwrap();
                assert_eq!(packet.len(), 20);
                transport.send(&data.seal(&packet).unwrap()).unwrap();
                break;
            }
        });
        let input =
            format!("dev tun\nproto tcp-client\nremote localhost {port}\n<ca>\n{pem}</ca>\n");
        let relay = Relay::parse(&input).unwrap();
        let (mut client, lease) = Tunnel::connect(relay).unwrap();
        assert_eq!(lease.peer_id, Some([0, 0, 1]));
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        client.send(&packet).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            assert!(Instant::now() < end);
            if let Some(received) = client.receive().unwrap() {
                assert_eq!(received, packet);
                break;
            }
        }
        server.join().unwrap();
    }

    #[test]
    #[ignore = "requires a trusted TCP relay profile and internet access"]
    fn authenticates_to_a_live_relay() {
        let path = std::env::var_os("GATESPLIT_TEST_PROFILE").expect("set GATESPLIT_TEST_PROFILE");
        let relay = Relay::load(std::path::Path::new(&path)).unwrap();
        let (mut tunnel, lease) = Tunnel::connect(relay).unwrap();
        assert!(!lease.address.is_unspecified());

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
