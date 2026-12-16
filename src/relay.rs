use std::{
    io::Cursor,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

#[cfg(test)]
use std::{
    fs::File,
    io::{BufReader, Read},
    path::Path,
};

use rustls::{
    ClientConfig, Error, InconsistentKeys, RootCertStore,
    pki_types::ServerName,
    sign::{CertifiedKey, SingleCertAndKey},
};
use zeroize::Zeroizing;

pub(crate) const MAX_PROFILE: usize = 256 * 1024;
type Outcome<T> = Result<T, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn parse(protocol: &str) -> Outcome<Self> {
        match protocol {
            "tcp" | "tcp-client" | "tcp4" | "tcp4-client" => Ok(Self::Tcp),
            "udp" | "udp4" => Ok(Self::Udp),
            _ => Err("Choose a TCP or IPv4 UDP relay transport.".into()),
        }
    }
}

pub struct Relay {
    host: String,
    port: u16,
    pub tls: Arc<ClientConfig>,
    pub name: ServerName<'static>,
    pub transport: Transport,
    pub username_password: bool,
    pub legacy: Option<Cipher>,
    pub auth: Auth,
}

impl Relay {
    #[cfg(test)]
    pub fn load(path: &Path) -> Outcome<Self> {
        Self::parse(&Self::read_profile(path)?)
    }

    #[cfg(test)]
    fn read_profile(path: &Path) -> Outcome<Zeroizing<String>> {
        let mut input = Zeroizing::new(String::new());
        BufReader::new(
            File::open(path).map_err(|error| format!("Open the relay profile. {error}"))?,
        )
        .take(MAX_PROFILE as u64 + 1)
        .read_to_string(&mut input)
        .map_err(|error| format!("Read the relay profile. {error}"))?;
        if input.len() > MAX_PROFILE {
            return Err("The relay profile exceeds 256 KiB.".into());
        }
        Ok(input)
    }

    pub fn addresses(&self) -> Outcome<Vec<SocketAddr>> {
        (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map(|addresses| {
                addresses
                    .filter(|address| self.transport == Transport::Tcp || address.is_ipv4())
                    .collect()
            })
            .map_err(|error| format!("Resolve the relay host. {error}"))
    }

    pub(crate) fn parse(input: &str) -> Outcome<Self> {
        Self::parse_with_identity(input, None)
    }

    pub(crate) fn parse_directory(input: &str, ip: Ipv4Addr, hostname: &str) -> Outcome<Self> {
        let label = hostname.strip_suffix(".opengw.net").unwrap_or(hostname);
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("VPN Gate returned an invalid relay hostname.".into());
        }
        let name = format!("{label}.opengw.net");
        Self::parse_with_identity(input, Some((ip, name)))
    }

    fn parse_with_identity(input: &str, identity: Option<(Ipv4Addr, String)>) -> Outcome<Self> {
        if input.len() > MAX_PROFILE {
            return Err("The relay profile is larger than 256 KiB.".into());
        }
        let mut config = Configuration::default();
        for line in input.lines() {
            config.line(line.trim().trim_start_matches('\u{feff}'))?;
        }
        config.complete(identity)
    }
}

#[derive(Default)]
struct Configuration {
    remote: Option<(String, u16, Option<Transport>)>,
    transport: Option<Transport>,
    tunnel: bool,
    authentication: bool,
    legacy: Option<Cipher>,
    auth: Auth,
    certificate_name: Option<String>,
    tls13_only: bool,
    block: Option<Block>,
    ca: String,
    cert: String,
    key: Zeroizing<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Block {
    Ca,
    Cert,
    Key,
}

impl Block {
    fn closing(self) -> &'static str {
        match self {
            Self::Ca => "</ca>",
            Self::Cert => "</cert>",
            Self::Key => "</key>",
        }
    }
}

impl Configuration {
    fn line(&mut self, line: &str) -> Outcome<()> {
        if let Some(block) = self.block {
            if line == block.closing() {
                self.block = None;
            } else if line.starts_with('<') {
                return Err("Relay profile contains a malformed certificate block.".into());
            } else {
                let target = match block {
                    Block::Ca => &mut self.ca,
                    Block::Cert => &mut self.cert,
                    Block::Key => &mut self.key,
                };
                target.push_str(line);
                target.push('\n');
            }
            return Ok(());
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            return Ok(());
        }
        self.block = match line {
            "<ca>" if self.ca.is_empty() => Some(Block::Ca),
            "<cert>" if self.cert.is_empty() => Some(Block::Cert),
            "<key>" if self.key.is_empty() => Some(Block::Key),
            _ => None,
        };
        if self.block.is_some() {
            return Ok(());
        }
        let fields = line
            .split_ascii_whitespace()
            .take_while(|field| !field.starts_with(['#', ';']))
            .collect::<Vec<_>>();
        match fields.as_slice() {
            ["remote", host, port] | ["remote", host, port, _] if self.remote.is_none() => {
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or("The relay profile contains an invalid port.")?;
                let transport = fields
                    .get(3)
                    .map(|protocol| Transport::parse(protocol))
                    .transpose()?;
                self.remote = Some((host.trim_matches('"').to_owned(), port, transport));
            }
            ["proto", protocol] => self.transport = Some(Transport::parse(protocol)?),
            ["dev", "tun"] => self.tunnel = true,
            ["auth-user-pass"] => self.authentication = true,
            ["cipher", "AES-128-CBC"] | ["data-ciphers-fallback", "AES-128-CBC"] => {
                self.legacy = Some(Cipher::Aes128Cbc);
            }
            ["cipher", "AES-256-CBC"] | ["data-ciphers-fallback", "AES-256-CBC"] => {
                self.legacy = Some(Cipher::Aes256Cbc);
            }
            ["auth", "SHA1"] => self.auth = Auth::Sha1,
            ["auth", "SHA256"] => self.auth = Auth::Sha256,
            ["auth", "SHA512"] => self.auth = Auth::Sha512,
            ["tls-version-min", "1.3"] => self.tls13_only = true,
            ["tls-version-min", "1.2"] => {}
            ["verify-x509-name", name, "name"] => {
                self.certificate_name = Some(name.trim_matches('"').into())
            }
            ["remote-cert-tls", "server"]
            | ["client"]
            | ["tls-client"]
            | ["nobind"]
            | ["persist-key"]
            | ["persist-tun"]
            | ["auth-nocache"]
            | ["pull"]
            | [
                "resolv-retry" | "verb" | "mute" | "connect-retry" | "connect-timeout",
                _,
            ]
            | ["cipher", "AES-128-GCM" | "AES-256-GCM"]
            | ["auth-retry", "none"]
            | ["explicit-exit-notify", "0" | "1"]
            | ["explicit-exit-notify"]
            | ["allow-compression", "no"]
            | ["reneg-sec", _] => {}
            ["data-ciphers", values]
                if values.split(':').all(|value| {
                    matches!(
                        value,
                        "AES-128-GCM" | "AES-256-GCM" | "AES-128-CBC" | "AES-256-CBC"
                    )
                }) => {}
            [directive, ..] => {
                return Err(format!("Unsupported relay profile option: {directive}."));
            }
            [] => {}
        }
        Ok(())
    }

    fn complete(self, identity: Option<(Ipv4Addr, String)>) -> Outcome<Relay> {
        if self.block.is_some() {
            return Err("A relay profile certificate block was left open.".into());
        }
        if !self.tunnel {
            return Err("Choose a routed tunnel profile (dev tun).".into());
        }
        let (mut host, port, remote_transport) = self
            .remote
            .ok_or("The relay profile is missing its hostname and port.")?;
        let transport = remote_transport
            .or(self.transport)
            .unwrap_or(Transport::Udp);
        let default_name = if let Some((ip, name)) = identity {
            // The directory profile dials an IP, while the relay certificate
            // identifies the corresponding VPN Gate DNS name.
            if host.parse::<Ipv4Addr>() != Ok(ip) && !host.eq_ignore_ascii_case(&name) {
                return Err(
                    "The profile endpoint does not match the selected VPN Gate relay.".into(),
                );
            }
            host = ip.to_string();
            name
        } else {
            host.clone()
        };
        let name = ServerName::try_from(self.certificate_name.unwrap_or(default_name))
            .map_err(|_| "The relay profile contains an invalid certificate hostname.")?;
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut Cursor::new(self.ca.as_bytes())) {
            roots
                .add(cert.map_err(|error| format!("Read the relay CA. {error}"))?)
                .map_err(|error| format!("Read the relay CA. {error}"))?;
        }
        if roots.is_empty() {
            return Err("The relay profile must provide a trusted CA certificate.".into());
        }
        // The relay profile does not negotiate post-quantum TLS extensions.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let provider = Arc::new(provider);
        let versions = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let config = if self.tls13_only {
            versions.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            versions.with_safe_default_protocol_versions()
        }
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots);
        let tls = if self.cert.is_empty() && self.key.is_empty() {
            config.with_no_client_auth()
        } else {
            let certificates = rustls_pemfile::certs(&mut Cursor::new(self.cert.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("Read the client certificate. {error}"))?;
            let key = rustls_pemfile::private_key(&mut Cursor::new(self.key.as_bytes()))
                .map_err(|error| format!("Read the client key. {error}"))?
                .ok_or("The relay profile is missing the client key.")?;
            if certificates.is_empty() {
                return Err("The relay profile is missing the client certificate.".into());
            }
            let key = provider
                .key_provider
                .load_private_key(key)
                .map_err(|error| format!("Read the client identity. {error}"))?;
            let identity = CertifiedKey::new(certificates, key);
            // Some relay profiles carry a version 1 client certificate. The
            // relay verifies that certificate and proof of key possession.
            if matches!(
                identity.keys_match(),
                Err(Error::InconsistentKeys(InconsistentKeys::KeyMismatch))
            ) {
                return Err("The client certificate does not match its private key.".into());
            }
            config.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(identity)))
        };
        Ok(Relay {
            host,
            port,
            tls: Arc::new(tls),
            name,
            transport,
            username_password: self.authentication,
            legacy: self.legacy,
            auth: self.auth,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub peer_id: Option<[u8; 3]>,
    pub cipher: Cipher,
    pub exporter: bool,
    pub keepalive: Keepalive,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Keepalive {
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(90),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auth {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl Lease {
    pub fn parse(text: &str, legacy: Option<Cipher>) -> Outcome<Self> {
        let mut address = None;
        let mut second = None;
        let mut gateway = None;
        let mut subnet = false;
        let mut peer_id = None;
        let mut cipher = None;
        let mut exporter = false;
        let mut keepalive = Keepalive::default();
        for option in text
            .strip_prefix("PUSH_REPLY,")
            .ok_or("The relay did not send tunnel parameters.")?
            .split(',')
        {
            let words = option.split_ascii_whitespace().collect::<Vec<_>>();
            match words.as_slice() {
                ["ifconfig", local, remote] => {
                    address = Some(
                        local
                            .parse::<Ipv4Addr>()
                            .map_err(|_| "The relay sent an invalid interface address.")?,
                    );
                    second = Some(
                        remote
                            .parse::<Ipv4Addr>()
                            .map_err(|_| "The relay sent invalid interface parameters.")?,
                    );
                }
                ["topology", "subnet"] => subnet = true,
                ["topology", "net30" | "p2p"] => {}
                ["route-gateway", value] => {
                    gateway = Some(value.parse().map_err(|_| "Invalid relay gateway.")?)
                }
                ["peer-id", id] => {
                    let id = id
                        .parse::<u32>()
                        .ok()
                        .filter(|id| *id < 0x00ff_ffff)
                        .ok_or("Invalid relay peer ID.")?;
                    peer_id = Some(id.to_be_bytes()[1..].try_into().expect("three bytes"));
                }
                ["cipher", "AES-128-GCM"] => cipher = Some(Cipher::Aes128Gcm),
                ["cipher", "AES-256-GCM"] => cipher = Some(Cipher::Aes256Gcm),
                ["cipher", "AES-128-CBC"] if legacy == Some(Cipher::Aes128Cbc) => cipher = legacy,
                ["cipher", "AES-256-CBC"] if legacy == Some(Cipher::Aes256Cbc) => cipher = legacy,
                ["key-derivation", "tls-ekm"] => exporter = true,
                ["ping", seconds] => {
                    keepalive.interval = keepalive_interval(seconds, keepalive.interval)?
                }
                ["ping-restart", seconds] | ["ping-exit", seconds] => {
                    keepalive.timeout = keepalive_interval(seconds, keepalive.timeout)?;
                }
                ["protocol-flags", flags @ ..] if flags.contains(&"tls-ekm") => exporter = true,
                ["cipher" | "compress" | "comp-lzo" | "push-continuation", ..] => {
                    return Err("The relay requested unsupported tunnel parameters.".into());
                }
                _ => {}
            }
        }
        let cipher = cipher
            .or(legacy)
            .ok_or("The relay did not negotiate a supported cipher.")?;
        if !exporter && legacy != Some(cipher) {
            return Err(
                "The relay did not support authenticated exporter-based key exchange.".into(),
            );
        }
        let second = second.ok_or("The relay did not assign an IPv4 interface address.")?;
        let prefix = if subnet {
            let mask = u32::from(second);
            let bits = mask.leading_ones();
            if bits == 0 || mask != (u32::MAX << (32 - bits)) {
                return Err("The relay sent an invalid IPv4 subnet mask.".into());
            }
            bits as u8
        } else {
            gateway = gateway.or(Some(second));
            32
        };
        let address = address.ok_or("The relay did not assign an IPv4 interface address.")?;
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            return Err("The relay assigned an unusable interface address.".into());
        }
        Ok(Self {
            address,
            prefix,
            gateway,
            peer_id,
            cipher,
            exporter,
            keepalive,
        })
    }
}

fn keepalive_interval(seconds: &str, default: Duration) -> Outcome<Duration> {
    let seconds = seconds
        .parse::<u32>()
        .map_err(|_| "The relay sent an invalid keepalive interval.")?;
    Ok(if seconds == 0 {
        default
    } else {
        Duration::from_secs(seconds.into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_untrusted_profile_contents() {
        assert!(
            Relay::parse("dev tun\nproto tcp\nremote relay.example 443\nup script.ps1").is_err()
        );
        assert!(Relay::parse("dev tun\nproto tcp\nremote relay.example 443").is_err());
        assert!(Relay::parse("dev tun\nproto udp\nremote relay.example 443").is_err());
    }

    #[test]
    fn reads_a_subnet_lease_and_rejects_invalid_masks() {
        let lease = Lease::parse("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.255.255.0,route-gateway 10.8.0.1,peer-id 257,cipher AES-256-GCM,key-derivation tls-ekm", None).unwrap();
        assert_eq!(lease.prefix, 24);
        assert_eq!(lease.peer_id, Some([0, 1, 1]));
        assert!(Lease::parse("PUSH_REPLY,topology subnet,ifconfig 10.8.0.2 255.0.255.0,cipher AES-256-GCM,key-derivation tls-ekm", None).is_err());
    }
}
