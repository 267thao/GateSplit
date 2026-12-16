use std::{
    fs::File,
    io::{BufReader, Cursor, Read},
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    sync::Arc,
};

use rustls::{
    ClientConfig, Error, InconsistentKeys, RootCertStore,
    pki_types::ServerName,
    sign::{CertifiedKey, SingleCertAndKey},
};
use zeroize::Zeroizing;

const MAX_PROFILE: u64 = 256 * 1024;
type Outcome<T> = Result<T, String>;

pub struct Relay {
    host: String,
    port: u16,
    pub tls: Arc<ClientConfig>,
    pub name: ServerName<'static>,
    pub username_password: bool,
    pub legacy: Option<Cipher>,
    pub auth: Auth,
}

impl Relay {
    pub fn load(path: &Path) -> Outcome<Self> {
        let mut input = Zeroizing::new(String::new());
        BufReader::new(
            File::open(path).map_err(|error| format!("Open the relay profile. {error}"))?,
        )
        .take(MAX_PROFILE + 1)
        .read_to_string(&mut input)
        .map_err(|error| format!("Read the relay profile. {error}"))?;
        if input.len() as u64 > MAX_PROFILE {
            return Err("The relay profile is larger than 256 KiB.".into());
        }
        Self::parse(&input)
    }

    pub fn addresses(&self) -> Outcome<Vec<SocketAddr>> {
        (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map(|addresses| addresses.collect())
            .map_err(|error| format!("Resolve the relay host. {error}"))
    }

    pub(crate) fn parse(input: &str) -> Outcome<Self> {
        let mut config = Configuration::default();
        for line in input.lines() {
            config.line(line.trim().trim_start_matches('\u{feff}'))?;
        }
        config.complete()
    }
}

#[derive(Default)]
struct Configuration {
    remote: Option<(String, u16)>,
    mode: Option<String>,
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
            ["remote", host, port] if self.remote.is_none() => {
                let port = port
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or("The relay profile contains an invalid port.")?;
                self.remote = Some((host.trim_matches('"').to_owned(), port));
            }
            [
                "proto",
                protocol @ ("tcp" | "tcp-client" | "tcp4" | "tcp4-client"),
            ] => self.mode = Some((*protocol).into()),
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

    fn complete(self) -> Outcome<Relay> {
        if self.block.is_some() {
            return Err("A relay profile certificate block was left open.".into());
        }
        if self.mode.is_none() || !self.tunnel {
            return Err("Choose a TCP relay profile with a routed tunnel (dev tun).".into());
        }
        let (host, port) = self
            .remote
            .ok_or("The relay profile is missing its hostname and port.")?;
        let name = ServerName::try_from(self.certificate_name.unwrap_or_else(|| host.clone()))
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
        })
    }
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
