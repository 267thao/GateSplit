use std::{
    ffi::c_void,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use windows::{
    Win32::Networking::WinHttp::*,
    core::{PCWSTR, w},
};
use zeroize::Zeroizing;

use crate::relay::{MAX_PROFILE, Relay};

const MAX_DOWNLOAD: u64 = 20 * 1024 * 1024;
const MAX_ENCODED_PROFILE: usize = MAX_PROFILE.div_ceil(3) * 4;
const MAX_LINE: u64 = MAX_ENCODED_PROFILE as u64 + 64 * 1024;
const TOO_LARGE: &str = "The VPN Gate directory exceeds 20 MiB.";
const CACHE_HEADER: &str = "# GateSplit VPN Gate cache v1";
const MAX_CACHE_HEADER: u64 = 1024;
type Outcome<T> = Result<T, String>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayId {
    hostname: String,
    pub ip: Ipv4Addr,
}

pub struct RelayEntry {
    pub id: RelayId,
    pub country: String,
    pub country_code: String,
    pub ping: Option<u32>,
    pub speed: Option<u64>,
    pub sessions: Option<u32>,
    pub uptime: Option<Duration>,
    pub score: u64,
}

pub struct SavedRelay {
    hostname: Option<String>,
    pub ip: IpAddr,
    pub country: String,
}

pub struct RelayProfile {
    pub relay: SavedRelay,
    profile: Zeroizing<String>,
}

impl SavedRelay {
    pub fn read(path: &Path) -> Outcome<Self> {
        let mut input = BufReader::new(
            File::open(path)
                .map_err(|error| format!("Open the saved relay profile. {error}"))?
                .take(MAX_CACHE_HEADER),
        );
        Self::read_header(&mut input)
    }

    fn read_header(input: &mut impl BufRead) -> Outcome<Self> {
        let mut header = String::new();
        input
            .read_line(&mut header)
            .map_err(|error| format!("Read the saved relay profile. {error}"))?;
        if header.trim_end_matches(['\r', '\n']) != CACHE_HEADER {
            return Err("The saved relay profile has an invalid header.".into());
        }
        header.clear();
        input
            .read_line(&mut header)
            .map_err(|error| format!("Read the saved relay profile. {error}"))?;
        let line = header
            .strip_suffix('\n')
            .and_then(|line| line.strip_prefix("# Relay "))
            .ok_or("The saved relay profile is missing its relay details.")?;
        let mut fields = line.trim_end_matches('\r').splitn(3, ' ');
        let (Some(hostname), Some(ip), Some(country)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err("The saved relay profile has incomplete relay details.".into());
        };
        let ip = ip
            .parse()
            .map_err(|_| "The saved relay profile contains an invalid address.")?;
        if hostname.is_empty()
            || country.is_empty()
            || country.len() > 100
            || country.chars().any(char::is_control)
        {
            return Err("The saved relay profile has invalid relay details.".into());
        }
        Ok(Self {
            hostname: (hostname != "-").then(|| hostname.to_owned()),
            ip,
            country: country.into(),
        })
    }
}

impl RelayProfile {
    pub fn local(profile: Zeroizing<String>, ip: IpAddr) -> Self {
        Self {
            relay: SavedRelay {
                hostname: None,
                ip,
                country: "Local profile".into(),
            },
            profile,
        }
    }

    pub fn read(path: &Path) -> Outcome<Self> {
        let mut source = BufReader::new(
            File::open(path).map_err(|error| format!("Open the saved relay profile. {error}"))?,
        );
        let cached = source
            .fill_buf()
            .map_err(|error| format!("Read the relay profile. {error}"))?
            .starts_with(CACHE_HEADER.as_bytes());
        let relay = if cached {
            Some(SavedRelay::read_header(
                &mut (&mut source).take(MAX_CACHE_HEADER),
            )?)
        } else {
            None
        };
        let mut profile = Zeroizing::new(String::new());
        source
            .take(MAX_PROFILE as u64 + 1)
            .read_to_string(&mut profile)
            .map_err(|error| format!("Read the saved relay profile. {error}"))?;
        if profile.len() > MAX_PROFILE {
            return Err("The saved relay profile exceeds 256 KiB.".into());
        }
        Ok(match relay {
            Some(relay) => Self { relay, profile },
            None => Self::local(profile, Ipv4Addr::UNSPECIFIED.into()),
        })
    }

    pub fn record_peer(&mut self, peer: IpAddr) {
        if self.relay.hostname.is_none() {
            self.relay.ip = peer;
        }
    }

    pub fn save_to(&self, folder: &Path) -> Outcome<PathBuf> {
        let address = self.relay.ip.to_string().replace(':', "-");
        let file = match &self.relay.hostname {
            Some(host)
                if host.len() <= 63 + ".opengw.net".len()
                    && host.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
                    }) =>
            {
                format!("vpngate-{host}-{address}.ovpn")
            }
            Some(_) => return Err("The relay hostname cannot be used for an export.".into()),
            None => {
                let digest = ring::digest::digest(&ring::digest::SHA256, self.profile.as_bytes());
                let fingerprint = u64::from_be_bytes(
                    digest.as_ref()[..8].try_into().expect("eight digest bytes"),
                );
                format!("local-relay-{address}-{fingerprint:016x}.ovpn")
            }
        };
        let path = folder.join(file);
        self.save(&path)?;
        Ok(path)
    }

    pub fn parse(&self) -> Outcome<Relay> {
        match (&self.relay.hostname, self.relay.ip) {
            (None, _) => Relay::parse(&self.profile),
            (Some(hostname), IpAddr::V4(ip)) => Relay::parse_directory(&self.profile, ip, hostname),
            _ => Err("The saved VPN Gate relay has an invalid address.".into()),
        }
    }

    pub fn save(&self, path: &Path) -> Outcome<()> {
        let folder = path.parent().ok_or("The relay cache has no folder.")?;
        fs::create_dir_all(folder).map_err(|error| format!("Create the relay cache. {error}"))?;
        let temporary = path.with_extension("tmp");
        let result = (|| -> io::Result<()> {
            let mut file = File::create(&temporary)?;
            writeln!(file, "{CACHE_HEADER}")?;
            writeln!(
                file,
                "# Relay {} {} {}",
                self.relay.hostname.as_deref().unwrap_or("-"),
                self.relay.ip,
                self.relay.country
            )?;
            file.write_all(self.profile.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(format!("Save the relay profile. {error}"));
        }
        Ok(())
    }
}

pub fn fetch() -> Outcome<Vec<RelayEntry>> {
    let mut entries = Vec::new();
    scan(download()?, MAX_DOWNLOAD, |entry, _| {
        entries.push(entry);
        Ok(None::<()>)
    })?;
    if entries.is_empty() {
        return Err("VPN Gate returned no relay profiles.".into());
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.score));
    Ok(entries)
}

pub fn load(id: &RelayId) -> Outcome<RelayProfile> {
    load_selected(download()?, id)
}

fn load_selected(reader: impl Read, id: &RelayId) -> Outcome<RelayProfile> {
    scan(reader, MAX_DOWNLOAD, |entry, encoded| {
        if entry.id != *id {
            return Ok(None);
        }
        if encoded.len() > MAX_ENCODED_PROFILE {
            return Err("The selected relay profile exceeds 256 KiB.".into());
        }
        let decoded = Zeroizing::new(
            STANDARD
                .decode(encoded)
                .map_err(|_| "VPN Gate returned an invalid relay profile.")?,
        );
        let profile = std::str::from_utf8(&decoded)
            .map_err(|_| "VPN Gate returned a relay profile with invalid text.")?;
        Ok(Some(RelayProfile {
            relay: SavedRelay {
                hostname: Some(entry.id.hostname),
                ip: entry.id.ip.into(),
                country: entry.country,
            },
            profile: Zeroizing::new(profile.to_owned()),
        }))
    })?
    .ok_or_else(|| {
        "The selected relay is no longer listed. Refresh the relay list and choose again.".into()
    })
}

fn scan<T>(
    reader: impl Read,
    limit: u64,
    mut visit: impl FnMut(RelayEntry, &str) -> Outcome<Option<T>>,
) -> Outcome<Option<T>> {
    let mut input = BufReader::new(reader.take(limit + 1));
    let mut line = String::new();
    let mut bytes = 0;
    let mut header = false;
    let mut trailer = false;
    loop {
        line.clear();
        let read = (&mut input)
            .take(MAX_LINE + 1)
            .read_line(&mut line)
            .map_err(|error| format!("Read the VPN Gate directory. {error}"))?
            as u64;
        bytes += read;
        if bytes > limit {
            return Err(TOO_LARGE.into());
        }
        if read > MAX_LINE {
            return Err("VPN Gate returned an oversized relay row.".into());
        }
        if read == 0 {
            return if header && trailer {
                Ok(None)
            } else {
                Err("VPN Gate returned an incomplete relay directory.".into())
            };
        }
        let row = line.trim_end_matches(['\r', '\n']);
        if bytes == read {
            if row.trim_start_matches('\u{feff}') != "*vpn_servers" {
                return Err("VPN Gate returned an unexpected directory format.".into());
            }
        } else if !header {
            header = row.starts_with(
                "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,",
            ) && row.ends_with(",OpenVPN_ConfigData_Base64");
            if !header {
                return Err("VPN Gate returned unexpected directory columns.".into());
            }
        } else if row == "*" {
            trailer = true;
        } else if !trailer
            && let Some((entry, encoded)) = relay_row(row)
            && let Some(selected) = visit(entry, encoded)?
        {
            return Ok(Some(selected));
        }
    }
}

fn relay_row(row: &str) -> Option<(RelayEntry, &str)> {
    // VPN Gate puts free-form operator text after the fixed metadata and the
    // base64 profile at the end of the line.
    let mut fields = row.splitn(8, ',');
    let hostname = fields.next()?;
    let ip = fields.next()?.parse().ok()?;
    let score = fields.next()?.parse().ok()?;
    let ping = fields.next()?.parse().ok();
    let speed = fields.next()?.parse().ok();
    let country = fields.next()?.trim().trim_matches('"');
    let country_code = fields.next()?;
    let (details, encoded) = fields.next()?.rsplit_once(',')?;
    let mut statistics = details.split(',');
    let sessions = statistics.next()?.trim().parse().ok();
    let uptime = statistics
        .next()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_millis);
    let encoded = encoded.trim().trim_matches('"');
    if hostname.is_empty()
        || hostname.len() > 253
        || !hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        || country.is_empty()
        || country.len() > 100
        || country.chars().any(char::is_control)
        || details.matches(',').count() < 6
        || encoded.is_empty()
    {
        return None;
    }
    Some((
        RelayEntry {
            id: RelayId {
                hostname: hostname.into(),
                ip,
            },
            country: match country_code {
                "KR" => "South Korea",
                _ => country,
            }
            .into(),
            country_code: if country_code.len() == 2
                && country_code.bytes().all(|byte| byte.is_ascii_alphabetic())
            {
                country_code.to_ascii_uppercase()
            } else {
                "—".into()
            },
            ping,
            speed,
            sessions,
            uptime,
            score,
        },
        encoded,
    ))
}

struct HttpHandle(*mut c_void);

impl HttpHandle {
    fn new(raw: *mut c_void) -> windows::core::Result<Self> {
        if raw.is_null() {
            Err(windows::core::Error::from_thread())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for HttpHandle {
    fn drop(&mut self) {
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

struct Download {
    request: HttpHandle,
    _connection: HttpHandle,
    _session: HttpHandle,
    deadline: Instant,
}

impl Read for Download {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "VPN Gate download timed out.",
            ));
        }
        let mut count = 0;
        unsafe {
            WinHttpReadData(
                self.request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len().min(u32::MAX as usize) as u32,
                &mut count,
            )
        }
        .map_err(io::Error::other)?;
        Ok(count as usize)
    }
}

fn download() -> Outcome<Download> {
    fn open() -> windows::core::Result<(Download, u32)> {
        let deadline = Instant::now() + Duration::from_secs(35);
        let no_text = PCWSTR::null();
        unsafe {
            let session = HttpHandle::new(WinHttpOpen(
                w!("GateSplit"),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                no_text,
                no_text,
                0,
            ))?;
            WinHttpSetTimeouts(session.0, 5000, 5000, 5000, 10000)?;
            let connection =
                HttpHandle::new(WinHttpConnect(session.0, w!("www.vpngate.net"), 443, 0))?;
            let request = HttpHandle::new(WinHttpOpenRequest(
                connection.0,
                w!("GET"),
                w!("/api/iphone/"),
                no_text,
                no_text,
                null(),
                WINHTTP_FLAG_SECURE,
            ))?;
            WinHttpSetOption(
                Some(request.0),
                WINHTTP_OPTION_REDIRECT_POLICY,
                Some(&WINHTTP_OPTION_REDIRECT_POLICY_NEVER.to_ne_bytes()),
            )?;
            WinHttpSendRequest(request.0, None, None, 0, 0, 0)?;
            WinHttpReceiveResponse(request.0, null_mut())?;
            let mut status = 0u32;
            let mut size = size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                no_text,
                Some((&mut status as *mut u32).cast()),
                &mut size,
                null_mut(),
            )?;
            Ok((
                Download {
                    request,
                    _connection: connection,
                    _session: session,
                    deadline,
                },
                status,
            ))
        }
    }

    let (body, status) =
        open().map_err(|error| format!("Download the VPN Gate directory. {error}"))?;
    if status != 200 {
        return Err(format!("VPN Gate returned HTTP {status}."));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires access to the live VPN Gate directory and a relay"]
    fn opens_a_tunnel_from_the_live_directory() {
        let entries = fetch().unwrap();
        let mut last_error = String::new();
        for entry in entries.into_iter().take(3) {
            match load(&entry.id)
                .and_then(|profile| profile.parse())
                .and_then(crate::wire::Tunnel::connect)
            {
                Ok(_) => return,
                Err(error) => {
                    last_error = format!("{:?}: {error}", entry.id);
                    eprintln!("{last_error}");
                }
            }
        }
        panic!("No relay accepted the connection. {last_error}");
    }

    #[test]
    #[ignore = "requires a live UDP relay IP from the VPN Gate directory"]
    fn exchanges_dns_through_a_live_udp_directory_relay() {
        let ip = std::env::var("GATESPLIT_TEST_UDP_RELAY_IP")
            .expect("set GATESPLIT_TEST_UDP_RELAY_IP")
            .parse::<Ipv4Addr>()
            .unwrap();
        let entry = fetch()
            .unwrap()
            .into_iter()
            .find(|entry| entry.id.ip == ip)
            .expect("the selected UDP relay is no longer listed");
        let relay = load(&entry.id).unwrap().parse().unwrap();
        assert_eq!(relay.transport, crate::relay::Transport::Udp);
        crate::wire::tests::verify_live_dns(relay);
    }

    const HEADER: &str = "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n";

    #[test]
    fn streams_metadata_and_decodes_only_the_matching_relay() {
        let key = rcgen::generate_simple_self_signed(vec!["two.opengw.net".into()]).unwrap();
        let udp = STANDARD.encode(format!(
            "client\ndev tun\nproto udp\nremote 192.0.2.2 1194\n<ca>\n{}</ca>\n",
            key.cert.pem(),
        ));
        let rows = format!(
            "{HEADER}one,192.0.2.1,20,-,1000000,Thailand,TH,0,2,3,4,5,operator,message,invalid!\r\n\
            two,192.0.2.2,10,8,2000000,Korea Republic of,KR,42,180000000,3,4,5,operator,with,commas,{udp}\r\n*\r\n"
        );
        let mut entries = Vec::new();
        scan(rows.as_bytes(), MAX_DOWNLOAD, |entry, _| {
            entries.push(entry);
            Ok(None::<()>)
        })
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].country, "Thailand");
        assert_eq!(entries[0].ping, None);
        assert_eq!(entries[0].sessions, Some(0));
        assert_eq!(entries[1].country, "South Korea");
        assert_eq!(entries[1].country_code, "KR");
        assert_eq!(entries[1].ping, Some(8));
        assert_eq!(entries[1].speed, Some(2_000_000));
        assert_eq!(entries[1].sessions, Some(42));
        assert_eq!(entries[1].uptime, Some(Duration::from_secs(180_000)));
        assert_eq!(entries[1].score, 10);
        let selected = load_selected(rows.as_bytes(), &entries[1].id).unwrap();
        assert_eq!(
            selected.parse().unwrap().transport,
            crate::relay::Transport::Udp
        );
        let mut missing = entries.remove(1).id;
        missing.hostname = "different".into();
        assert!(
            load_selected(rows.as_bytes(), &missing)
                .err()
                .unwrap()
                .contains("no longer listed")
        );
    }

    #[test]
    fn saves_only_the_last_profile_and_reloads_it_from_disk() {
        let certificate =
            rcgen::generate_simple_self_signed(vec!["sample.opengw.net".into()]).unwrap();
        let profile = RelayProfile {
            relay: SavedRelay {
                hostname: Some("sample".into()),
                ip: "192.0.2.7".parse().unwrap(),
                country: "Thailand".into(),
            },
            profile: Zeroizing::new(format!(
                "dev tun\nproto udp\nremote 192.0.2.7 1194\n<ca>\n{}</ca>\n",
                certificate.cert.pem()
            )),
        };
        let folder =
            std::env::temp_dir().join(format!("gatesplit-profile-cache-{}", std::process::id()));
        let path = folder.join("last-relay.ovpn");
        profile.save(&path).unwrap();
        let mut reloaded = RelayProfile::read(&path).unwrap();
        assert_eq!(reloaded.relay.hostname, profile.relay.hostname);
        assert_eq!(reloaded.relay.ip, profile.relay.ip);
        assert_eq!(
            reloaded.parse().unwrap().transport,
            crate::relay::Transport::Udp
        );
        reloaded.relay.country = "Thailand test".into();
        reloaded.save(&path).unwrap();
        assert_eq!(SavedRelay::read(&path).unwrap().country, "Thailand test");
        let local = RelayProfile::local(reloaded.profile, "2001:db8::7".parse().unwrap());
        local.save(&path).unwrap();
        let reloaded = RelayProfile::read(&path).unwrap();
        assert_eq!(reloaded.relay.ip, local.relay.ip);
        assert!(reloaded.relay.hostname.is_none());
        assert_eq!(
            reloaded.parse().unwrap().transport,
            crate::relay::Transport::Udp
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(folder).unwrap();
    }

    #[test]
    fn rejects_oversized_and_truncated_directories() {
        let body = format!("{HEADER}*\n");
        let skip = |_: RelayEntry, _: &str| Ok(None::<()>);
        assert!(scan(body.as_bytes(), body.len() as u64, skip).is_ok());
        assert_eq!(
            scan(body.as_bytes(), body.len() as u64 - 1, skip),
            Err(TOO_LARGE.into())
        );
        assert!(scan(HEADER.as_bytes(), MAX_DOWNLOAD, skip).is_err());
    }
}
