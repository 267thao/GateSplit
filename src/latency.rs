use std::{net::SocketAddr, ptr::null};

use windows::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY32, ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6SendEcho2,
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    },
    Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0},
};

struct EchoHandle(HANDLE);

impl Drop for EchoHandle {
    fn drop(&mut self) {
        let _ = unsafe { IcmpCloseHandle(self.0) };
    }
}

pub fn measure(peer: SocketAddr) -> Option<u32> {
    const TIMEOUT_MS: u32 = 900;
    // The buffer is aligned for either reply layout and includes room for
    // ICMP error data and the IPv6 I/O status block.
    let mut reply = [0u64; 32];
    let size = size_of_val(&reply) as u32;
    let ptr = reply.as_mut_ptr().cast();
    match peer {
        SocketAddr::V4(address) => unsafe {
            let handle = EchoHandle(IcmpCreateFile().ok()?);
            let count = IcmpSendEcho(
                handle.0,
                u32::from_ne_bytes(address.ip().octets()),
                null(),
                0,
                None,
                ptr,
                size,
                TIMEOUT_MS,
            );
            if count == 0 {
                return None;
            }
            let reply = &*ptr.cast::<ICMP_ECHO_REPLY32>();
            (reply.Status == IP_SUCCESS).then_some(reply.RoundTripTime)
        },
        SocketAddr::V6(address) => unsafe {
            let handle = EchoHandle(Icmp6CreateFile().ok()?);
            let source = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            let target = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: address.scope_id(),
                },
                ..Default::default()
            };
            let count = Icmp6SendEcho2(
                handle.0,
                None,
                None,
                None,
                &source,
                &target,
                null(),
                0,
                None,
                ptr,
                size,
                TIMEOUT_MS,
            );
            if count == 0 {
                return None;
            }
            let reply = &*ptr.cast::<ICMPV6_ECHO_REPLY_LH>();
            (reply.Status == IP_SUCCESS).then_some(reply.RoundTripTime)
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_ipv4_loopback() {
        assert!(measure("127.0.0.1:443".parse().unwrap()).is_some());
    }
}
