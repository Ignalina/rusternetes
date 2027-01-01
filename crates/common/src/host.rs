//! What the host says of its addresses and file systems, asked of the Linux
//! kernel with no C library between.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{recv, sendto, socket_with};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// NLM_F_REQUEST | NLM_F_DUMP
const DUMP: u16 = 0x301;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

/// The IPv4 addresses of the calling thread's network namespace, in the order
/// of their interfaces.
pub fn ipv4_addresses() -> io::Result<Vec<Ipv4Addr>> {
    // Protocol 0 is NETLINK_ROUTE.
    let kernel = SocketAddrNetlink::new(0, 0);
    let (family, flags) = (AddressFamily::NETLINK, SocketFlags::CLOEXEC);
    let socket = socket_with(family, SocketType::RAW, flags, None)?;

    // struct nlmsghdr and struct ifaddrmsg
    let mut ask = [0u8; 24];
    ask[..4].copy_from_slice(&24u32.to_ne_bytes());
    ask[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
    ask[6..8].copy_from_slice(&DUMP.to_ne_bytes());
    ask[16] = AddressFamily::INET.as_raw() as u8;
    sendto(&socket, &ask, SendFlags::empty(), &kernel)?;

    let mut found = Vec::new();
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        let (_, len) = recv(&socket, &mut buffer[..], RecvFlags::TRUNC)?;
        let answer = buffer.get(..len).ok_or(io::ErrorKind::InvalidData)?;
        if read_addresses(answer, &mut found)? {
            return Ok(found);
        }
    }
}

/// Reads one datagram of the dump; true if it was the last.
fn read_addresses(mut answer: &[u8], found: &mut Vec<Ipv4Addr>) -> io::Result<bool> {
    while !answer.is_empty() {
        let len = u32_at(answer, 0)? as usize;
        let message = answer.get(..len).ok_or(io::ErrorKind::InvalidData)?;
        match u16_at(message, 4)? {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = u32_at(message, 16)? as i32;
                return Err(io::Error::from_raw_os_error(code.wrapping_neg()));
            }
            RTM_NEWADDR => found.extend(address(message.get(24..).unwrap_or_default())?),
            _ => {}
        }
        answer = after(answer, len)?;
    }
    Ok(false)
}

/// The address in the attributes: the interface's own, which on a
/// point-to-point link is not IFA_ADDRESS.
fn address(mut attributes: &[u8]) -> io::Result<Option<Ipv4Addr>> {
    let mut found = None;
    while !attributes.is_empty() {
        let len = u16_at(attributes, 0)? as usize;
        let kind = u16_at(attributes, 2)?;
        let value = attributes.get(4..len).ok_or(io::ErrorKind::InvalidData)?;
        if let Ok(ip) = <[u8; 4]>::try_from(value) {
            if kind == IFA_LOCAL || (kind == IFA_ADDRESS && found.is_none()) {
                found = Some(Ipv4Addr::from(ip));
            }
        }
        attributes = after(attributes, len)?;
    }
    Ok(found)
}

/// What follows a part of `len` bytes; parts begin at a multiple of 4.
fn after(bytes: &[u8], len: usize) -> io::Result<&[u8]> {
    if len < 4 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes.get(len.next_multiple_of(4)..).unwrap_or_default())
}

fn u16_at(bytes: &[u8], at: usize) -> io::Result<u16> {
    let two = bytes.get(at..at + 2).ok_or(io::ErrorKind::InvalidData)?;
    Ok(u16::from_ne_bytes([two[0], two[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> io::Result<u32> {
    let four = bytes.get(at..at + 4).ok_or(io::ErrorKind::InvalidData)?;
    Ok(u32::from_ne_bytes([four[0], four[1], four[2], four[3]]))
}

/// The end of a pipe, for a task that must not wait in the kernel: tokio's
/// `from_owned_fd_unchecked` takes it, where its `from_owned_fd` asks C's fcntl.
pub fn without_waiting(end: impl Into<OwnedFd>) -> io::Result<OwnedFd> {
    let end = end.into();
    rustix::io::ioctl_fionbio(&end, true)?;
    Ok(end)
}

/// A mounted file system with room for files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub mount_point: PathBuf,
    pub total_space: u64,
    pub available_space: u64,
    pub is_read_only: bool,
}

/// The mounted disks. Network file systems are left out: a dead server would
/// hang the question.
pub fn disks() -> Vec<Disk> {
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    disk_mounts(&mounts).filter_map(disk).collect()
}

fn disk(mount_point: PathBuf) -> Option<Disk> {
    let said = rustix::fs::statvfs(&mount_point).ok()?;
    (said.f_blocks > 0).then(|| Disk {
        total_space: said.f_frsize.saturating_mul(said.f_blocks),
        available_space: said.f_frsize.saturating_mul(said.f_bavail),
        is_read_only: said.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
        mount_point,
    })
}

fn disk_mounts(mounts: &str) -> impl Iterator<Item = PathBuf> + '_ {
    const NO_DISK: &[&str] = &[
        "rootfs",
        "sysfs",
        "proc",
        "devtmpfs",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "squashfs",
        "rpc_pipefs",
        "iso9660",
        "cifs",
        "nfs",
        "nfs4",
    ];
    mounts.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let (mount_point, kind) = (fields.next()?, fields.next()?);
        let skipped = ["/sys", "/proc", "/run"];
        if NO_DISK.contains(&kind) || skipped.iter().any(|s| mount_point.starts_with(s)) {
            return None;
        }
        let plain = mount_point
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        Some(PathBuf::from(plain))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_address_is_found() {
        assert!(ipv4_addresses().unwrap().contains(&Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn a_cut_answer_is_an_error() {
        let mut message = vec![0u8; 24];
        message[..4].copy_from_slice(&40u32.to_ne_bytes());
        assert!(read_addresses(&message, &mut Vec::new()).is_err());
        assert!(read_addresses(&[0; 16], &mut Vec::new()).is_err());
    }

    #[test]
    fn a_point_to_point_link_gives_its_own_address() {
        let mut attributes = Vec::new();
        for (kind, ip) in [(IFA_ADDRESS, [10, 0, 0, 2]), (IFA_LOCAL, [10, 0, 0, 1])] {
            attributes.extend(8u16.to_ne_bytes());
            attributes.extend(kind.to_ne_bytes());
            attributes.extend(ip);
        }
        let found = address(&attributes).unwrap();
        assert_eq!(found, Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn mounts_with_no_disk_are_left_out() {
        let mounts = "proc /proc proc rw 0 0\n\
                      /dev/vda1 / ext4 rw 0 0\n\
                      tmpfs /tmp tmpfs rw 0 0\n\
                      server:/x /mnt/x nfs4 rw 0 0\n\
                      /dev/vdb /mnt/a\\040disk xfs ro 0 0\n";
        let found: Vec<_> = disk_mounts(mounts).collect();
        assert_eq!(found, [PathBuf::from("/"), PathBuf::from("/mnt/a disk")]);
    }
}
