//! Reading IP packets from the operating system and writing the few
//! packets the tunnel answers with on its own, outside any TCP flow.

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    Icmpv4DstUnreachable, Icmpv4Message, Icmpv4Packet, Icmpv4Repr, Icmpv6DstUnreachable,
    Icmpv6Message, Icmpv6Packet, Icmpv6Repr, IpAddress, IpProtocol, IpRepr, Ipv4Packet, Ipv4Repr,
    Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
};

/// Hop limit on packets the tunnel writes. The packets travel no hops.
const HOP_LIMIT: u8 = 64;
/// The smallest MTU an IPv6 link may have. An ICMPv6 error must fit in it
/// (RFC 4443, Section 2.4).
const IPV6_MIN_MTU: usize = 1280;
const IPV6_HEADER_LEN: usize = 40;
/// The fixed part of an ICMP or ICMPv6 error, before the quoted packet.
const ICMP_HEADER_LEN: usize = 8;

/// The parts of an IP packet the tunnel acts on.
pub(crate) struct Parsed<'a> {
    pub(crate) src: IpAddress,
    pub(crate) dst: IpAddress,
    pub(crate) protocol: IpProtocol,
    pub(crate) payload: &'a [u8],
}

/// Reads the IP header of a packet.
///
/// Returns `None` for a packet that is malformed, is an IPv4 fragment, or
/// has an IPv6 extension header before its payload. The operating system
/// does not fragment what it writes to a tunnel whose MTU it knows, and
/// reassembly would need a buffer per sender, so neither is handled.
pub(crate) fn parse<'a>(packet: &'a [u8], caps: &ChecksumCapabilities) -> Option<Parsed<'a>> {
    match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if caps.ipv4.rx() && !ip.verify_checksum() {
                return None;
            }
            if ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            Some(Parsed {
                src: ip.src_addr().into(),
                dst: ip.dst_addr().into(),
                protocol: ip.next_header(),
                payload: ip.payload(),
            })
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            Some(Parsed {
                src: ip.src_addr().into(),
                dst: ip.dst_addr().into(),
                protocol: ip.next_header(),
                payload: ip.payload(),
            })
        }
        _ => None,
    }
}

/// The source and destination ports of a UDP datagram, and its payload.
pub(crate) fn parse_udp<'a>(
    parsed: &Parsed<'a>,
    caps: &ChecksumCapabilities,
) -> Option<(u16, u16, &'a [u8])> {
    let udp = UdpPacket::new_checked(parsed.payload).ok()?;
    let repr = UdpRepr::parse(&udp, &parsed.src, &parsed.dst, caps).ok()?;
    Some((repr.src_port, repr.dst_port, udp.payload()))
}

/// Writes a UDP datagram.
pub(crate) fn udp(
    src: IpAddress,
    src_port: u16,
    dst: IpAddress,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let repr = UdpRepr { src_port, dst_port };
    let ip = IpRepr::new(
        src,
        dst,
        IpProtocol::Udp,
        repr.header_len() + payload.len(),
        HOP_LIMIT,
    );
    let mut out = vec![0; ip.buffer_len()];
    ip.emit(&mut out, &caps);
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut out[ip.header_len()..]),
        &src,
        &dst,
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &caps,
    );
    out
}

/// Writes the ICMP or ICMPv6 "port unreachable" answer to a packet, as the
/// packet's destination would send it.
///
/// The answer quotes the start of the packet byte for byte, which is how
/// the sender's system finds the socket the error belongs to.
///
/// Returns `None` when no answer is due: an error is never sent about a
/// packet to a multicast or broadcast address, or from an unspecified one
/// (RFC 1122, Section 3.2.2; RFC 4443, Section 2.4).
pub(crate) fn port_unreachable(packet: &[u8], parsed: &Parsed<'_>) -> Option<Vec<u8>> {
    if !parsed.dst.is_unicast() || !parsed.src.is_unicast() {
        return None;
    }
    let header_len = packet.len() - parsed.payload.len();
    match (parsed.src, parsed.dst) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            // The header and eight bytes are what RFC 792 asks for, and
            // they hold the ports.
            let quoted = &packet[..header_len + parsed.payload.len().min(8)];
            let ip = Ipv4Repr {
                src_addr: dst,
                dst_addr: src,
                next_header: IpProtocol::Icmp,
                payload_len: ICMP_HEADER_LEN + quoted.len(),
                hop_limit: HOP_LIMIT,
            };
            let mut out = vec![0; ip.buffer_len() + ip.payload_len];
            ip.emit(
                &mut Ipv4Packet::new_unchecked(&mut out[..]),
                &ChecksumCapabilities::default(),
            );
            let body = &mut out[ip.buffer_len()..];
            body[ICMP_HEADER_LEN..].copy_from_slice(quoted);
            let mut icmp = Icmpv4Packet::new_unchecked(body);
            icmp.set_msg_type(Icmpv4Message::DstUnreachable);
            icmp.set_msg_code(Icmpv4DstUnreachable::PortUnreachable.into());
            icmp.fill_checksum();
            Some(out)
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            // As much of the packet as fits in the minimum MTU.
            let room = IPV6_MIN_MTU - IPV6_HEADER_LEN - ICMP_HEADER_LEN;
            let quoted = &packet[..packet.len().min(room)];
            let ip = Ipv6Repr {
                src_addr: dst,
                dst_addr: src,
                next_header: IpProtocol::Icmpv6,
                payload_len: ICMP_HEADER_LEN + quoted.len(),
                hop_limit: HOP_LIMIT,
            };
            let mut out = vec![0; ip.buffer_len() + ip.payload_len];
            ip.emit(&mut Ipv6Packet::new_unchecked(&mut out[..]));
            let body = &mut out[ip.buffer_len()..];
            body[ICMP_HEADER_LEN..].copy_from_slice(quoted);
            let mut icmp = Icmpv6Packet::new_unchecked(body);
            icmp.set_msg_type(Icmpv6Message::DstUnreachable);
            icmp.set_msg_code(Icmpv6DstUnreachable::PortUnreachable.into());
            icmp.fill_checksum(&dst, &src);
            Some(out)
        }
        _ => None,
    }
}

/// Writes the reply to an ICMP or ICMPv6 echo request, or `None` if the
/// packet is not a well-formed echo request.
pub(crate) fn echo_reply(parsed: &Parsed<'_>, caps: &ChecksumCapabilities) -> Option<Vec<u8>> {
    let tx = ChecksumCapabilities::default();
    match (parsed.src, parsed.dst) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            let request = Icmpv4Packet::new_checked(parsed.payload).ok()?;
            let Icmpv4Repr::EchoRequest {
                ident,
                seq_no,
                data,
            } = Icmpv4Repr::parse(&request, caps).ok()?
            else {
                return None;
            };
            let icmp = Icmpv4Repr::EchoReply {
                ident,
                seq_no,
                data,
            };
            let ip = Ipv4Repr {
                src_addr: dst,
                dst_addr: src,
                next_header: IpProtocol::Icmp,
                payload_len: icmp.buffer_len(),
                hop_limit: HOP_LIMIT,
            };
            let mut out = vec![0; ip.buffer_len() + icmp.buffer_len()];
            ip.emit(&mut Ipv4Packet::new_unchecked(&mut out[..]), &tx);
            icmp.emit(
                &mut Icmpv4Packet::new_unchecked(&mut out[ip.buffer_len()..]),
                &tx,
            );
            Some(out)
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            let request = Icmpv6Packet::new_checked(parsed.payload).ok()?;
            let Icmpv6Repr::EchoRequest {
                ident,
                seq_no,
                data,
            } = Icmpv6Repr::parse(&src, &dst, &request, caps).ok()?
            else {
                return None;
            };
            let icmp = Icmpv6Repr::EchoReply {
                ident,
                seq_no,
                data,
            };
            let ip = Ipv6Repr {
                src_addr: dst,
                dst_addr: src,
                next_header: IpProtocol::Icmpv6,
                payload_len: icmp.buffer_len(),
                hop_limit: HOP_LIMIT,
            };
            let mut out = vec![0; ip.buffer_len() + icmp.buffer_len()];
            ip.emit(&mut Ipv6Packet::new_unchecked(&mut out[..]));
            icmp.emit(
                &dst,
                &src,
                &mut Icmpv6Packet::new_unchecked(&mut out[ip.buffer_len()..]),
                &tx,
            );
            Some(out)
        }
        _ => None,
    }
}
