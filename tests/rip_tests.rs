use core::net::Ipv6Addr;
use etherparse::{
    err::{Layer, LenError},
    LenSource, UdpHeader, UdpSlice,
};
use rip_parse::*;

#[test]
fn ripv1_request_and_response_roundtrip() {
    let hdr = RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_1);
    let e1 = RipV1Entry::new(RIP_AFI_INET, [10, 0, 0, 0], 1);
    let e2 = RipV1Entry::new(RIP_AFI_INET, [192, 168, 1, 0], RIP_INFINITY);

    let mut wire = Vec::new();
    hdr.write(&mut wire).unwrap();
    e1.write(&mut wire).unwrap();
    e2.write(&mut wire).unwrap();

    let slice = RipSlice::from_slice(&wire).unwrap();
    assert_eq!(slice.header(), hdr);
    assert_eq!(slice.command(), RipCommand::RESPONSE);
    assert_eq!(slice.version(), RIP_VERSION_1);

    match slice {
        RipSlice::V1(v1) => {
            assert_eq!(v1.num_entries(), 2);
            let entries: Vec<RipV1Entry> = v1.entries().map(|e| e.to_header()).collect();
            assert_eq!(entries, vec![e1, e2]);
        }
        other => panic!("expected RipSlice::V1, got {:?}", other),
    }
}

#[test]
fn ripv2_routes_and_authentication_via_udp_slice() {
    let hdr = RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_2);
    let auth = RipV2Entry::Authentication(RipV2AuthEntry {
        authentication_type: RIPV2_AUTH_TYPE_SIMPLE_PASSWORD,
        authentication_data: *b"secret-password\0",
    });
    let route = RipV2Entry::Route(RipV2RouteEntry {
        address_family_identifier: RIP_AFI_INET,
        route_tag: 42,
        ip_address: [172, 16, 0, 0],
        subnet_mask: [255, 255, 0, 0],
        next_hop: [10, 0, 0, 1],
        metric: 3,
    });

    let mut rip_bytes = Vec::new();
    hdr.write(&mut rip_bytes).unwrap();
    auth.write(&mut rip_bytes).unwrap();
    route.write(&mut rip_bytes).unwrap();

    // Wrap inside an etherparse UdpHeader + payload and parse via UdpSlice
    let udp_hdr = UdpHeader {
        source_port: RIP_UDP_PORT,
        destination_port: RIP_UDP_PORT,
        length: (UdpHeader::LEN + rip_bytes.len()) as u16,
        checksum: 0,
    };
    let mut udp_packet = Vec::new();
    udp_hdr.write(&mut udp_packet).unwrap();
    udp_packet.extend_from_slice(&rip_bytes);

    let udp_slice = UdpSlice::from_slice(&udp_packet).unwrap();
    let rip_slice = RipSlice::from_udp_slice(&udp_slice).unwrap();
    assert_eq!(rip_slice.header(), hdr);

    match rip_slice {
        RipSlice::V2(v2) => {
            assert_eq!(v2.num_entries(), 2);
            let entries: Vec<RipV2Entry> = v2.entries().map(|e| e.to_header()).collect();
            assert_eq!(entries, vec![auth, route]);
        }
        other => panic!("expected RipSlice::V2, got {:?}", other),
    }
}

#[test]
fn ripng_routes_and_next_hop_via_udp_slice() {
    let hdr = RipngHeader::new(RipCommand::RESPONSE);
    let next_hop_rte = RipngEntry {
        prefix: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets(),
        route_tag: 0,
        prefix_len: 0,
        metric: RIPNG_METRIC_NEXT_HOP,
    };
    assert!(next_hop_rte.is_next_hop());

    let route_rte = RipngEntry {
        prefix: Ipv6Addr::new(0x2001, 0xdb8, 0xabcd, 0, 0, 0, 0, 0).octets(),
        route_tag: 100,
        prefix_len: 48,
        metric: 2,
    };
    assert!(!route_rte.is_next_hop());

    let mut ripng_bytes = Vec::new();
    hdr.write(&mut ripng_bytes).unwrap();
    next_hop_rte.write(&mut ripng_bytes).unwrap();
    route_rte.write(&mut ripng_bytes).unwrap();

    let udp_hdr = UdpHeader {
        source_port: RIPNG_UDP_PORT,
        destination_port: RIPNG_UDP_PORT,
        length: (UdpHeader::LEN + ripng_bytes.len()) as u16,
        checksum: 0,
    };
    let mut udp_packet = Vec::new();
    udp_hdr.write(&mut udp_packet).unwrap();
    udp_packet.extend_from_slice(&ripng_bytes);

    let udp_slice = UdpSlice::from_slice(&udp_packet).unwrap();
    let ripng_slice = RipngSlice::from_udp_slice(&udp_slice).unwrap();
    assert_eq!(ripng_slice.header(), hdr);
    assert_eq!(ripng_slice.num_entries(), 2);

    let mut iter = ripng_slice.entries();
    let first = iter.next().unwrap();
    assert!(first.is_next_hop());
    assert_eq!(first.to_header(), next_hop_rte);

    let second = iter.next().unwrap();
    assert!(!second.is_next_hop());
    assert_eq!(second.to_header(), route_rte);
    assert!(iter.next().is_none());
}

#[test]
fn rip_error_cases_and_unknown_version() {
    // Too short (< 4)
    for len in 0..4 {
        assert_eq!(
            RipSlice::from_slice(&[0u8; 4][..len]).unwrap_err(),
            LenError {
                required_len: 4,
                len,
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            }
        );
        assert!(RipngSlice::from_slice(&[0u8; 4][..len]).is_err());
    }

    // Truncated entry (header + 10 bytes instead of 20)
    let mut truncated_v2 = vec![0u8; 14];
    truncated_v2[0] = RipCommand::RESPONSE.0;
    truncated_v2[1] = RIP_VERSION_2;
    assert_eq!(
        RipSlice::from_slice(&truncated_v2).unwrap_err(),
        LenError {
            required_len: 24,
            len: 14,
            len_source: LenSource::Slice,
            layer: Layer::UdpPayload,
            layer_start_offset: 0,
        }
    );
    assert!(RipngSlice::from_slice(&truncated_v2).is_err());

    // Unknown RIP version
    let unknown = [RipCommand::REQUEST.0, 99, 0, 0, 1, 2, 3];
    let slice = RipSlice::from_slice(&unknown).unwrap();
    match slice {
        RipSlice::Unknown(u) => {
            assert_eq!(u.command(), RipCommand::REQUEST);
            assert_eq!(u.version(), 99);
            assert_eq!(u.payload(), &[1, 2, 3]);
        }
        other => panic!("expected RipSlice::Unknown, got {:?}", other),
    }
}
