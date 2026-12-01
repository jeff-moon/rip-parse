use core::net::Ipv6Addr;
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use rip_parse::{
    PacketBuilderIpExt, PacketBuilderUdpExt, RipCommand, RipHeader, RipSlice, RipV1Entry,
    RipV2AuthEntry, RipV2Entry, RipV2RouteEntry, RipngEntry, RipngHeader, RipngSlice,
    RIPNG_UDP_PORT, RIPV2_AUTH_TYPE_SIMPLE_PASSWORD, RIP_AFI_INET, RIP_UDP_PORT, RIP_VERSION_1,
    RIP_VERSION_2,
};

const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
const SRC_IPV6: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];
const DST_IPV6: [u8; 16] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

#[test]
fn packet_builder_ripv2_and_udp_ext() {
    let entries = [
        RipV2Entry::Authentication(RipV2AuthEntry {
            authentication_type: RIPV2_AUTH_TYPE_SIMPLE_PASSWORD,
            authentication_data: *b"my-rip-password\0",
        }),
        RipV2Entry::Route(RipV2RouteEntry {
            address_family_identifier: RIP_AFI_INET,
            route_tag: 7,
            ip_address: [10, 1, 0, 0],
            subnet_mask: [255, 255, 0, 0],
            next_hop: [0, 0, 0, 0],
            metric: 2,
        }),
    ];

    // Via PacketBuilderIpExt::rip (auto port 520 -> 520)
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4([192, 168, 1, 1], [224, 0, 0, 9], 1)
        .rip(RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_2));

    let expected_size = builder.size_for_entries(entries.len());
    let mut packet = Vec::new();
    builder.write_v2_entries(&mut packet, &entries).unwrap();
    assert_eq!(packet.len(), expected_size);

    let sliced = SlicedPacket::from_ethernet(&packet).unwrap();
    let udp = match sliced.transport.unwrap() {
        TransportSlice::Udp(u) => u,
        other => panic!("expected Udp, got {:?}", other),
    };
    assert_eq!(udp.source_port(), RIP_UDP_PORT);
    assert_eq!(udp.destination_port(), RIP_UDP_PORT);

    let rip_slice = RipSlice::from_udp_slice(&udp).unwrap();
    match rip_slice {
        RipSlice::V2(v2) => {
            let parsed: Vec<_> = v2.entries().map(|e| e.to_header()).collect();
            assert_eq!(parsed, entries);
        }
        other => panic!("expected RipSlice::V2, got {:?}", other),
    }

    // Via PacketBuilderUdpExt::rip (custom ports)
    let v1_entry = RipV1Entry::new(RIP_AFI_INET, [10, 0, 0, 0], 1);
    let mut buf = [0u8; 256];
    let written = PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 1)
        .udp(5520, RIP_UDP_PORT)
        .rip(RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_1))
        .write_v1_entries_to_slice(&mut buf, &[v1_entry])
        .unwrap();

    let sliced = SlicedPacket::from_ip(&buf[..written]).unwrap();
    let udp = match sliced.transport.unwrap() {
        TransportSlice::Udp(u) => u,
        other => panic!("expected Udp, got {:?}", other),
    };
    assert_eq!(udp.source_port(), 5520);
    let rip_slice = RipSlice::from_udp_slice(&udp).unwrap();
    assert!(matches!(rip_slice, RipSlice::V1(_)));
}

#[test]
fn packet_builder_ripng_roundtrip() {
    let entries = [RipngEntry {
        prefix: Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0).octets(),
        route_tag: 0,
        prefix_len: 48,
        metric: 1,
    }];

    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv6(SRC_IPV6, DST_IPV6, 255)
        .ripng(RipngHeader::new(RipCommand::RESPONSE));

    let expected_size = builder.size_for_entries(entries.len());
    let mut packet = Vec::new();
    builder.write_entries_to_vec(&mut packet, &entries).unwrap();
    assert_eq!(packet.len(), expected_size);

    let sliced = SlicedPacket::from_ethernet(&packet).unwrap();
    let udp = match sliced.transport.unwrap() {
        TransportSlice::Udp(u) => u,
        other => panic!("expected Udp, got {:?}", other),
    };
    assert_eq!(udp.source_port(), RIPNG_UDP_PORT);
    assert_eq!(udp.destination_port(), RIPNG_UDP_PORT);

    let ripng_slice = RipngSlice::from_udp_slice(&udp).unwrap();
    match ripng_slice {
        RipngSlice::V1(v1) => {
            let parsed: Vec<_> = v1.entries().map(|e| e.to_header()).collect();
            assert_eq!(parsed, entries);
        }
        other => panic!("expected RipngSlice::V1, got {:?}", other),
    }
}

#[test]
fn packet_builder_ripng_jumbo_with_scratch() {
    // 100 RIPng entries = 2004-byte RIPng payload (> 1500-byte default no_alloc stack buffer)
    let entries: Vec<RipngEntry> = (0..100u16)
        .map(|i| RipngEntry {
            prefix: Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0).octets(),
            route_tag: i,
            prefix_len: 48,
            metric: 1,
        })
        .collect();

    let builder = PacketBuilder::ipv6(SRC_IPV6, DST_IPV6, 255)
        .ripng(RipngHeader::new(RipCommand::RESPONSE));

    let expected_size = builder.size_for_entries(entries.len());
    let mut packet = vec![0u8; expected_size];
    let mut scratch = vec![0u8; RipngHeader::LEN + entries.len() * RipngEntry::LEN];

    let written = builder
        .write_entries_to_slice_with_scratch(&mut packet, &mut scratch, &entries)
        .unwrap();
    assert_eq!(written, expected_size);

    let sliced = SlicedPacket::from_ip(&packet[..written]).unwrap();
    let udp = match sliced.transport.unwrap() {
        TransportSlice::Udp(u) => u,
        other => panic!("expected Udp, got {:?}", other),
    };
    match RipngSlice::from_udp_slice(&udp).unwrap() {
        RipngSlice::V1(v1) => {
            assert_eq!(v1.num_entries(), 100);
            let parsed: Vec<_> = v1.entries().map(|e| e.to_header()).collect();
            assert_eq!(parsed, entries);
        }
        other => panic!("expected RipngSlice::V1, got {:?}", other),
    }
}
