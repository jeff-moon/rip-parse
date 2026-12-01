# rip-parse

Zero-copy parsing, owned header types, serialization, and [`etherparse`](https://crates.io/crates/etherparse) `PacketBuilder` support for **RIP** (Routing Information Protocol):

- **RIPv1** (RFC 1058)
- **RIPv2** (RFC 2453, including authentication entries and RFC 4822)
- **RIPng** (RFC 2080, IPv6)

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | Yes | Enables `std::io::Write` methods and `alloc`. |
| `alloc` | Via `std` | Enables `write_to_vec` and unbounded `PacketBuilder` slice buffers. |
| *(none)* | — | Full `#![no_std]` without allocator support. |

```toml
[dependencies]
etherparse = "0.21"
rip-parse = "0.1"
```

## Example: Building & Parsing RIPv2

```rust
use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use rip_parse::{
    PacketBuilderIpExt, RipCommand, RipHeader, RipSlice, RipV2Entry, RipV2RouteEntry,
    RIPV2_MULTICAST_ADDR, RIP_AFI_INET, RIP_VERSION_2,
};

let entries = [RipV2Entry::Route(RipV2RouteEntry {
    address_family_identifier: RIP_AFI_INET,
    route_tag: 0,
    ip_address: [10, 0, 0, 0],
    subnet_mask: [255, 255, 255, 0],
    next_hop: [0, 0, 0, 0],
    metric: 1,
})];

// Automatically sets UDP port 520 -> 520 and computes IPv4 + UDP checksums
let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x01, 0x00, 0x5e, 0, 0, 9])
    .ipv4([192, 168, 1, 1], RIPV2_MULTICAST_ADDR, 1)
    .rip(RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_2));

let mut packet = Vec::with_capacity(builder.size_for_entries(entries.len()));
builder.write_v2_entries(&mut packet, &entries).unwrap();

let sliced = SlicedPacket::from_ethernet(&packet).unwrap();
if let Some(TransportSlice::Udp(udp)) = sliced.transport {
    let rip_slice = RipSlice::from_udp_slice(&udp).unwrap();
    assert!(matches!(rip_slice, RipSlice::V2(_)));
}
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
