use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bincore_crypto::Identity;
use bincore_proto::NodeId;
use bincore_route::{
    InsertOutcome, IpPrefix, Link, LinkStateAnnouncement, LinkStateDb,
    PrefixV4, PrefixV6, RouteError, SignedLsa,
};

fn node(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn lsa(
    identity: &Identity,
    seq: u64,
    links: Vec<(NodeId, u32)>,
    prefixes: Vec<IpPrefix>,
) -> SignedLsa {
    SignedLsa::sign(
        LinkStateAnnouncement {
            origin: identity.node_id(),
            seq,
            links: links
                .into_iter()
                .map(|(neighbor, cost)| Link { neighbor, cost })
                .collect(),
            prefixes,
        },
        identity,
    )
    .unwrap()
}

fn insert(db: &mut LinkStateDb, identity: &Identity, signed: SignedLsa) -> InsertOutcome {
    db.insert(identity.node_id(), &identity.ed25519_public(), signed)
        .unwrap()
}

#[test]
fn signed_lsa_roundtrip_and_verify() {
    let identity = node(1);
    let signed = lsa(
        &identity,
        7,
        vec![(NodeId([2u8; 16]), 10)],
        vec![IpPrefix::V4(PrefixV4::host(Ipv4Addr::new(
            10, 144, 0, 1,
        )))],
    );
    let bytes = signed.encode().unwrap();
    assert_eq!(bytes[0], 1, "IPv4-only LSA must remain v1-compatible");
    assert_eq!(&bytes[49..53], &[10, 144, 0, 1]);
    assert_eq!(bytes[53], 32);
    let decoded = SignedLsa::decode(&bytes).unwrap();
    assert_eq!(decoded, signed);
    decoded
        .verify(identity.node_id(), &identity.ed25519_public())
        .unwrap();

    let mut tampered = decoded.clone();
    tampered.announcement.seq += 1;
    assert!(matches!(
        tampered.verify(identity.node_id(), &identity.ed25519_public()),
        Err(RouteError::Crypto(_))
    ));
    let other = node(9);
    assert!(matches!(
        decoded.verify(other.node_id(), &other.ed25519_public()),
        Err(RouteError::OriginMismatch { .. })
    ));
}

#[test]
fn sequence_handling_rejects_stale_and_equivocating_lsas() {
    let identity = node(1);
    let mut db = LinkStateDb::new();
    assert_eq!(insert(&mut db, &identity, lsa(&identity, 5, vec![], vec![])), InsertOutcome::Updated);
    assert_eq!(insert(&mut db, &identity, lsa(&identity, 5, vec![], vec![])), InsertOutcome::Duplicate);
    assert_eq!(insert(&mut db, &identity, lsa(&identity, 4, vec![], vec![])), InsertOutcome::Stale);
    let conflicting = lsa(
        &identity,
        5,
        vec![],
        vec![IpPrefix::V4(PrefixV4::host(Ipv4Addr::new(
            10, 0, 0, 9,
        )))],
    );
    assert!(matches!(
        db.insert(identity.node_id(), &identity.ed25519_public(), conflicting),
        Err(RouteError::Equivocation(_, 5))
    ));
    assert_eq!(insert(&mut db, &identity, lsa(&identity, 6, vec![], vec![])), InsertOutcome::Updated);
    assert_eq!(db.get(&identity.node_id()).unwrap().announcement.seq, 6);
}

#[test]
fn line_topology_routes_through_two_hops_and_reaches_subnet_proxy() {
    let a = node(1);
    let b = node(2);
    let c = node(3);
    let a_ip = PrefixV4::host(Ipv4Addr::new(10, 144, 0, 1)).into();
    let b_ip = PrefixV4::host(Ipv4Addr::new(10, 144, 0, 2)).into();
    let c_ip = PrefixV4::host(Ipv4Addr::new(10, 144, 0, 3)).into();
    let lan = PrefixV4::new(Ipv4Addr::new(192, 168, 50, 0), 24)
        .unwrap()
        .into();

    let mut db = LinkStateDb::new();
    insert(&mut db, &a, lsa(&a, 1, vec![(b.node_id(), 10)], vec![a_ip]));
    insert(
        &mut db,
        &b,
        lsa(&b, 1, vec![(a.node_id(), 10), (c.node_id(), 5)], vec![b_ip]),
    );
    insert(
        &mut db,
        &c,
        lsa(&c, 1, vec![(b.node_id(), 5)], vec![c_ip, lan]),
    );

    let table = db.compute_routes(a.node_id());
    let self_route =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 1))).unwrap();
    assert_eq!(self_route.next_hop, None);
    assert_eq!(self_route.cost, 0);

    let to_c =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 3))).unwrap();
    assert_eq!(to_c.origin, c.node_id());
    assert_eq!(to_c.next_hop, Some(b.node_id()));
    assert_eq!(to_c.cost, 15);
    assert_eq!(to_c.hops, 2);

    let to_lan =
        table.lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42))).unwrap();
    assert_eq!(to_lan.origin, c.node_id());
    assert_eq!(to_lan.next_hop, Some(b.node_id()));
    assert!(table
        .lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 1)))
        .is_none());
}

#[test]
fn dijkstra_picks_cheaper_path_and_reacts_to_cost_update() {
    let a = node(11);
    let b = node(12);
    let c = node(13);
    let d = node(14);
    let mut db = LinkStateDb::new();
    insert(
        &mut db,
        &a,
        lsa(&a, 1, vec![(b.node_id(), 5), (d.node_id(), 3)], vec![]),
    );
    insert(&mut db, &b, lsa(&b, 1, vec![(c.node_id(), 5)], vec![]));
    let c_ip = PrefixV4::host(Ipv4Addr::new(10, 144, 0, 13)).into();
    insert(&mut db, &c, lsa(&c, 1, vec![], vec![c_ip]));
    insert(&mut db, &d, lsa(&d, 1, vec![(c.node_id(), 3)], vec![]));

    let table = db.compute_routes(a.node_id());
    let route =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 13))).unwrap();
    assert_eq!(route.next_hop, Some(d.node_id()));
    assert_eq!(route.cost, 6);

    insert(
        &mut db,
        &d,
        lsa(&d, 2, vec![(c.node_id(), 100)], vec![]),
    );
    let table = db.compute_routes(a.node_id());
    let route =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 13))).unwrap();
    assert_eq!(route.next_hop, Some(b.node_id()));
    assert_eq!(route.cost, 10);
}

#[test]
fn longest_prefix_wins() {
    let a = node(21);
    let b = node(22);
    let mut db = LinkStateDb::new();
    insert(
        &mut db,
        &a,
        lsa(&a, 1, vec![(b.node_id(), 1)], vec![]),
    );
    insert(
        &mut db,
        &b,
        lsa(
            &b,
            1,
            vec![],
            vec![
                PrefixV4::new(Ipv4Addr::new(10, 0, 0, 0), 8)
                    .unwrap()
                    .into(),
                PrefixV4::new(Ipv4Addr::new(10, 1, 2, 0), 24)
                    .unwrap()
                    .into(),
            ],
        ),
    );
    let table = db.compute_routes(a.node_id());
    let specific =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 5))).unwrap();
    assert_eq!(specific.prefix.len(), 24);
    assert_eq!(specific.next_hop, Some(b.node_id()));
    let broad =
        table.lookup(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))).unwrap();
    assert_eq!(broad.prefix.len(), 8);
    assert_eq!(broad.next_hop, Some(b.node_id()));
}

#[test]
fn ipv6_prefixes_route_without_matching_ipv4() {
    let a = node(31);
    let b = node(32);
    let address: Ipv6Addr = "fd00:144::2".parse().unwrap();
    let subnet: Ipv6Addr = "fd10:200::99".parse().unwrap();
    let mut db = LinkStateDb::new();
    insert(&mut db, &a, lsa(&a, 1, vec![(b.node_id(), 4)], vec![]));
    insert(
        &mut db,
        &b,
        lsa(
            &b,
            1,
            vec![],
            vec![
                PrefixV6::host(address).into(),
                PrefixV6::new(subnet, 64).unwrap().into(),
            ],
        ),
    );
    let table = db.compute_routes(a.node_id());
    let host = table.lookup(IpAddr::V6(address)).unwrap();
    assert_eq!(host.next_hop, Some(b.node_id()));
    assert_eq!(host.prefix.len(), 128);
    let route = table
        .lookup(IpAddr::V6("fd10:200::1234".parse().unwrap()))
        .unwrap();
    assert_eq!(route.next_hop, Some(b.node_id()));
    assert_eq!(route.prefix.to_string(), "fd10:200::/64");
    assert!(table
        .lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .is_none());
}

#[test]
fn ipv6_lsa_uses_v2_while_ipv4_only_lsa_stays_v1() {
    let identity = node(41);
    let v4 = LinkStateAnnouncement {
        origin: identity.node_id(),
        seq: 1,
        links: vec![],
        prefixes: vec![PrefixV4::new(
            Ipv4Addr::new(10, 144, 1, 0),
            24,
        )
        .unwrap()
        .into()],
    }
    .encode()
    .unwrap();
    assert_eq!(v4[0], 1);
    assert_eq!(&v4[29..33], &[10, 144, 1, 0]);
    assert_eq!(v4[33], 24);

    let v6 = LinkStateAnnouncement {
        prefixes: vec![PrefixV6::new(
            "fd00:144:1::".parse().unwrap(),
            64,
        )
        .unwrap()
        .into()],
        ..LinkStateAnnouncement::decode(&v4).unwrap()
    }
    .encode()
    .unwrap();
    assert_eq!(v6[0], 2);
    assert_eq!(v6[29], 6);
    assert_eq!(v6[46], 64);
    assert_eq!(
        LinkStateAnnouncement::decode(&v6).unwrap().prefixes[0],
        IpPrefix::V6(PrefixV6::new("fd00:144:1::".parse().unwrap(), 64).unwrap())
    );
}
