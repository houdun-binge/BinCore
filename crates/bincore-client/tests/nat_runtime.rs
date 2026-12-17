use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bincore_client::{Action, NodeConfig, NodeState};
use bincore_crypto::Identity;
use bincore_punch::{
    encode_binding_success, parse_binding_request, CandidateKind,
    NatMappingBehavior,
};
use bincore_signal::SignalMessage;

#[test]
fn diagnostic_stun_and_nat_pmp_feed_public_candidates_and_cleanup() {
    let now = Instant::now();
    let rendezvous: SocketAddr = "127.0.0.1:24001".parse().unwrap();
    let stun_a: SocketAddr = "192.0.2.10:3478".parse().unwrap();
    let stun_b: SocketAddr = "192.0.2.11:3478".parse().unwrap();
    let gateway: SocketAddr = "192.0.2.1:5351".parse().unwrap();
    let mut config = NodeConfig::new(
        Identity::from_seed([91u8; 32]),
        [92u8; 32],
        Ipv4Addr::new(10, 190, 0, 1),
    );
    config.rendezvous = Some(rendezvous);
    config.stun_servers = vec![stun_a, stun_b];
    config.nat_pmp = true;
    config.nat_pmp_gateway = Some(Ipv4Addr::new(192, 0, 2, 1));
    let mut state = NodeState::new(config, now);
    state.set_bound_port(51820, now);

    let initial = state.on_timer(now);
    let rendezvous_stun = initial
        .iter()
        .find_map(|action| match action {
            Action::Send { to, data }
                if *to == rendezvous
                    && parse_binding_request(data).is_ok() =>
            {
                Some((parse_binding_request(data).unwrap(), data.clone()))
            }
            _ => None,
        })
        .expect("active rendezvous STUN request");
    let pmp_request = initial
        .iter()
        .find_map(|action| match action {
            Action::Send { to, data }
                if *to == gateway && data.len() == 12 =>
            {
                Some(data.clone())
            }
            _ => None,
        })
        .expect("NAT-PMP request");
    assert_eq!(&pmp_request[4..6], &51820u16.to_be_bytes());

    let mut diag_responses = Vec::new();
    for server in [stun_a, stun_b] {
        let transaction = initial
            .iter()
            .find_map(|action| match action {
                Action::Send { to, data } if *to == server => {
                    parse_binding_request(data).ok()
                }
                _ => None,
            })
            .expect("diagnostic STUN request");
        diag_responses.push((server, transaction));
    }
    for (server, transaction) in diag_responses {
        let response = encode_binding_success(
            transaction,
            "198.51.100.9:51820".parse().unwrap(),
        );
        let actions = state.handle_datagram(
            now + Duration::from_millis(10),
            &response,
            server,
        );
        assert!(actions.is_empty());
    }

    let mut pmp_response = [0u8; 16];
    pmp_response[1] = 128;
    pmp_response[4..8].copy_from_slice(&[198, 51, 100, 9]);
    pmp_response[8..10].copy_from_slice(&51820u16.to_be_bytes());
    pmp_response[10..12].copy_from_slice(&40000u16.to_be_bytes());
    pmp_response[12..16].copy_from_slice(&3600u32.to_be_bytes());
    state.handle_datagram(
        now + Duration::from_millis(20),
        &pmp_response,
        gateway,
    );
    let _ = state.on_timer(now + Duration::from_millis(30));

    let (transaction, _) = rendezvous_stun;
    let rendezvous_response = encode_binding_success(
        transaction,
        "198.51.100.9:51820".parse().unwrap(),
    );
    let registration_actions = state.handle_datagram(
        now + Duration::from_millis(40),
        &rendezvous_response,
        rendezvous,
    );
    let record = registration_actions
        .iter()
        .find_map(|action| match action {
            Action::Send { data, .. } => match SignalMessage::decode(data) {
                Ok(SignalMessage::Register(record)) => Some(record),
                _ => None,
            },
            _ => None,
        })
        .expect("registration after STUN");
    assert!(record
        .record
        .candidates
        .iter()
        .any(|candidate| {
            candidate.kind == CandidateKind::ServerReflexive
                && candidate.addr
                    == "198.51.100.9:40000".parse().unwrap()
        }));
    assert!(record
        .record
        .candidates
        .iter()
        .any(|candidate| {
            candidate.kind == CandidateKind::ServerReflexive
                && candidate.addr
                    == "198.51.100.9:51820".parse().unwrap()
        }));

    let snapshot = state.snapshot();
    assert_eq!(
        snapshot.nat.mapping_behavior,
        NatMappingBehavior::EndpointIndependent
    );
    assert_eq!(snapshot.nat.stun_servers.len(), 2);
    assert_eq!(snapshot.nat.pmp.internal_port, 51820);
    assert_eq!(
        snapshot.nat.pmp.external_port,
        Some(40000)
    );

    let delete = state.begin_shutdown(now + Duration::from_secs(1));
    let request = delete
        .iter()
        .find_map(|action| match action {
            Action::Send { to, data } if *to == gateway => Some(data.clone()),
            _ => None,
        })
        .expect("NAT-PMP delete request");
    assert_eq!(&request[8..12], &0u32.to_be_bytes());
    pmp_response[10..12].fill(0);
    pmp_response[12..16].fill(0);
    state.handle_datagram(
        now + Duration::from_secs(1) + Duration::from_millis(10),
        &pmp_response,
        gateway,
    );
    assert!(state.shutdown_complete(
        now + Duration::from_secs(1) + Duration::from_millis(10)
    ));
}
