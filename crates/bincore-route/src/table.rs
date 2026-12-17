use bincore_proto::NodeId;

use crate::IpPrefix;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub prefix: IpPrefix,
    pub origin: NodeId,
    pub next_hop: Option<NodeId>,
    pub cost: u32,
    pub hops: u16,
}
