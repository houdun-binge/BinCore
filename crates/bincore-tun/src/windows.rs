use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use crate::{Tun, TunError};

#[derive(Clone, Debug)]
pub struct WindowsTunConfig {
    pub name: String,
    pub tunnel_type: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub address_v6: Option<Ipv6Addr>,
    pub prefix_len_v6: u8,
    pub mtu: usize,
    /// 通过该网卡转发的网段，例如 `("10.144.0.0", 16)`。
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub routes_v6: Vec<(Ipv6Addr, u8)>,
    /// 显式指定 `wintun.dll` 路径；为 None 时按系统搜索路径加载。
    pub dll_path: Option<PathBuf>,
}

impl Default for WindowsTunConfig {
    fn default() -> Self {
        Self {
            name: "BinCore".to_string(),
            tunnel_type: "BinCore".to_string(),
            address: Ipv4Addr::new(10, 144, 0, 1),
            netmask: Ipv4Addr::new(255, 255, 0, 0),
            address_v6: None,
            prefix_len_v6: 64,
            mtu: 1280,
            routes: Vec::new(),
            routes_v6: Vec::new(),
            dll_path: None,
        }
    }
}

fn ipv6_address_args(
    interface_name: &str,
    address: Ipv6Addr,
    prefix_len: u8,
) -> Result<Vec<String>, TunError> {
    if !(1..=128).contains(&prefix_len) {
        return Err(TunError::Backend(format!(
            "invalid IPv6 prefix length {prefix_len}"
        )));
    }
    Ok(vec![
        "interface".to_string(),
        "ipv6".to_string(),
        "set".to_string(),
        "address".to_string(),
        format!("interface={interface_name}"),
        format!("address={address}/{prefix_len}"),
        "store=active".to_string(),
    ])
}

fn ipv6_route_args(
    interface_name: &str,
    network: Ipv6Addr,
    prefix_len: u8,
) -> Result<Vec<String>, TunError> {
    if !(1..=128).contains(&prefix_len) {
        return Err(TunError::Backend(format!(
            "invalid IPv6 prefix length {prefix_len}"
        )));
    }
    Ok(vec![
        "interface".to_string(),
        "ipv6".to_string(),
        "add".to_string(),
        "route".to_string(),
        format!("prefix={network}/{prefix_len}"),
        format!("interface={interface_name}"),
        "metric=5".to_string(),
        "store=active".to_string(),
    ])
}

fn run_netsh(args: &[String], context: &str) -> Result<(), TunError> {
    let status = Command::new("netsh").args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(TunError::Backend(format!(
            "{context} failed with {status}"
        )))
    }
}

/// Windows Wintun 后端。创建适配器与注入路由需要管理员权限。
pub struct WindowsTun {
    name: String,
    mtu: usize,
    session: Arc<wintun::Session>,
}

fn backend<E: std::fmt::Display>(err: E) -> TunError {
    TunError::Backend(err.to_string())
}

fn route_add_args(network: Ipv4Addr, prefix_len: u8, interface_index: u32) -> Result<Vec<String>, TunError> {
    if prefix_len > 32 {
        return Err(TunError::Backend(format!("invalid prefix length {prefix_len}")));
    }
    let mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix_len)
    };
    Ok(vec![
        "add".to_string(),
        network.to_string(),
        "mask".to_string(),
        Ipv4Addr::from(mask).to_string(),
        "0.0.0.0".to_string(),
        "if".to_string(),
        interface_index.to_string(),
        "metric".to_string(),
        "5".to_string(),
    ])
}

impl WindowsTun {
    pub fn create(config: &WindowsTunConfig) -> Result<Self, TunError> {
        let wintun = unsafe {
            match &config.dll_path {
                Some(path) => wintun::load_from_path(path),
                None => wintun::load(),
            }
        }
        .map_err(backend)?;

        let adapter = match wintun::Adapter::open(&wintun, &config.name) {
            Ok(adapter) => adapter,
            Err(_) => wintun::Adapter::create(
                &wintun,
                &config.name,
                &config.tunnel_type,
                None,
            )
            .map_err(backend)?,
        };
        adapter.set_mtu(config.mtu).map_err(backend)?;
        adapter.set_address(config.address).map_err(backend)?;
        adapter.set_netmask(config.netmask).map_err(backend)?;
        adapter.set_gateway(None).map_err(backend)?;
        let index = adapter.get_adapter_index().map_err(backend)?;
        for (network, prefix_len) in &config.routes {
            let args = route_add_args(*network, *prefix_len, index)?;
            let status = Command::new("route").args(&args).status()?;
            if !status.success() {
                return Err(TunError::Backend(format!(
                    "route add {network}/{prefix_len} failed with {status}"
                )));
            }
        }
        if let Some(address) = config.address_v6 {
            let args = ipv6_address_args(
                &config.name,
                address,
                config.prefix_len_v6,
            )?;
            run_netsh(&args, "IPv6 address configuration")?;
        }
        for (network, prefix_len) in &config.routes_v6 {
            let args =
                ipv6_route_args(&config.name, *network, *prefix_len)?;
            run_netsh(
                &args,
                &format!("IPv6 route add {network}/{prefix_len}"),
            )?;
        }
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(backend)?,
        );
        Ok(Self {
            name: config.name.clone(),
            mtu: config.mtu,
            session,
        })
    }
}

impl Tun for WindowsTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet(&self) -> Result<Vec<u8>, TunError> {
        let packet = self.session.receive_blocking().map_err(backend)?;
        Ok(packet.bytes().to_vec())
    }

    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        let len = u16::try_from(packet.len())
            .map_err(|_| TunError::InvalidPacket(packet.len()))?;
        let mut send = self
            .session
            .allocate_send_packet(len)
            .map_err(backend)?;
        send.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(send);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_arguments_cover_mask_and_invalid_prefix() {
        let args = route_add_args(Ipv4Addr::new(10, 144, 0, 0), 16, 42).unwrap();
        assert_eq!(
            args,
            vec![
                "add", "10.144.0.0", "mask", "255.255.0.0", "0.0.0.0", "if", "42", "metric", "5"
            ]
        );
        assert!(route_add_args(Ipv4Addr::new(10, 0, 0, 0), 33, 1).is_err());
    }

    #[test]
    fn ipv6_address_and_route_arguments_are_well_formed() {
        let address = "fd00:144::2".parse::<Ipv6Addr>().unwrap();
        let args = ipv6_address_args("BinCore", address, 64).unwrap();
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv6",
                "set",
                "address",
                "interface=BinCore",
                "address=fd00:144::2/64",
                "store=active",
            ]
        );
        let route = "fd10:200::".parse::<Ipv6Addr>().unwrap();
        let args = ipv6_route_args("BinCore", route, 64).unwrap();
        assert_eq!(
            args,
            vec![
                "interface",
                "ipv6",
                "add",
                "route",
                "prefix=fd10:200::/64",
                "interface=BinCore",
                "metric=5",
                "store=active",
            ]
        );
        assert!(ipv6_route_args("BinCore", route, 129).is_err());
    }
}
