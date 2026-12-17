use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at, Instant};

use crate::PunchError;

pub const SSDP_MULTICAST_ADDR: &str = "239.255.255.250:1900";
pub const UPNP_DEFAULT_LEASE_SECS: u32 = 3_600;
const MAX_HTTP_RESPONSE: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpnpGateway {
    pub location: String,
    pub service_type: String,
    pub control_url: String,
    pub gateway_ip: Option<Ipv4Addr>,
}

struct HttpUrl {
    host: String,
    port: u16,
    path: String,
    authority: String,
}

impl HttpUrl {
    fn origin(&self) -> String {
        format!("http://{}", self.authority)
    }
}

fn parse_http_url(url: &str) -> Result<HttpUrl, PunchError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or(PunchError::Upnp("unsupported URL scheme"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(PunchError::Upnp("missing URL authority"));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or(PunchError::Upnp("invalid IPv6 URL authority"))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(port) => port
                .parse::<u16>()
                .map_err(|_| PunchError::Upnp("invalid URL port"))?,
            None if after.is_empty() => 80,
            None => return Err(PunchError::Upnp("invalid URL authority")),
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port
            .parse::<u16>()
            .map_err(|_| PunchError::Upnp("invalid URL port"))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    Ok(HttpUrl {
        host,
        port,
        path: path.to_string(),
        authority: authority.to_string(),
    })
}

fn resolve_url(base: &str, reference: &str) -> Result<String, PunchError> {
    let reference = reference.trim();
    if reference.is_empty() {
        return Err(PunchError::Upnp("empty control URL"));
    }
    if reference.starts_with("http://") {
        return Ok(reference.to_string());
    }
    let base_url = parse_http_url(base)?;
    if reference.starts_with('/') {
        return Ok(format!("{}{}", base_url.origin(), reference));
    }
    let directory = match base_url.path.rfind('/') {
        Some(index) => &base_url.path[..=index],
        None => "/",
    };
    Ok(format!("{}{}{}", base_url.origin(), directory, reference))
}

fn parse_host_ipv4(url: &str) -> Option<Ipv4Addr> {
    let parsed = parse_http_url(url).ok()?;
    parsed.host.parse::<Ipv4Addr>().ok()
}

/// 从 SSDP 响应中读取 `LOCATION` 头。
pub fn parse_ssdp_location(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let status = lines.next()?.trim_start();
    if !status.to_ascii_uppercase().starts_with("HTTP/") {
        return None;
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                let value = value.trim();
                if value.starts_with("http://") {
                    return Some(value.to_string());
                }
                return None;
            }
        }
    }
    None
}

fn tag_local_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

/// 在 XML 文本中查找指定本地名的第一个元素文本内容（忽略命名空间前缀）。
fn xml_tag_value(xml: &str, name: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let target = name.to_ascii_lowercase();
    let mut index = 0;
    while let Some(relative) = xml[index..].find('<') {
        let start = index + relative;
        let rest = &xml[start + 1..];
        let tag_len = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let tag = &rest[..tag_len];
        let closing = tag.starts_with('/');
        let cleaned = tag.trim_start_matches('/');
        let self_closing = tag.ends_with('/');
        if !closing
            && !self_closing
            && tag_local_name(cleaned).eq_ignore_ascii_case(&target)
        {
            let open_end = match rest.find('>') {
                Some(end) => start + 1 + end + 1,
                None => return None,
            };
            let close = format!("</{}>", cleaned);
            let remaining = &xml[open_end..];
            if let Some(end) = find_close_tag(remaining, tag_local_name(cleaned)) {
                let value_end = open_end + end;
                return Some(xml[open_end..value_end].trim().to_string());
            }
            let _ = close;
        }
        index = start + 1;
    }
    let _ = bytes;
    None
}

fn find_close_tag(text: &str, local_name: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    let mut search = 0;
    while let Some(relative) = lower[search..].find("</") {
        let start = search + relative;
        let after = &text[start + 2..];
        let end = after.find('>')?;
        let name = &after[..end];
        if tag_local_name(name.trim()).eq_ignore_ascii_case(local_name) {
            return Some(start);
        }
        search = start + 2;
    }
    None
}

fn parse_description(
    description: &str,
    location: &str,
) -> Result<(String, String), PunchError> {
    let url_base = xml_tag_value(description, "URLBase");
    let base = url_base.as_deref().unwrap_or(location);
    let lower = description.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(relative) = lower[cursor..].find("<service") {
        let start = cursor + relative;
        let after_name = start + "<service".len();
        let boundary = description.as_bytes().get(after_name).copied();
        if !matches!(
            boundary,
            Some(b'>')
                | Some(b' ')
                | Some(b'\t')
                | Some(b'\r')
                | Some(b'\n')
        ) {
            cursor = after_name;
            continue;
        }
        let Some(open_end) = lower[start..]
            .find('>')
            .map(|offset| start + offset + 1)
        else {
            break;
        };
        let Some(close_start) = lower[open_end..]
            .find("</service>")
            .map(|offset| open_end + offset)
        else {
            break;
        };
        let block = &description[open_end..close_start];
        let service_type = xml_tag_value(block, "serviceType").unwrap_or_default();
        let control_url = xml_tag_value(block, "controlURL").unwrap_or_default();
        let service_type_lower = service_type.to_ascii_lowercase();
        if (service_type_lower.contains("wanipconnection")
            || service_type_lower.contains("wanpppconnection"))
            && !control_url.is_empty()
        {
            let resolved = resolve_url(base, &control_url)?;
            return Ok((service_type, resolved));
        }
        cursor = close_start + "</service>".len();
    }
    Err(PunchError::Upnp("no WAN connection service in IGD description"))
}

enum BodyFraming {
    None,
    ContentLength(usize),
    Chunked,
    UntilEof,
}

fn parse_http_head(
    head: &[u8],
) -> Result<(u16, BodyFraming), PunchError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(PunchError::Upnp("malformed HTTP status line"))?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case("chunked"));
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| PunchError::Upnp("invalid Content-Length header"))?;
            if parsed > MAX_HTTP_RESPONSE {
                return Err(PunchError::Upnp("HTTP response too large"));
            }
            if content_length.is_some_and(|previous| previous != parsed) {
                return Err(PunchError::Upnp(
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        }
    }
    let framing = if chunked {
        BodyFraming::Chunked
    } else if let Some(length) = content_length {
        BodyFraming::ContentLength(length)
    } else if (100..200).contains(&status) || status == 204 || status == 304 {
        BodyFraming::None
    } else {
        BodyFraming::UntilEof
    };
    Ok((status, framing))
}

fn find_crlf(input: &[u8], from: usize) -> Option<usize> {
    input
        .get(from..)?
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|offset| from + offset)
}

fn decode_chunked_body(
    input: &[u8],
) -> Result<Option<Vec<u8>>, PunchError> {
    let mut cursor = 0usize;
    let mut body = Vec::new();
    loop {
        let Some(line_end) = find_crlf(input, cursor) else {
            return Ok(None);
        };
        let size_text = input[cursor..line_end]
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| PunchError::Upnp("invalid chunk size"))?
            .trim();
        if size_text.is_empty() {
            return Err(PunchError::Upnp("empty chunk size"));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| PunchError::Upnp("invalid chunk size"))?;
        cursor = line_end + 2;
        if size == 0 {
            if input.len() < cursor + 2 {
                return Ok(None);
            }
            if &input[cursor..cursor + 2] == b"\r\n" {
                return Ok(Some(body));
            }
            if input[cursor..]
                .windows(4)
                .any(|window| window == b"\r\n\r\n")
            {
                return Ok(Some(body));
            }
            return Ok(None);
        }
        if body.len().saturating_add(size) > MAX_HTTP_RESPONSE {
            return Err(PunchError::Upnp("HTTP response too large"));
        }
        let data_end = cursor
            .checked_add(size)
            .ok_or(PunchError::Upnp("overflowing chunk size"))?;
        let frame_end = data_end
            .checked_add(2)
            .ok_or(PunchError::Upnp("overflowing chunk size"))?;
        if input.len() < frame_end {
            return Ok(None);
        }
        body.extend_from_slice(&input[cursor..data_end]);
        if &input[data_end..frame_end] != b"\r\n" {
            return Err(PunchError::Upnp("malformed chunk terminator"));
        }
        cursor = frame_end;
    }
}

async fn read_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u16, String), PunchError> {
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut head: Option<(u16, usize, BodyFraming)> = None;
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            let Some((status, header_end, framing)) = head else {
                return Err(PunchError::Upnp(
                    "truncated HTTP response headers",
                ));
            };
            let body = &response[header_end..];
            let decoded = match framing {
                BodyFraming::None => Vec::new(),
                BodyFraming::ContentLength(length) => {
                    if body.len() < length {
                        return Err(PunchError::Upnp(
                            "truncated HTTP response body",
                        ));
                    }
                    body[..length].to_vec()
                }
                BodyFraming::Chunked => decode_chunked_body(body)?
                    .ok_or(PunchError::Upnp(
                        "truncated chunked HTTP response",
                    ))?,
                BodyFraming::UntilEof => body.to_vec(),
            };
            return Ok((
                status,
                String::from_utf8_lossy(&decoded).into_owned(),
            ));
        }
        if response.len().saturating_add(read) > MAX_HTTP_RESPONSE {
            return Err(PunchError::Upnp("HTTP response too large"));
        }
        response.extend_from_slice(&chunk[..read]);
        if head.is_none() {
            if let Some(position) = response
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let header_end = position + 4;
                let (status, framing) =
                    parse_http_head(&response[..header_end])?;
                head = Some((status, header_end, framing));
            }
        }
        if let Some((status, header_end, framing)) = &head {
            let body = &response[*header_end..];
            match framing {
                BodyFraming::None => {
                    return Ok((*status, String::new()));
                }
                BodyFraming::ContentLength(length)
                    if body.len() >= *length =>
                {
                    return Ok((
                        *status,
                        String::from_utf8_lossy(&body[..*length])
                            .into_owned(),
                    ));
                }
                BodyFraming::Chunked => {
                    if let Some(decoded) = decode_chunked_body(body)? {
                        return Ok((
                            *status,
                            String::from_utf8_lossy(&decoded)
                                .into_owned(),
                        ));
                    }
                }
                BodyFraming::ContentLength(_)
                | BodyFraming::UntilEof => {}
            }
        }
    }
}

async fn http_request(
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: &str,
    request_timeout: Duration,
) -> Result<(u16, String), PunchError> {
    let parsed = parse_http_url(url)?;
    let exchange = async {
        let stream =
            TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
        let (mut reader, mut writer) = stream.into_split();
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            method, parsed.path, parsed.authority
        );
        for (name, value) in headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        if !body.is_empty() {
            request.push_str(&format!(
                "Content-Length: {}\r\n",
                body.len()
            ));
        }
        request.push_str("\r\n");
        request.push_str(body);
        writer.write_all(request.as_bytes()).await?;
        writer.flush().await?;
        read_http_response(&mut reader).await
    };
    timeout(request_timeout, exchange)
        .await
        .map_err(|_| PunchError::Upnp("UPnP HTTP request timed out"))?
}

/// 通过已获得的 LOCATION 拉取设备描述并选择 WAN 连接服务。
pub async fn resolve_upnp_gateway(
    location: &str,
    request_timeout: Duration,
) -> Result<UpnpGateway, PunchError> {
    let (status, description) = http_request(
        location,
        "GET",
        &[("Accept", "text/xml, application/xml")],
        "",
        request_timeout,
    )
    .await?;
    if status != 200 {
        return Err(PunchError::UpnpStatus(status));
    }
    let (service_type, control_url) =
        parse_description(&description, location)?;
    Ok(UpnpGateway {
        location: location.to_string(),
        service_type,
        control_url,
        gateway_ip: parse_host_ipv4(location),
    })
}

/// 发送 SSDP M-SEARCH，收集 IGD 描述并返回第一个可用网关。
pub async fn discover_upnp_gateway(
    discovery_timeout: Duration,
    gateway_hint: Option<Ipv4Addr>,
) -> Result<UpnpGateway, PunchError> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let _ = socket.set_multicast_ttl_v4(2);
    for service in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    ] {
        let search = format!(
            concat!(
                "M-SEARCH * HTTP/1.1\r\n",
                "HOST: 239.255.255.250:1900\r\n",
                "MAN: \"ssdp:discover\"\r\n",
                "MX: 1\r\n",
                "ST: {}\r\n",
                "\r\n"
            ),
            service
        );
        let _ = socket
            .send_to(search.as_bytes(), SSDP_MULTICAST_ADDR)
            .await;
        if let Some(gateway) = gateway_hint {
            let target = SocketAddr::from((gateway, 1900));
            let _ = socket.send_to(search.as_bytes(), target).await;
        }
    }
    let deadline = Instant::now() + discovery_timeout;
    let mut locations: Vec<String> = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match timeout_at(deadline, socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, _from))) => {
                if let Some(location) =
                    parse_ssdp_location(&buffer[..length])
                {
                    if !locations.iter().any(|existing| {
                        existing == &location
                    }) {
                        locations.push(location);
                        if locations.len() >= 4 {
                            break;
                        }
                    }
                }
            }
            _ => break,
        }
    }
    if locations.is_empty() {
        return Err(PunchError::Upnp("no UPnP IGD responded"));
    }
    if let Some(gateway) = gateway_hint {
        locations.sort_by_key(|location| {
            parse_host_ipv4(location) != Some(gateway)
        });
    }
    let mut last_error = PunchError::Upnp("no usable IGD description");
    for location in locations {
        match resolve_upnp_gateway(
            &location,
            Duration::from_secs(2),
        )
        .await
        {
            Ok(gateway) => return Ok(gateway),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn soap_action(
    gateway: &UpnpGateway,
    action: &str,
    arguments: &str,
    request_timeout: Duration,
) -> Result<String, PunchError> {
    let body = format!(
        concat!(
            "<?xml version=\"1.0\"?>",
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ",
            "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">",
            "<s:Body><u:{action} xmlns:u=\"{service}\">{arguments}",
            "</u:{action}></s:Body></s:Envelope>"
        ),
        action = action,
        service = gateway.service_type,
        arguments = arguments
    );
    let soap_action =
        format!("\"{}#{}\"", gateway.service_type, action);
    let headers = [
        (
            "Content-Type",
            "text/xml; charset=\"utf-8\"",
        ),
        ("SOAPAction", soap_action.as_str()),
    ];
    let (status, response) = http_request(
        &gateway.control_url,
        "POST",
        &headers,
        &body,
        request_timeout,
    )
    .await?;
    if status != 200 {
        return Err(PunchError::UpnpStatus(status));
    }
    Ok(response)
}

pub async fn upnp_get_external_address(
    gateway: &UpnpGateway,
    request_timeout: Duration,
) -> Result<Ipv4Addr, PunchError> {
    let response =
        soap_action(gateway, "GetExternalIPAddress", "", request_timeout)
            .await?;
    let value = xml_tag_value(&response, "NewExternalIPAddress")
        .ok_or(PunchError::Upnp("missing external IP address"))?;
    value
        .parse::<Ipv4Addr>()
        .map_err(|_| PunchError::Upnp("invalid external IP address"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpnpPortProtocol {
    Udp,
    Tcp,
}

impl UpnpPortProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

pub async fn upnp_add_port_mapping(
    gateway: &UpnpGateway,
    protocol: UpnpPortProtocol,
    internal_client: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    let arguments = format!(
        concat!(
            "<NewRemoteHost></NewRemoteHost>",
            "<NewExternalPort>{external_port}</NewExternalPort>",
            "<NewProtocol>{protocol}</NewProtocol>",
            "<NewInternalPort>{internal_port}</NewInternalPort>",
            "<NewInternalClient>{internal_client}</NewInternalClient>",
            "<NewEnabled>1</NewEnabled>",
            "<NewPortMappingDescription>{description}</NewPortMappingDescription>",
            "<NewLeaseDuration>{lease_secs}</NewLeaseDuration>"
        ),
        external_port = external_port,
        protocol = protocol.as_str(),
        internal_port = internal_port,
        internal_client = xml_escape(&internal_client.to_string()),
        description = xml_escape("BinCore"),
        lease_secs = lease_secs
    );
    soap_action(
        gateway,
        "AddPortMapping",
        &arguments,
        request_timeout,
    )
    .await
    .map(|_| ())
}

pub async fn upnp_add_udp_mapping(
    gateway: &UpnpGateway,
    internal_client: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    upnp_add_port_mapping(
        gateway,
        UpnpPortProtocol::Udp,
        internal_client,
        internal_port,
        external_port,
        lease_secs,
        request_timeout,
    )
    .await
}

pub async fn upnp_add_tcp_mapping(
    gateway: &UpnpGateway,
    internal_client: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    upnp_add_port_mapping(
        gateway,
        UpnpPortProtocol::Tcp,
        internal_client,
        internal_port,
        external_port,
        lease_secs,
        request_timeout,
    )
    .await
}

pub async fn upnp_delete_port_mapping(
    gateway: &UpnpGateway,
    protocol: UpnpPortProtocol,
    external_port: u16,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    let arguments = format!(
        concat!(
            "<NewRemoteHost></NewRemoteHost>",
            "<NewExternalPort>{external_port}</NewExternalPort>",
            "<NewProtocol>{protocol}</NewProtocol>"
        ),
        external_port = external_port,
        protocol = protocol.as_str()
    );
    soap_action(
        gateway,
        "DeletePortMapping",
        &arguments,
        request_timeout,
    )
    .await
    .map(|_| ())
}

pub async fn upnp_delete_udp_mapping(
    gateway: &UpnpGateway,
    external_port: u16,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    upnp_delete_port_mapping(
        gateway,
        UpnpPortProtocol::Udp,
        external_port,
        request_timeout,
    )
    .await
}

pub async fn upnp_delete_tcp_mapping(
    gateway: &UpnpGateway,
    external_port: u16,
    request_timeout: Duration,
) -> Result<(), PunchError> {
    upnp_delete_port_mapping(
        gateway,
        UpnpPortProtocol::Tcp,
        external_port,
        request_timeout,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>/ctl/IPConn</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;

    #[test]
    fn ssdp_location_header_is_case_insensitive() {
        let response = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nlOcAtIoN: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(response).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert!(parse_ssdp_location(b"NOT-HTTP\r\nLOCATION: http://x/\r\n").is_none());
    }

    #[test]
    fn prefixed_xml_values_and_relative_urls_resolve() {
        let xml = "<u:GetExternalIPAddressResponse><u:NewExternalIPAddress>203.0.113.7</u:NewExternalIPAddress></u:GetExternalIPAddressResponse>";
        assert_eq!(
            xml_tag_value(xml, "NewExternalIPAddress").as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            resolve_url("http://192.168.1.1:5000/desc/root.xml", "../ctl/x").unwrap(),
            "http://192.168.1.1:5000/desc/../ctl/x"
        );
        assert_eq!(
            resolve_url("http://192.168.1.1:5000/desc/root.xml", "/ctl/x").unwrap(),
            "http://192.168.1.1:5000/ctl/x"
        );
        let (service, control) =
            parse_description(DESCRIPTION, "http://192.168.1.1:5000/root.xml").unwrap();
        assert!(service.contains("WANIPConnection"));
        assert_eq!(control, "http://192.168.1.1:5000/ctl/IPConn");
        let namespaced = r#"<root><service xmlns="urn:example">
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
            <controlURL>ctl/x</controlURL>
        </service></root>"#;
        let (_, control) =
            parse_description(namespaced, "http://192.168.1.1:5000/desc/root.xml")
                .unwrap();
        assert_eq!(control, "http://192.168.1.1:5000/desc/ctl/x");
        assert_eq!(
            decode_chunked_body(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")
                .unwrap(),
            Some(b"Wikipedia".to_vec())
        );
        assert_eq!(decode_chunked_body(b"4\r\nWi").unwrap(), None);
        assert!(decode_chunked_body(b"zz\r\n").is_err());
    }

    async fn read_http_request(
        stream: &mut TcpStream,
    ) -> (String, String) {
        let mut data = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..read]);
            if let Some(position) =
                data.windows(4).position(|window| window == b"\r\n\r\n")
            {
                let headers =
                    String::from_utf8_lossy(&data[..position]).into_owned();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let body_start = position + 4;
                while data.len() < body_start + content_length {
                    let read = stream.read(&mut chunk).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    data.extend_from_slice(&chunk[..read]);
                }
                let body = String::from_utf8_lossy(
                    &data[body_start..data.len().min(body_start + content_length)],
                )
                .into_owned();
                return (headers, body);
            }
        }
        (String::from_utf8_lossy(&data).into_owned(), String::new())
    }

    #[tokio::test]
    async fn upnp_igd_roundtrip_against_fake_router() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            for request_index in 0..6 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (headers, body) =
                    read_http_request(&mut stream).await;
                let response = if headers.starts_with("GET /desc.xml") {
                    assert_eq!(request_index, 0);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        DESCRIPTION.len(),
                        DESCRIPTION
                    )
                } else if body.contains("GetExternalIPAddress") {
                    assert_eq!(request_index, 1);
                    let body = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><u:NewExternalIPAddress>203.0.113.44</u:NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body)
                } else if body.contains("AddPortMapping") {
                    assert!(headers.contains("SOAPAction"));
                    assert!(body.contains("<NewInternalPort>51820</NewInternalPort>"));
                    assert!(body.contains("<NewExternalPort>51820</NewExternalPort>"));
                    let protocol = match request_index {
                        2 => "UDP",
                        4 => "TCP",
                        index => panic!("unexpected AddPortMapping index {index}"),
                    };
                    assert!(body.contains(&format!(
                        "<NewProtocol>{protocol}</NewProtocol>"
                    )));
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string()
                } else {
                    assert!(body.contains("DeletePortMapping"));
                    let protocol = match request_index {
                        3 => "UDP",
                        5 => "TCP",
                        index => panic!("unexpected DeletePortMapping index {index}"),
                    };
                    assert!(body.contains(&format!(
                        "<NewProtocol>{protocol}</NewProtocol>"
                    )));
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string()
                };
                use tokio::io::AsyncWriteExt;
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let gateway = resolve_upnp_gateway(
            &format!("http://{base}/desc.xml"),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(gateway.gateway_ip, Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            upnp_get_external_address(&gateway, Duration::from_secs(2))
                .await
                .unwrap(),
            Ipv4Addr::new(203, 0, 113, 44)
        );
        upnp_add_udp_mapping(
            &gateway,
            Ipv4Addr::new(192, 168, 1, 10),
            51820,
            51820,
            3600,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        upnp_delete_udp_mapping(
            &gateway,
            51820,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        upnp_add_tcp_mapping(
            &gateway,
            Ipv4Addr::new(192, 168, 1, 10),
            51820,
            51820,
            3600,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        upnp_delete_tcp_mapping(
            &gateway,
            51820,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    async fn one_shot_http_response(response: String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, _) = read_http_request(&mut stream).await;
            assert!(headers.starts_with("GET /desc.xml"));
            stream.write_all(response.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (status, body) = tokio::time::timeout(
            Duration::from_millis(500),
            http_request(
                &format!("http://{base}/desc.xml"),
                "GET",
                &[],
                "",
                Duration::from_secs(2),
            ),
        )
        .await
        .expect("client waited for connection close")
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "<ok/>");
        server.abort();
    }

    #[tokio::test]
    async fn content_length_response_finishes_while_connection_stays_open() {
        one_shot_http_response(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n<ok/>"
                .to_string(),
        )
        .await;
    }

    #[tokio::test]
    async fn chunked_response_finishes_while_connection_stays_open() {
        one_shot_http_response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n<ok/>\r\n0\r\n\r\n"
                .to_string(),
        )
        .await;
    }
}
