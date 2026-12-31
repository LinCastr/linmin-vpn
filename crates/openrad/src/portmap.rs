//! Optional UDP port mapping via NAT-PMP (RFC 6886) and UPnP IGD.
//!
//! When enabled by the user (`network.port_mapping`), peer setup asks the local
//! router to forward its UDP candidate socket so more peers connect directly
//! instead of falling back to a relay.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const NAT_PMP_PORT: u16 = 5351;
const SSDP_ADDR: &str = "239.255.255.250:1900";
const DEFAULT_LEASE_SECS: u32 = 600;
const NAT_PMP_TIMEOUT: Duration = Duration::from_millis(250);
const SSDP_TIMEOUT: Duration = Duration::from_millis(400);
const HTTP_TIMEOUT: Duration = Duration::from_millis(700);
const CACHE_HIT_TTL: Duration = Duration::from_secs(300);
const CACHE_MISS_TTL: Duration = Duration::from_secs(60);
const MAX_HTTP_BYTES: usize = 64 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(true);

pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedPort {
    pub external: SocketAddrV4,
    pub protocol: &'static str,
    pub lease_secs: u32,
}

#[derive(Debug, Clone)]
enum Router {
    NatPmp { gateway: Ipv4Addr, external_ip: Ipv4Addr },
    Upnp { control_url: HttpUrl, service_type: String, external_ip: Ipv4Addr },
    None,
}

struct CachedRouter {
    router: Router,
    expires: Instant,
}

fn cache() -> &'static Mutex<Option<CachedRouter>> {
    static CACHE: OnceLock<Mutex<Option<CachedRouter>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpUrl {
    host: Ipv4Addr,
    port: u16,
    path: String,
}

/// Asks the local router to forward `local_port`/UDP for `internal_ip`.
/// Returns `None` when disabled, for non-private routes, or if the router does
/// not offer NAT-PMP or UPnP IGD.
pub fn map_udp_port(local_port: u16, internal_ip: Ipv4Addr) -> Option<MappedPort> {
    if !enabled() || local_port == 0 || !internal_ip.is_private() {
        return None;
    }
    let router = cached_router()?;
    match router {
        Router::NatPmp { gateway, external_ip } => {
            let (ext_port, lease_secs) =
                nat_pmp_map_udp(SocketAddrV4::new(gateway, NAT_PMP_PORT), local_port, DEFAULT_LEASE_SECS, NAT_PMP_TIMEOUT)?;
            Some(MappedPort {
                external: SocketAddrV4::new(external_ip, ext_port),
                protocol: "nat-pmp",
                lease_secs,
            })
        }
        Router::Upnp { control_url, service_type, external_ip } => {
            upnp_add_port_mapping(&control_url, &service_type, local_port, internal_ip, DEFAULT_LEASE_SECS)?;
            Some(MappedPort {
                external: SocketAddrV4::new(external_ip, local_port),
                protocol: "upnp-igd",
                lease_secs: DEFAULT_LEASE_SECS,
            })
        }
        Router::None => None,
    }
}

fn cached_router() -> Option<Router> {
    let now = Instant::now();
    if let Ok(guard) = cache().lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.expires > now {
                return Some(entry.router.clone());
            }
        }
    }
    let router = discover_router().unwrap_or(Router::None);
    let ttl = if matches!(router, Router::None) { CACHE_MISS_TTL } else { CACHE_HIT_TTL };
    if let Ok(mut guard) = cache().lock() {
        *guard = Some(CachedRouter { router: router.clone(), expires: now + ttl });
    }
    Some(router)
}

fn discover_router() -> Option<Router> {
    if let Some(gateway) = default_gateway_ipv4() {
        if let Some(external_ip) =
            nat_pmp_external_ip(SocketAddrV4::new(gateway, NAT_PMP_PORT), NAT_PMP_TIMEOUT)
        {
            return Some(Router::NatPmp { gateway, external_ip });
        }
    }
    discover_upnp()
}

#[cfg(target_os = "linux")]
fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_linux_default_gateway(&table)
}

#[cfg(not(target_os = "linux"))]
fn default_gateway_ipv4() -> Option<Ipv4Addr> {
    None
}

fn parse_linux_default_gateway(table: &str) -> Option<Ipv4Addr> {
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).ok()?;
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if flags & 0x3 != 0x3 {
            continue;
        }
        let gw = u32::from_str_radix(cols[2], 16).ok()?;
        let ip = Ipv4Addr::from(gw.to_le_bytes());
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }
    None
}

fn nat_pmp_external_ip(server: SocketAddrV4, timeout: Duration) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = socket.set_read_timeout(Some(timeout));
    socket.send_to(&[0u8, 0u8], server).ok()?;
    let mut buf = [0u8; 32];
    let (len, from) = socket.recv_from(&mut buf).ok()?;
    if from.ip() != IpAddr::V4(*server.ip()) {
        return None;
    }
    parse_nat_pmp_external_ip(&buf[..len])
}

fn parse_nat_pmp_external_ip(data: &[u8]) -> Option<Ipv4Addr> {
    if data.len() != 12 || data[0] != 0 || data[1] != 128 {
        return None;
    }
    let result_code = u16::from_be_bytes([data[2], data[3]]);
    if result_code != 0 {
        return None;
    }
    let ip = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
    if ip.is_unspecified() || ip.is_private() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

fn nat_pmp_map_udp(
    server: SocketAddrV4,
    local_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<(u16, u32)> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = socket.set_read_timeout(Some(timeout));
    let mut req = [0u8; 12];
    req[0] = 0; // version 0
    req[1] = 1; // map UDP
    req[4..6].copy_from_slice(&local_port.to_be_bytes());
    req[6..8].copy_from_slice(&local_port.to_be_bytes());
    req[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    socket.send_to(&req, server).ok()?;
    let mut buf = [0u8; 32];
    let (len, from) = socket.recv_from(&mut buf).ok()?;
    if from.ip() != IpAddr::V4(*server.ip()) {
        return None;
    }
    parse_nat_pmp_mapping(&buf[..len])
}

fn parse_nat_pmp_mapping(data: &[u8]) -> Option<(u16, u32)> {
    if data.len() != 16 || data[0] != 0 || data[1] != 129 {
        return None;
    }
    let result_code = u16::from_be_bytes([data[2], data[3]]);
    if result_code != 0 {
        return None;
    }
    let external_port = u16::from_be_bytes([data[10], data[11]]);
    let lease = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
    if external_port == 0 || lease == 0 {
        return None;
    }
    Some((external_port, lease))
}

fn discover_upnp() -> Option<Router> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = socket.set_read_timeout(Some(SSDP_TIMEOUT));
    let req = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
        "\r\n"
    );
    socket.send_to(req.as_bytes(), SSDP_ADDR).ok()?;
    let mut buf = [0u8; 2048];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    let text = std::str::from_utf8(&buf[..len]).ok()?;
    let location = parse_ssdp_location(text)?;
    let desc_url = parse_local_http_url(&location)?;
    let desc_xml = http_get(&desc_url)?;
    let (service_type, raw_control) = parse_igd_service(&desc_xml)?;
    let control_url = resolve_http_url(&desc_url, &raw_control)?;
    let external_ip = upnp_get_external_ip(&control_url, &service_type)?;
    Some(Router::Upnp { control_url, service_type, external_ip })
}

fn parse_ssdp_location(response: &str) -> Option<String> {
    for line in response.lines() {
        let Some((name, value)) = line.split_once(':') else { continue };
        if name.trim().eq_ignore_ascii_case("location") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Accepts only plain HTTP URLs pointing to private/link-local IPv4 addresses so
/// a spoofed SSDP packet cannot make us talk to public internet hosts.
fn parse_local_http_url(raw: &str) -> Option<HttpUrl> {
    let rest = raw.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host_str, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 80),
    };
    let host: Ipv4Addr = host_str.parse().ok()?;
    if !(host.is_private() || host.is_link_local()) {
        return None;
    }
    Some(HttpUrl { host, port, path: path.to_string() })
}

fn resolve_http_url(base: &HttpUrl, target: &str) -> Option<HttpUrl> {
    if target.starts_with("http://") {
        let parsed = parse_local_http_url(target)?;
        return (parsed.host == base.host).then_some(parsed);
    }
    let path = if target.starts_with('/') {
        target.to_string()
    } else {
        let dir = base.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        format!("{dir}/{target}")
    };
    Some(HttpUrl { host: base.host, port: base.port, path })
}

fn parse_igd_service(xml: &str) -> Option<(String, String)> {
    const WANTED: [&str; 3] = [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    let mut rest = xml;
    while let Some(start) = rest.find("<service>") {
        let after = &rest[start + "<service>".len()..];
        let Some(end) = after.find("</service>") else { break };
        let block = &after[..end];
        if let (Some(stype), Some(ctrl)) = (xml_tag(block, "serviceType"), xml_tag(block, "controlURL")) {
            if WANTED.contains(&stype) {
                return Some((stype.to_string(), ctrl.to_string()));
            }
        }
        rest = &after[end + "</service>".len()..];
    }
    None
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim())
}

fn http_get(url: &HttpUrl) -> Option<String> {
    let addr = SocketAddr::new(IpAddr::V4(url.host), url.port);
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        url.path, url.host, url.port
    );
    stream.write_all(req.as_bytes()).ok()?;
    read_http_body(stream)
}

fn upnp_soap(url: &HttpUrl, service_type: &str, action: &str, body_inner: &str) -> Option<String> {
    let payload = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:{action} xmlns:u=\"{service_type}\">{body_inner}</u:{action}></s:Body></s:Envelope>"
    );
    let addr = SocketAddr::new(IpAddr::V4(url.host), url.port);
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service_type}#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        url.path,
        url.host,
        url.port,
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).ok()?;
    read_http_body(stream)
}

fn read_http_body(stream: TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    stream.take(MAX_HTTP_BYTES as u64).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status_line = head.lines().next()?;
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
        return None;
    }
    Some(body.to_string())
}

fn upnp_get_external_ip(url: &HttpUrl, service_type: &str) -> Option<Ipv4Addr> {
    let body = upnp_soap(url, service_type, "GetExternalIPAddress", "")?;
    let ip: Ipv4Addr = xml_tag(&body, "NewExternalIPAddress")?.parse().ok()?;
    if ip.is_unspecified() || ip.is_private() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

fn upnp_add_port_mapping(
    url: &HttpUrl,
    service_type: &str,
    port: u16,
    internal_ip: Ipv4Addr,
    lease_secs: u32,
) -> Option<()> {
    let inner = format!(
        "<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{port}</NewExternalPort>\
<NewProtocol>UDP</NewProtocol>\
<NewInternalPort>{port}</NewInternalPort>\
<NewInternalClient>{internal_ip}</NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>Linmin VPN</NewPortMappingDescription>\
<NewLeaseDuration>{lease_secs}</NewLeaseDuration>"
    );
    let _ = upnp_soap(url, service_type, "AddPortMapping", &inner)?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_default_gateway() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n\
                     wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n";
        assert_eq!(parse_linux_default_gateway(table), Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn parses_nat_pmp_responses_and_rejects_private_external() {
        let mut ext = [0u8; 12];
        ext[1] = 128;
        ext[8..12].copy_from_slice(&[203, 0, 113, 42]);
        assert_eq!(parse_nat_pmp_external_ip(&ext), Some(Ipv4Addr::new(203, 0, 113, 42)));

        ext[8..12].copy_from_slice(&[192, 168, 1, 2]);
        assert_eq!(parse_nat_pmp_external_ip(&ext), None);

        let mut mapped = [0u8; 16];
        mapped[1] = 129;
        mapped[10..12].copy_from_slice(&45678u16.to_be_bytes());
        mapped[12..16].copy_from_slice(&600u32.to_be_bytes());
        assert_eq!(parse_nat_pmp_mapping(&mapped), Some((45678, 600)));

        mapped[3] = 2; // non-zero result code
        assert_eq!(parse_nat_pmp_mapping(&mapped), None);
    }

    #[test]
    fn nat_pmp_round_trips_against_local_mock() {
        let mock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = match mock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            _ => panic!("expected ipv4"),
        };
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 32];
            let (n, from) = mock.recv_from(&mut buf).unwrap();
            assert_eq!(n, 12);
            assert_eq!(&buf[0..2], &[0, 1]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            let mut resp = [0u8; 16];
            resp[1] = 129;
            resp[8..10].copy_from_slice(&port.to_be_bytes());
            resp[10..12].copy_from_slice(&51234u16.to_be_bytes());
            resp[12..16].copy_from_slice(&600u32.to_be_bytes());
            mock.send_to(&resp, from).unwrap();
        });
        let result = nat_pmp_map_udp(addr, 40000, 600, Duration::from_millis(500));
        handle.join().unwrap();
        assert_eq!(result, Some((51234, 600)));
    }

    #[test]
    fn parses_ssdp_and_igd_xml_safely() {
        let ssdp = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\n\r\n";
        let loc = parse_ssdp_location(ssdp).unwrap();
        let base = parse_local_http_url(&loc).unwrap();
        assert_eq!(base, HttpUrl { host: Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/desc.xml".into() });
        assert!(parse_local_http_url("http://8.8.8.8/desc.xml").is_none());

        let xml = "<root><serviceList>\
                   <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3</controlURL></service>\
                   <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>\
                   </serviceList></root>";
        let (stype, ctrl) = parse_igd_service(xml).unwrap();
        assert_eq!(stype, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(
            resolve_http_url(&base, &ctrl).unwrap(),
            HttpUrl { host: Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/ctl/IPConn".into() }
        );
    }
}
