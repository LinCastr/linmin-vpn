//! Asks the router to forward Radmin's own port, so that peers can connect
//! directly instead of through Radmin's relays.
//!
//! The mapping has a lease that this process keeps renewing and is deleted at the
//! end of the session; after a crash it expires by itself.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use igd_next::{AddPortError, Gateway, PortMappingProtocol, SearchOptions};
use linmin_ipc::{Fault, FaultCode};

use crate::ports::Protocol;

const LEASE: Duration = Duration::from_secs(3600);
pub const RENEW: Duration = Duration::from_secs(1500);
const NAME: &str = "Linmin VPN";

pub struct Mapping {
    gateway: Gateway,
    local: IpAddr,
    ports: Vec<(Protocol, u16)>,
    /// How many of `ports` the router accepted. The rest may be someone else's.
    ours: usize,
}

impl From<Protocol> for PortMappingProtocol {
    fn from(p: Protocol) -> Self {
        match p {
            Protocol::Tcp => PortMappingProtocol::TCP,
            Protocol::Udp => PortMappingProtocol::UDP,
        }
    }
}

/// The router, if it speaks UPnP. Anyone on the LAN can answer the search, so
/// anything but this machine's own default gateway is refused.
pub fn find_gateway() -> Result<Gateway, Fault> {
    let router = default_gateway()
        .ok_or_else(|| Fault::new(FaultCode::NoGateway, "this machine has no default route"))?;
    let mut options = SearchOptions::default();
    options.timeout = Some(Duration::from_secs(4));
    let found = search(options)?;
    if found.addr.ip() != router {
        let message = format!("{} answered instead of the router {router}", found.addr.ip());
        return Err(Fault::new(FaultCode::NoGateway, message));
    }
    Ok(found)
}

fn search(options: SearchOptions) -> Result<Gateway, Fault> {
    igd_next::search_gateway(options).map_err(|e| Fault::new(FaultCode::NoGateway, format!("UPnP search: {e}")))
}

fn default_gateway() -> Option<Ipv4Addr> {
    parse_routes(&fs::read_to_string("/proc/net/route").ok()?)
}

fn parse_routes(table: &str) -> Option<Ipv4Addr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let gateway = u32::from_str_radix(f.get(2)?, 16).ok()?;
            let metric: u32 = f.get(6)?.parse().ok()?;
            let is_default = f[1] == "00000000" && *f.get(7)? == "00000000" && gateway != 0;
            is_default.then_some((metric, Ipv4Addr::from(gateway.to_le_bytes())))
        })
        .min()
        .map(|(_, gateway)| gateway)
}

impl Mapping {
    pub fn open(gateway: Gateway, ports: Vec<(Protocol, u16)>) -> Result<Self, Fault> {
        let local = local_address(gateway.addr)
            .map_err(|e| Fault::new(FaultCode::PortMappingFailed, format!("local address: {e}")))?;
        let mut me = Self { gateway, local, ports, ours: 0 };
        // On failure, dropping `me` removes the ones that did work.
        me.renew()?;
        Ok(me)
    }

    /// Creates the mappings, or extends their lease.
    pub fn renew(&mut self) -> Result<(), Fault> {
        for (i, &(protocol, port)) in self.ports.iter().enumerate() {
            let add = |lease: Duration| {
                let local = SocketAddr::new(self.local, port);
                self.gateway.add_port(protocol.into(), port, local, lease.as_secs() as u32, NAME)
            };
            match add(LEASE) {
                // Old routers: it stays until we remove it.
                Err(AddPortError::OnlyPermanentLeasesSupported) => add(Duration::ZERO),
                other => other,
            }
            .map_err(|e| Fault::new(FaultCode::PortMappingFailed, format!("{protocol:?} {port}: {e}")))?;
            self.ours = self.ours.max(i + 1);
        }
        Ok(())
    }

    pub fn ports(&self) -> &[(Protocol, u16)] {
        &self.ports
    }

    /// The router's own address on the outside, as far as it knows.
    pub fn outside(&self) -> Option<IpAddr> {
        self.gateway.get_external_ip().ok()
    }

    pub fn describe(&self) -> String {
        let list: Vec<String> = self.ports.iter().map(|(p, n)| format!("{p:?} {n}").to_uppercase()).collect();
        list.join(", ")
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        for &(protocol, port) in &self.ports[..self.ours] {
            if let Err(e) = self.gateway.remove_port(protocol.into(), port) {
                eprintln!("linmin-supervisor: remove the {protocol:?} {port} mapping: {e}");
            }
        }
    }
}

/// The address this machine uses towards the router. Sends nothing.
fn local_address(router: SocketAddr) -> std::io::Result<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(router)?;
    Ok(socket.local_addr()?.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn the_default_gateway_is_the_one_with_the_lowest_metric() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
radminvpn0\t0000001A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0
";
        assert_eq!(parse_routes(table), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(parse_routes("header\n"), None);
    }

    /// A router on loopback, just complete enough for the real client.
    fn router(only_permanent: bool, taken: Option<u16>) -> (SearchOptions, mpsc::Receiver<String>) {
        let http = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = http.local_addr().unwrap().port();
        let mut options = SearchOptions::default();
        options.bind_addr = "127.0.0.1:0".parse().unwrap();
        // The library trusts no loopback router unless told to.
        options.allowed_gateway_ips = vec![Ipv4Addr::LOCALHOST.into()];
        options.broadcast_address = udp.local_addr().unwrap();
        options.timeout = Some(Duration::from_secs(5));
        std::thread::spawn(move || {
            let mut buf = [0; 1024];
            let (_, from) = udp.recv_from(&mut buf).unwrap();
            let answer = format!(
                "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{port}/root.xml\r\n\
                 ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
            );
            udp.send_to(answer.as_bytes(), from).unwrap();
        });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in http.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while reader.read_line(&mut head).unwrap() > 2 {}
                let length = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let body = String::from_utf8(body).unwrap();
                let mut status = "200 OK";
                let service = "urn:schemas-upnp-org:service:WANIPConnection:1";
                let args = |names: &[&str]| -> String {
                    names.iter().map(|n| format!("<argument><name>{n}</name><direction>in</direction></argument>")).collect()
                };
                let answer = if head.contains("/root.xml") {
                    format!(
                        "<root><device><deviceList><device><deviceList><device><serviceList><service>\
                         <serviceType>{service}</serviceType><controlURL>/control</controlURL>\
                         <SCPDURL>/scpd.xml</SCPDURL></service></serviceList></device></deviceList>\
                         </device></deviceList></device></root>"
                    )
                } else if head.contains("/scpd.xml") {
                    format!(
                        "<scpd><actionList><action><name>AddPortMapping</name><argumentList>{}</argumentList></action>\
                         <action><name>DeletePortMapping</name><argumentList>{}</argumentList></action></actionList></scpd>",
                        args(&["NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort",
                            "NewInternalClient", "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration"]),
                        args(&["NewRemoteHost", "NewExternalPort", "NewProtocol"]),
                    )
                } else if taken.is_some_and(|port| body.contains("AddPortMapping") && body.contains(&format!(">{port}<"))) {
                    status = "500 Internal Server Error";
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
                     <faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>\
                     <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>718</errorCode>\
                     <errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail>\
                     </s:Fault></s:Body></s:Envelope>"
                        .into()
                } else if only_permanent && body.contains(">3600<") {
                    status = "500 Internal Server Error";
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
                     <faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>\
                     <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>725</errorCode>\
                     <errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail>\
                     </s:Fault></s:Body></s:Envelope>"
                        .into()
                } else {
                    let action = if body.contains("DeletePortMapping") { "DeletePortMapping" } else { "AddPortMapping" };
                    let field = |name: &str| {
                        let from = body.split_once(&format!("<{name}")).map_or("", |(_, rest)| rest);
                        from.split_once('>').and_then(|(_, v)| v.split_once('<')).map_or("", |(v, _)| v).to_string()
                    };
                    let what = format!("{action} {} {} {}", field("NewProtocol"), field("NewExternalPort"), field("NewLeaseDuration"));
                    let _ = tx.send(what.trim().to_string());
                    format!(
                        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                         <u:{action}Response xmlns:u=\"{service}\"/></s:Body></s:Envelope>"
                    )
                };
                let mut stream = stream;
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
            }
        });
        (options, rx)
    }

    #[test]
    fn maps_renews_and_removes() {
        for (only_permanent, lease) in [(false, 3600), (true, 0)] {
            let (options, seen) = router(only_permanent, None);
            let ports = vec![(Protocol::Tcp, 50000), (Protocol::Udp, 50000)];
            let mut mapping = Mapping::open(search(options).unwrap(), ports).unwrap();
            assert_eq!(mapping.describe(), "TCP 50000, UDP 50000");
            mapping.renew().unwrap();
            drop(mapping);
            let add = [format!("AddPortMapping TCP 50000 {lease}"), format!("AddPortMapping UDP 50000 {lease}")];
            let remove = ["DeletePortMapping TCP 50000".to_string(), "DeletePortMapping UDP 50000".into()];
            let expected: Vec<String> = add.iter().chain(&add).chain(&remove).cloned().collect();
            assert_eq!(seen.try_iter().collect::<Vec<_>>(), expected);
        }
    }
    #[test]
    fn a_mapping_that_is_taken_stays_with_its_owner() {
        let (options, seen) = router(false, Some(50001));
        let ports = vec![(Protocol::Tcp, 50000), (Protocol::Tcp, 50001), (Protocol::Tcp, 50002)];
        assert!(Mapping::open(search(options).unwrap(), ports).is_err());
        let expected = ["AddPortMapping TCP 50000 3600", "DeletePortMapping TCP 50000"];
        assert_eq!(seen.try_iter().collect::<Vec<_>>(), expected);
    }
}
