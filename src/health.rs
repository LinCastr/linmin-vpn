//! Words for the health check: one line per finding, and what to do about it.

use linmin_ipc::{Channel, Extra, Fault, FaultCode, Finding, Health, Nat, PeerHealth, Runtime, Verdict};

use crate::backend::describe;
use crate::tr;

pub struct Line {
    pub verdict: Verdict,
    pub title: String,
    /// What it means or what to do; empty when all is well.
    pub advice: String,
}

pub fn lines(health: &Health) -> Vec<Line> {
    let findings = health.findings.iter().map(|f| {
        let (title, advice) = finding(f);
        Line { verdict: f.verdict(), title, advice }
    });
    findings.chain(health.peers.iter().map(peer)).collect()
}

pub fn summary(health: &Health) -> String {
    match health.verdict() {
        Verdict::Good => tr!("Everything looks right.", "Está tudo certo."),
        Verdict::Warning if health.findings.contains(&Finding::VpnOff) => {
            tr!("Turn the VPN on for the full check.", "Ligue a VPN para a verificação completa.")
        }
        Verdict::Warning => tr!("It works, but could be better.", "Funciona, mas pode melhorar."),
        Verdict::Bad => tr!("Something is in the way.", "Algo está atrapalhando."),
    }
}

fn finding(f: &Finding) -> (String, String) {
    let ok = String::new;
    match f {
        Finding::VpnOff => (tr!("The VPN is off", "A VPN está desligada"), ok()),
        Finding::Runtime(Runtime::Ready { version }) => {
            (tr!("Radmin files: version {version}", "Arquivos do Radmin: versão {version}"), ok())
        }
        Finding::Runtime(Runtime::Installing { .. }) => {
            (tr!("Radmin files: downloading", "Arquivos do Radmin: baixando"), ok())
        }
        Finding::Runtime(Runtime::Missing) => (
            tr!("Radmin files: missing", "Arquivos do Radmin: faltando"),
            tr!("Download them in the main window.", "Baixe na janela principal."),
        ),
        Finding::Runtime(Runtime::Broken(f)) => {
            (tr!("Radmin files: damaged", "Arquivos do Radmin: corrompidos"), describe(f))
        }
        Finding::NetworkService(None) => {
            (tr!("Network service: ready", "Serviço de rede: pronto"), ok())
        }
        Finding::NetworkService(Some(Fault { code: FaultCode::NetworkHelperUnavailable, message })) => (
            tr!("Network service: not available", "Serviço de rede: indisponível"),
            tr!(
                "Allow it in the settings. ({message})",
                "Permita nas configurações. ({message})"
            ),
        ),
        Finding::NetworkService(Some(f)) => {
            (tr!("Network service: not available", "Serviço de rede: indisponível"), describe(f))
        }
        Finding::Isolation { active: true } => {
            (tr!("Wine: kept apart from your files", "Wine: separado dos seus arquivos"), ok())
        }
        Finding::Isolation { active: false } => (
            tr!("Wine: can read your files", "Wine: pode ler seus arquivos"),
            no_sandbox_advice(),
        ),
        Finding::Interface { up: true, mtu } => {
            (tr!("Interface: up, packets up to {mtu} bytes", "Interface: ativa, pacotes de até {mtu} bytes"), ok())
        }
        Finding::Interface { up: false, .. } => (
            tr!("Interface: down", "Interface: inativa"),
            tr!("Turn the VPN off and on.", "Desligue e ligue a VPN."),
        ),
        Finding::Address(Some(ip)) => (tr!("Address: {ip}", "Endereço: {ip}"), ok()),
        Finding::Address(None) => (
            tr!("Address: none", "Endereço: nenhum"),
            tr!(
                "Another program may have removed it. Turn the VPN off and on.",
                "Outro programa pode ter removido. Desligue e ligue a VPN."
            ),
        ),
        Finding::RadminService { answers: true } => {
            (tr!("Radmin service: answering", "Serviço do Radmin: respondendo"), ok())
        }
        Finding::RadminService { answers: false } => (
            tr!("Radmin service: silent", "Serviço do Radmin: sem resposta"),
            tr!(
                "Close Radmin's own window if it is open, or turn the VPN off and on.",
                "Feche a janela original do Radmin se estiver aberta, ou desligue e ligue a VPN."
            ),
        ),
        Finding::Route { elsewhere: None } => {
            (tr!("Route: games use the VPN", "Rota: os jogos usam a VPN"), ok())
        }
        Finding::Route { elsewhere: Some(ip) } => (
            tr!("Route: traffic leaves from {ip}", "Rota: o tráfego sai por {ip}"),
            tr!(
                "Another VPN or a manual route takes 26.0.0.0/8.",
                "Outra VPN ou uma rota manual usa 26.0.0.0/8."
            ),
        ),
        Finding::Firewall(Extra::Active(name)) => {
            (tr!("Firewall: open for games ({name})", "Firewall: aberto para jogos ({name})"), ok())
        }
        Finding::Firewall(Extra::Failed(f)) => (
            tr!("Firewall: friends may not reach your games", "Firewall: amigos podem não alcançar seus jogos"),
            describe(f),
        ),
        Finding::Firewall(_) => (
            tr!("Firewall: not opened", "Firewall: não foi aberto"),
            tr!(
                "If you host a game, friends may not get in.",
                "Se você hospedar um jogo, amigos podem não conseguir entrar."
            ),
        ),
        Finding::PortMapping(Extra::Active(ports)) => {
            (tr!("Router: port open ({ports})", "Roteador: porta aberta ({ports})"), ok())
        }
        Finding::PortMapping(Extra::Failed(f)) => {
            (tr!("Router: no port open", "Roteador: nenhuma porta aberta"), describe(f))
        }
        Finding::PortMapping(_) => (
            tr!("Router: no port open", "Roteador: nenhuma porta aberta"),
            tr!(
                "Connections may go through Radmin's servers.",
                "As conexões podem passar pelos servidores do Radmin."
            ),
        ),
        Finding::Nat(nat) => describe_nat(*nat),
    }
}

fn describe_nat(nat: Nat) -> (String, String) {
    match nat {
        Nat::None => (tr!("Internet: public address", "Internet: endereço público"), String::new()),
        Nat::Friendly => {
            (tr!("Internet: direct connections work", "Internet: conexões diretas funcionam"), String::new())
        }
        Nat::Strict => (
            tr!("Internet: strict NAT", "Internet: NAT restrito"),
            tr!(
                "Connections often go through Radmin's servers, with more delay. A port open on the router helps.",
                "As conexões costumam passar pelos servidores do Radmin, com mais atraso. Uma porta aberta no roteador ajuda."
            ),
        ),
        Nat::Double => (
            tr!("Internet: two routers in a row", "Internet: dois roteadores em sequência"),
            tr!(
                "The provider shares your address (CGNAT), or there is a second router. An open port on yours is not enough.",
                "O provedor divide o seu endereço (CGNAT), ou há um segundo roteador. Abrir a porta no seu não basta."
            ),
        ),
        Nat::Unknown => (
            tr!("Internet: could not be checked", "Internet: não deu para verificar"),
            tr!("The test servers did not answer.", "Os servidores de teste não responderam."),
        ),
    }
}

fn peer(p: &PeerHealth) -> Line {
    let name = if p.alias.is_empty() { p.ip.to_string() } else { p.alias.clone() };
    let mut facts = Vec::new();
    match p.channel {
        Some(Channel::Direct) => facts.push(tr!("direct", "direto")),
        Some(Channel::Relay) => facts.push(tr!("through Radmin's servers", "pelos servidores do Radmin")),
        None => {}
    }
    match (p.ping, p.rtt_ms) {
        (Some(ping), _) => {
            facts.push(format!("{:.0} ms", ping.average_ms));
            if ping.loss_percent > 0 {
                let loss = ping.loss_percent;
                facts.push(tr!("{loss}% lost", "{loss}% de perda"));
            }
        }
        (None, Some(ms)) if ms > 0 => facts.push(format!("{ms} ms")),
        _ => facts.push(tr!("no answer", "sem resposta")),
    }
    let advice = if let Some(mtu) = p.path_mtu {
        tr!(
            "Packets over {mtu} bytes get lost: games connect and then freeze.",
            "Pacotes com mais de {mtu} bytes se perdem: o jogo conecta e depois trava."
        )
    } else if p.ping.is_some_and(|ping| ping.loss_percent > 5) {
        tr!("The connection between you two is unstable.", "A conexão entre vocês dois está instável.")
    } else if p.ping.is_none() && p.rtt_ms.is_none() {
        tr!(
            "Windows ignores pings by default, so this alone is not a problem.",
            "O Windows ignora pings por padrão, então só isso não é um problema."
        )
    } else {
        String::new()
    };
    Line { verdict: p.verdict(), title: format!("{name}: {}", facts.join(", ")), advice }
}

pub fn no_sandbox_advice() -> String {
    tr!(
        "Install bubblewrap. If it is installed, the system forbids user namespaces.",
        "Instale o bubblewrap. Se já estiver instalado, o sistema proíbe user namespaces."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::Ping;

    fn health(findings: Vec<Finding>, peers: Vec<PeerHealth>) -> Health {
        Health { findings, peers }
    }

    #[test]
    fn a_black_hole_is_the_headline_and_can_be_fixed() {
        let ping = Ping { average_ms: 41.6, loss_percent: 0 };
        let peer = PeerHealth {
            alias: "ANA".into(),
            ip: [26, 0, 0, 2].into(),
            channel: Some(Channel::Relay),
            ping: Some(ping),
            rtt_ms: Some(40),
            path_mtu: Some(1380),
        };
        let found = health(vec![Finding::Route { elsewhere: None }], vec![peer]);
        let lines = lines(&found);
        assert!(lines[1].title.starts_with("ANA: ") && lines[1].title.ends_with("42 ms"));
        assert!(lines[1].advice.contains("1380"));
        assert_eq!(found.verdict(), Verdict::Bad);
        assert_eq!(found.better_mtu(), Some(1380));
        assert!(found.tunable());
    }

    #[test]
    fn a_silent_windows_peer_is_no_alarm() {
        let peer = PeerHealth {
            alias: String::new(),
            ip: [26, 0, 0, 2].into(),
            channel: Some(Channel::Direct),
            ping: None,
            rtt_ms: Some(12),
            path_mtu: None,
        };
        let found = health(vec![], vec![peer]);
        assert_eq!(found.verdict(), Verdict::Good);
        assert!(lines(&found)[0].title.starts_with("26.0.0.2: "));
        assert!(!found.tunable());
    }
}
