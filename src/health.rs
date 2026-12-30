//! Words for the health check: one line per finding, and what to do about it.

use linmin_ipc::{Channel, Extra, Fault, FaultCode, Finding, Health, Listener, Nat, PeerHealth, Verdict};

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
        Verdict::Good | Verdict::Note => tr!(
            "Everything looks right.",
            "Está tudo certo.",
            "Todo parece estar bien.",
            "Всё в порядке.",
            "Tout semble en ordre.",
            "Alles sieht gut aus."
        ),
        Verdict::Warning if health.findings.contains(&Finding::VpnOff) => {
            tr!(
                "Turn the VPN on for the full check.",
                "Ligue a VPN para a verificação completa.",
                "Enciende la VPN para la comprobación completa.",
                "Включите VPN для полной проверки.",
                "Activez le VPN pour la vérification complète.",
                "Schalte das VPN für die vollständige Prüfung ein."
            )
        }
        Verdict::Warning => tr!(
            "It works, but could be better.",
            "Funciona, mas pode melhorar.",
            "Funciona, pero podría ir mejor.",
            "Работает, но может быть лучше.",
            "Ça fonctionne, mais ça pourrait être mieux.",
            "Es funktioniert, könnte aber besser sein."
        ),
        Verdict::Bad => tr!(
            "Something is in the way.",
            "Algo está atrapalhando.",
            "Algo lo está impidiendo.",
            "Что-то мешает.",
            "Quelque chose bloque.",
            "Etwas steht im Weg."
        ),
    }
}

/// What only matters to games that look for each other on the LAN, and only while
/// that is off and somebody is there to be found.
#[cfg(any(feature = "desktop", test))]
pub fn searches(health: &Health, sent: bool) -> Option<Line> {
    (!sent && !health.peers.is_empty()).then(|| Line {
        verdict: Verdict::Note,
        title: tr!(
            "Games that search the LAN: not sent to the VPN",
            "Jogos que buscam na LAN: não vão para a VPN",
            "Juegos que buscan en la LAN: no se envía a la VPN",
            "Игры с поиском по LAN: в VPN не отправляется",
            "Jeux qui cherchent sur le LAN : rien n'est envoyé au VPN",
            "Spiele, die im LAN suchen: nicht an das VPN gesendet"
        ),
        advice: tr!(
            "If a game does not list your friends' rooms, send its searches to them too.",
            "Se um jogo não mostra as salas dos amigos, envie as buscas dele para eles também.",
            "Si un juego no muestra las partidas de tus amigos, envíales también sus búsquedas.",
            "Если игра не видит комнаты друзей, отправляйте её поиск и им.",
            "Si un jeu n'affiche pas les parties de vos amis, envoyez-leur aussi ses recherches.",
            "Wenn ein Spiel die Räume deiner Freunde nicht anzeigt, sende seine Suchen auch an sie."
        ),
    })
}

fn finding(f: &Finding) -> (String, String) {
    let ok = String::new;
    match f {
        Finding::VpnOff => (tr!(
            "The VPN is off",
            "A VPN está desligada",
            "La VPN está apagada",
            "VPN выключена",
            "Le VPN est désactivé",
            "Das VPN ist ausgeschaltet"
        ), ok()),
        Finding::NetworkService(None) => {
            (tr!(
                "Network service: ready",
                "Serviço de rede: pronto",
                "Servicio de red: listo",
                "Сетевая служба: готова",
                "Service réseau : prêt",
                "Netzwerkdienst: bereit"
            ), ok())
        }
        Finding::NetworkService(Some(Fault { code: FaultCode::NetworkHelperUnavailable, message })) => (
            tr!(
                "Network service: not available",
                "Serviço de rede: indisponível",
                "Servicio de red: no disponible",
                "Сетевая служба: недоступна",
                "Service réseau : indisponible",
                "Netzwerkdienst: nicht verfügbar"
            ),
            tr!(
                "Allow it in the settings. ({message})",
                "Permita nas configurações. ({message})",
                "Permítelo en los ajustes. ({message})",
                "Разрешите её в настройках. ({message})",
                "Autorisez-le dans les paramètres. ({message})",
                "Erlaube ihn in den Einstellungen. ({message})"
            ),
        ),
        Finding::NetworkService(Some(f)) => {
            (tr!(
                "Network service: not available",
                "Serviço de rede: indisponível",
                "Servicio de red: no disponible",
                "Сетевая служба: недоступна",
                "Service réseau : indisponible",
                "Netzwerkdienst: nicht verfügbar"
            ), describe(f))
        }
        Finding::Interface { up: true, mtu } => {
            (tr!(
                "Interface: up, packets up to {mtu} bytes",
                "Interface: ativa, pacotes de até {mtu} bytes",
                "Interfaz: activa, paquetes de hasta {mtu} bytes",
                "Интерфейс: включён, пакеты до {mtu} байт",
                "Interface : active, paquets jusqu'à {mtu} octets",
                "Schnittstelle: aktiv, Pakete bis {mtu} Bytes"
            ), ok())
        }
        Finding::Interface { up: false, .. } => (
            tr!(
                "Interface: down",
                "Interface: inativa",
                "Interfaz: inactiva",
                "Интерфейс: выключен",
                "Interface : inactive",
                "Schnittstelle: inaktiv"
            ),
            tr!(
                "Turn the VPN off and on.",
                "Desligue e ligue a VPN.",
                "Apaga y enciende la VPN.",
                "Выключите и снова включите VPN.",
                "Désactivez puis réactivez le VPN.",
                "Schalte das VPN aus und wieder ein."
            ),
        ),
        Finding::Address(Some(ip)) => (tr!(
            "Address: {ip}",
            "Endereço: {ip}",
            "Dirección: {ip}",
            "Адрес: {ip}",
            "Adresse : {ip}",
            "Adresse: {ip}"
        ), ok()),
        Finding::Address(None) => (
            tr!("Address: none", "Endereço: nenhum", "Dirección: ninguna", "Адрес: нет", "Adresse : aucune", "Adresse: keine"),
            tr!(
                "Another program may have removed it. Turn the VPN off and on.",
                "Outro programa pode ter removido. Desligue e ligue a VPN.",
                "Puede que otro programa la haya quitado. Apaga y enciende la VPN.",
                "Возможно, его убрала другая программа. Выключите и снова включите VPN.",
                "Un autre programme l'a peut-être supprimée. Désactivez puis réactivez le VPN.",
                "Vielleicht hat ein anderes Programm sie entfernt. Schalte das VPN aus und wieder ein."
            ),
        ),
        Finding::RadminService { answers: true } => {
            (tr!(
                "Radmin service: answering",
                "Serviço do Radmin: respondendo",
                "Servicio de Radmin: responde",
                "Служба Radmin: отвечает",
                "Service Radmin : répond",
                "Radmin-Dienst: antwortet"
            ), ok())
        }
        Finding::RadminService { answers: false } => (
            tr!(
                "Radmin service: silent",
                "Serviço do Radmin: sem resposta",
                "Servicio de Radmin: no responde",
                "Служба Radmin: молчит",
                "Service Radmin : ne répond pas",
                "Radmin-Dienst: antwortet nicht"
            ),
            tr!(
                "Close Radmin's own window if it is open, or turn the VPN off and on.",
                "Feche a janela original do Radmin se estiver aberta, ou desligue e ligue a VPN.",
                "Cierra la ventana de Radmin si está abierta, o apaga y enciende la VPN.",
                "Закройте окно самого Radmin, если оно открыто, или выключите и снова включите VPN.",
                "Fermez la fenêtre d'origine de Radmin si elle est ouverte, ou désactivez puis réactivez le VPN.",
                "Schließe das Originalfenster von Radmin, falls es offen ist, oder schalte das VPN aus und wieder ein."
            ),
        ),
        Finding::Route { elsewhere: None } => {
            (tr!(
                "Route: games use the VPN",
                "Rota: os jogos usam a VPN",
                "Ruta: los juegos usan la VPN",
                "Маршрут: игры идут через VPN",
                "Route : les jeux passent par le VPN",
                "Route: Spiele nutzen das VPN"
            ), ok())
        }
        Finding::Route { elsewhere: Some(ip) } => (
            tr!(
                "Route: traffic leaves from {ip}",
                "Rota: o tráfego sai por {ip}",
                "Ruta: el tráfico sale desde {ip}",
                "Маршрут: трафик уходит с {ip}",
                "Route : le trafic sort par {ip}",
                "Route: Datenverkehr geht über {ip} hinaus"
            ),
            tr!(
                "Another VPN or a manual route takes 26.0.0.0/8.",
                "Outra VPN ou uma rota manual usa 26.0.0.0/8.",
                "Otra VPN o una ruta manual ocupa 26.0.0.0/8.",
                "Другая VPN или ручной маршрут занимает 26.0.0.0/8.",
                "Un autre VPN ou une route manuelle occupe 26.0.0.0/8.",
                "Ein anderes VPN oder eine manuelle Route belegt 26.0.0.0/8."
            ),
        ),
        Finding::Firewall(Extra::Active(name)) => {
            (tr!(
                "Firewall: open for games ({name})",
                "Firewall: aberto para jogos ({name})",
                "Cortafuegos: abierto para juegos ({name})",
                "Межсетевой экран: открыт для игр ({name})",
                "Pare-feu : ouvert pour les jeux ({name})",
                "Firewall: offen für Spiele ({name})"
            ), ok())
        }
        Finding::Firewall(Extra::Failed(f)) => (
            tr!(
                "Firewall: friends may not reach your games",
                "Firewall: amigos podem não alcançar seus jogos",
                "Cortafuegos: puede que tus amigos no lleguen a tus partidas",
                "Межсетевой экран: друзья могут не попасть в ваши игры",
                "Pare-feu : vos amis risquent de ne pas atteindre vos parties",
                "Firewall: Freunde erreichen deine Spiele eventuell nicht"
            ),
            describe(f),
        ),
        Finding::Firewall(_) => (
            tr!(
                "Firewall: not opened",
                "Firewall: não foi aberto",
                "Cortafuegos: sin abrir",
                "Межсетевой экран: не открыт",
                "Pare-feu : non ouvert",
                "Firewall: nicht geöffnet"
            ),
            tr!(
                "If you host a game, friends may not get in.",
                "Se você hospedar um jogo, amigos podem não conseguir entrar.",
                "Si creas una partida, puede que tus amigos no puedan entrar.",
                "Если вы создадите игру, друзья могут не войти.",
                "Si vous hébergez une partie, vos amis risquent de ne pas pouvoir entrer.",
                "Wenn du ein Spiel hostest, kommen Freunde eventuell nicht hinein."
            ),
        ),
        Finding::Nat(nat) => describe_nat(*nat),
        Finding::WithinReach(listeners) => {
            let programs = programs(listeners);
            (
                tr!(
                    "Friends can reach: {programs}",
                    "Amigos alcançam: {programs}",
                    "Tus amigos llegan a: {programs}",
                    "Друзьям доступны: {programs}",
                    "Vos amis peuvent atteindre : {programs}",
                    "Freunde erreichen: {programs}"
                ),
                tr!(
                    "They join a game at your address and its port. Block what is not for them in the settings.",
                    "Eles entram no jogo pelo seu endereço e a porta dele. Bloqueie nas configurações o que não for para eles.",
                    "Entran en una partida con tu dirección y su puerto. Bloquea en los ajustes lo que no sea para ellos.",
                    "Они входят в игру по вашему адресу и её порту. Закройте в настройках то, что не для них.",
                    "Ils rejoignent une partie avec votre adresse et son port. Bloquez dans les paramètres ce qui n'est pas pour eux.",
                    "Sie treten einem Spiel über deine Adresse und seinen Port bei. Blockiere in den Einstellungen, was nicht für sie ist."
                ),
            )
        }
        Finding::Blocked(Extra::Active(ports)) => {
            (tr!(
                "Blocked ports: closed to friends ({ports})",
                "Portas bloqueadas: fechadas para amigos ({ports})",
                "Puertos bloqueados: cerrados para tus amigos ({ports})",
                "Закрытые порты: недоступны друзьям ({ports})",
                "Ports bloqués : fermés aux amis ({ports})",
                "Blockierte Ports: für Freunde geschlossen ({ports})"
            ), ok())
        }
        Finding::Blocked(state) => (
            tr!(
                "Blocked ports: friends can still reach them",
                "Portas bloqueadas: amigos ainda alcançam",
                "Puertos bloqueados: tus amigos aún llegan a ellos",
                "Закрытые порты: всё ещё доступны друзьям",
                "Ports bloqués : vos amis peuvent encore les atteindre",
                "Blockierte Ports: für Freunde noch erreichbar"
            ),
            crate::backend::describe_blocked(state, true, true),
        ),
        Finding::OutOfReach(listeners) => {
            let programs = programs(listeners);
            (
                tr!(
                    "Friends cannot reach: {programs}",
                    "Amigos não alcançam: {programs}",
                    "Tus amigos no llegan a: {programs}",
                    "Друзьям недоступны: {programs}",
                    "Vos amis ne peuvent pas atteindre : {programs}",
                    "Freunde erreichen nicht: {programs}"
                ),
                tr!(
                    "Normal for most programs. If your game is here, have it listen on all addresses (0.0.0.0).",
                    "Normal para a maioria. Se o seu jogo está aqui, faça ele escutar em todos os endereços (0.0.0.0).",
                    "Es normal en la mayoría de los programas. Si tu juego está aquí, haz que escuche en todas las direcciones (0.0.0.0).",
                    "Для большинства программ это нормально. Если здесь ваша игра, пусть она слушает все адреса (0.0.0.0).",
                    "C'est normal pour la plupart des programmes. Si votre jeu est ici, faites-le écouter sur toutes les adresses (0.0.0.0).",
                    "Bei den meisten Programmen normal. Steht dein Spiel hier, lass es auf allen Adressen lauschen (0.0.0.0)."
                ),
            )
        }
    }
}

/// `java (25565), steam (8080, 27060)`, and how many more there are.
fn programs(listeners: &[Listener]) -> String {
    const MOST: usize = 6;
    let system = tr!(
        "system services",
        "serviços do sistema",
        "servicios del sistema",
        "системные службы",
        "services du système",
        "Systemdienste"
    );
    let mut ports: std::collections::BTreeMap<&str, std::collections::BTreeSet<u16>> = Default::default();
    for l in listeners {
        ports.entry(&l.program).or_default().insert(l.port);
    }
    // Those without a name last.
    let unnamed = ports.remove("");
    let ports: Vec<_> = ports.into_iter().chain(unnamed.map(|ports| (system.as_str(), ports))).collect();
    let more = ports.len().saturating_sub(MOST);
    let mut parts: Vec<String> = ports
        .iter()
        .take(MOST)
        .map(|(program, ports)| {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{program} ({})", ports.join(", "))
        })
        .collect();
    if more > 0 {
        parts.push(tr!("{more} more", "mais {more}", "{more} más", "ещё {more}", "{more} de plus", "{more} weitere"));
    }
    parts.join(", ")
}

fn describe_nat(nat: Nat) -> (String, String) {
    match nat {
        Nat::None => (tr!(
            "Internet: public address",
            "Internet: endereço público",
            "Internet: dirección pública",
            "Интернет: публичный адрес",
            "Internet : adresse publique",
            "Internet: öffentliche Adresse"
        ), String::new()),
        Nat::Friendly => {
            (tr!(
                "Internet: direct connections work",
                "Internet: conexões diretas funcionam",
                "Internet: las conexiones directas funcionan",
                "Интернет: прямые подключения работают",
                "Internet : les connexions directes fonctionnent",
                "Internet: direkte Verbindungen funktionieren"
            ), String::new())
        }
        Nat::Strict => (
            tr!(
                "Internet: strict NAT",
                "Internet: NAT restrito",
                "Internet: NAT estricto",
                "Интернет: строгий NAT",
                "Internet : NAT strict",
                "Internet: striktes NAT"
            ),
            tr!(
                "Connections often go through Radmin's servers, with more delay.",
                "As conexões costumam passar pelos servidores do Radmin, com mais atraso.",
                "Las conexiones suelen pasar por los servidores de Radmin, con más retraso.",
                "Подключения часто идут через серверы Radmin, с большей задержкой.",
                "Les connexions passent souvent par les serveurs de Radmin, avec plus de latence.",
                "Verbindungen laufen oft über die Radmin-Server, mit mehr Verzögerung."
            ),
        ),
        Nat::Double => (
            tr!(
                "Internet: two routers in a row",
                "Internet: dois roteadores em sequência",
                "Internet: dos routers seguidos",
                "Интернет: два роутера подряд",
                "Internet : deux routeurs à la suite",
                "Internet: zwei Router hintereinander"
            ),
            tr!(
                "The provider shares your address (CGNAT), or there is a second router. An open port on yours is not enough.",
                "O provedor divide o seu endereço (CGNAT), ou há um segundo roteador. Abrir a porta no seu não basta.",
                "El proveedor comparte tu dirección (CGNAT), o hay un segundo router. Abrir un puerto en el tuyo no basta.",
                "Провайдер делит ваш адрес с другими (CGNAT), или есть второй роутер. Открыть порт на своём недостаточно.",
                "Le fournisseur partage votre adresse (CGNAT), ou il y a un second routeur. Ouvrir un port sur le vôtre ne suffit pas.",
                "Der Anbieter teilt deine Adresse mit anderen (CGNAT), oder es gibt einen zweiten Router. Ein offener Port an deinem reicht nicht."
            ),
        ),
        Nat::Unknown => (
            tr!(
                "Internet: could not be checked",
                "Internet: não deu para verificar",
                "Internet: no se pudo comprobar",
                "Интернет: проверить не удалось",
                "Internet : vérification impossible",
                "Internet: Prüfung nicht möglich"
            ),
            tr!(
                "The test servers did not answer.",
                "Os servidores de teste não responderam.",
                "Los servidores de prueba no respondieron.",
                "Проверочные серверы не ответили.",
                "Les serveurs de test n'ont pas répondu.",
                "Die Testserver haben nicht geantwortet."
            ),
        ),
    }
}

fn peer(p: &PeerHealth) -> Line {
    let name = if p.alias.is_empty() { p.ip.to_string() } else { p.alias.clone() };
    let mut facts = Vec::new();
    match p.channel {
        Some(Channel::Direct) => facts.push(tr!("direct", "direto", "directo", "напрямую", "direct", "direkt")),
        Some(Channel::Relay) => facts.push(tr!(
            "through Radmin's servers",
            "pelos servidores do Radmin",
            "por los servidores de Radmin",
            "через серверы Radmin",
            "par les serveurs de Radmin",
            "über die Radmin-Server"
        )),
        None => {}
    }
    match (p.ping, p.rtt_ms) {
        (Some(ping), _) => {
            facts.push(format!("{:.0} ms", ping.average_ms));
            if ping.loss_percent > 0 {
                let loss = ping.loss_percent;
                facts.push(tr!(
                    "{loss}% lost",
                    "{loss}% de perda",
                    "{loss}% perdido",
                    "потеряно {loss}%",
                    "{loss} % perdus",
                    "{loss} % verloren"
                ));
            }
            if p.unsteady() {
                let jitter = ping.jitter_ms;
                facts.push(tr!(
                    "varies by {jitter:.0} ms",
                    "varia {jitter:.0} ms",
                    "varía {jitter:.0} ms",
                    "разброс {jitter:.0} мс",
                    "varie de {jitter:.0} ms",
                    "schwankt um {jitter:.0} ms"
                ));
            }
        }
        (None, Some(ms)) if ms > 0 => facts.push(format!("{ms} ms")),
        _ => facts.push(tr!("no answer", "sem resposta", "sin respuesta", "нет ответа", "pas de réponse", "keine Antwort")),
    }
    let advice = if let Some(mtu) = p.path_mtu {
        tr!(
            "Packets over {mtu} bytes get lost: games connect and then freeze.",
            "Pacotes com mais de {mtu} bytes se perdem: o jogo conecta e depois trava.",
            "Los paquetes de más de {mtu} bytes se pierden: los juegos conectan y luego se congelan.",
            "Пакеты больше {mtu} байт теряются: игры подключаются и затем зависают.",
            "Les paquets de plus de {mtu} octets se perdent : les jeux se connectent puis se figent.",
            "Pakete über {mtu} Bytes gehen verloren: Spiele verbinden sich und frieren dann ein."
        )
    } else if p.ping.is_some_and(|ping| ping.loss_percent > 5) {
        tr!(
            "The connection between you two is unstable.",
            "A conexão entre vocês dois está instável.",
            "La conexión entre ustedes dos es inestable.",
            "Связь между вами нестабильна.",
            "La connexion entre vous deux est instable.",
            "Die Verbindung zwischen euch beiden ist instabil."
        )
    } else if p.unsteady() {
        tr!(
            "The delay keeps changing: movement in games may stutter. Wi-Fi is a common cause.",
            "O atraso muda o tempo todo: os movimentos no jogo podem travar. O Wi-Fi costuma ser a causa.",
            "El retraso cambia todo el tiempo: el movimiento en los juegos puede ir a saltos. El Wi-Fi suele ser la causa.",
            "Задержка постоянно меняется: движение в играх может быть рывками. Частая причина — Wi-Fi.",
            "La latence change sans cesse : les mouvements en jeu peuvent saccader. Le Wi-Fi en est souvent la cause.",
            "Die Verzögerung schwankt ständig: Bewegungen im Spiel können ruckeln. Oft liegt es am WLAN."
        )
    } else if p.ping.is_none() && p.rtt_ms.is_none() {
        tr!(
            "Windows ignores pings by default, so this alone is not a problem.",
            "O Windows ignora pings por padrão, então só isso não é um problema.",
            "Windows ignora los pings por defecto, así que esto solo no es un problema.",
            "Windows по умолчанию не отвечает на ping, само по себе это не проблема.",
            "Windows ignore les pings par défaut : cela seul n'est pas un problème.",
            "Windows ignoriert Pings standardmäßig, das allein ist also kein Problem."
        )
    } else {
        String::new()
    };
    Line { verdict: p.verdict(), title: format!("{name}: {}", facts.join(", ")), advice }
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
        let ping = Ping { average_ms: 41.6, loss_percent: 0, jitter_ms: 2.0 };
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
    fn searches_are_offered_only_when_they_could_help() {
        let ping = Some(Ping { average_ms: 9.0, loss_percent: 0, jitter_ms: 0.0 });
        let ana = PeerHealth { alias: "ANA".into(), ip: [26, 0, 0, 2].into(), channel: None, ping, rtt_ms: None, path_mtu: None };
        let found = health(vec![], vec![ana]);
        assert!(searches(&found, false).is_some());
        assert!(searches(&found, true).is_none());
        assert!(searches(&health(vec![], vec![]), false).is_none());
    }

    #[test]
    fn a_program_out_of_reach_is_a_note_not_a_fault() {
        let on = |program: &str, port| Listener { program: program.into(), port, address: [127, 0, 0, 1].into() };
        let mut listeners = vec![on("java", 25565), on("steam", 27060), on("steam", 8080)];
        let found = health(vec![Finding::Nat(Nat::Friendly), Finding::OutOfReach(listeners.clone())], vec![]);
        assert_eq!(found.verdict(), Verdict::Note);
        assert_eq!(summary(&found), summary(&health(vec![], vec![])));
        assert!(lines(&found)[1].title.ends_with("java (25565), steam (8080, 27060)"));
        listeners.extend((0..10).map(|i| on(&format!("x{i}"), 2000)));
        assert!(programs(&listeners).ends_with(", 6 more"));
    }

    #[test]
    fn a_changing_delay_is_worth_a_warning() {
        let peer = PeerHealth {
            alias: "ANA".into(),
            ip: [26, 0, 0, 2].into(),
            channel: Some(Channel::Direct),
            ping: Some(Ping { average_ms: 60.0, loss_percent: 0, jitter_ms: 45.0 }),
            rtt_ms: None,
            path_mtu: None,
        };
        assert_eq!(peer.verdict(), Verdict::Warning);
        assert!(super::peer(&peer).title.ends_with("45 ms"));
    }

    #[test]
    fn services_without_a_name_come_last() {
        let on = |program: &str, port| Listener { program: program.into(), port, address: [0, 0, 0, 0].into() };
        assert_eq!(programs(&[on("", 8096), on("", 80), on("java", 25565)]), "java (25565), system services (80, 8096)");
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
