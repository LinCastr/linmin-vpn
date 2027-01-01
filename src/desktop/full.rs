//! Desktop bindings for Full mode. The ordinary status timer owns both views.
use super::{AppWindow, BlockRule, FOUND, NetworkQueue, SessionInfo, copy_text, request, show_toast, toast_error};
use crate::{backend, report, setup, tr};
use linmin_ipc::{BlockDirection, PeerState, Request, Snapshot};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::rc::Rc;

fn bytes(n: u64) -> SharedString {
    let mut value = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 {
            return if unit == "B" { format!("{n} B") } else { format!("{value:.1} {unit}") }.into();
        }
        value /= 1024.0;
    }
    unreachable!()
}

pub(super) fn update(ui: &AppWindow, snap: &Snapshot) {
    ui.set_server_endpoint(snap.server.as_ref().map(|s| s.endpoint.to_string()).unwrap_or_default().into());
    ui.set_custom_server(snap.server.as_ref().is_some_and(|s| s.custom));
    ui.set_hosts_status(match &snap.hosts {
        linmin_ipc::Extra::Active(count) => count.clone(),
        state => backend::describe_extra(state),
    }.into());
    ui.set_loaded(true);
    ui.set_networks_loaded(snap.networks.is_some());
    let secs = snap.elapsed_secs;
    ui.set_session(SessionInfo {
        rx: bytes(snap.received_bytes),
        tx: bytes(snap.sent_bytes),
        rx_frames: snap.received_frames.to_string().into(),
        tx_frames: snap.sent_frames.to_string().into(),
        dropped: snap.dropped.to_string().into(),
        uptime: format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60).into(),
        latency: if snap.latency_ms == 0 { "—".into() } else { format!("{} ms", snap.latency_ms).into() },
        rid: snap.rid.map_or_else(|| "—".into(), |rid| rid.to_string().into()),
        retries: format!("{} / {}", snap.retry_queued, snap.retry_active).into(),
        ready: snap.interface_ready,
        error: snap.interface_error.as_deref().unwrap_or_default().into(),
        restricted: snap.restricted_traffic,
        relay: snap.force_relay,
    });
}

pub(super) fn broadcast_mode(policy: &linmin_ipc::BroadcastPeers) -> i32 {
    match policy {
        linmin_ipc::BroadcastPeers::All => 0,
        linmin_ipc::BroadcastPeers::Include(_) => 1,
        linmin_ipc::BroadcastPeers::Exclude(_) => 2,
    }
}

fn edit_broadcast(ui: &AppWindow, snap: &Snapshot, policy: &linmin_ipc::BroadcastPeers) {
    let mut peers = std::collections::BTreeMap::new();
    for node in snap.networks.iter().flatten().flat_map(|n| &n.nodes) {
        if node.id != 0 && Some(node.id) != snap.rid && !node.applicant {
            peers.insert(node.id, node.alias.as_str());
        }
    }
    // Keep saved RIDs visible even if the roster is unavailable.
    for id in policy.selected().into_iter().flatten() {
        peers.entry(*id).or_insert("—");
    }
    let rows: Vec<_> = peers.into_iter().map(|(id, alias)| super::BroadcastPeer {
        rid: id.to_string().into(),
        label: alias.into(),
        selected: policy.selected().is_some_and(|ids| ids.contains(&id)),
    }).collect();
    ui.set_broadcast_mode(broadcast_mode(policy));
    ui.set_broadcast_count(rows.iter().filter(|r| r.selected).count() as i32);
    ui.set_broadcast_peers(ModelRc::from(Rc::new(VecModel::from(rows))));
    ui.set_show_broadcast(true);
}

fn preview_hosts(ui: &AppWindow, suffix: &str, snap: &Snapshot) {
    let hosts = linmin_ipc::Hosts { enabled: false, suffix: suffix.to_ascii_lowercase() };
    ui.set_suffix_valid(hosts.validate().is_ok());
    let names = hosts.preview(snap.networks.as_deref().unwrap_or_default(), snap.rid);
    let rows: Vec<SharedString> = names.into_iter().map(|(name, ip)| format!("{name}  ·  {ip}").into()).collect();
    ui.set_hosts_preview(ModelRc::from(Rc::new(VecModel::from(rows))));
}

pub(super) fn bind(ui: &AppWindow, queue: NetworkQueue) {
    let weak = ui.as_weak();
    ui.on_plan_routes(move |peer, ranges| {
        let ui = weak.unwrap();
        let inputs: Vec<_> = ranges.split_whitespace().collect();
        match crate::routes::preview(&backend::latest().unwrap_or_default(), peer.trim(), &inputs) {
            Ok(plan) => {
                let (via, bypass) = plan.summary();
                ui.set_route_error(false);
                ui.set_via_routes(via.into());
                ui.set_bypass_routes(bypass.into());
            }
            Err(_) => {
                ui.set_via_routes("".into());
                ui.set_route_error(true);
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_preview_hosts(move |suffix| {
        preview_hosts(&weak.unwrap(), &suffix, &backend::latest().unwrap_or_default());
    });
    let weak = ui.as_weak();
    let host_queue = queue.clone();
    ui.on_save_hosts(move |enabled, suffix| {
        host_queue.submit(&weak.unwrap(), move || backend::set_network_options(|options| {
            options.hosts = linmin_ipc::Hosts { enabled, suffix: suffix.to_ascii_lowercase() };
            options.hosts.validate()?;
            Ok(())
        }));
    });
    let weak = ui.as_weak();
    ui.on_edit_broadcast(move || {
        edit_broadcast(&weak.unwrap(), &backend::latest().unwrap_or_default(), &setup::load().network.broadcast_peers);
    });
    let weak = ui.as_weak();
    let broadcasts = queue.clone();
    ui.on_save_broadcast(move || {
        use linmin_ipc::BroadcastPeers;
        let ui = weak.unwrap();
        let selected = ui.get_broadcast_peers().iter().filter(|p| p.selected)
            .filter_map(|p| p.rid.parse::<u64>().ok()).collect();
        let choice = match ui.get_broadcast_mode() {
            1 => BroadcastPeers::Include(selected),
            2 => BroadcastPeers::Exclude(selected),
            _ => BroadcastPeers::All,
        };
        broadcasts.submit(&ui, move || backend::set_network_options(|options| {
            choice.validate(backend::latest().and_then(|snap| snap.rid))?;
            options.broadcast_peers = choice;
            Ok(())
        }));
    });
    let weak = ui.as_weak();
    ui.on_save_server(move |custom, host, port, path| {
        let ui = weak.unwrap();
        let choice = if custom {
            let (Ok(host), Ok(port)) = (host.trim().parse::<std::net::Ipv4Addr>(), port.trim().parse::<u16>()) else {
                ui.set_server_error(1);
                return;
            };
            if host.is_unspecified() || host.is_multicast() || host.is_broadcast() || port == 0 {
                ui.set_server_error(1);
                return;
            }
            let modulus = std::path::PathBuf::from(path.as_str());
            if !modulus.is_absolute() {
                ui.set_server_error(2);
                return;
            }
            Some(linmin_ipc::CustomServer { host, port, modulus })
        } else {
            None
        };
        ui.set_dialog_busy(true);
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = backend::send(&Request::SetServer(choice));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_dialog_busy(false);
                match result {
                    Ok(()) => ui.set_show_server(false),
                    Err(e) => ui.set_server_error(if e.message.contains("modulus") { 2 } else { 3 }),
                }
            });
        });
    });
    let weak = ui.as_weak();
    ui.on_change_mode(move |full| {
        let ui = weak.unwrap();
        if let Err(e) = setup::update(|c| c.ui_mode = if full { "full" } else { "simple" }.into()) {
            toast_error(&ui, e.to_string());
            return;
        }
        ui.set_full_mode(full);
        ui.set_show_settings(false);
        // Resize only on explicit navigation between window modes.
        let (width, height) = if full { (1040., 670.) } else { (330., 500.) };
        ui.window().set_size(slint::LogicalSize::new(width, height));
    });
    let weak = ui.as_weak();
    ui.on_reconnect(move || request(&weak.unwrap(), Request::Reconnect));
    let weak = ui.as_weak();
    ui.on_retry_peers(move || {
        let ui = weak.unwrap();
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let queued = backend::latest().map(|snap| retryable_peers(&snap)).unwrap_or(0);
            let result = backend::send(&Request::RetryPeers);
            let _ = weak.upgrade_in_event_loop(move |ui| match result {
                Ok(()) if queued == 0 => show_toast(
                    &ui,
                    tr!(
                        "No failed or refused peers to retry. Use Reconnect to refresh active connections.",
                        "Nenhum par com falha ou recusado para tentar novamente. Use Reconectar para renovar conexões ativas.",
                        "No hay pares fallidos o rechazados para reintentar. Usa Reconectar para renovar conexiones activas.",
                        "Нет узлов с ошибкой или отказом для повтора. Используйте «Переподключить», чтобы обновить активные соединения.",
                        "Aucun pair en échec ou refusé à relancer. Utilisez Reconnecter pour rafraîchir les connexions actives.",
                        "Keine fehlgeschlagenen oder abgelehnten Peers zum erneuten Versuch. Nutze Neu verbinden, um aktive Verbindungen zu aktualisieren."
                    ),
                    false,
                ),
                Ok(()) => show_toast(
                    &ui,
                    tr!(
                        "Queued retries for up to {queued} failed or refused peer(s). Use Reconnect to refresh active connections.",
                        "Tentativa agendada para até {queued} par(es) com falha ou recusado(s). Use Reconectar para renovar conexões ativas.",
                        "Reintentos en cola para hasta {queued} par(es) fallido(s) o rechazado(s). Usa Reconectar para renovar conexiones activas.",
                        "Запланированы повторы для не более чем {queued} узл(ов) с ошибкой или отказом. Используйте «Переподключить» для обновления активных соединений.",
                        "Relances mises en file pour jusqu’à {queued} pair(s) en échec ou refusé(s). Utilisez Reconnecter pour rafraîchir les connexions actives.",
                        "Wiederholungen für bis zu {queued} fehlgeschlagene(n) oder abgelehnte(n) Peer(s) eingereiht. Nutze Neu verbinden für aktive Verbindungen."
                    ),
                    false,
                ),
                Err(f) => toast_error(&ui, backend::describe(&f)),
            });
        });
    });
    let weak = ui.as_weak();
    ui.on_stealth(move |address, direction| {
        let Ok(ip) = address.parse() else { return };
        let req = match direction {
            0 => Request::Block { ip, direction: BlockDirection::Both },
            1 => Request::Block { ip, direction: BlockDirection::Incoming },
            2 => Request::Block { ip, direction: BlockDirection::Outgoing },
            -1 => Request::Unblock { ip },
            _ => return,
        };
        queue.submit(&weak.unwrap(), move || backend::send(&req).map_err(|f| backend::describe(&f)));
    });
    let weak = ui.as_weak();
    ui.on_notify_copy(move |text, error| show_toast(&weak.unwrap(), text.into(), error));
    let weak = ui.as_weak();
    ui.on_copy_report(move || {
        let ui = weak.unwrap();
        if ui.get_checking() {
            return;
        }
        ui.set_checking(true);
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let last = FOUND.lock().unwrap().clone();
            let copied = copy_text(&report::text(last));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                ui.set_checking(false);
                ui.invoke_report_copied(copied);
            });
        });
    });
}

/// Unique non-applicant peers that OpenRad's manual retry command can queue.
fn retryable_peers(snap: &Snapshot) -> usize {
    let mut ids = std::collections::BTreeSet::new();
    for node in snap.networks.iter().flatten().flat_map(|n| &n.nodes) {
        if node.id != 0
            && Some(node.id) != snap.rid
            && !node.applicant
            && matches!(node.state, Some(PeerState::Failed | PeerState::Refused))
        {
            ids.insert(node.id);
        }
    }
    ids.len()
}

/// A slow supervisor must never accumulate a queue of log reads.
#[derive(Default)]
pub(super) struct Diagnostics {
    pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Diagnostics {
    pub(super) fn poll(&self, ui: &AppWindow) {
        use std::sync::atomic::Ordering;
        if !ui.get_diagnostics() || !ui.window().is_visible() || self.pending.swap(true, Ordering::Relaxed) {
            return;
        }
        let pending = self.pending.clone();
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let blocks = backend::stealth_blocks();
            let logs = backend::logs()
                .map(|logs| {
                    logs.iter()
                        .flat_map(|log| {
                            log.text.lines().rev().take(50).map(|line| {
                                format!("{}  {}", log.name, line.chars().take(400).collect::<String>())
                            })
                        })
                        .take(150)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_else(|f| backend::describe(&f));
            let _ = weak.upgrade_in_event_loop(move |ui| {
                pending.store(false, Ordering::Relaxed);
                ui.set_logs(logs.into());
                ui.set_logs_loaded(true);
                match blocks {
                    Ok(blocks) => {
                        ui.set_block_note("".into());
                        let rules: Vec<_> = blocks
                            .into_iter()
                            .map(|(ip, direction)| BlockRule {
                                ip: ip.to_string().into(),
                                direction: match direction {
                                    BlockDirection::Both => 0,
                                    BlockDirection::Incoming => 1,
                                    BlockDirection::Outgoing => 2,
                                },
                            })
                            .collect();
                        if !ui.get_rules().iter().eq(rules.iter().cloned()) {
                            ui.set_rules(ModelRc::from(Rc::new(VecModel::from(rules))));
                        }
                        ui.set_rules_loaded(true);
                    }
                    Err(f) => ui.set_block_note(backend::describe(&f).into()),
                }
            });
        });
    }
}

/// LINMIN_SNAPSHOT_FULL=peers|networks|session|policies|offline. Only used by
/// the isolated, non-live screenshot path. Endpoints are documentation addresses.
pub(super) fn sample(ui: &AppWindow) -> Snapshot {
    use linmin_ipc::{Channel, Network, NetworkId, Node, PeerState, Phase, Transport};
    let Ok(page) = std::env::var("LINMIN_SNAPSHOT_FULL") else { return Snapshot::default() };
    ui.set_full_mode(true);
    ui.set_section(match page.as_str() {
        "networks" => 1,
        "session" => 2,
        "policies" | "broadcast" | "hosts" | "server" => 3,
        _ => 0,
    });
    if page == "server" {
        ui.set_show_server(true);
        return Snapshot::default();
    }
    if page == "offline" {
        return Snapshot::default();
    }
    ui.set_rules(ModelRc::from(Rc::new(VecModel::from(vec![
        BlockRule { ip: "192.0.2.50".into(), direction: 1 },
        BlockRule { ip: "192.0.2.51".into(), direction: 2 },
    ]))));
    ui.set_rules_loaded(true);
    ui.set_logs_loaded(true);
    ui.set_logs(
        "14:42:33  Peer channel established (UDP)\n14:42:32  Relay connected\n14:42:31  Interface ready".into(),
    );
    let nodes = [
        ("Workstation", PeerState::Connected, Some(Transport::DirectUdp), "Authenticated"),
        ("Notebook", PeerState::Connected, Some(Transport::DirectTcp), "Authenticated"),
        ("Test server", PeerState::Connected, Some(Transport::Relay), "Via relay"),
        ("Lab device", PeerState::OnlineQueued, None, "Waiting for retry"),
        ("Test bench", PeerState::Offline, None, ""),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (alias, state, transport, detail))| Node {
        alias: alias.into(),
        id: 10001 + i as u64,
        state: Some(state),
        detail: detail.into(),
        online: state != PeerState::Offline,
        ip: Some([26, 0, 0, 10 + i as u8].into()),
        transport,
        channel: transport.map(|t| if t == Transport::Relay { Channel::Relay } else { Channel::Direct }),
        endpoint: transport.map(|_| ([192, 0, 2, 10 + i as u8], 31000 + i as u16).into()),
        rtt_ms: transport.map(|_| 12 + i as u32 * 15),
        admin: i == 0,
        unread: u32::from(i == 1),
        ..Default::default()
    })
    .collect();
    let snap = Snapshot {
        phase: Phase::On,
        alias: "Desktop".into(),
        ip: Some([26, 0, 0, 1].into()),
        rid: Some(10000),
        received_bytes: 140_700_000,
        sent_bytes: 41_350_000,
        received_frames: 130_806,
        sent_frames: 51_944,
        dropped: 3,
        elapsed_secs: 8794,
        latency_ms: 19,
        retry_queued: 1,
        interface_ready: true,
        networks: Some(vec![
            Network {
                name: "Studio".into(),
                id: NetworkId([1; 16]),
                props_known: true,
                admin: true,
                can_delete: true,
                chat: true,
                nodes,
                ..Default::default()
            },
            Network {
                name: "Sandbox".into(),
                id: NetworkId([2; 16]),
                props_known: true,
                allow_without_password: true,
                disabled: true,
                ..Default::default()
            },
        ]),
        ..Default::default()
    };
    if page == "hosts" {
        preview_hosts(ui, "linmin.internal", &snap);
        ui.set_show_hosts(true);
    }
    if page == "broadcast" {
        edit_broadcast(ui, &snap, &linmin_ipc::BroadcastPeers::Include([10001, 10003].into()));
    }
    snap
}

#[cfg(test)]
mod tests {
    use super::*;
    use linmin_ipc::{Network, NetworkId, Node};

    #[test]
    fn retryable_peers_deduplicates_and_only_counts_failed_or_refused() {
        let node = |id, state, applicant| Node {
            id,
            state: Some(state),
            applicant,
            ..Default::default()
        };
        let snap = Snapshot {
            rid: Some(1),
            networks: Some(vec![
                Network {
                    id: NetworkId([1; 16]),
                    nodes: vec![
                        node(1, PeerState::Failed, false),
                        node(2, PeerState::Failed, false),
                        node(3, PeerState::Refused, false),
                        node(4, PeerState::Connected, false),
                        node(5, PeerState::Failed, true),
                        node(0, PeerState::Failed, false),
                    ],
                    ..Default::default()
                },
                Network {
                    id: NetworkId([2; 16]),
                    nodes: vec![node(2, PeerState::Failed, false)],
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        assert_eq!(retryable_peers(&snap), 2);
    }
}
