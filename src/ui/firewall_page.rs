use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Duration;
use crate::desktop::tr;
use crate::firewall_sockets;

// This describes a bind address, not proof that packets can pass the firewall.
fn scope(address: &str, virtual_addresses: &BTreeSet<String>) -> u8 {
    let (ip, interface) = address.split_once('%').unwrap_or((address, ""));
    if virtual_addresses.contains(ip) || ["docker", "br-", "virbr", "vmnet", "veth"].iter().any(|p| interface.starts_with(p)) { return 0; }
    match ip.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => 1,
        Ok(IpAddr::V4(ip)) if ip.is_unspecified() => 3,
        Ok(IpAddr::V4(ip)) if ip.is_private() || ip.is_link_local() || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])) => 2,
        Ok(IpAddr::V4(_)) => 4,
        Ok(IpAddr::V6(ip)) if ip.is_unspecified() => 3,
        Ok(IpAddr::V6(ip)) if ip.is_unique_local() || ip.is_unicast_link_local() => 2,
        Ok(IpAddr::V6(ip)) if ip.segments()[0] & 0xe000 == 0x2000 => 4,
        _ => 3,
    }
}
fn service(port: u16) -> &'static str {
    match port { 53 => "DNS", 67 | 68 => "DHCP", 137..=139 => "NetBIOS", 445 => "SMB", 631 => "Printing", 5353 => "mDNS", 5355 => "LLMNR", 3702 => "WS-Discovery", 3389 => "RDP", 11434 => "Ollama", 53317 => "LocalSend", 22 => "SSH", _ => "System service" }
}
fn scope_label(s: u8) -> &'static str {
    tr(match s { 0 => "Containers / VMs only", 1 => "This PC only", 2 => "Reachable on local network", 3 => "In every connected network, including public ones", _ => "Internet access possible if your router does not block it" })
}

pub fn new() -> gtk4::ScrolledWindow {
    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    content.set_margin_top(24); content.set_margin_bottom(24); content.set_margin_start(24); content.set_margin_end(24);
    let title = gtk4::Label::new(Some(tr("Firewall"))); title.add_css_class("title-1"); title.set_xalign(0.0); content.append(&title);
    let (message, update, header, guard) = crate::ui::firewall_controls::build(&content);
    let heading = gtk4::Label::new(Some(tr("Listening ports"))); heading.add_css_class("title-3"); heading.set_xalign(0.0); content.append(&heading);
    let summary = gtk4::Label::new(None); summary.set_wrap(true); summary.set_xalign(0.0); content.append(&summary);
    let explanation = gtk4::Label::new(Some(tr("Addresses indicate possible exposure; firewall and network settings can still block access."))); explanation.set_wrap(true); explanation.set_xalign(0.0); explanation.add_css_class("dim-label"); content.append(&explanation);
    let controls = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
    let search = gtk4::SearchEntry::new(); search.set_placeholder_text(Some(tr("Filter ports or programs"))); search.set_hexpand(true); controls.append(&search);
    let filter = gtk4::DropDown::from_strings(&[tr("Connected networks"), tr("All"), tr("Every connected network"), tr("Local network"), tr("This PC only"), tr("Containers / VMs only")]); controls.append(&filter);
    let sort = gtk4::DropDown::from_strings(&[tr("Sort by name"), tr("Sort by exposure")]); controls.append(&sort);
    content.append(&controls);
    let list = gtk4::ListBox::new(); list.add_css_class("boxed-list"); list.set_selection_mode(gtk4::SelectionMode::None); content.append(&list);
    crate::ui::firewall_controls::sections(&content, message.clone(), update.clone(), &header, guard);
    let scroll = gtk4::ScrolledWindow::new(); scroll.set_child(Some(&content)); scroll.set_vexpand(true);
    let expanded = Rc::new(RefCell::new(BTreeSet::<String>::new()));
    let action_message = message.clone(); let action_update = update.clone();
    let refresh: Rc<dyn Fn()> = Rc::new(move || {
        while let Some(child) = list.first_child() { list.remove(&child); }
        match firewall_sockets::listening_sockets() {
            Ok(sockets) => {
                // Match unscoped IPv4 addresses to virtual interfaces as well.
                let virtual_addresses: BTreeSet<String> = std::process::Command::new("ip")
                    .args(["-j", "address", "show"]).output().ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
                    .and_then(|v| v.as_array().cloned()).unwrap_or_default().into_iter()
                    .filter(|v| v.get("ifname").and_then(|n| n.as_str()).is_some_and(|n| ["docker", "br-", "virbr", "vmnet", "veth"].iter().any(|p| n.starts_with(p))))
                    .flat_map(|v| v.get("addr_info").and_then(|a| a.as_array()).cloned().unwrap_or_default())
                    .filter_map(|a| a.get("local").and_then(|v| v.as_str()).map(str::to_owned)).collect();
                // First combine identical protocol/port entries within each known service.
                let mut groups: BTreeMap<String, BTreeMap<(u16, String), BTreeSet<String>>> = BTreeMap::new();
                for s in sockets {
                    let name = s.process.map(|p| if p == "docker-proxy" { "Docker (Container)".to_owned() } else { p }).unwrap_or_else(|| { let label = tr(service(s.port)); if service(s.port) == "System service" { format!("{} · {}", label, s.port) } else { label.to_owned() } });
                    groups.entry(name).or_default().entry((s.port, s.protocol)).or_default().insert(s.address);
                }
                let mut counts = [0usize; 5];
                for ports in groups.values() { if let Some(max) = ports.values().flat_map(|a| a.iter().map(|x| scope(x, &virtual_addresses))).max() { counts[max as usize] += 1; } }
                summary.set_text(&format!("{}: {} · {}: {} · {}: {} · {}: {}", tr("Internet access possible if your router does not block it"), counts[4], tr("In every connected network, including public ones"), counts[3], tr("Reachable on local network"), counts[2], tr("This PC only"), counts[1]));
                let query = search.text().to_lowercase();
                let mut groups: Vec<_> = groups.into_iter().collect();
                if sort.selected() == 1 {
                    groups.sort_by_key(|(name, ports)| (std::cmp::Reverse(ports.values().flat_map(|a| a.iter().map(|x| scope(x, &virtual_addresses))).max().unwrap_or(0)), name.clone()));
                }
                for (name, ports) in groups {
                    let mut shown = Vec::new();
                    for ((port, protocol), addresses) in ports {
                        let exposure = addresses.iter().map(|a| scope(a, &virtual_addresses)).max().unwrap_or(3);
                        let matches_filter = match filter.selected() { 0 => exposure >= 2, 1 => true, 2 => exposure >= 3, 3 => exposure == 2, 4 => exposure == 1, _ => exposure == 0 };
                        if matches_filter && format!("{} {} {} {}", name, port, protocol, addresses.iter().cloned().collect::<Vec<_>>().join(" ")).to_lowercase().contains(&query) { shown.push((port, protocol, addresses, exposure)); }
                    }
                    if shown.is_empty() { continue; }
                    let max = shown.iter().map(|x| x.3).max().unwrap_or(3);
                    let row = adw::ExpanderRow::new();
                    row.set_expanded(expanded.borrow().contains(&name));
                    let expanded_state = expanded.clone(); let group_name = name.clone();
                    row.connect_expanded_notify(move |row| { if row.is_expanded() { expanded_state.borrow_mut().insert(group_name.clone()); } else { expanded_state.borrow_mut().remove(&group_name); } });
                    row.set_title(&format!("{} · {} {}", name, shown.len(), tr(if shown.len() == 1 { "port" } else { "ports" }))); row.set_subtitle(scope_label(max));
                    let icon = gtk4::Image::from_icon_name(match max { 0 => "computer-symbolic", 1 => "changes-prevent-symbolic", 2 => "network-workgroup-symbolic", _ => "network-wired-symbolic" });
                    icon.add_css_class(match max { 0 | 1 => "success", 2 | 3 => "accent", _ => "warning" }); row.add_prefix(&icon);
                    for (port, protocol, addresses, exposure) in shown {
                        let detail = adw::ActionRow::new(); detail.set_title(&format!("{} · {}", port, protocol.to_uppercase()));
                        let visible: BTreeSet<_> = addresses.iter().filter_map(|address| {
                            let ip = address.split('%').next().unwrap_or(address);
                            match ip.parse::<IpAddr>() {
                                Ok(IpAddr::V4(v)) if v.is_link_local() || v.is_multicast() || v.octets()[3] == 255 => None,
                                Ok(IpAddr::V6(v)) if v.is_unicast_link_local() || v.is_multicast() => None,
                                _ => Some(ip.to_owned()),
                            }
                        }).collect();
                        let hint = if name == "Docker (Container)" { tr("Docker publishes this port and normally bypasses the system firewall") } else { match port {
                            445 | 139 => tr("File sharing"), 137 | 138 | 5353 | 5355 => tr("Name discovery"),
                            631 => tr("Printing"), 3389 => tr("Remote desktop"), 11434 => tr("AI server, if started by you"),
                            3702 => tr("Device discovery"), _ => "",
                        }};
                        let suffix = if hint.is_empty() { String::new() } else { format!(" · {}", hint) };
                        detail.set_subtitle(&format!("{} · {} {}{}", scope_label(exposure), visible.len(), tr("addresses"), suffix));
                        if !visible.is_empty() { detail.set_tooltip_text(Some(&visible.into_iter().collect::<Vec<_>>().join(", "))); }
                        for (label, act) in [("Allow", "allow"), ("Block", "block"), ("Create rule", "allow")] {
                            let button = gtk4::Button::with_label(tr(label)); button.set_valign(gtk4::Align::Center);
                            button.set_tooltip_text(Some(tr("Create a firewall rule for this port; choose the source and profile.")));
                            let m = action_message.clone(); let u = action_update.clone(); let n = name.clone(); let proto = protocol.clone(); let act = act.to_owned();
                            button.connect_clicked(move |b| crate::ui::firewall_controls::rule_dialog(b.upcast_ref(), m.clone(), u.clone(), Some((n.clone(), port, proto.clone(), act.clone()))));
                            detail.add_suffix(&button);
                        }
                        row.add_row(&detail);
                    }
                    list.append(&row);
                }
                if list.first_child().is_none() { let label = gtk4::Label::new(Some(tr("No matching listening ports"))); label.set_margin_top(16); list.append(&label); }
            }
            Err(e) => { summary.set_text(""); let label = gtk4::Label::new(Some(&format!("{}: {}", tr("Could not read listening ports"), e))); label.set_wrap(true); list.append(&label); }
        }
    });
    let timer: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));
    let timer_map = timer.clone(); let update = refresh.clone();
    scroll.connect_map(move |_| { update(); if timer_map.borrow().is_none() { let update = update.clone(); *timer_map.borrow_mut() = Some(glib::timeout_add_local(Duration::from_secs(2), move || { update(); ControlFlow::Continue })); } });
    scroll.connect_unmap(move |_| { if let Some(id) = timer.borrow_mut().take() { id.remove(); } });
    scroll
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifies_bindings_conservatively() {
        let virtual_addresses = BTreeSet::from(["172.17.0.1".to_string()]);
        assert_eq!(scope("127.0.0.1", &virtual_addresses), 1);
        assert_eq!(scope("192.168.1.2", &virtual_addresses), 2);
        assert_eq!(scope("172.17.0.1", &virtual_addresses), 0);
        assert_eq!(scope("fe80::1%virbr0", &virtual_addresses), 0);
        assert_eq!(scope("0.0.0.0", &virtual_addresses), 3);
    }
}
