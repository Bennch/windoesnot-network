use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::{cell::RefCell, rc::Rc, time::Duration};
use crate::{desktop::tr, firewall_client::{self, State}};

pub type Refresh = Rc<RefCell<Option<Box<dyn Fn()>>>>;
fn refresh(r: &Refresh) { if let Some(f) = &*r.borrow() { f(); } }
fn run(args: Vec<String>, message: gtk4::Label, update: Refresh) {
    message.set_text(tr("Waiting for authorization…"));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || { let _ = tx.send(firewall_client::invoke(&args)); });
    glib::timeout_add_local(Duration::from_millis(100), move || match rx.try_recv() {
        Ok(result) => { match result { Ok(()) => message.set_text(""), Err(e) if e == "AUTH_CANCELLED" => message.set_text(tr("Authorization was cancelled.")), Err(e) => message.set_text(&format!("{}: {}", tr("Firewall error"), e)) }; refresh(&update); ControlFlow::Break },
        Err(std::sync::mpsc::TryRecvError::Empty) => ControlFlow::Continue,
        Err(_) => { message.set_text(tr("Firewall helper failed.")); ControlFlow::Break }
    });
}
fn profiles() -> [&'static str; 3] { ["home", "public", "strict"] }
fn profile_label(p: &str) -> &'static str { tr(match p { "home" => "Home", "strict" => "Trust only", _ => "Public" }) }
fn profile_index(p: &str) -> u32 { profiles().iter().position(|x| *x == p).unwrap_or(1) as u32 }
fn dropdown() -> gtk4::DropDown { gtk4::DropDown::from_strings(&[tr("Home"), tr("Public"), tr("Trust only")]) }
fn clear(list: &gtk4::ListBox) { while let Some(c) = list.first_child() { list.remove(&c); } }
fn heading(s: &'static str) -> gtk4::Label { let l = gtk4::Label::new(Some(tr(s))); l.add_css_class("title-3"); l.set_xalign(0.0); l }
fn list() -> gtk4::ListBox { let l = gtk4::ListBox::new(); l.add_css_class("boxed-list"); l.set_selection_mode(gtk4::SelectionMode::None); l }
fn action_button(text: &'static str) -> gtk4::Button { gtk4::Button::with_label(tr(text)) }
fn row(title: &str, subtitle: &str) -> adw::ActionRow { let r = adw::ActionRow::new(); r.set_title(title); r.set_subtitle(subtitle); r }

// nmcli's terse output escapes both backslashes and colons.
fn split_nm(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()]; let mut escaped = false;
    for c in line.chars() { if escaped { fields.last_mut().unwrap().push(c); escaped = false; } else if c == '\\' { escaped = true; } else if c == ':' { fields.push(String::new()); } else { fields.last_mut().unwrap().push(c); } }
    if escaped { fields.last_mut().unwrap().push('\\'); } fields
}
fn connections() -> Result<Vec<Vec<String>>, String> {
    let o = std::process::Command::new("nmcli").args(["-t", "-e", "yes", "-f", "UUID,NAME,DEVICE,TYPE", "connection", "show", "--active"]).output().map_err(|e| e.to_string())?;
    if !o.status.success() { return Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()); }
    Ok(String::from_utf8_lossy(&o.stdout).lines().map(split_nm)
        // Real networks only: bridges, loopback and container/VM links need no profile of their own.
        .filter(|v| v.len() == 4 && matches!(v[3].as_str(), "802-3-ethernet" | "802-11-wireless" | "gsm" | "wireguard" | "vpn" | "wifi" | "ethernet"))
        .map(|mut v| { v.truncate(3); v }).collect())
}

pub fn rule_dialog(parent: &gtk4::Widget, message: gtk4::Label, update: Refresh, initial: Option<(String,u16,String,String)>) {
    let dialog = gtk4::Dialog::builder().modal(true).title(tr("Add rule")).build();
    if let Some(window) = parent.root().and_then(|r| r.downcast::<gtk4::Window>().ok()) { dialog.set_transient_for(Some(&window)); }
    dialog.add_button(tr("Cancel"), gtk4::ResponseType::Cancel); dialog.add_button(tr("Add rule"), gtk4::ResponseType::Accept);
    let area = dialog.content_area(); area.set_spacing(8); area.set_margin_top(16); area.set_margin_bottom(16); area.set_margin_start(16); area.set_margin_end(16);
    let template = gtk4::DropDown::from_strings(&[tr("Custom port"), "LocalSend", tr("File sharing SMB"), tr("Printing"), "SSH", tr("Web server")]);
    let name = gtk4::Entry::new(); name.set_placeholder_text(Some(tr("Rule name")));
    let port = gtk4::Entry::new(); port.set_placeholder_text(Some(tr("Port (1–65535)"))); port.set_input_purpose(gtk4::InputPurpose::Digits);
    let protocol = gtk4::DropDown::from_strings(&["TCP", "UDP"]);
    let source = gtk4::DropDown::from_strings(&[tr("Local network only"), tr("Everyone"), tr("Specific device IP / CIDR")]);
    let address = gtk4::Entry::new(); address.set_placeholder_text(Some(tr("Device IP or CIDR"))); address.set_visible(false);
    let a = address.clone(); source.connect_selected_notify(move |s| a.set_visible(s.selected() == 2));
    let profile = dropdown(); let action = gtk4::DropDown::from_strings(&[tr("Allow"), tr("Block")]);
    for (label, widget) in [("Template", template.clone().upcast::<gtk4::Widget>()), ("Name", name.clone().upcast()), ("Port", port.clone().upcast()), ("Protocol", protocol.clone().upcast()), ("Source", source.clone().upcast()), ("Device IP or CIDR", address.clone().upcast()), ("Profile", profile.clone().upcast()), ("Action", action.clone().upcast())] {
        let l = gtk4::Label::new(Some(tr(label))); l.set_xalign(0.0); if label == "Device IP or CIDR" { let l2 = l.clone(); let a = address.clone(); address.connect_visible_notify(move |_| l2.set_visible(gtk4::prelude::WidgetExt::is_visible(&a))); l.set_visible(false); } area.append(&l); area.append(&widget);
    }
    let error = gtk4::Label::new(None); error.set_wrap(true); error.add_css_class("error"); area.append(&error);
    let n = name.clone(); let p = port.clone(); let proto = protocol.clone();
    template.connect_selected_notify(move |t| { let (name, port, index) = match t.selected() { 1 => ("LocalSend", "53317", 0), 2 => ("SMB", "445", 0), 3 => ("Printing", "631", 0), 4 => ("SSH", "22", 0), 5 => ("Web server", "80", 0), _ => return }; n.set_text(tr(name)); p.set_text(port); proto.set_selected(index); });
    if let Some((n,p,proto,act)) = initial { name.set_text(&n); port.set_text(&p.to_string()); protocol.set_selected(u32::from(proto == "udp")); action.set_selected(u32::from(act == "block")); }
    let parent = parent.clone();
    dialog.connect_response(move |d, response| {
        if response != gtk4::ResponseType::Accept { d.close(); return; }
        let port_num = port.text().parse::<u16>().ok().filter(|p| *p > 0);
        let src = match source.selected() { 0 => "lan".to_owned(), 1 => "any".to_owned(), _ => address.text().trim().to_owned() };
        let valid_ip = if source.selected() == 2 { let mut parts = src.split('/'); let ip = parts.next().unwrap_or("").parse::<std::net::IpAddr>(); let prefix = parts.next(); ip.as_ref().is_ok_and(|ip| prefix.is_none_or(|p| p.parse::<u8>().is_ok_and(|p| p <= if ip.is_ipv4() {32} else {128}))) && parts.next().is_none() } else { true };
        if name.text().trim().is_empty() || port_num.is_none() || !valid_ip { error.set_text(tr("Enter a name, a valid port and device IP / CIDR.")); return; }
        let mut args: Vec<String> = vec!["add-rule".into(), "--name".into(), name.text().trim().into(), "--protocol".into(), if protocol.selected() == 0 {"tcp"} else {"udp"}.into(), "--port".into(), port_num.unwrap().to_string(), "--source".into(), src, "--profile".into(), profiles()[profile.selected() as usize].into(), "--action".into(), if action.selected() == 0 {"allow"} else {"block"}.into()];
        if let Some(t) = [None, Some("localsend"), Some("smb"), Some("printing"), Some("ssh"), Some("web")][template.selected() as usize] { args.extend(["--template".into(), t.into()]); }
        run(args, message.clone(), update.clone()); d.close(); let _ = &parent;
    }); dialog.present();
}

pub fn build(content: &gtk4::Box) -> (gtk4::Label, Refresh, gtk4::Box, Rc<std::cell::Cell<bool>>) {
    let top = gtk4::Box::new(gtk4::Orientation::Horizontal, 12); let status = gtk4::Label::new(None); status.set_xalign(0.0); status.set_wrap(true); status.set_hexpand(true); top.append(&status);
    let toggle = gtk4::Switch::new(); toggle.set_valign(gtk4::Align::Center); top.append(&toggle); content.append(&top);
    let message = gtk4::Label::new(None); message.set_xalign(0.0); message.set_wrap(true); content.append(&message);
    let update: Refresh = Rc::new(RefCell::new(None));
    let guard = Rc::new(std::cell::Cell::new(false)); 
    let guard_signal = guard.clone(); let m = message.clone(); let u = update.clone(); toggle.connect_state_set(move |_, enabled| { if guard_signal.get() { return glib::Propagation::Proceed; } run(vec![if enabled {"enable"} else {"disable"}.into()], m.clone(), u.clone()); glib::Propagation::Stop });
    (message, update, top, guard)
}

pub fn sections(content: &gtk4::Box, message: gtk4::Label, update: Refresh, header: &gtk4::Box, guard: Rc<std::cell::Cell<bool>>) {
    content.append(&heading("Rules")); let rules = list(); content.append(&rules);
    let add = action_button("Add rule"); add.set_halign(gtk4::Align::Start); content.append(&add);
    let m = message.clone(); let u = update.clone(); add.connect_clicked(move |b| rule_dialog(b.upcast_ref(), m.clone(), u.clone(), None));
    content.append(&heading("Networks & profiles"));
    let explain = gtk4::Label::new(Some(tr("Home: local network services can be allowed. Public: incoming traffic is blocked unless explicitly allowed. Trust only: stricter discovery and network replies; rules must be explicitly allowed."))); explain.set_xalign(0.0); explain.set_wrap(true); explain.add_css_class("dim-label"); content.append(&explain);
    let networks = list(); content.append(&networks);
    let head = header.clone(); let u = update.clone(); let m = message.clone();
    *update.borrow_mut() = Some(Box::new(move || {
        let state = firewall_client::read_state();
        let status = head.first_child().unwrap().downcast::<gtk4::Label>().unwrap(); let toggle = head.last_child().unwrap().downcast::<gtk4::Switch>().unwrap();
        clear(&rules); clear(&networks);
        let s: State = match state { Ok(s) => s, Err(_) => { status.set_text(tr("Firewall service is not connected; rule status is unknown")); toggle.set_sensitive(false); return; } };
        toggle.set_sensitive(true); guard.set(true); toggle.set_active(s.enabled); toggle.set_state(s.enabled); guard.set(false);
        let active = s.active.interfaces.iter().map(|(interface,p)| format!("{} ({})", profile_label(p), interface)).collect::<Vec<_>>().join(", ");
        status.set_text(&if s.enabled && s.active.table_loaded { format!("{}{}", tr("Firewall active"), if active.is_empty() {String::new()} else {format!(" · {}", active)}) } else if s.enabled { tr("Firewall enabled, but its rules are not loaded").into() } else { tr("WinDoesNot firewall is off — services may be reachable on the same network.").into() });
        for rule in &s.rules {
            let ports = if rule.port == rule.end_port {rule.port.to_string()} else {format!("{}–{}",rule.port,rule.end_port)};
            let details = format!("{} {} · {}: {} · {} · {}", ports, rule.protocol.to_uppercase(), tr("Source"), match rule.source.as_str() {"lan" => tr("Local network only"), "any" => tr("Everyone"), x => x}, rule.profiles.iter().map(|p| profile_label(p)).collect::<Vec<_>>().join(", "), if rule.action == "allow" {tr("Allow")} else {tr("Block")});
            let r = row(&rule.name, &details); let switch = gtk4::Switch::new(); switch.set_valign(gtk4::Align::Center); switch.set_active(rule.enabled); let id = rule.id.clone(); let m2 = m.clone(); let u2 = u.clone(); switch.connect_state_set(move |_, enabled| {run(vec!["set-rule".into(), id.clone(), "--enabled".into(), enabled.to_string()], m2.clone(), u2.clone()); glib::Propagation::Stop}); r.add_suffix(&switch);
            let delete = action_button("Delete"); let id = rule.id.clone(); let m2 = m.clone(); let u2 = u.clone(); delete.connect_clicked(move |_| run(vec!["remove-rule".into(), id.clone()], m2.clone(), u2.clone())); r.add_suffix(&delete); rules.append(&r);
        }
        let r = row(tr("Default profile for new networks"), ""); let select = dropdown(); select.set_valign(gtk4::Align::Center); select.set_selected(profile_index(&s.default_profile)); let m2 = m.clone(); let u2 = u.clone(); select.connect_selected_notify(move |d| run(vec!["set-default-profile".into(), profiles()[d.selected() as usize].into()], m2.clone(), u2.clone())); r.add_suffix(&select); networks.append(&r);
        match connections() { Ok(conns) => for c in conns { let current = s.connections.get(&c[0]); let r = row(&c[1], &c[2]); let select = dropdown(); select.set_valign(gtk4::Align::Center); select.set_selected(profile_index(current.map(|x| x.profile.as_str()).unwrap_or(&s.default_profile))); let m2 = m.clone(); let u2 = u.clone(); select.connect_selected_notify(move |d| run(vec!["set-profile".into(), c[0].clone(), profiles()[d.selected() as usize].into(), "--name".into(), c[1].clone(), "--interface".into(), c[2].clone()], m2.clone(), u2.clone())); r.add_suffix(&select); networks.append(&r); }, Err(e) => networks.append(&row(tr("Could not read active networks"), &e)) }
    }));
    let u = update.clone(); content.connect_map(move |_| refresh(&u));
}

#[cfg(test)] mod tests { use super::*; #[test] fn nmcli_escaping() { assert_eq!(split_nm(r"id:My\: WiFi:wlan0"), vec!["id", "My: WiFi", "wlan0"]); } }
