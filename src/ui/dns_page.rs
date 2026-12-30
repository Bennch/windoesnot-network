// * ./src/ui/dns_page.rs
//
// DNS page: encrypted DNS (DNS-over-TLS via NetworkManager + systemd-resolved)
// and per-connection network privacy options. All decisions live in the pure
// `crate::dns` module; this file only builds widgets and talks to NM.

use gtk4::glib;
use gtk4::prelude::*;
use libadwaita::{self as adw, prelude::*};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use crate::desktop::tr;
use crate::dns::{
    self, Choice, ConnKind, DnsError, Level, MacChoice, Mode, PrivacyOptions, State, Tri, AUTOMATIC_ID,
    CUSTOM_ID, NEXTDNS_ID,
};
use crate::nm_dbus::DnsTarget;
use crate::ui::common;

#[derive(Default)]
struct Data {
    targets: Vec<DnsTarget>,
    server_names: bool,
    dot_ok: bool,
    selected: String,
    init_wifi_mac: usize,
    init_eth_mac: usize,
    init_ipv6: bool,
    init_hostname: bool,
    init_discovery: bool,
}

#[derive(Clone)]
struct Ui {
    overlay: adw::ToastOverlay,
    data: Rc<RefCell<Data>>,
    resolved_row: adw::ActionRow,
    scope_row: adw::ComboRow,
    current_label: gtk4::Label,
    radios: Rc<Vec<(String, gtk4::CheckButton)>>,
    custom_entry: adw::EntryRow,
    mode_row: adw::ComboRow,
    strict_warning: gtk4::Label,
    test_result: gtk4::Label,
    test_detail: gtk4::Label,
    wifi_mac: adw::ComboRow,
    eth_mac: adw::ComboRow,
    ipv6_privacy: adw::SwitchRow,
    hide_hostname: adw::SwitchRow,
    local_discovery: adw::SwitchRow,
}

const MAC_CHOICES: [MacChoice; 4] = [MacChoice::Default, MacChoice::Permanent, MacChoice::Stable, MacChoice::Random];

fn mac_index(choice: MacChoice) -> usize {
    MAC_CHOICES.iter().position(|c| *c == choice).unwrap_or(0)
}

fn mac_model() -> gtk4::StringList {
    gtk4::StringList::new(&[
        tr("System default"),
        tr("Hardware address"),
        tr("Stable per network"),
        tr("Random on every connection"),
    ])
}

fn group(title: &'static str, description: Option<&'static str>) -> adw::PreferencesGroup {
    let g = adw::PreferencesGroup::new();
    g.set_title(tr(title));
    if let Some(d) = description {
        g.set_description(Some(tr(d)));
    }
    g
}

fn wrapped_label(text: &str, classes: &[&str]) -> gtk4::Label {
    let label = gtk4::Label::new(Some(text));
    label.set_wrap(true);
    label.set_xalign(0.0);
    for c in classes {
        label.add_css_class(c);
    }
    label
}

pub fn new() -> adw::ToastOverlay {
    let overlay = adw::ToastOverlay::new();
    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 16);
    content.set_margin_top(24);
    content.set_margin_bottom(24);
    content.set_margin_start(24);
    content.set_margin_end(24);

    let title = gtk4::Label::new(Some(tr("DNS")));
    title.add_css_class("title-1");
    title.set_xalign(0.0);
    content.append(&title);

    // -- explanation (what it does and does not do)
    content.append(&wrapped_label(
        tr("Encrypted DNS hides which websites you look up from the local network and your internet provider. The DNS provider you choose still sees your lookups. It is not a VPN and does not make you anonymous: your IP address and the connections themselves stay visible. For that you need a VPN or Tor. A provider that says it does not log is a matter of trust, not a guarantee."),
        &["dim-label"],
    ));

    // -- systemd-resolved hint
    let status_group = adw::PreferencesGroup::new();
    let resolved_row = adw::ActionRow::new();
    resolved_row.set_title(tr("Encrypted DNS needs systemd-resolved"));
    resolved_row.set_subtitle(tr("NetworkManager does not use systemd-resolved on this system, so encrypted DNS settings would have no effect."));
    resolved_row.set_use_markup(false);
    resolved_row.add_prefix(&gtk4::Image::from_icon_name("dialog-warning-symbolic"));
    resolved_row.set_visible(false);
    status_group.add(&resolved_row);
    content.append(&status_group);

    // -- scope
    let scope_group = group("Apply to", None);
    let scope_row = adw::ComboRow::new();
    scope_row.set_title(tr("Connections"));
    scope_row.set_model(Some(&gtk4::StringList::new(&[
        tr("Active connection"),
        tr("All Wi-Fi and Ethernet connections"),
    ])));
    scope_group.add(&scope_row);
    let current_label = wrapped_label("", &["dim-label"]);
    current_label.set_margin_top(6);
    scope_group.add(&current_label);
    content.append(&scope_group);

    // -- provider list
    let mut radios: Vec<(String, gtk4::CheckButton)> = Vec::new();
    let mut first_radio: Option<gtk4::CheckButton> = None;
    let mut make_row = |id: &str, name: &str, subtitle: &str| -> adw::ActionRow {
        let radio = gtk4::CheckButton::new();
        radio.set_valign(gtk4::Align::Center);
        if let Some(first) = &first_radio {
            radio.set_group(Some(first));
        } else {
            first_radio = Some(radio.clone());
        }
        let row = adw::ActionRow::new();
        row.set_title(name);
        row.set_subtitle(subtitle);
        row.set_use_markup(false);
        row.add_prefix(&radio);
        row.set_activatable_widget(Some(&radio));
        radios.push((id.to_string(), radio));
        row
    };

    let auto_group = group("DNS server assignment", None);
    auto_group.add(&make_row(
        AUTOMATIC_ID,
        tr("Automatic (from the router)"),
        tr("Uses the DNS servers your router hands out. Lookups are not encrypted."),
    ));
    content.append(&auto_group);

    let recommended = group("Recommended for privacy", Some("Encrypted DNS with a provider of your choice."));
    let other = group("More providers", None);
    for info in dns::PROVIDERS {
        let tags: Vec<&str> = info.tags.iter().map(|t| tr(dns::tag_label(*t))).collect();
        let subtitle = format!("{}\n{}", tr(info.desc), tags.join(" · "));
        let row = make_row(info.id, info.name, &subtitle);
        if info.group == dns::Group::Recommended {
            recommended.add(&row);
        } else {
            other.add(&row);
        }
    }
    let custom_group = group("Custom", None);
    custom_group.add(&make_row(
        CUSTOM_ID,
        tr("Custom servers"),
        tr("Your own resolver. IPv4/IPv6 addresses, optionally with a TLS name: 9.9.9.9#dns.quad9.net"),
    ));
    let custom_entry = adw::EntryRow::new();
    custom_entry.set_title(tr("Servers, separated by spaces"));
    custom_entry.set_visible(false);
    custom_group.add(&custom_entry);
    content.append(&recommended);
    content.append(&other);
    content.append(&custom_group);

    // -- mode
    let mode_group = group("Encryption mode", None);
    let mode_row = adw::ComboRow::new();
    mode_row.set_title(tr("Mode"));
    mode_row.set_model(Some(&gtk4::StringList::new(&[
        tr("Opportunistic (use TLS when the server supports it)"),
        tr("Strict (only encrypted)"),
    ])));
    mode_group.add(&mode_row);
    let strict_warning = wrapped_label(
        tr("Strict mode: if the encrypted connection fails, there is no name resolution at all. Captive portals (hotel or public Wi-Fi login pages) may not open until you switch back to Opportunistic or Automatic."),
        &["warning"],
    );
    strict_warning.set_margin_top(6);
    strict_warning.set_visible(false);
    mode_group.add(&strict_warning);
    content.append(&mode_group);

    // -- buttons + test
    let buttons = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let apply_btn = gtk4::Button::with_label(tr("Apply"));
    apply_btn.add_css_class("suggested-action");
    let reset_btn = gtk4::Button::with_label(tr("Reset to automatic"));
    let test_btn = gtk4::Button::with_label(tr("Test"));
    buttons.append(&apply_btn);
    buttons.append(&reset_btn);
    buttons.append(&test_btn);
    content.append(&buttons);
    let test_result = wrapped_label("", &["heading"]);
    let test_detail = wrapped_label("", &["dim-label", "monospace"]);
    test_result.set_visible(false);
    test_detail.set_visible(false);
    content.append(&test_result);
    content.append(&test_detail);

    // -- privacy
    let privacy = group(
        "Network privacy",
        Some("Per-connection settings. Everything starts as unchanged; only what you switch is written to the connection."),
    );
    let wifi_mac = adw::ComboRow::new();
    wifi_mac.set_title(tr("Private Wi-Fi address"));
    wifi_mac.set_subtitle(tr("The MAC address other devices on the network see for this Wi-Fi connection."));
    wifi_mac.set_model(Some(&mac_model()));
    let eth_mac = adw::ComboRow::new();
    eth_mac.set_title(tr("Private Ethernet address"));
    eth_mac.set_subtitle(tr("The MAC address other devices on the network see for this wired connection."));
    eth_mac.set_model(Some(&mac_model()));
    let ipv6_privacy = adw::SwitchRow::new();
    ipv6_privacy.set_title(tr("IPv6 privacy addresses"));
    ipv6_privacy.set_subtitle(tr("Prefer temporary IPv6 addresses that change over time."));
    let hide_hostname = adw::SwitchRow::new();
    hide_hostname.set_title(tr("Do not send the computer name to the network"));
    hide_hostname.set_subtitle(tr("The router will not learn this PC's name via DHCP."));
    let local_discovery = adw::SwitchRow::new();
    local_discovery.set_title(tr("Turn off LLMNR and mDNS on this network"));
    local_discovery.set_subtitle(tr("Stops this PC from announcing itself and answering name queries on the local network. Useful on public Wi-Fi."));
    for w in [wifi_mac.upcast_ref::<gtk4::Widget>(), eth_mac.upcast_ref(), ipv6_privacy.upcast_ref(), hide_hostname.upcast_ref(), local_discovery.upcast_ref()] {
        privacy.add(w);
    }
    content.append(&privacy);
    let privacy_buttons = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    let privacy_apply = gtk4::Button::with_label(tr("Apply privacy settings"));
    privacy_apply.add_css_class("suggested-action");
    let preset_btn = gtk4::Button::with_label(tr("Public network preset"));
    privacy_buttons.append(&privacy_apply);
    privacy_buttons.append(&preset_btn);
    content.append(&privacy_buttons);
    content.append(&wrapped_label(
        tr("The preset sets a random MAC address, temporary IPv6 addresses, no computer name, LLMNR/mDNS off and encrypted DNS (Quad9, opportunistic). A changed MAC address can make captive portals or networks that filter by MAC address ask you to log in or register again. Wi-Fi scan randomisation is a system-wide NetworkManager setting and not changed here."),
        &["dim-label", "caption"],
    ));

    let scroller = gtk4::ScrolledWindow::new();
    scroller.set_hscrollbar_policy(gtk4::PolicyType::Never);
    let clamp = adw::Clamp::new();
    clamp.set_maximum_size(760);
    clamp.set_child(Some(&content));
    scroller.set_child(Some(&clamp));
    overlay.set_child(Some(&scroller));

    let ui = Ui {
        overlay: overlay.clone(),
        data: Rc::new(RefCell::new(Data { selected: AUTOMATIC_ID.to_string(), ..Default::default() })),
        resolved_row,
        scope_row,
        current_label,
        radios: Rc::new(radios),
        custom_entry,
        mode_row,
        strict_warning,
        test_result,
        test_detail,
        wifi_mac,
        eth_mac,
        ipv6_privacy,
        hide_hostname,
        local_discovery,
    };

    for (id, radio) in ui.radios.iter() {
        let ui2 = ui.clone();
        let id = id.clone();
        radio.connect_toggled(move |r| {
            if r.is_active() {
                ui2.data.borrow_mut().selected = id.clone();
                ui2.refresh_visibility();
            }
        });
    }
    {
        let ui2 = ui.clone();
        ui.mode_row.connect_selected_notify(move |_| ui2.refresh_visibility());
    }
    {
        let ui2 = ui.clone();
        ui.scope_row.connect_selected_notify(move |_| ui2.show_current());
    }
    {
        let ui2 = ui.clone();
        apply_btn.connect_clicked(move |_| {
            let ui3 = ui2.clone();
            glib::spawn_future_local(async move { ui3.apply_dns().await });
        });
    }
    {
        let ui2 = ui.clone();
        reset_btn.connect_clicked(move |_| {
            let ui3 = ui2.clone();
            glib::spawn_future_local(async move { ui3.reset_dns().await });
        });
    }
    {
        let ui2 = ui.clone();
        test_btn.connect_clicked(move |_| {
            let ui3 = ui2.clone();
            glib::spawn_future_local(async move { ui3.run_test().await });
        });
    }
    {
        let ui2 = ui.clone();
        privacy_apply.connect_clicked(move |_| {
            let ui3 = ui2.clone();
            glib::spawn_future_local(async move { ui3.apply_privacy().await });
        });
    }
    {
        let ui2 = ui.clone();
        preset_btn.connect_clicked(move |_| {
            let ui3 = ui2.clone();
            glib::spawn_future_local(async move { ui3.apply_preset().await });
        });
    }

    ui.refresh_visibility();
    let ui2 = ui.clone();
    glib::spawn_future_local(async move { ui2.reload().await });
    // Pick up changes made elsewhere when the page is shown again.
    let ui3 = ui.clone();
    overlay.connect_map(move |_| {
        let ui4 = ui3.clone();
        glib::spawn_future_local(async move { ui4.reload().await });
    });
    overlay
}

impl Ui {
    fn toast(&self, message: &str) {
        common::show_toast(&self.overlay, message);
    }

    fn selected_id(&self) -> String {
        self.data.borrow().selected.clone()
    }

    fn selected_mode(&self) -> Mode {
        if self.mode_row.selected() == 1 { Mode::Strict } else { Mode::Opportunistic }
    }

    fn refresh_visibility(&self) {
        let id = self.selected_id();
        let encrypted = id != AUTOMATIC_ID;
        let custom = id == CUSTOM_ID || id == NEXTDNS_ID;
        self.custom_entry.set_visible(custom);
        self.mode_row.set_sensitive(encrypted);
        self.strict_warning.set_visible(encrypted && self.selected_mode() == Mode::Strict);
    }

    fn scoped_targets(&self) -> Vec<DnsTarget> {
        let data = self.data.borrow();
        if self.scope_row.selected() == 1 {
            data.targets.clone()
        } else {
            data.targets.iter().filter(|t| t.active).cloned().collect()
        }
    }

    /// Show the state read back from NM for the first connection in scope.
    fn show_current(&self) {
        let targets = self.scoped_targets();
        let Some(first) = targets.first() else {
            self.current_label.set_text(tr("No active Wi-Fi or Ethernet connection."));
            return;
        };
        let state = dns::detect_state(&first.props);
        let text = match &state {
            State::Automatic => tr("Current: automatic (from the router), not encrypted.").to_string(),
            State::Encrypted { provider, mode, .. } => {
                let name = dns::provider_info(provider).map(|p| p.name).unwrap_or_else(|| tr("Custom servers"));
                let mode = match mode {
                    Mode::Opportunistic => tr("opportunistic"),
                    Mode::Strict => tr("strict"),
                };
                format!("{} {} ({}) · {}", tr("Current: encrypted DNS with"), name, mode, first.id)
            }
            State::PlainCustom { .. } => tr("Current: own DNS servers, not encrypted.").to_string(),
        };
        self.current_label.set_text(&text);
        let (id, mode, custom_text) = match state {
            State::Automatic => (AUTOMATIC_ID.to_string(), Mode::Opportunistic, String::new()),
            State::Encrypted { provider, mode, .. } => {
                let custom = if provider == CUSTOM_ID { dns::configured_entries(&first.props).join(" ") } else { String::new() };
                (provider, mode, custom)
            }
            State::PlainCustom { .. } => (CUSTOM_ID.to_string(), Mode::Opportunistic, dns::configured_entries(&first.props).join(" ")),
        };
        if let Some((_, radio)) = self.radios.iter().find(|(rid, _)| *rid == id) {
            radio.set_active(true);
        }
        self.mode_row.set_selected(if mode == Mode::Strict { 1 } else { 0 });
        if !custom_text.is_empty() {
            self.custom_entry.set_text(&custom_text);
        }
        // privacy initial values (first Wi-Fi / first wired connection in scope)
        let mut data = self.data.borrow_mut();
        let st = dns::detect_privacy(&first.props, first.kind);
        data.init_ipv6 = st.ipv6_privacy;
        data.init_hostname = st.hide_hostname;
        data.init_discovery = st.local_discovery_off;
        for t in &targets {
            let m = mac_index(dns::detect_privacy(&t.props, t.kind).mac);
            match t.kind {
                ConnKind::Wifi => data.init_wifi_mac = m,
                ConnKind::Wired => data.init_eth_mac = m,
            }
        }
        let (w, e, a, b, c) = (data.init_wifi_mac, data.init_eth_mac, data.init_ipv6, data.init_hostname, data.init_discovery);
        drop(data);
        self.wifi_mac.set_selected(w as u32);
        self.eth_mac.set_selected(e as u32);
        self.ipv6_privacy.set_active(a);
        self.hide_hostname.set_active(b);
        self.local_discovery.set_active(c);
        self.refresh_visibility();
    }

    async fn reload(&self) {
        let client = match crate::nm::dbus_client().await {
            Ok(c) => c,
            Err(e) => {
                log::error!("DNS page: {}", e);
                self.toast(crate::nm::NMCLI_RETRIEVAL_TOAST);
                return;
            }
        };
        let dns_mode = client.get_dns_manager_mode().await.unwrap_or_default();
        let version = client.get_nm_version().await.unwrap_or_default();
        let targets = client.list_dns_targets().await.unwrap_or_else(|e| {
            log::error!("DNS page: listing connections failed: {}", e);
            Vec::new()
        });
        {
            let mut data = self.data.borrow_mut();
            data.dot_ok = dns::mode_supports_dot(&dns_mode);
            data.server_names = dns::nm_supports_server_names(&version);
            data.targets = targets;
        }
        self.resolved_row.set_visible(!self.data.borrow().dot_ok);
        self.show_current();
    }

    fn dns_error_text(&self, err: &DnsError) -> String {
        match err {
            DnsError::InvalidAddress(token) => format!("{} {}", tr("Not a valid DNS server address:"), token),
            DnsError::NoServers => tr("Enter at least one DNS server.").to_string(),
            DnsError::StrictNeedsServerNames => {
                tr("Strict mode needs NetworkManager 1.42 or newer. Use Opportunistic mode.").to_string()
            }
        }
    }

    fn current_choice(&self) -> Choice {
        let id = self.selected_id();
        if id == AUTOMATIC_ID {
            return Choice::Automatic;
        }
        let custom = id == CUSTOM_ID || id == NEXTDNS_ID;
        let custom_servers = if custom {
            vec![self.custom_entry.text().to_string()]
        } else {
            Vec::new()
        };
        Choice::Encrypted {
            provider: if custom { CUSTOM_ID.to_string() } else { id },
            mode: self.selected_mode(),
            custom_servers,
        }
    }

    /// Write changes to every connection in scope. `per_kind` builds the
    /// changes for a connection kind. Returns number of failures.
    async fn write_changes<F>(&self, per_kind: F) -> bool
    where
        F: Fn(ConnKind) -> Vec<dns::Change>,
    {
        let targets = self.scoped_targets();
        if targets.is_empty() {
            self.toast(tr("No active Wi-Fi or Ethernet connection."));
            return false;
        }
        let client = match crate::nm::dbus_client().await {
            Ok(c) => c,
            Err(_) => {
                self.toast(crate::nm::NMCLI_RETRIEVAL_TOAST);
                return false;
            }
        };
        let mut ok = true;
        let mut needs_reconnect = false;
        for t in &targets {
            let changes = per_kind(t.kind);
            if changes.is_empty() {
                continue;
            }
            if let Err(e) = client.apply_dns_changes_by_uuid(&t.uuid, &changes).await {
                log::error!("DNS page: saving {} failed: {}", t.id, e);
                self.toast(&format!("{} {}: {}", tr("Could not save settings for"), t.id, e));
                ok = false;
                continue;
            }
            if t.active && client.reapply_dns_for_uuid(&t.uuid).await.is_err() {
                needs_reconnect = true;
            }
        }
        if ok && needs_reconnect {
            self.toast(tr("Saved. Reconnect the network to apply the change."));
        }
        self.reload().await;
        ok
    }

    async fn apply_choice(&self, choice: Choice) {
        let names = self.data.borrow().server_names;
        let changes = match dns::build_changes(&choice, names) {
            Ok(c) => c,
            Err(e) => {
                self.toast(&self.dns_error_text(&e));
                return;
            }
        };
        let encrypted = choice != Choice::Automatic;
        if self.write_changes(|_| changes.clone()).await {
            if encrypted && !self.data.borrow().dot_ok {
                self.toast(tr("Saved, but encrypted DNS needs systemd-resolved and has no effect without it."));
            } else {
                self.toast(tr("DNS settings saved"));
            }
        }
    }

    async fn apply_dns(&self) {
        self.apply_choice(self.current_choice()).await;
    }

    async fn reset_dns(&self) {
        if self.write_changes(|_| dns::reset_changes()).await {
            self.toast(tr("DNS reset to automatic"));
        }
    }

    fn privacy_options_from_ui(&self) -> PrivacyOptions {
        let data = self.data.borrow();
        let mac = |row: &adw::ComboRow, init: usize| {
            let idx = row.selected() as usize;
            if idx == init { MacChoice::Keep } else { MAC_CHOICES[idx.min(3)] }
        };
        let tri = |on: bool, init: bool| {
            if on == init { Tri::Keep } else if on { Tri::Enable } else { Tri::Disable }
        };
        PrivacyOptions {
            wifi_mac: mac(&self.wifi_mac, data.init_wifi_mac),
            eth_mac: mac(&self.eth_mac, data.init_eth_mac),
            ipv6_privacy: tri(self.ipv6_privacy.is_active(), data.init_ipv6),
            hide_hostname: tri(self.hide_hostname.is_active(), data.init_hostname),
            local_discovery_off: tri(self.local_discovery.is_active(), data.init_discovery),
        }
    }

    async fn apply_privacy(&self) {
        let opts = self.privacy_options_from_ui();
        if opts == PrivacyOptions::KEEP {
            self.toast(tr("Nothing to change"));
            return;
        }
        if self.write_changes(|kind| dns::build_privacy_changes(&opts, kind)).await {
            self.toast(tr("Privacy settings saved. A new MAC address applies at the next connection."));
        }
    }

    async fn apply_preset(&self) {
        let (opts, choice) = dns::public_network_preset();
        let names = self.data.borrow().server_names;
        let dns_changes = match dns::build_changes(&choice, names) {
            Ok(c) => c,
            Err(e) => {
                self.toast(&self.dns_error_text(&e));
                return;
            }
        };
        let ok = self
            .write_changes(|kind| {
                let mut all = dns_changes.clone();
                all.extend(dns::build_privacy_changes(&opts, kind));
                all
            })
            .await;
        if ok {
            self.toast(tr("Public network preset applied. Reconnect for a new MAC address; captive portals may ask you to log in again."));
        }
    }

    async fn run_test(&self) {
        self.test_result.set_visible(true);
        self.test_result.set_text(tr("Testing…"));
        for c in ["success", "warning", "error"] {
            self.test_result.remove_css_class(c);
        }
        self.test_detail.set_visible(false);
        let run = tokio::process::Command::new("resolvectl")
            .args(["status", "--no-pager"])
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(Duration::from_secs(5), run).await;
        let text = match output {
            Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => {
                self.test_result.set_text(tr("Could not run resolvectl. Is systemd-resolved installed and running?"));
                self.test_result.add_css_class("error");
                return;
            }
        };
        let links = dns::parse_resolvectl_status(&text);
        let expected: Vec<String> = match self.current_choice() {
            Choice::Encrypted { provider, .. } => dns::provider_info(&provider)
                .map(|p| p.addresses().map(String::from).collect())
                .unwrap_or_default(),
            Choice::Automatic => Vec::new(),
        };
        let result = dns::evaluate_status(&links, &expected);
        self.test_result.set_text(tr(result.summary));
        self.test_result.add_css_class(match result.level {
            Level::Good => "success",
            Level::Warn => "warning",
            Level::Bad => "error",
        });
        self.test_detail.set_text(&result.detail);
        self.test_detail.set_visible(!result.detail.is_empty());
    }
}
