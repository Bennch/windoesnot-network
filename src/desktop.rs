use gtk4 as gtk;
use libadwaita as adw;
use adw::prelude::*;
// WinDoesNot desktop integration: accent colour, light/dark mode and UI
// language follow the shared desktop preferences
// (`~/.config/quickshell/default/settings.txt`) when they exist.
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::OnceLock;

use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

pub const DEFAULT_ACCENT: &str = "#fe6f2d";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    De,
    En,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesktopPrefs {
    /// Validated `#rrggbb` accent colour.
    pub accent: Option<String>,
    pub dark: Option<bool>,
    pub language: Option<Language>,
    /// Corner radius in px, same setting Settings/Store use everywhere else.
    pub radius: Option<u32>,
}

pub fn settings_path() -> PathBuf {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/nonexistent"));
    config.join("quickshell/default/settings.txt")
}

pub fn read_prefs() -> DesktopPrefs {
    std::fs::read_to_string(settings_path())
        .map(|text| parse_prefs(&text))
        .unwrap_or_default()
}

fn parse_prefs(text: &str) -> DesktopPrefs {
    let mut prefs = DesktopPrefs::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "accentColor" if is_hex_colour(value) => prefs.accent = Some(value.to_ascii_lowercase()),
            "darkMode" => prefs.dark = Some(value != "false"),
            "uiLanguage" => prefs.language = language_from(value),
            "borderRadius" => prefs.radius = value.parse().ok(),
            _ => {}
        }
    }
    prefs
}

fn is_hex_colour(value: &str) -> bool {
    value.len() == 7 && value.starts_with('#') && value[1..].chars().all(|c| c.is_ascii_hexdigit())
}

fn language_from(value: &str) -> Option<Language> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() || value == "c" || value == "posix" {
        None
    } else if value.starts_with("de") {
        Some(Language::De)
    } else {
        Some(Language::En)
    }
}

fn system_language() -> Language {
    // LANGUAGE may list several languages ("de:en"); the first one wins.
    for var in ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(var) {
            if let Some(language) = language_from(value.split(':').next().unwrap_or("")) {
                return language;
            }
        }
    }
    Language::En
}

/// Interface language for this run: the WinDoesNot setting, else the system locale.
/// Labels are built once, so a language change applies after restarting the store.
pub fn language() -> Language {
    static LANGUAGE: OnceLock<Language> = OnceLock::new();
    *LANGUAGE.get_or_init(|| read_prefs().language.unwrap_or_else(system_language))
}

pub fn accent() -> String {
    read_prefs().accent.unwrap_or_else(|| DEFAULT_ACCENT.to_string())
}

pub fn accent_rgb(accent: &str) -> (u8, u8, u8) {
    let channel = |i: usize| u8::from_str_radix(&accent[i..i + 2], 16).unwrap_or(0);
    (channel(1), channel(3), channel(5))
}

/// Readable text colour on top of the accent (WCAG relative luminance).
pub fn accent_foreground(accent: &str) -> &'static str {
    let (r, g, b) = accent_rgb(accent);
    let linear = |c: u8| {
        let c = c as f64 / 255.0;
        if c <= 0.03928 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    };
    let luminance = 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
    if luminance > 0.45 { "#17120e" } else { "#ffffff" }
}

thread_local! {
    static MONITOR: RefCell<Option<gio::FileMonitor>> = RefCell::new(None);
    static PENDING: RefCell<Option<glib::SourceId>> = RefCell::new(None);
}

/// Calls `on_change` (debounced) whenever the desktop preferences file changes.
/// The directory is watched because the desktop may replace the file on save.
pub fn watch<F: Fn() + 'static>(on_change: F) {
    let path = settings_path();
    let Some(directory) = path.parent() else {
        return;
    };
    let Ok(monitor) = gio::File::for_path(directory)
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
    else {
        return;
    };
    let on_change = std::rc::Rc::new(on_change);
    monitor.connect_changed(move |_, file, other, _| {
        let touches_settings = [Some(file), other]
            .into_iter()
            .flatten()
            .any(|candidate| candidate.basename().as_deref() == Some(std::path::Path::new("settings.txt")));
        if !touches_settings {
            return;
        }
        let on_change = on_change.clone();
        PENDING.with(|pending| {
            if let Some(id) = pending.borrow_mut().take() {
                id.remove();
            }
            let id = glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
                PENDING.with(|pending| pending.borrow_mut().take());
                on_change();
            });
            *pending.borrow_mut() = Some(id);
        });
    });
    MONITOR.with(|slot| *slot.borrow_mut() = Some(monitor));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_preferences() {
        let prefs = parse_prefs("accentColor=#3A86FF\ndarkMode=false\nuiLanguage=de\nother=x\n");
        assert_eq!(prefs.accent.as_deref(), Some("#3a86ff"));
        assert_eq!(prefs.dark, Some(false));
        assert_eq!(prefs.language, Some(Language::De));
        assert_eq!(parse_prefs("accentColor=red;}\n").accent, None);
        assert_eq!(parse_prefs("uiLanguage=en\n").language, Some(Language::En));
    }

    #[test]
    fn foreground_stays_readable() {
        assert_eq!(accent_foreground("#fe6f2d"), "#ffffff");
        assert_eq!(accent_foreground("#ffe14d"), "#17120e");
        assert_eq!(accent_rgb("#fe6f2d"), (254, 111, 45));
    }
}


pub fn sync_color_scheme() {
    adw::StyleManager::default().set_color_scheme(match read_prefs().dark {
        Some(true) => adw::ColorScheme::ForceDark,
        Some(false) => adw::ColorScheme::ForceLight,
        None => adw::ColorScheme::Default,
    });
}

/// Shared WinDoesNot colour and control contract (same palette as Store/Settings).
pub fn setup() {
    let provider = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(&gtk::gdk::Display::default().expect("display"), &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 50);
    let refresh = move || {
        let prefs = read_prefs();
        if std::env::var_os("WINDOESNOT_STYLE_DEBUG").is_some() { eprintln!("WDN_STYLE {:?} {:?}", settings_path(), prefs); }
        let manager = adw::StyleManager::default();
        manager.set_color_scheme(match prefs.dark {
            Some(true) => adw::ColorScheme::ForceDark,
            Some(false) => adw::ColorScheme::ForceLight,
            None => adw::ColorScheme::Default,
        });
        let (bg,sidebar,card,border,fg,selected) = if manager.is_dark() {
            ("#202020","#161616","#171717","#3a3a3a","#ffffff","#2a2a2a")
        } else { ("#f2f2f2","#e6e6e6","#f5f5f5","#d0d0d0","#1a1a1a","#c8c8c8") };
        let accent = prefs.accent.unwrap_or_else(|| DEFAULT_ACCENT.into());
        // Same default and same value everywhere as Settings' own borderRadius
        // (Settings.qml: `property int borderRadius: 10`, applied uniformly to
        // cards, rows and buttons there too).
        let radius = prefs.radius.unwrap_or(10);
        let css = format!(r#"
@define-color window_bg_color {bg}; @define-color window_fg_color {fg};
@define-color view_bg_color {bg}; @define-color view_fg_color {fg};
@define-color headerbar_bg_color {bg}; @define-color headerbar_fg_color {fg};
@define-color sidebar_bg_color {sidebar}; @define-color sidebar_fg_color {fg};
@define-color card_bg_color {card}; @define-color accent_bg_color {accent};
@define-color accent_color {accent}; @define-color accent_fg_color {accent_fg};
:root {{ --window-bg-color:{bg}; --window-fg-color:{fg}; --view-bg-color:{bg}; --view-fg-color:{fg};
 --headerbar-bg-color:{bg}; --headerbar-fg-color:{fg}; --sidebar-bg-color:{sidebar}; --sidebar-fg-color:{fg};
 --card-bg-color:{card}; --accent-bg-color:{accent}; --accent-color:{accent}; --accent-fg-color:{accent_fg}; }}
window, .background {{ background-color:{bg}; color:{fg}; font-family:Sans; font-size:14px; }}
headerbar {{ background:{bg}; box-shadow:none; border-bottom:1px solid {border}; }}
.wdn-sidebar, .sidebar {{ background:{sidebar}; }}
.wdn-brand {{ padding:40px 20px 30px; }}
.wdn-brand label {{ font-size:18px; font-weight:700; }}
.wdn-navigation {{ background:transparent; border:none; padding:0 10px; }}
.wdn-navigation row {{ min-height:45px; margin:0 0 8px 0; padding:0; border-radius:6px; background:transparent; box-shadow:none; outline:none; }}
.wdn-navigation row:hover {{ background:alpha({fg},0.07); }}
.wdn-navigation row:selected, .wdn-navigation row:selected:hover {{ background:{selected}; color:{fg}; box-shadow:none; }}
.wdn-nav-row {{ padding:0 10px 0 4px; }}
.wdn-nav-indicator {{ border-radius:2px; background:transparent; }}
.wdn-navigation row:selected .wdn-nav-indicator {{ background:{accent}; }}
/* Only the rows are cards; no second frame around the whole list. */
.boxed-list {{ border:none; background:transparent; box-shadow:none; }}
.boxed-list row {{ border-radius:{radius}px; }}
.card {{ border-radius:{radius}px; background:{card}; border-color:{border}; box-shadow:none; }}
button {{ border-radius:{radius}px; box-shadow:none; }}
/* The value shown inside a drop-down row is a one-row list. The card rule for
   `.boxed-list row` also hit that inner row and framed it. */
row.combo listview.inline, row.combo listview.inline > row, row.combo listview.inline row {{
  margin:0; padding:0; min-height:0; border:none; border-radius:0;
  background:transparent; background-color:transparent; box-shadow:none; outline:none; }}
row.combo listview.inline row:hover {{ background:transparent; }}
/* Popups (drop-down lists, context menus): plain rows, not the cards used in pages. */
/* The window rule above also paints the popup's outer node (it has the class
   "background"): that was the rectangle behind the menu. Only `contents` is drawn. */
popover, popover.background, popover.menu, popover.background.menu {{ background:transparent; background-color:transparent; border:none; box-shadow:none; padding:0; }}
popover > contents {{ background:{card}; border:1px solid {border}; border-radius:{radius}px; padding:4px; box-shadow:0 6px 24px alpha(black,0.25); }}
popover contents > *, popover listview, popover list, popover scrolledwindow, popover scrolledwindow > *, popover box {{ background:transparent; background-color:transparent; border:none; box-shadow:none; outline:none; }}
popover row, popover .boxed-list row, popover listview > row, popover list > row {{
  margin:2px 0; padding:0 10px; min-height:36px; border-radius:6px;
  background:transparent; border:none; box-shadow:none; outline:none; color:{fg}; }}
popover row:hover {{ background:alpha({fg},0.08); }}
popover row:selected, popover row:selected:hover {{ background:alpha({accent},0.22); color:{fg}; }}
popover row label {{ margin:0; }}
popover.menu button {{ border-radius:6px; padding:8px 12px; }}
popover.menu button:hover {{ background:alpha({fg},0.08); }}
button.suggested-action {{ background:{accent}; color:{accent_fg}; }}
"#, accent_fg=accent_foreground(&accent));
        provider.load_from_data(&css);
    };
    refresh();
    watch(refresh);
}

/// Sidebar entry as in the Store: accent bar (selected only), icon, label.
pub fn nav_row(icon_name: &str, title: &str) -> gtk::ListBoxRow {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    content.add_css_class("wdn-nav-row");
    let indicator = gtk::Box::new(gtk::Orientation::Vertical, 0);
    indicator.add_css_class("wdn-nav-indicator");
    indicator.set_size_request(3, 22);
    indicator.set_valign(gtk::Align::Center);
    let icon = gtk::Image::from_icon_name(icon_name);
    icon.set_pixel_size(20);
    let label = gtk::Label::new(Some(title));
    label.set_xalign(0.0);
    label.set_hexpand(true);
    content.append(&indicator);
    content.append(&icon);
    content.append(&label);
    let row = gtk::ListBoxRow::new();
    row.set_child(Some(&content));
    row
}

pub fn brand(title: &str) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    row.add_css_class("wdn-brand");
    let picture = gtk::Picture::new();
    picture.set_size_request(118, 30);
    picture.set_can_shrink(true);
    picture.set_halign(gtk::Align::Start);
    picture.set_valign(gtk::Align::Center);
    let manager = adw::StyleManager::default();
    let update = |picture: &gtk::Picture, dark| {
        let bytes: &'static [u8] = if dark { include_bytes!("../assets/brand/windoesnot-logo-hell.png") }
            else { include_bytes!("../assets/brand/windoesnot-logo-dunkel.png") };
        if let Ok(pixbuf) = gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(bytes)) {
            let height = (pixbuf.height() * 118 / pixbuf.width()).max(1);
            if let Some(scaled) = pixbuf.scale_simple(118, height, gtk::gdk_pixbuf::InterpType::Bilinear) {
                picture.set_paintable(Some(&gtk::gdk::Texture::for_pixbuf(&scaled)));
            }
        }
    };
    update(&picture, manager.is_dark());
    let weak = picture.downgrade();
    manager.connect_dark_notify(move |manager| { if let Some(picture)=weak.upgrade() { update(&picture,manager.is_dark()); } });
    row.append(&picture);
    let label = gtk::Label::new(Some(title));
    row.append(&label);
    row
}

pub fn tr(english: &'static str) -> &'static str {
    if language() != Language::De { return english; }
    match english {
        "Choose how you want to create the VPN connection" => "Wie soll die VPN-Verbindung angelegt werden?",
        "Cancel" => "Abbrechen",
        "Delete" => "Löschen",
        "Import" => "Importieren",
        "Delete VPN?" => "VPN löschen?",
        "Delete Profile?" => "Profil löschen?",
        "Edit WireGuard VPN" => "WireGuard-VPN bearbeiten",
        "New WireGuard VPN" => "Neues WireGuard-VPN",
        "Edit OpenVPN Profile" => "OpenVPN-Profil bearbeiten",
        "New OpenVPN Profile" => "Neues OpenVPN-Profil",
        "Enter the basic WireGuard interface and peer details" => "Gib die Grunddaten der WireGuard-Schnittstelle und der Gegenstelle ein",
        "This creates a basic OpenVPN profile. Certificates and advanced options can still be imported from a .ovpn file." => "Legt ein einfaches OpenVPN-Profil an. Zertifikate und weitere Optionen lassen sich aus einer .ovpn-Datei importieren.",
        "Name, interface, keys, and endpoint are required" => "Name, Schnittstelle, Schlüssel und Endpunkt werden benötigt",
        "Addresses and allowed IPs are required" => "Adressen und erlaubte IPs werden benötigt",
        "Connection name and remote server are required" => "Verbindungsname und Server werden benötigt",
        "This profile is active. Save changes?" => "Dieses Profil ist aktiv. Änderungen speichern?",
        "Set a profile name and choose connections for this profile" => "Gib dem Profil einen Namen und wähle seine Verbindungen",
        "WireGuard VPN created" => "WireGuard-VPN angelegt",
        "WireGuard VPN updated" => "WireGuard-VPN geändert",
        "VPN imported" => "VPN importiert",
        "Failed to create WireGuard VPN" => "WireGuard-VPN konnte nicht angelegt werden",
        "Failed to update WireGuard VPN" => "WireGuard-VPN konnte nicht geändert werden",
        "Failed to edit WireGuard VPN" => "WireGuard-VPN konnte nicht bearbeitet werden",
        "Failed to load WireGuard VPN" => "WireGuard-VPN konnte nicht geladen werden",
        "Failed to import VPN" => "VPN konnte nicht importiert werden",
        "This VPN will be deleted:" => "Dieses VPN wird gelöscht:",
        "VPN deleted" => "VPN gelöscht",
        "VPN could not be deleted" => "VPN konnte nicht gelöscht werden",
        "Waiting for authorization…" => "Warte auf Autorisierung…",
        "Authorization was cancelled." => "Autorisierung wurde abgebrochen.",
        "Firewall error" => "Firewall-Fehler",
        "Firewall helper failed." => "Firewall-Helfer fehlgeschlagen.",
        "Home" => "Zuhause",
        "Trust only" => "Nur vertrauen",
        "Public" => "Öffentlich",
        "Rules" => "Regeln",
        "Networks & profiles" => "Netzwerke & Profile",
        "Custom port" => "Eigener Port",
        "File sharing SMB" => "Dateifreigabe SMB",
        "Web server" => "Webserver",
        "Rule name" => "Regelname",
        "Port (1–65535)" => "Port (1–65535)",
        "Local network only" => "Nur lokales Netz",
        "Everyone" => "Alle",
        "Specific device IP / CIDR" => "Bestimmtes Gerät (IP / CIDR)",
        "Device IP or CIDR" => "Geräte-IP oder CIDR",
        "Template" => "Vorlage",
        "Name" => "Name",
        "Port" => "Port",
        "Protocol" => "Protokoll",
        "Source" => "Quelle",
        "Profile" => "Profil",
        "Action" => "Aktion",
        "Allow" => "Erlauben",
        "Create rule" => "Regel anlegen",
        "Enter a name, a valid port and device IP / CIDR." => "Bitte Namen, gültigen Port und Geräte-IP / CIDR eingeben.",
        "Home: local network services can be allowed. Public: incoming traffic is blocked unless explicitly allowed. Trust only: stricter discovery and network replies; rules must be explicitly allowed." => "Zuhause: Dienste im lokalen Netz können erlaubt werden. Öffentlich: Eingehende Verbindungen sind ohne ausdrückliche Regel gesperrt. Nur vertrauen: strengere Geräteerkennung und Netzwerkantworten; Regeln müssen ausdrücklich erlaubt werden.",
        "Firewall active" => "Firewall aktiv",
        "Firewall enabled, but its rules are not loaded" => "Firewall eingeschaltet, aber ihre Regeln sind nicht geladen",
        "WinDoesNot firewall is off — services may be reachable on the same network." => "WinDoesNot-Firewall ist aus – Dienste können im selben Netzwerk erreichbar sein.",
        "Default profile for new networks" => "Standardprofil für neue Netzwerke",
        "Could not read active networks" => "Aktive Netzwerke konnten nicht gelesen werden",
        "Create a firewall rule for this port; choose the source and profile." => "Firewall-Regel für diesen Port anlegen; Quelle und Profil auswählen.",
        "Firewall service is not connected; rule status is unknown" => "Firewall-Dienst noch nicht verbunden – Status der Regeln unbekannt",
        "Addresses indicate possible exposure; firewall and network settings can still block access." => "Adressen zeigen eine mögliche Erreichbarkeit; Firewall und Netzwerkeinstellungen können den Zugriff blockieren.",
        "Sort by name" => "Nach Name sortieren",
        "Sort by exposure" => "Nach Reichweite sortieren",
        "Containers / VMs only" => "Nur für Container / VMs",
        "Reachable on local network" => "In deinem Netzwerk (Heimnetz, WLAN)",
        "In every connected network, including public ones" => "In jedem verbundenen Netz, auch öffentlichen",
        "Internet access possible if your router does not block it" => "Internetzugriff möglich, falls dein Router ihn nicht blockiert",
        "Connected networks" => "Verbundene Netzwerke",
        "Every connected network" => "Alle verbundenen Netze",
        "addresses" => "Adressen",
        "Docker publishes this port and normally bypasses the system firewall" => "Docker veröffentlicht diesen Port und umgeht normalerweise die System-Firewall",
        "File sharing" => "Dateifreigabe",
        "Name discovery" => "Namensauflösung",
        "Remote desktop" => "Fernzugriff auf den Desktop",
        "AI server, if started by you" => "KI-Server, falls von dir gestartet",
        "Device discovery" => "Geräteerkennung",
        "Possibly reachable from the internet" => "Aus dem Internet möglicherweise erreichbar",
        "Internet and local network" => "Internet und Heimnetz",
        "Internet" => "Internet",
        "Local network" => "Heimnetz",
        "System service" => "System-Dienst",
        "Printing" => "Drucken",
        "ports" => "Ports",
        "port" => "Port",
        "Connection failed." => "Verbindung fehlgeschlagen.",
        "Connected (Wired)" => "Verbunden (Ethernet)",
        "Unknown device" => "Unbekanntes Gerät",
        "Wired connection" => "Ethernet-Verbindung",
        "No internet" => "Kein Internet",
        "Login required" => "Anmeldung erforderlich",
        "Limited" => "Eingeschränkt",
        "Checking internet" => "Internet wird geprüft",
        "Firewall service is not connected" => "Firewall-Dienst noch nicht verbunden",
        "Listening ports" => "Lauschende Ports",
        "A listening port is not necessarily reachable: firewall and network settings may block it." => "Ein lauschender Port ist nicht unbedingt erreichbar: Firewall und Netzwerkeinstellungen können ihn blockieren.",
        "Filter ports or programs" => "Ports oder Programme filtern",
        "Hide local-only" => "Nur diesen PC ausblenden",
        "Sort: port" => "Sortieren: Port",
        "Sort: program" => "Sortieren: Programm",
        "Sort: protocol" => "Sortieren: Protokoll",
        "Program unavailable" => "Programm nicht sichtbar",
        "This PC only" => "Nur dieser PC",
        "Network binding; reachability unknown" => "Netzwerkbindung; Erreichbarkeit unbekannt",
        "Firewall status unknown" => "Firewall-Status unbekannt",
        "No matching listening ports" => "Keine passenden lauschenden Ports",
        "Could not read listening ports" => "Lauschende Ports konnten nicht gelesen werden",
        "Bluetooth unavailable" => "Bluetooth nicht verfügbar",
        "No Bluetooth adapter or service is available. Check that your adapter is connected and Bluetooth is enabled." => "Kein Bluetooth-Adapter oder Dienst verfügbar. Prüfe, ob dein Adapter angeschlossen und Bluetooth eingeschaltet ist.",
        "Turn on Ethernet to manage wired connections" => "Schalte Ethernet ein, um kabelgebundene Verbindungen zu verwalten", "Wi-Fi" => "WLAN", "Network" => "Netzwerk", "Devices" => "Geräte", "Profiles" => "Profile",
        "Settings" => "Einstellungen", "About" => "Über", "Appearance" => "Darstellung",
        "System" => "System", "Light" => "Hell", "Dark" => "Dunkel", "Cancel" => "Abbrechen",
        "Close" => "Schließen", "Apply" => "Übernehmen", "Apply Changes" => "Änderungen übernehmen",
        "Save" => "Speichern", "Delete" => "Löschen", "Remove" => "Entfernen", "Connect" => "Verbinden",
        "Disconnect" => "Trennen", "Connected" => "Verbunden", "Disconnected" => "Nicht verbunden",
        "Connecting…" => "Verbindung wird hergestellt …", "Connecting..." => "Verbindung wird hergestellt …",
        "Checking status…" => "Status wird geprüft …", "Scanning..." => "Suche läuft …", "Scan" => "Suchen",
        "Password" => "Passwort", "Show Password" => "Passwort anzeigen", "Refresh" => "Aktualisieren",
        "No Networks Available" => "Keine Netzwerke verfügbar", "No networks found" => "Keine Netzwerke gefunden",
        "Available Networks" => "Verfügbare Netzwerke", "Saved Networks" => "Gespeicherte Netzwerke",
        "Known Networks" => "Bekannte Netzwerke", "Hidden Network" => "Verborgenes Netzwerk",
        "Connect to Hidden Network" => "Mit verborgenem Netzwerk verbinden", "Forget" => "Vergessen",
        "General Bluetooth Settings" => "Allgemeine Bluetooth-Einstellungen", "Bluetooth Settings" => "Bluetooth-Einstellungen",
        "All the devices you've connected to" => "Bereits gekoppelte Geräte", "No devices in range" => "Keine Geräte in Reichweite",
        "Device" => "Gerät", "Adapter" => "Adapter", "Adapters" => "Adapter", "Pair" => "Koppeln",
        "Paired" => "Gekoppelt", "Trust" => "Vertrauen", "Trusted" => "Vertrauenswürdig", "Block" => "Blockieren",
        "Blocked" => "Blockiert", "Unblock" => "Freigeben", "Rename" => "Umbenennen", "Send File" => "Datei senden",
        "File Transfers" => "Dateiübertragungen", "Received Files" => "Empfangene Dateien", "Discoverable" => "Sichtbar",
        "Discovering" => "Suche läuft", "More Information" => "Weitere Informationen", "Battery" => "Akku",
        "Connection status" => "Verbindungsstatus", "Settings & About" => "Einstellungen und Informationen",
        "Hotspot active" => "Hotspot aktiv", "Behavior" => "Verhalten", "Modules" => "Bereiche",
        "Reset" => "Zurücksetzen", "No network hardware detected. Check your hardware or restart NetworkManager." =>
            "Keine Netzwerkgeräte erkannt. Prüfe die Hardware und den NetworkManager-Dienst.",
        "(Highly insecure! Debug only)" => "Nur zur Fehlersuche – unsicher!",
        "0 clients (approximate)" => "Ungefähr 0 Geräte",
        "Activate" => "Aktivieren",
        "Activate profile" => "Profil aktivieren",
        "Active profile" => "Aktives Profil",
        "Add module" => "Bereich hinzufügen",
        "Add rule" => "Regel hinzufügen",
        "Addresses" => "Adressen",
        "Advanced Hotspot Controls" => "Erweiterte Hotspot-Einstellungen",
        "All" => "Alle",
        "Allow or block devices by MAC address" => "Geräte anhand ihrer MAC-Adresse erlauben oder blockieren",
        "Allowed IPs" => "Erlaubte IP-Adressen",
        "Always show connection details" => "Verbindungsdetails immer anzeigen",
        "Applies to time and upload/download quotas for device rules" => "Gilt für Zeit- und Datenkontingente der Geräteregeln",
        "Apply to active connection" => "Auf aktive Verbindung anwenden",
        "Assigned connections" => "Zugeordnete Verbindungen",
        "Auto" => "Automatisch",
        "Auto refresh networks" => "Netzwerke automatisch aktualisieren",
        "Auto-connect" => "Automatisch verbinden",
        "Automatically connect to this network when available" => "Automatisch mit diesem Netzwerk verbinden, wenn es verfügbar ist",
        "Back" => "Zurück",
        "Block this device" => "Dieses Gerät blockieren",
        "Blocked sites" => "Gesperrte Webseiten",
        "Bring back the safe default modules and order" => "Die Standardbereiche und ihre Reihenfolge wiederherstellen",
        "Channel" => "Kanal",
        "Excellent connection (75%+)" => "Sehr gute Verbindung (75 %+)",
        "Good connection (50-74%)" => "Gute Verbindung (50–74 %)",
        "Fair connection (25-49%)" => "Mittlere Verbindung (25–49 %)",
        "Weak connection (10-24%)" => "Schwache Verbindung (10–24 %)",
        "Very weak connection (&lt;10%)" => "Sehr schwache Verbindung (&lt;10 %)",
        "Very weak connection (<10%)" => "Sehr schwache Verbindung (<10 %)",
        "Search networks..." => "Netzwerke suchen …",
        "Saved network" => "Gespeichertes Netzwerk",
        "System Keyring (Recommended)" => "System-Schlüsselbund (empfohlen)",
        "NetworkManager keyring" => "NetworkManager-Schlüsselbund",
        "Plain JSON (Legacy)" => "Klartext-JSON (veraltet)",
        "Where hotspot passwords are stored" => "Wo Hotspot-Passwörter gespeichert werden",
        "(Highly insecure! Debug only)" => "(Sehr unsicher! Nur zur Fehlersuche)",
        "Never reset" => "Nie zurücksetzen",
        "Custom" => "Benutzerdefiniert",
        "Automatic (smart default)" => "Automatisch (empfohlen)",
        "All modules" => "Alle Bereiche",
        "Wi-Fi + Profiles" => "WLAN + Profile",
        "Ethernet + Profiles" => "Ethernet + Profile",
        "Reset daily at 00:00" => "Täglich um 00:00 zurücksetzen",
        "Not connected" => "Nicht verbunden",
        "Checking for modems..." => "Modems werden gesucht …",
        "Checking for tc and nftables..." => "Unterstützung für Datenlimits wird geprüft …",
        "Choose which modules are shown in the top navigation" => "Wähle die sichtbaren Bereiche",
        "Clear" => "Leeren",
        "Clear all changes and restore defaults" => "Alle Änderungen zurücksetzen und Standardwerte wiederherstellen",
        "Configuration" => "Konfiguration",
        "Connect an ethernet cable or create a wired profile" => "Schließe ein Netzwerkkabel an oder erstelle ein Ethernet-Profil",
        "Connect automatically" => "Automatisch verbinden",
        "Connect to a hidden Wi-Fi network" => "Mit einem verborgenen WLAN verbinden",
        "Connected Devices" => "Verbundene Geräte",
        "Connected time limit" => "Maximale Verbindungsdauer",
        "Connected time quota" => "Zeitkontingent",
        "Connection" => "Verbindung",
        "Connection Details" => "Verbindungsdetails",
        "Connection details" => "Verbindungsdetails",
        "Connection name" => "Verbindungsname",
        "Connection type" => "Verbindungstyp",
        "Copy" => "Kopieren",
        "Copy IP" => "IP-Adresse kopieren",
        "Copy MAC" => "MAC-Adresse kopieren",
        "Copy password" => "Passwort kopieren",
        "Create VPN" => "VPN erstellen",
        "Create a WireGuard VPN or import an OpenVPN/WireGuard profile" => "Erstelle ein WireGuard-VPN oder importiere ein OpenVPN-/WireGuard-Profil",
        "Create a profile to manage auto-connect behavior" => "Erstelle ein Profil für automatische Verbindungen",
        "Custom Band" => "Benutzerdefiniertes Frequenzband",
        "Custom DNS" => "Eigene DNS-Server",
        "DNS servers" => "DNS-Server",
        "Default layout" => "Standardanordnung",
        "Delete VPN" => "VPN löschen",
        "Delete profile" => "Profil löschen",
        "Details" => "Details",
        "Device details" => "Gerätedetails",
        "Device name" => "Gerätename",
        "Devices will appear here when they join your hotspot" => "Mit dem Hotspot verbundene Geräte erscheinen hier",
        "Download limit" => "Downloadlimit",
        "Download quota" => "Downloadkontingent",
        "Download speed limit" => "Maximale Downloadgeschwindigkeit",
        "Drag to reorder" => "Zum Umsortieren ziehen",
        "Drop hotspot traffic for this MAC address" => "Hotspot-Datenverkehr dieser MAC-Adresse blockieren",
        "Edit" => "Bearbeiten",
        "Edit VPN" => "VPN bearbeiten",
        "Edit profile" => "Profil bearbeiten",
        "Edit rules" => "Regeln bearbeiten",
        "Endpoint" => "Endpunkt",
        "Ethernet is off" => "Ethernet ist ausgeschaltet",
        "No cable connected" => "Kein Kabel verbunden",
        "Plug in a network cable" => "Schließe ein Netzwerkkabel an",
        "Filter assignable connections" => "Zuordenbare Verbindungen filtern",
        "Forget Network" => "Netzwerk vergessen",
        "Frequency Band" => "Frequenzband",
        "Generate" => "Erzeugen",
        "Generate password" => "Passwort erzeugen",
        "Hide" => "Verbergen",
        "Hotspot Password" => "Hotspot-Passwort",
        "Hotspot is active" => "Hotspot ist aktiv",
        "Hotspot is off" => "Hotspot ist ausgeschaltet",
        "Hotspot password storage" => "Speicherung des Hotspot-Passworts",
        "Hotspot quota reset" => "Hotspot-Kontingente zurücksetzen",
        "IP address" => "IP-Adresse",
        "Immediately drops hotspot traffic for this MAC" => "Blockiert sofort den Hotspot-Datenverkehr dieser MAC-Adresse",
        "Import VPN" => "VPN importieren",
        "Interface name" => "Schnittstellenname",
        "Keep modules visible, but hide the text labels" => "Bereiche nur mit Symbolen anzeigen",
        "Keep the active network card expanded" => "Details des aktiven Netzwerks geöffnet lassen",
        "MAC address" => "MAC-Adresse",
        "MAC filtering" => "MAC-Filter",
        "MB in the current quota window, optional" => "MB im aktuellen Kontingentzeitraum, optional",
        "Manage" => "Verwalten",
        "Manage access" => "Zugriff verwalten",
        "Maximum connected devices" => "Maximale Anzahl verbundener Geräte",
        "Mobile Data" => "Mobile Daten",
        "Mod: right-click to edit" => "Bereich: Rechtsklick zum Bearbeiten",
        "Module order" => "Reihenfolge der Bereiche",
        "Module order is fixed across the app" => "Die Reihenfolge gilt für die gesamte Anwendung",
        "Network Details" => "Netzwerkdetails",
        "Network Interface" => "Netzwerkschnittstelle",
        "Network Name (SSID)" => "Netzwerkname (SSID)",
        "Network details" => "Netzwerkdetails",
        "Network won't be visible in WiFi lists" => "Das Netzwerk wird in WLAN-Listen nicht angezeigt",
        "Networks" => "Netzwerke",
        "New profile" => "Neues Profil",
        "No Networks Found" => "Keine Netzwerke gefunden",
        "No Wi-Fi adapter found" => "Kein WLAN-Adapter gefunden",
        "No Wired Connections" => "Keine Ethernet-Verbindungen",
        "No device-specific hotspot rules" => "Keine gerätespezifischen Hotspot-Regeln",
        "No devices found" => "Keine Geräte gefunden",
        "No profile sets" => "Keine Profilgruppen",
        "No supported VPN connections" => "Keine unterstützten VPN-Verbindungen",
        "Not connected" => "Nicht verbunden",
        "Not generated" => "Nicht erzeugt",
        "Open System Settings" => "Systemeinstellungen öffnen",
        "Optional" => "Optional",
        "Optional. Extra devices are blocked on the next policy refresh." => "Optional. Weitere Geräte werden bei der nächsten Regelaktualisierung blockiert.",
        "Other Networks" => "Weitere Netzwerke",
        "Password length" => "Passwortlänge",
        "Password strength" => "Passwortstärke",
        "Peer public key" => "Öffentlicher Schlüssel der Gegenstelle",
        "Per-device rules" => "Regeln pro Gerät",
        "Persistent keepalive" => "Regelmäßige Verbindungserhaltung",
        "Preshared key" => "Gemeinsamer geheimer Schlüssel",
        "Private key" => "Privater Schlüssel",
        "Profile Sets" => "Profilgruppen",
        "Profile name" => "Profilname",
        "Refresh devices" => "Geräte aktualisieren",
        "Refresh networks" => "Netzwerke aktualisieren",
        "Refresh profiles and VPN connections" => "Profile und VPN-Verbindungen aktualisieren",
        "Refresh wired connections" => "Ethernet-Verbindungen aktualisieren",
        "Requires sudo authentication" => "Benötigt Administratorrechte",
        "Rescan nearby networks every 10 seconds" => "Alle zehn Sekunden nach Netzwerken suchen",
        "Reset modules to defaults" => "Bereiche auf Standardwerte zurücksetzen",
        "Reset settings" => "Einstellungen zurücksetzen",
        "Reset to defaults" => "Auf Standardwerte zurücksetzen",
        "Restore" => "Wiederherstellen",
        "Restore top navigation" => "Navigation wiederherstellen",
        "Reveal" => "Anzeigen",
        "Reveal password" => "Passwort anzeigen",
        "Reveal saved password" => "Gespeichertes Passwort anzeigen",
        "Save hotspot changes and apply them if the hotspot is active" => "Hotspot-Änderungen speichern und bei aktivem Hotspot anwenden",
        "Saved" => "Gespeichert",
        "Scan this QR code to connect to the network" => "Scanne diesen QR-Code, um dich mit dem Netzwerk zu verbinden",
        "Search domains" => "Suchdomänen",
        "Seconds, optional" => "Sekunden, optional",
        "Security" => "Sicherheit",
        "Server / remote" => "Server / Gegenstelle",
        "Show QR Code" => "QR-Code anzeigen",
        "Show QR Code to Connect" => "QR-Code zum Verbinden anzeigen",
        "Show QR code for this hotspot" => "QR-Code für diesen Hotspot anzeigen",
        "Show the hotspot password in plain text" => "Das Hotspot-Passwort als Klartext anzeigen",
        "Signal" => "Signal",
        "Speed: —" => "Geschwindigkeit: —",
        "Status unavailable" => "Status nicht verfügbar",
        "System support" => "Systemunterstützung",
        "System, light, or dark" => "System, hell oder dunkel",
        "Temporary Guest Password" => "Temporäres Gastpasswort",
        "Turn On Wi-Fi" => "WLAN einschalten",
        "Turn on Wi-Fi or refresh to scan for networks" => "Schalte WLAN ein oder aktualisiere die Netzwerksuche",
        "Turn radio on" => "Funk einschalten",
        "Unavailable" => "Nicht verfügbar",
        "Upload limit" => "Uploadlimit",
        "Upload quota" => "Uploadkontingent",
        "Upload speed limit" => "Maximale Uploadgeschwindigkeit",
        "Use Ethernet" => "Ethernet verwenden",
        "The VPN could not be saved. Your previous profile was kept." => "Das VPN konnte nicht gespeichert werden. Das bisherige Profil bleibt erhalten.",
        "Use Wi-Fi" => "WLAN verwenden",
        "Use icons only in top navigation" => "Nur Symbole in der Navigation anzeigen",
        "Username" => "Benutzername",
        "VPN Connections" => "VPN-Verbindungen",
        "Waiting for devices to connect..." => "Warte auf Geräteverbindungen …",
        "Waiting for devices to connect…" => "Warte auf Geräteverbindungen …",
        "Weak" => "Schwach",
        "Wi-Fi Password" => "WLAN-Passwort",
        "Wi-Fi is Off" => "WLAN ist ausgeschaltet",
        "Wi-Fi is off" => "WLAN ist ausgeschaltet",
        "Wi-Fi off" => "WLAN aus",
        "estimated" => "geschätzt",
        "kbit/s, optional" => "kbit/s, optional",
        "minutes in the current quota window, optional" => "Minuten im aktuellen Kontingentzeitraum, optional",
        "sudo password" => "Administratorpasswort",
        "tc and nftables are available" => "Unterstützung für Datenlimits verfügbar",
        "Network change notifications unavailable; using periodic refresh" => "Netzwerkänderungen werden regelmäßig abgefragt.",
        "Unable to retrieve data from NetworkManager – check your connection" => "Netzwerkdaten nicht verfügbar. Prüfe, ob der NetworkManager-Dienst läuft.",
        "Active connection" => "Aktive Verbindung",
        "All Wi-Fi and Ethernet connections" => "Alle WLAN- und Ethernet-Verbindungen",
        "Apply privacy settings" => "Privatsphäre-Einstellungen anwenden",
        "Apply to" => "Anwenden auf",
        "Automatic (from the router)" => "Automatisch (vom Router)",
        "Connections" => "Verbindungen",
        "Could not run resolvectl. Is systemd-resolved installed and running?" => "resolvectl konnte nicht ausgeführt werden. Ist systemd-resolved installiert und aktiv?",
        "Could not save settings for" => "Einstellungen konnten nicht gespeichert werden für",
        "Current: automatic (from the router), not encrypted." => "Aktuell: automatisch (vom Router), nicht verschlüsselt.",
        "Current: encrypted DNS with" => "Aktuell: verschlüsseltes DNS mit",
        "Current: own DNS servers, not encrypted." => "Aktuell: eigene DNS-Server, nicht verschlüsselt.",
        "Custom servers" => "Eigene Server",
        "DNS" => "DNS",
        "DNS reset to automatic" => "DNS auf automatisch zurückgesetzt",
        "DNS server assignment" => "DNS-Server-Zuweisung",
        "DNS settings saved" => "DNS-Einstellungen gespeichert",
        "Do not send the computer name to the network" => "Computernamen nicht ans Netzwerk senden",
        "Encrypted DNS hides which websites you look up from the local network and your internet provider. The DNS provider you choose still sees your lookups. It is not a VPN and does not make you anonymous: your IP address and the connections themselves stay visible. For that you need a VPN or Tor. A provider that says it does not log is a matter of trust, not a guarantee." => "Verschlüsseltes DNS verbirgt vor dem lokalen Netzwerk und deinem Internetanbieter, welche Webseiten du aufrufst. Der gewählte DNS-Anbieter sieht deine Anfragen trotzdem. Es ist kein VPN und macht dich nicht anonym: Deine IP-Adresse und die Verbindungen selbst bleiben sichtbar. Dafür brauchst du ein VPN oder Tor. Wenn ein Anbieter sagt, er speichere nichts, ist das eine Vertrauensfrage und keine Garantie.",
        "Encrypted DNS needs systemd-resolved" => "Verschlüsseltes DNS benötigt systemd-resolved",
        "Encrypted DNS with a provider of your choice." => "Verschlüsseltes DNS mit einem Anbieter deiner Wahl.",
        "Encryption mode" => "Verschlüsselungsmodus",
        "Enter at least one DNS server." => "Gib mindestens einen DNS-Server ein.",
        "Hardware address" => "Hardware-Adresse",
        "IPv6 privacy addresses" => "IPv6-Privatsphäre-Adressen",
        "Mode" => "Modus",
        "More providers" => "Weitere Anbieter",
        "Network privacy" => "Netzwerk-Privatsphäre",
        "NetworkManager does not use systemd-resolved on this system, so encrypted DNS settings would have no effect." => "Der NetworkManager nutzt auf diesem System nicht systemd-resolved, daher hätten die Einstellungen für verschlüsseltes DNS keine Wirkung.",
        "No active Wi-Fi or Ethernet connection." => "Keine aktive WLAN- oder Ethernet-Verbindung.",
        "Not a valid DNS server address:" => "Keine gültige DNS-Server-Adresse:",
        "Nothing to change" => "Nichts zu ändern",
        "Opportunistic (use TLS when the server supports it)" => "Opportunistisch (TLS nutzen, wenn der Server es unterstützt)",
        "Per-connection settings. Everything starts as unchanged; only what you switch is written to the connection." => "Einstellungen pro Verbindung. Alles beginnt unverändert; nur was du umschaltest, wird in die Verbindung geschrieben.",
        "Prefer temporary IPv6 addresses that change over time." => "Temporäre IPv6-Adressen bevorzugen, die sich mit der Zeit ändern.",
        "Privacy settings saved. A new MAC address applies at the next connection." => "Einstellungen gespeichert. Eine neue MAC-Adresse gilt ab der nächsten Verbindung.",
        "Private Ethernet address" => "Private Ethernet-Adresse",
        "Private Wi-Fi address" => "Private WLAN-Adresse",
        "Public network preset" => "Voreinstellung „Öffentliches Netzwerk“",
        "Public network preset applied. Reconnect for a new MAC address; captive portals may ask you to log in again." => "Voreinstellung angewendet. Verbinde neu für eine neue MAC-Adresse; Anmeldeseiten (Captive Portals) können erneut eine Anmeldung verlangen.",
        "Random on every connection" => "Zufällig bei jeder Verbindung",
        "Recommended for privacy" => "Empfohlen für mehr Privatsphäre",
        "Reset to automatic" => "Auf automatisch zurücksetzen",
        "Saved, but encrypted DNS needs systemd-resolved and has no effect without it." => "Gespeichert, aber verschlüsseltes DNS benötigt systemd-resolved und wirkt sonst nicht.",
        "Saved. Reconnect the network to apply the change." => "Gespeichert. Verbinde das Netzwerk neu, damit die Änderung gilt.",
        "Servers, separated by spaces" => "Server, durch Leerzeichen getrennt",
        "Stable per network" => "Stabil pro Netzwerk",
        "Stops this PC from announcing itself and answering name queries on the local network. Useful on public Wi-Fi." => "Dieser PC meldet sich nicht mehr im lokalen Netzwerk an und beantwortet dort keine Namensanfragen. Sinnvoll in öffentlichen WLANs.",
        "Strict (only encrypted)" => "Strikt (nur verschlüsselt)",
        "Strict mode needs NetworkManager 1.42 or newer. Use Opportunistic mode." => "Der strikte Modus braucht NetworkManager 1.42 oder neuer. Nutze den opportunistischen Modus.",
        "Strict mode: if the encrypted connection fails, there is no name resolution at all. Captive portals (hotel or public Wi-Fi login pages) may not open until you switch back to Opportunistic or Automatic." => "Strikter Modus: Schlägt die verschlüsselte Verbindung fehl, funktioniert keine Namensauflösung mehr. Anmeldeseiten (Hotel- oder öffentliches WLAN) öffnen sich dann eventuell nicht, bis du wieder auf Opportunistisch oder Automatisch umstellst.",
        "System default" => "Systemstandard",
        "Test" => "Testen",
        "Testing…" => "Teste …",
        "The MAC address other devices on the network see for this Wi-Fi connection." => "Die MAC-Adresse, die andere Geräte im Netzwerk für diese WLAN-Verbindung sehen.",
        "The MAC address other devices on the network see for this wired connection." => "Die MAC-Adresse, die andere Geräte im Netzwerk für diese kabelgebundene Verbindung sehen.",
        "The preset sets a random MAC address, temporary IPv6 addresses, no computer name, LLMNR/mDNS off and encrypted DNS (Quad9, opportunistic). A changed MAC address can make captive portals or networks that filter by MAC address ask you to log in or register again. Wi-Fi scan randomisation is a system-wide NetworkManager setting and not changed here." => "Die Voreinstellung setzt eine zufällige MAC-Adresse, temporäre IPv6-Adressen, keinen Computernamen, LLMNR/mDNS aus und verschlüsseltes DNS (Quad9, opportunistisch). Eine geänderte MAC-Adresse kann dazu führen, dass Anmeldeseiten oder Netzwerke mit MAC-Filter erneut eine Anmeldung oder Registrierung verlangen. Die Zufallsadresse beim WLAN-Scan ist eine systemweite NetworkManager-Einstellung und wird hier nicht geändert.",
        "The router will not learn this PC's name via DHCP." => "Der Router erfährt den Namen dieses PCs nicht per DHCP.",
        "Turn off LLMNR and mDNS on this network" => "LLMNR und mDNS in diesem Netzwerk ausschalten",
        "Uses the DNS servers your router hands out. Lookups are not encrypted." => "Nutzt die DNS-Server, die dein Router vergibt. Anfragen sind nicht verschlüsselt.",
        "Your own resolver. IPv4/IPv6 addresses, optionally with a TLS name: 9.9.9.9#dns.quad9.net" => "Dein eigener Resolver. IPv4-/IPv6-Adressen, optional mit TLS-Name: 9.9.9.9#dns.quad9.net",
        "opportunistic" => "opportunistisch",
        "strict" => "strikt",
        "Filters ads" => "Filtert Werbung",
        "Blocks malware" => "Blockiert Schadsoftware",
        "Family filter" => "Familienfilter",
        "No filtering" => "Keine Filterung",
        "No logging (provider states)" => "Keine Protokollierung (laut Anbieter)",
        "DNSSEC" => "DNSSEC",
        "Located in Switzerland" => "Sitz in der Schweiz",
        "Located in Sweden" => "Sitz in Schweden",
        "Located in the EU" => "Sitz in der EU",
        "Located in the USA" => "Sitz in den USA",
        "Blocks known malicious domains and validates DNSSEC. Run by a Swiss non-profit foundation. Filtering can wrongly block a harmless site." => "Blockiert bekannte schädliche Domains und prüft DNSSEC. Betrieben von einer gemeinnützigen Schweizer Stiftung. Die Filterung kann auch mal eine harmlose Seite blockieren.",
        "Quad9 without malware blocking and without DNSSEC validation. Use it if the filtered variant blocks something you need." => "Quad9 ohne Schadsoftware-Blockade und ohne DNSSEC-Prüfung. Nutze es, wenn die gefilterte Variante etwas blockiert, das du brauchst.",
        "Run by the VPN company Mullvad, which states that it does not log DNS requests. No filtering." => "Betrieben vom VPN-Anbieter Mullvad, der angibt, DNS-Anfragen nicht zu protokollieren. Keine Filterung.",
        "Mullvad DNS with a blocklist for ads and trackers. Blocklists can break some sites." => "Mullvad DNS mit Sperrliste für Werbung und Tracker. Sperrlisten können manche Seiten kaputt machen.",
        "European public resolver run by a non-profit under EU data protection law. Check its privacy policy for what it stores." => "Europäischer öffentlicher Resolver einer gemeinnützigen Organisation unter EU-Datenschutzrecht. Was gespeichert wird, steht in der Datenschutzerklärung.",
        "Blocks ads, trackers and known malicious domains for every app on this PC. Filtering can break some sites." => "Blockiert Werbung, Tracker und bekannte schädliche Domains für jede App auf diesem PC. Die Filterung kann manche Seiten kaputt machen.",
        "AdGuard resolver without any blocking." => "AdGuard-Resolver ohne jede Blockade.",
        "AdGuard with ad blocking plus a filter for adult content and safe search." => "AdGuard mit Werbeblocker plus Filter für nicht jugendfreie Inhalte und sichere Suche.",
        "Very fast and widely used. No filtering. Operated by a US company that sees your lookups." => "Sehr schnell und weit verbreitet. Keine Filterung. Betrieben von einem US-Unternehmen, das deine Anfragen sieht.",
        "Cloudflare with blocking of known malware and phishing domains." => "Cloudflare mit Blockade bekannter Schadsoftware- und Phishing-Domains.",
        "Cloudflare with blocking of malware and adult content." => "Cloudflare mit Blockade von Schadsoftware und nicht jugendfreien Inhalten.",
        "Fast and reliable, validates DNSSEC. Operated by Google, which sees your lookups and keeps logs as described in its privacy policy." => "Schnell und zuverlässig, prüft DNSSEC. Betrieben von Google, das deine Anfragen sieht und Protokolle laut seiner Datenschutzerklärung führt.",
        "Filters adult content and enforces safe search, also blocks malicious domains. Meant for family PCs." => "Filtert nicht jugendfreie Inhalte, erzwingt sichere Suche und blockiert schädliche Domains. Gedacht für Familien-PCs.",
        "Configurable filtering. Needs your own free configuration ID: create one at nextdns.io and enter the addresses and DNS-over-TLS name it shows you under Custom." => "Konfigurierbare Filterung. Braucht deine eigene kostenlose Konfigurations-ID: Lege auf nextdns.io eine an und trage die dort angezeigten Adressen und den DNS-over-TLS-Namen unter „Eigene Server“ ein.",
        "No DNS servers found" => "Keine DNS-Server gefunden",
        "DNS lookups are not encrypted" => "DNS-Anfragen sind nicht verschlüsselt",
        "Encrypted DNS is on, but other servers than the selected ones are in use" => "Verschlüsseltes DNS ist an, aber es werden andere als die gewählten Server genutzt",
        "Encrypted DNS is active (strict): lookups go only to the servers below over TLS" => "Verschlüsseltes DNS ist aktiv (strikt): Anfragen gehen nur über TLS an die unten genannten Server",
        "Encrypted DNS is enabled (opportunistic): TLS is used when the server supports it" => "Verschlüsseltes DNS ist aktiviert (opportunistisch): TLS wird genutzt, wenn der Server es unterstützt",
        _ => english,
    }
}
