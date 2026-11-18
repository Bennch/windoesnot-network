//! Unprivileged state reader and narrow interface to the privileged helper.
use serde::Deserialize;
use std::{collections::BTreeMap, process::Command};

#[derive(Clone, Debug, Default, Deserialize)]
pub struct State {
    pub enabled: bool,
    pub default_profile: String,
    #[serde(default)] pub connections: BTreeMap<String, Connection>,
    #[serde(default)] pub rules: Vec<Rule>,
    #[serde(default)] pub active: Active,
}
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Active { #[serde(default)] pub table_loaded: bool, #[serde(default)] pub interfaces: BTreeMap<String, String> }
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Connection { pub profile: String, #[serde(default)] pub name: String, #[serde(default)] pub interface: String }
#[derive(Clone, Debug, Deserialize)]
pub struct Rule { pub id: String, pub name: String, pub protocol: String, pub port: u16, pub end_port: u16, pub source: String, pub profiles: Vec<String>, pub action: String, pub enabled: bool }

pub fn read_state() -> Result<State, String> {
    let path = std::env::var_os("WINDOESNOT_FIREWALL_STATE").unwrap_or_else(|| "/var/lib/windoesnot/firewall/state.json".into());
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
pub fn invoke(args: &[String]) -> Result<(), String> {
    let mut cmd = if let Some(path) = std::env::var_os("WINDOESNOT_FIREWALL_HELPER") { Command::new(path) } else {
        let mut cmd = Command::new("pkexec"); cmd.arg("/usr/lib/windoesnot/windoesnot-firewall"); cmd
    };
    let output = cmd.args(args).output().map_err(|e| e.to_string())?;
    parse_response(output)
}
fn parse_response(output: std::process::Output) -> Result<(), String> {
    if matches!(output.status.code(), Some(126 | 127)) { return Err("AUTH_CANCELLED".into()); }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|_| format!("Helper failed: {}", String::from_utf8_lossy(&output.stderr).trim()))?;
    if output.status.success() && value.get("ok").and_then(|v| v.as_bool()) == Some(true) { Ok(()) }
    else { Err(value.get("error").and_then(|v| v.as_str()).unwrap_or("Helper returned an invalid response").to_owned()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_contract_state() {
        let s: State = serde_json::from_str(r#"{"enabled":true,"default_profile":"public","connections":{"u":{"profile":"home","name":"Home","interface":"wlo1"}},"rules":[{"id":"r1","name":"SSH","protocol":"tcp","port":22,"end_port":22,"source":"lan","profiles":["home"],"action":"allow","enabled":true}],"active":{"table_loaded":true,"interfaces":{"wlo1":"home"}}}"#).unwrap();
        assert!(s.enabled && s.active.table_loaded); assert_eq!(s.rules[0].port, 22); assert_eq!(s.connections["u"].profile, "home");
    }
    #[test] fn fake_helper_changes_only_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        std::fs::write(&state, r#"{"enabled":false,"default_profile":"public","rules":[],"active":{}}"#).unwrap();
        let path = format!("{}/tests/fake-firewall-helper", env!("CARGO_MANIFEST_DIR"));
        let output = Command::new(path).env("FAKE_FIREWALL_STATE", &state).args(["add-rule", "--name", "SSH", "--protocol", "tcp", "--port", "22", "--source", "lan", "--profile", "home", "--action", "allow"]).output().unwrap();
        assert!(parse_response(output).is_ok());
        let fixture: State = serde_json::from_slice(&std::fs::read(state).unwrap()).unwrap();
        assert_eq!(fixture.rules[0].name, "SSH");
        assert_eq!(fixture.rules[0].profiles, vec!["home"]);
    }
    #[test] fn fake_helper_contract() {
        let path = format!("{}/tests/fake-firewall-helper", env!("CARGO_MANIFEST_DIR"));
        let output = Command::new(path).args(["set-rule", "r1", "--enabled", "false"]).output().unwrap();
        assert!(parse_response(output).is_ok());
        let path = format!("{}/tests/fake-firewall-helper", env!("CARGO_MANIFEST_DIR"));
        let output = Command::new(&path).arg("enable").env("FAKE_FIREWALL_ERROR", "bad rule").output().unwrap();
        assert_eq!(parse_response(output).unwrap_err(), "bad rule");
        for code in [126, 127] {
            let output = Command::new(&path).arg("enable").env("FAKE_FIREWALL_EXIT", code.to_string()).output().unwrap();
            assert_eq!(parse_response(output).unwrap_err(), "AUTH_CANCELLED");
        }
    }
}
