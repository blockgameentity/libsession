use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::Value;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::{ffi, hex_encode, Error};

const SEED_NODES: &[&str] = &[
    "https://seed1.getsession.org:4432",
    "https://seed2.getsession.org:4432",
    "https://seed3.getsession.org:4432",
];

/// Namespace ID for the user_groups config on the swarm.
pub const NAMESPACE_USER_GROUPS: i32 = 5;

#[derive(Debug)]
pub(crate) struct ServiceNode {
    ip: String,
    port: u16,
}

impl ServiceNode {
    fn url(&self, path: &str) -> String {
        format!("https://{}:{}{}", self.ip, self.port, path)
    }
}

/// Create an HTTP agent with TLS verification disabled (Session nodes use
/// self-signed certificates).
pub(crate) fn make_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .disable_verification(true)
                .build(),
        )
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_body(Some(Duration::from_secs(15)))
        .build()
        .new_agent()
}

/// Fetch a list of service nodes from a seed node.
pub(crate) fn get_snode_pool() -> Result<Vec<ServiceNode>, Error> {
    let agent = make_agent();

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "0",
        "method": "get_n_service_nodes",
        "params": {
            "active_only": true,
            "limit": 256,
            "fields": {
                "public_ip": true,
                "storage_port": true,
                "pubkey_x25519": true,
                "pubkey_ed25519": true
            }
        }
    });

    for seed in SEED_NODES {
        let url = format!("{seed}/json_rpc");
        let resp = agent.post(&url).send_json(&body);
        match resp {
            Ok(mut r) => {
                let json: Value = r.body_mut().read_json().map_err(|e| {
                    Error::NetworkError(format!("failed to parse seed response: {e}"))
                })?;
                let states = &json["result"]["service_node_states"];
                if let Some(arr) = states.as_array() {
                    let nodes: Vec<ServiceNode> = arr
                        .iter()
                        .filter_map(|n| {
                            let ip = n["public_ip"].as_str()?.to_string();
                            let port = n["storage_port"].as_u64()? as u16;
                            if ip == "0.0.0.0" || port == 0 {
                                return None;
                            }
                            Some(ServiceNode { ip, port })
                        })
                        .collect();
                    if !nodes.is_empty() {
                        return Ok(nodes);
                    }
                }
            }
            Err(_) => continue,
        }
    }
    Err(Error::NetworkError(
        "failed to reach any seed node".into(),
    ))
}

/// Get the swarm (set of snodes) responsible for a given pubkey.
pub(crate) fn get_swarm(
    agent: &ureq::Agent,
    snode: &ServiceNode,
    pubkey: &str,
) -> Result<Vec<ServiceNode>, Error> {
    let body = serde_json::json!({
        "method": "get_swarm",
        "params": {
            "pubkey": pubkey
        }
    });

    let mut resp = agent
        .post(&snode.url("/storage_rpc/v1"))
        .send_json(&body)
        .map_err(|e| Error::NetworkError(format!("get_swarm request failed: {e}")))?;

    let json: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| Error::NetworkError(format!("get_swarm parse failed: {e}")))?;

    let snodes = &json["snodes"];
    let nodes: Vec<ServiceNode> = snodes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let ip = n["ip"].as_str()?.to_string();
            let port = n["port"].as_str()?.parse::<u16>().ok()?;
            Some(ServiceNode { ip, port })
        })
        .collect();

    if nodes.is_empty() {
        return Err(Error::NetworkError("empty swarm".into()));
    }
    Ok(nodes)
}

/// Retrieve messages from a namespace on a swarm snode.
/// Returns Vec of (hash, raw_data) pairs.
pub(crate) fn retrieve_messages(
    agent: &ureq::Agent,
    snode: &ServiceNode,
    pubkey: &str,
    namespace: i32,
    ed25519_secret: &[u8; 64],
    ed25519_pubkey: &[u8; 32],
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64;

    // Sign: "retrieve" + namespace + timestamp
    let sig_message = format!("retrieve{namespace}{timestamp}");
    let mut signature = [0u8; 64];
    if !unsafe {
        ffi::session_ed25519_sign(
            ed25519_secret.as_ptr(),
            sig_message.as_ptr(),
            sig_message.len(),
            signature.as_mut_ptr(),
        )
    } {
        return Err(Error::SigningFailed);
    }

    let b64_sig = base64::engine::general_purpose::STANDARD.encode(signature);

    let body = serde_json::json!({
        "method": "retrieve",
        "params": {
            "pubkey": pubkey,
            "namespace": namespace,
            "timestamp": timestamp,
            "pubkey_ed25519": hex_encode(ed25519_pubkey),
            "signature": b64_sig
        }
    });

    let mut resp = agent
        .post(&snode.url("/storage_rpc/v1"))
        .send_json(&body)
        .map_err(|e| Error::NetworkError(format!("retrieve request failed: {e}")))?;

    let json: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| Error::NetworkError(format!("retrieve parse failed: {e}")))?;

    let messages = json["messages"]
        .as_array()
        .ok_or_else(|| Error::NetworkError("no messages array in response".into()))?;

    let mut result = Vec::new();
    for msg in messages {
        let hash = msg["hash"].as_str().unwrap_or("").to_string();
        if let Some(data_b64) = msg["data"].as_str()
            && let Ok(data) = base64::engine::general_purpose::STANDARD.decode(data_b64)
        {
            result.push((hash, data));
        }
    }

    Ok(result)
}
