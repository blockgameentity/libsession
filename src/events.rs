use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::network;
use crate::{Error, Identity};

/// Namespace IDs for Session swarm storage.
pub mod namespace {
    /// Default namespace for direct messages (namespace 0).
    pub const DEFAULT: i32 = 0;
    /// User profile config (namespace 2).
    pub const USER_PROFILE: i32 = 2;
    /// User contacts config (namespace 3).
    pub const USER_CONTACTS: i32 = 3;
    /// User groups config (namespace 5).
    pub const USER_GROUPS: i32 = 5;
    /// Volatile conversation info (namespace 7).
    pub const CONVO_INFO_VOLATILE: i32 = 7;
    /// Closed group messages (namespace -10).
    pub const CLOSED_GROUP: i32 = -10;
}

/// A message retrieved from the Session swarm.
#[derive(Debug, Clone)]
pub struct MessageEvent {
    /// The unique hash identifying this message on the swarm.
    pub hash: String,
    /// The raw message data (base64-decoded).
    pub data: Vec<u8>,
    /// The namespace this message was retrieved from.
    pub namespace: i32,
}

type MessageCallback = Box<dyn Fn(MessageEvent) + Send + 'static>;
type ErrorCallback = Box<dyn Fn(&str) + Send + 'static>;

/// Polls the Session swarm for new messages and dispatches events to registered
/// callbacks.
///
/// Modeled after the session.js `Poller` — a background thread periodically
/// retrieves messages from the swarm, deduplicates by hash, and fires
/// callbacks for each new message.
///
/// # Example
///
/// ```no_run
/// use libsession::{Identity, Poller};
/// use libsession::events::namespace;
/// use std::time::Duration;
///
/// let identity = Identity::from_mnemonic("your mnemonic here ...").unwrap();
///
/// let mut poller = Poller::new(&identity);
/// poller.set_interval(Duration::from_secs(5));
/// poller.set_namespaces(vec![namespace::DEFAULT]);
///
/// poller.on_message(|msg| {
///     println!("new message: hash={}, {} bytes, ns={}", msg.hash, msg.data.len(), msg.namespace);
/// });
///
/// poller.on_error(|err| {
///     eprintln!("poll error: {err}");
/// });
///
/// poller.start().unwrap();
/// // ... poller runs in background ...
/// // poller.stop();
/// ```
pub struct Poller {
    ed25519_pubkey: [u8; 32],
    ed25519_secret: [u8; 64],
    account_id: String,

    interval: Duration,
    namespaces: Vec<i32>,
    running: Arc<AtomicBool>,
    seen_hashes: Arc<Mutex<HashSet<String>>>,
    on_message: Arc<Mutex<Vec<MessageCallback>>>,
    on_error: Arc<Mutex<Vec<ErrorCallback>>>,
    handle: Option<JoinHandle<()>>,
}

impl Poller {
    /// Create a new poller for the given identity.
    ///
    /// Defaults to a 3-second polling interval on the `DEFAULT` (DM) namespace.
    pub fn new(identity: &Identity) -> Self {
        Poller {
            ed25519_pubkey: identity.ed25519_pubkey,
            ed25519_secret: identity.ed25519_secret,
            account_id: identity.account_id.clone(),
            interval: Duration::from_secs(3),
            namespaces: vec![namespace::DEFAULT],
            running: Arc::new(AtomicBool::new(false)),
            seen_hashes: Arc::new(Mutex::new(HashSet::new())),
            on_message: Arc::new(Mutex::new(Vec::new())),
            on_error: Arc::new(Mutex::new(Vec::new())),
            handle: None,
        }
    }

    /// Set the polling interval. Default is 3 seconds.
    pub fn set_interval(&mut self, interval: Duration) {
        self.interval = interval;
    }

    /// Set which namespaces to poll. Default is `[namespace::DEFAULT]`.
    pub fn set_namespaces(&mut self, namespaces: Vec<i32>) {
        self.namespaces = namespaces;
    }

    /// Register a callback that fires for each new message.
    ///
    /// Can be called before or after [`start`](Self::start). Multiple
    /// callbacks are supported — they are invoked in registration order.
    pub fn on_message<F: Fn(MessageEvent) + Send + 'static>(&self, callback: F) {
        self.on_message.lock().unwrap().push(Box::new(callback));
    }

    /// Register a callback that fires when a polling error occurs.
    ///
    /// Errors include network failures, empty swarms, and retrieve failures.
    /// On retrieval errors the poller automatically fails over to the next
    /// swarm node rather than stopping.
    pub fn on_error<F: Fn(&str) + Send + 'static>(&self, callback: F) {
        self.on_error.lock().unwrap().push(Box::new(callback));
    }

    /// Whether the poller is currently running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Start polling in a background thread.
    ///
    /// Returns immediately. Network bootstrap (snode pool + swarm lookup)
    /// happens on the background thread — failures are reported through the
    /// error callback.
    ///
    /// Calling `start` on an already-running poller is a no-op.
    pub fn start(&mut self) -> Result<(), Error> {
        if self.running.load(Ordering::Relaxed) {
            return Ok(());
        }

        self.running.store(true, Ordering::Relaxed);

        let ctx = PollContext {
            running: self.running.clone(),
            seen_hashes: self.seen_hashes.clone(),
            on_message: self.on_message.clone(),
            on_error: self.on_error.clone(),
            ed25519_pubkey: self.ed25519_pubkey,
            ed25519_secret: self.ed25519_secret,
            account_id: self.account_id.clone(),
            interval: self.interval,
            namespaces: self.namespaces.clone(),
        };

        let handle = thread::spawn(move || poll_loop(ctx));
        self.handle = Some(handle);
        Ok(())
    }

    /// Stop the poller and wait for the background thread to exit.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        self.stop();
    }
}

struct PollContext {
    running: Arc<AtomicBool>,
    seen_hashes: Arc<Mutex<HashSet<String>>>,
    on_message: Arc<Mutex<Vec<MessageCallback>>>,
    on_error: Arc<Mutex<Vec<ErrorCallback>>>,
    ed25519_pubkey: [u8; 32],
    ed25519_secret: [u8; 64],
    account_id: String,
    interval: Duration,
    namespaces: Vec<i32>,
}

fn poll_loop(ctx: PollContext) {
    let agent = network::make_agent();

    // Bootstrap: discover the network
    let pool = match network::get_snode_pool() {
        Ok(p) => p,
        Err(e) => {
            emit_error(&ctx.on_error, &format!("failed to get snode pool: {e}"));
            ctx.running.store(false, Ordering::Relaxed);
            return;
        }
    };

    let swarm = match network::get_swarm(&agent, &pool[0], &ctx.account_id) {
        Ok(s) => s,
        Err(e) => {
            emit_error(&ctx.on_error, &format!("failed to get swarm: {e}"));
            ctx.running.store(false, Ordering::Relaxed);
            return;
        }
    };

    if swarm.is_empty() {
        emit_error(&ctx.on_error, "swarm is empty");
        ctx.running.store(false, Ordering::Relaxed);
        return;
    }

    let mut snode_idx = 0;

    while ctx.running.load(Ordering::Relaxed) {
        let snode = &swarm[snode_idx % swarm.len()];

        for &ns in &ctx.namespaces {
            match network::retrieve_messages(
                &agent,
                snode,
                &ctx.account_id,
                ns,
                &ctx.ed25519_secret,
                &ctx.ed25519_pubkey,
            ) {
                Ok(messages) => {
                    let mut seen = ctx.seen_hashes.lock().unwrap();
                    let callbacks = ctx.on_message.lock().unwrap();

                    for (hash, data) in messages {
                        if hash.is_empty() || seen.contains(&hash) {
                            continue;
                        }
                        seen.insert(hash.clone());

                        let event = MessageEvent {
                            hash,
                            data,
                            namespace: ns,
                        };

                        for cb in callbacks.iter() {
                            cb(event.clone());
                        }
                    }
                }
                Err(e) => {
                    emit_error(
                        &ctx.on_error,
                        &format!("retrieve failed (ns={ns}): {e}"),
                    );
                    // Fail over to next swarm node
                    snode_idx = snode_idx.wrapping_add(1);
                }
            }
        }

        // Sleep in small increments so stop() is responsive
        let steps = (ctx.interval.as_millis() / 100).max(1) as u32;
        for _ in 0..steps {
            if !ctx.running.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn emit_error(on_error: &Arc<Mutex<Vec<ErrorCallback>>>, msg: &str) {
    if let Ok(callbacks) = on_error.lock() {
        for cb in callbacks.iter() {
            cb(msg);
        }
    }
}
