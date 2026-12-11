use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use oc_proto::{ConversationId, IpcEvent, MailboxId, StatusSnapshot};
use tokio::sync::{RwLock, broadcast, oneshot, watch};

use crate::engine::{DaemonConfig, DaemonEngine};
use crate::store::LocalStore;

/// Multi-mailbox coordinator owned by `ocd` (Phase 2B).
///
/// Manages 1..N concurrent `DaemonEngine` instances (e.g., `primary`, `john`, `work`) sharing one
/// local `client.db` (strictly namespaced by `mailbox_id`), one OS keyring, and one unified IPC
/// event stream so `oc` shows every mailbox's conversations in a single minimal view.
pub struct DaemonHub {
    base_cfg: Option<DaemonConfig>,
    store: Arc<LocalStore>,
    engines: RwLock<BTreeMap<MailboxId, Arc<DaemonEngine>>>,
    events_tx: broadcast::Sender<IpcEvent>,
    sync_active: RwLock<bool>,
    started_sync: RwLock<HashSet<MailboxId>>,
    stop_tx: watch::Sender<bool>,
}

impl DaemonHub {
    /// Opens every enrolled mailbox recorded in `<state_dir>/client.db`.
    pub async fn open_all(base_cfg: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        let store = Arc::new(LocalStore::open(base_cfg.state_dir.join("client.db"))?);
        let accounts = store.list_accounts()?;
        if accounts.is_empty() {
            anyhow::bail!(
                "no enrolled accounts found in {} — run `ochat setup` or `ochat pair` first",
                base_cfg.state_dir.display()
            );
        }

        let (events_tx, _) = broadcast::channel(512);
        let (stop_tx, _) = watch::channel(false);
        let mut engines = BTreeMap::new();

        for acct in accounts {
            let mut cfg = base_cfg.clone();
            cfg.mailbox_id = acct.mailbox_id.clone();
            let engine = DaemonEngine::open(cfg).await?;
            spawn_event_forwarder(&engine, events_tx.clone(), stop_tx.subscribe());
            engines.insert(acct.mailbox_id, engine);
        }

        Ok(Arc::new(Self {
            base_cfg: Some(base_cfg),
            store,
            engines: RwLock::new(engines),
            events_tx,
            sync_active: RwLock::new(false),
            started_sync: RwLock::new(HashSet::new()),
            stop_tx,
        }))
    }

    /// Wraps a single already-open `DaemonEngine` (preserves single-engine test ergonomics).
    pub fn from_single(engine: Arc<DaemonEngine>) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        let (stop_tx, _) = watch::channel(false);
        spawn_event_forwarder(&engine, events_tx.clone(), stop_tx.subscribe());
        let store = engine.store_arc();
        let mut engines = BTreeMap::new();
        engines.insert(engine.mailbox_id().clone(), engine);

        Arc::new(Self {
            base_cfg: None,
            store,
            engines: RwLock::new(engines),
            events_tx,
            sync_active: RwLock::new(false),
            started_sync: RwLock::new(HashSet::new()),
            stop_tx,
        })
    }

    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.events_tx.subscribe()
    }

    /// Resolves a target mailbox (`Some(id)` -> exact match; `None` -> `primary` or first mailbox).
    pub async fn engine_for(
        &self,
        mailbox_id: Option<&MailboxId>,
    ) -> anyhow::Result<Arc<DaemonEngine>> {
        let map = self.engines.read().await;
        if let Some(id) = mailbox_id {
            return map
                .get(id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown mailbox '{id}'"));
        }
        let primary = MailboxId::primary();
        map.get(&primary)
            .or_else(|| map.values().next())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no mailboxes configured"))
    }

    /// Resolves whichever mailbox owns `conversation_id`, strictly respecting `mailbox_id` when
    /// provided and refusing ambiguous `conversation_id`s shared across multiple mailboxes.
    pub async fn engine_for_conversation(
        &self,
        mailbox_id: Option<&MailboxId>,
        conversation_id: ConversationId,
    ) -> anyhow::Result<Arc<DaemonEngine>> {
        if let Some(mb) = mailbox_id {
            if self.store.get_conversation_in(mb, conversation_id)?.is_none() {
                anyhow::bail!("unknown conversation {conversation_id} in mailbox '{mb}'");
            }
            return self.engine_for(Some(mb)).await;
        }
        let matches = self.store.find_conversations_by_id(conversation_id)?;
        match matches.len() {
            0 => anyhow::bail!("unknown conversation {conversation_id}"),
            1 => self.engine_for(Some(&matches[0].mailbox_id)).await,
            _ => {
                let ids: Vec<String> = matches.iter().map(|c| c.mailbox_id.to_string()).collect();
                anyhow::bail!(
                    "ambiguous conversation {conversation_id} exists in multiple mailboxes ({}) — specify mailbox_id",
                    ids.join(", ")
                )
            }
        }
    }

    /// Returns status snapshots for every connected mailbox (`primary` first).
    pub async fn list_mailboxes(&self) -> anyhow::Result<Vec<StatusSnapshot>> {
        let engines: Vec<Arc<DaemonEngine>> = {
            let map = self.engines.read().await;
            let mut list = Vec::with_capacity(map.len());
            let primary = MailboxId::primary();
            if let Some(p) = map.get(&primary) {
                list.push(Arc::clone(p));
            }
            for (id, eng) in map.iter() {
                if id != &primary {
                    list.push(Arc::clone(eng));
                }
            }
            list
        };
        let mut out = Vec::with_capacity(engines.len());
        for eng in engines {
            out.push(eng.status_snapshot().await?);
        }
        Ok(out)
    }

    /// Re-reads `client.db` + `KeyStore` and hot-loads any newly paired mailboxes (e.g. right after
    /// `ochat pair --mailbox john ...`), automatically starting their sync loops if running.
    pub async fn reload_mailboxes(self: &Arc<Self>) -> anyhow::Result<Vec<StatusSnapshot>> {
        let Some(base_cfg) = self.base_cfg.clone() else {
            return self.list_mailboxes().await;
        };
        let accounts = self.store.list_accounts()?;
        let mut newly_added = Vec::new();

        for acct in accounts {
            let already_loaded = self.engines.read().await.contains_key(&acct.mailbox_id);
            if already_loaded {
                continue;
            }
            let mut cfg = base_cfg.clone();
            cfg.mailbox_id = acct.mailbox_id.clone();
            let engine = DaemonEngine::open(cfg).await?;
            spawn_event_forwarder(&engine, self.events_tx.clone(), self.stop_tx.subscribe());
            self.engines
                .write()
                .await
                .insert(acct.mailbox_id.clone(), Arc::clone(&engine));
            newly_added.push((acct.mailbox_id, engine));
        }

        if *self.sync_active.read().await {
            for (mid, eng) in newly_added {
                self.spawn_engine_sync_if_needed(mid, eng).await;
            }
        }
        self.list_mailboxes().await
    }

    /// Runs live WebSocket sync loops for all currently loaded (and any hot-reloaded) mailboxes
    /// until `shutdown_rx` resolves.
    pub async fn run_sync_loops(self: Arc<Self>, shutdown_rx: oneshot::Receiver<()>) {
        *self.sync_active.write().await = true;
        let initial: Vec<(MailboxId, Arc<DaemonEngine>)> = self
            .engines
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        for (mid, eng) in initial {
            self.spawn_engine_sync_if_needed(mid, eng).await;
        }
        let _ = shutdown_rx.await;
        let _ = self.stop_tx.send(true);
    }

    async fn spawn_engine_sync_if_needed(&self, mid: MailboxId, engine: Arc<DaemonEngine>) {
        let mut started = self.started_sync.write().await;
        if !started.insert(mid) {
            return;
        }
        let mut stop_rx = self.stop_tx.subscribe();
        let (eng_stop_tx, eng_stop_rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = stop_rx.wait_for(|v| *v).await;
            let _ = eng_stop_tx.send(());
        });
        tokio::spawn(engine.run_sync_loop(eng_stop_rx));
    }

    /// Runs a single synchronous catch-up cycle across every loaded mailbox (useful in tests
    /// and explicit wakeup calls).
    pub async fn sync_all_once(&self) -> anyhow::Result<()> {
        let engines: Vec<Arc<DaemonEngine>> =
            self.engines.read().await.values().cloned().collect();
        for eng in engines {
            eng.sync_once().await?;
        }
        Ok(())
    }

    /// Wakes every loaded mailbox's sync loop immediately (cancels mobile backoff sleep or
    /// forces an immediate catch-up sync + outbox flush, e.g. on `SIGUSR1` or UnifiedPush).
    pub async fn trigger_wakeup_all(&self) {
        let engines: Vec<Arc<DaemonEngine>> =
            self.engines.read().await.values().cloned().collect();
        for eng in engines {
            eng.trigger_wakeup();
        }
    }

    /// Broadcasts a hub-level IPC event to all connected TUI/GUI subscribers.
    pub fn emit_event(&self, event: IpcEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Subscribes to hub shutdown notifications (triggered on daemon exit or `IpcCommand::Shutdown`).
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.stop_tx.subscribe()
    }

    /// Signals all sync loops and the IPC server to terminate and drops all in-memory
    /// `DaemonEngine` instances (zeroizing device secret keys).
    pub async fn request_shutdown(&self) {
        self.engines.write().await.clear();
        let _ = self.stop_tx.send(true);
    }
}

fn spawn_event_forwarder(
    engine: &Arc<DaemonEngine>,
    out_tx: broadcast::Sender<IpcEvent>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut rx = engine.subscribe_events();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.wait_for(|v| *v) => break,
                res = rx.recv() => match res {
                    Ok(ev) => {
                        let _ = out_tx.send(ev);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    });
}
