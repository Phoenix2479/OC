use std::collections::HashMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use oc_proto::{DeviceId, ServerStreamEvent};
use tokio::sync::mpsc;

/// Bounded per-connection queue depth (prevents unbounded RAM growth on stalled WS peers).
const WS_QUEUE_CAPACITY: usize = 256;
/// Maximum concurrent WebSocket streams allowed per `DeviceId`.
const MAX_CONNS_PER_DEVICE: usize = 4;

/// In-memory WebSocket fan-out hub routing real-time events to connected devices with
/// bounded per-connection queues and active unregister on disconnect/revocation.
#[derive(Default)]
pub struct StreamHub {
    next_conn_id: AtomicU64,
    connections: RwLock<HashMap<DeviceId, Vec<(u64, mpsc::Sender<ServerStreamEvent>)>>>,
}

impl StreamHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new WebSocket connection for `device` and returns `(conn_id, rx)`.
    /// Evicts the oldest connection if `device` exceeds `MAX_CONNS_PER_DEVICE`.
    pub fn subscribe(&self, device: DeviceId) -> (u64, mpsc::Receiver<ServerStreamEvent>) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(WS_QUEUE_CAPACITY);
        let mut guard = self.connections.write().expect("hub lock poisoned");
        let list = guard.entry(device).or_default();
        while list.len() >= MAX_CONNS_PER_DEVICE {
            list.remove(0);
        }
        list.push((conn_id, tx));
        (conn_id, rx)
    }

    /// Explicitly unregisters a closed WebSocket connection immediately on exit.
    pub fn unsubscribe(&self, device: DeviceId, conn_id: u64) {
        let mut guard = self.connections.write().expect("hub lock poisoned");
        if let Some(list) = guard.get_mut(&device) {
            list.retain(|(id, _)| *id != conn_id);
            if list.is_empty() {
                guard.remove(&device);
            }
        }
    }

    /// Drops all active WebSocket senders for a revoked device so its streams close immediately.
    pub fn disconnect_device(&self, device: DeviceId) {
        let mut guard = self.connections.write().expect("hub lock poisoned");
        guard.remove(&device);
    }

    /// Pushes `event` to all currently connected WebSocket streams for `device`.
    /// Stalled or closed connections (`TrySendError::Full | Closed`) are dropped cleanly
    /// (clients automatically catch up via `/v1/inbox` on reconnect).
    pub fn notify_device(&self, device: DeviceId, event: ServerStreamEvent) {
        let mut guard = self.connections.write().expect("hub lock poisoned");
        if let Some(senders) = guard.get_mut(&device) {
            senders.retain(|(_, tx)| tx.try_send(event.clone()).is_ok());
            if senders.is_empty() {
                guard.remove(&device);
            }
        }
    }

    /// Broadcasts `event` to a set of devices.
    pub fn notify_devices(&self, devices: &[DeviceId], event: ServerStreamEvent) {
        for &dev in devices {
            self.notify_device(dev, event.clone());
        }
    }

    /// Returns `true` if at least one of `devices` currently holds an active WebSocket stream.
    pub fn is_any_device_online(&self, devices: &[DeviceId]) -> bool {
        let guard = self.connections.read().expect("hub lock poisoned");
        devices.iter().any(|dev| {
            guard
                .get(dev)
                .map(|list| !list.is_empty())
                .unwrap_or(false)
        })
    }
}
