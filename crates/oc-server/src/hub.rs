use std::collections::HashMap;
use std::sync::RwLock;

use oc_proto::{DeviceId, ServerStreamEvent};
use tokio::sync::mpsc;

/// In-memory WebSocket fan-out hub routing real-time events to connected devices.
#[derive(Default)]
pub struct StreamHub {
    connections: RwLock<HashMap<DeviceId, Vec<mpsc::UnboundedSender<ServerStreamEvent>>>>,
}

impl StreamHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new WebSocket connection for `device` and returns its event receiver.
    pub fn subscribe(&self, device: DeviceId) -> mpsc::UnboundedReceiver<ServerStreamEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut guard = self.connections.write().expect("hub lock poisoned");
        guard.entry(device).or_default().push(tx);
        rx
    }

    /// Pushes `event` to all currently connected WebSocket streams for `device`,
    /// pruning any closed channels automatically.
    pub fn notify_device(&self, device: DeviceId, event: ServerStreamEvent) {
        let mut guard = self.connections.write().expect("hub lock poisoned");
        if let Some(senders) = guard.get_mut(&device) {
            senders.retain(|tx| tx.send(event.clone()).is_ok());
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
}
