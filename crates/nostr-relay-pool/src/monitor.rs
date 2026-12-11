// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

//! Monitor

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use nostr::{RelayUrl, Url};
use tokio::sync::broadcast::{self, Receiver, Sender};

use crate::relay::RelayStatus;

/// Relay monitor notification
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MonitorNotification {
    /// Relay status changed
    StatusChanged {
        /// Relay URL
        relay_url: RelayUrl,
        /// Status
        status: RelayStatus,
    },
}

/// A rejection at an existing Relay input validation boundary.
///
/// These values are observations only. They must not be used for event
/// authorization, processing ownership or replay deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveRejectionReason {
    /// An event failed ID or signature verification.
    InvalidEvent,
    /// A parsed event exceeded the configured size limit.
    OversizedEvent,
    /// A parsed event exceeded the configured tag limit.
    TooManyTags,
    /// A message exceeded the configured frame limit before decoding it.
    OversizedFrame,
    /// A Relay message could not be decoded or was an unsupported binary frame.
    InvalidFrame,
}

/// A minimal observation of rejected input, containing neither the incoming
/// bytes nor any unverified sender or claimed Event ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveRejectionObservation {
    /// Host-only Relay label; paths, queries and credentials are excluded.
    pub relay_host: String,
    /// Rejection at the actual validation point.
    pub reason: ReceiveRejectionReason,
    /// Local SHA-256 of a parsed rejected event's normalized JSON. A frame
    /// rejected before an identifiable event is available has no fingerprint.
    pub fingerprint: Option<[u8; 32]>,
}

/// Relay monitor
#[derive(Debug, Clone)]
pub struct Monitor {
    channel: Sender<MonitorNotification>,
    receive_rejections: Sender<ReceiveRejectionObservation>,
    receive_gate: Option<Arc<AtomicBool>>,
}

impl Monitor {
    /// Create a new monitor with the given channel size
    ///
    /// For more details, check [`broadcast::channel`].
    pub fn new(channel_size: usize) -> Self {
        let (tx, ..) = broadcast::channel(channel_size);
        let (receive_rejections, ..) = broadcast::channel(channel_size);

        Self {
            channel: tx,
            receive_rejections,
            receive_gate: None,
        }
    }

    /// Share an application-owned synchronous gate for subscription requests.
    pub fn with_receive_gate(mut self, gate: Arc<AtomicBool>) -> Self {
        self.receive_gate = Some(gate);
        self
    }

    pub(crate) fn receive_paused(&self) -> bool {
        self.receive_gate
            .as_ref()
            .is_some_and(|gate| gate.load(Ordering::Acquire))
    }

    pub(crate) fn has_receive_gate(&self) -> bool {
        self.receive_gate.is_some()
    }

    /// Subscribe to monitor notifications
    ///
    /// <div class="warning">When you call this method, you subscribe to the notifications channel from that precise moment. Anything received by relay/s before that moment is not included in the channel!</div>
    #[inline]
    pub fn subscribe(&self) -> Receiver<MonitorNotification> {
        self.channel.subscribe()
    }

    /// Subscribe to receive-rejection observations. This independent bounded
    /// channel protects connection-status notifications from rejected traffic.
    /// Subscribe before opening business subscriptions. Lagged receivers know
    /// observations were lost; there is no implicit replay of missed entries.
    pub fn subscribe_receive_rejections(&self) -> Receiver<ReceiveRejectionObservation> {
        self.receive_rejections.subscribe()
    }

    pub(crate) fn notify_receive_rejection(
        &self,
        relay_url: &RelayUrl,
        reason: ReceiveRejectionReason,
        fingerprint: Option<[u8; 32]>,
    ) {
        let url: &Url = relay_url.into();
        let relay_host = url
            .host_str()
            .filter(|host| host.len() <= 253)
            .unwrap_or("invalid")
            .to_owned();
        let _ = self.receive_rejections.send(ReceiveRejectionObservation {
            relay_host,
            reason,
            fingerprint,
        });
    }

    #[inline]
    fn notify(&self, notification: MonitorNotification) {
        let _ = self.channel.send(notification);
    }

    #[inline]
    pub(crate) fn notify_status_change(&self, relay_url: RelayUrl, status: RelayStatus) {
        self.notify(MonitorNotification::StatusChanged { relay_url, status });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic]
    fn test_monitor_capacity_is_zero() {
        Monitor::new(0);
    }

    #[test]
    #[should_panic]
    fn test_monitor_capacity_overflows() {
        let _ = Monitor::new(usize::MAX / 2);
    }
}
