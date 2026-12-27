//! All publishes on one MQTT session go through `Publisher`, so conn can
//! find the PUBACK for each extension data frame.
//!
//! rumqttc does not tell the caller which packet id a publish gets. It reads
//! publish requests in order and reports `Outgoing::Publish(pkid)` in the
//! same order. So `Publisher` puts one tag in a queue for each publish, in
//! request order, and `Acks` (in the eventloop task) takes one tag for each
//! `Outgoing::Publish`. A data frame's tag holds its permits until the
//! PUBACK for its packet id. When the session ends, the permits are released.
//! Extension and local handler events hold window permits the same way. A
//! frame or event with no PUBACK after `ACK_DEADLINE` ends the session.

use rumqttc::{AsyncClient, ClientError, Event, Outgoing, Packet, QoS};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Window cost of a data frame in addition to its payload. It limits the
/// count of small frames in the window.
const DATA_SLOT: usize = 8 << 10;
/// Window cost of an extension or local handler event in addition to its
/// payload. A full window then holds at most 18 events, fewer than the 100
/// publishes that rumqttc keeps in flight.
const EVENT_SLOT: usize = 4 << 10;
/// Unacknowledged extension data and events in the MQTT session, in bytes
/// plus a slot cost for each publish: one frame of the largest size (72 KiB
/// in all), or up to 8 small data frames. Several frames in flight would
/// add up to the same problem as one large frame on a slow link. This
/// bounds the extension traffic that conn's own messages can wait behind in
/// rumqttc and on the link (about 64 KiB of payload), and the data that can
/// still go out after an update starts.
pub const DATA_WINDOW: usize = crate::extensions::MAX_FRAME + DATA_SLOT;

/// A data frame or event with no PUBACK after this ends the MQTT session.
/// rumqttc keeps its packet id taken, so it would hold the window, and later
/// the request queue, until the session ends.
pub const ACK_DEADLINE: Duration = if cfg!(test) {
    Duration::from_secs(5)
} else {
    Duration::from_secs(120)
};

/// Window cost of a data frame with `len` payload bytes.
pub fn window_cost(len: usize) -> u32 {
    (len + DATA_SLOT).min(DATA_WINDOW) as u32
}

/// Window cost of an event with `len` payload bytes.
pub fn event_cost(len: usize) -> u32 {
    (len + EVENT_SLOT).min(DATA_WINDOW) as u32
}

/// The permits of one data frame or event, held until its PUBACK. An event
/// has no extension budget.
pub struct Held {
    _budget: Option<OwnedSemaphorePermit>,
    _window: OwnedSemaphorePermit,
}

impl Held {
    pub fn new(budget: OwnedSemaphorePermit, window: OwnedSemaphorePermit) -> Self {
        Self {
            _budget: Some(budget),
            _window: window,
        }
    }

    pub fn event(window: OwnedSemaphorePermit) -> Self {
        Self {
            _budget: None,
            _window: window,
        }
    }
}

/// One tag for each publish request, in request order. `Some` for a data
/// frame or an event that holds window permits.
type Tags = Arc<Mutex<VecDeque<Option<Held>>>>;
/// Data frames and events sent and not acknowledged, by packet id, with the
/// time they went out.
type Unacked = Arc<Mutex<HashMap<u16, (Instant, Held)>>>;

pub struct Publisher {
    client: AsyncClient,
    tags: Tags,
    unacked: Unacked,
    window: Arc<Semaphore>,
}

impl Publisher {
    pub fn new(client: AsyncClient) -> (Self, Acks) {
        let tags: Tags = Default::default();
        let unacked: Unacked = Default::default();
        let acks = Acks {
            tags: tags.clone(),
            unacked: unacked.clone(),
            collided: None,
        };
        let publisher = Self {
            client,
            tags,
            unacked,
            window: Arc::new(Semaphore::new(DATA_WINDOW)),
        };
        (publisher, acks)
    }

    pub async fn publish<V: Into<Vec<u8>>>(
        &self,
        topic: &str,
        qos: QoS,
        payload: V,
    ) -> Result<(), ClientError> {
        self.tags.lock().unwrap().push_back(None);
        let result = self.client.publish(topic, qos, false, payload).await;
        if result.is_err() {
            // Not queued, so no `Outgoing::Publish` takes this tag. Only this
            // task adds tags, so the last one is this one.
            self.tags.lock().unwrap().pop_back();
        }
        result
    }

    /// Publish at QoS 1 and keep `held` until the PUBACK.
    pub async fn publish_held(
        &self,
        topic: &str,
        payload: String,
        held: Held,
    ) -> Result<(), ClientError> {
        self.tags.lock().unwrap().push_back(Some(held));
        let result = self
            .client
            .publish(topic, QoS::AtLeastOnce, false, payload)
            .await;
        if result.is_err() {
            self.tags.lock().unwrap().pop_back();
        }
        result
    }

    /// Queue a data frame at QoS 1 without waiting. False when rumqttc's
    /// request queue is full: the frame is dropped and its permits released.
    pub fn try_publish_data(&self, topic: &str, payload: Vec<u8>, held: Held) -> bool {
        let mut tags = self.tags.lock().unwrap();
        tags.push_back(Some(held));
        if self
            .client
            .try_publish(topic, QoS::AtLeastOnce, false, payload)
            .is_err()
        {
            tags.pop_back();
            return false;
        }
        true
    }

    pub async fn subscribe(&self, topic: &str, qos: QoS) -> Result<(), ClientError> {
        self.client.subscribe(topic, qos).await
    }

    pub async fn disconnect(&self) -> Result<(), ClientError> {
        self.client.disconnect().await
    }

    /// The data window of this session.
    pub fn window(&self) -> Arc<Semaphore> {
        self.window.clone()
    }

    /// How long the oldest unacknowledged data frame or event has waited for
    /// its PUBACK. `None` when all are acknowledged.
    pub fn oldest_unacked(&self) -> Option<Duration> {
        let unacked = self.unacked.lock().unwrap();
        unacked.values().map(|(at, _)| at.elapsed()).max()
    }
}

/// Matches packet ids to data frames. Lives in the eventloop task and sees
/// every event.
pub struct Acks {
    tags: Tags,
    unacked: Unacked,
    /// A publish that waits for its packet id (rumqttc `AwaitAck`). rumqttc
    /// reads no new request until it goes out.
    collided: Option<(u16, Option<Held>)>,
}

impl Acks {
    pub fn on_event(&mut self, event: &Event) {
        match event {
            Event::Outgoing(Outgoing::Publish(pkid)) => {
                let held = match self.collided.take() {
                    Some((id, held)) if id == *pkid => held,
                    other => {
                        self.collided = other;
                        self.next_tag()
                    }
                };
                if let Some(held) = held
                    && *pkid != 0
                {
                    let now = Instant::now();
                    self.unacked.lock().unwrap().insert(*pkid, (now, held));
                }
            }
            Event::Outgoing(Outgoing::AwaitAck(pkid)) => {
                let held = self.next_tag();
                self.collided = Some((*pkid, held));
            }
            Event::Incoming(Packet::PubAck(ack)) => {
                self.unacked.lock().unwrap().remove(&ack.pkid);
            }
            _ => {}
        }
    }

    fn next_tag(&mut self) -> Option<Held> {
        self.tags.lock().unwrap().pop_front().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rumqttc::PubAck;

    fn held(window: &Arc<Semaphore>, budget: &Arc<Semaphore>) -> Held {
        Held::new(
            budget.clone().try_acquire_owned().unwrap(),
            window.clone().try_acquire_owned().unwrap(),
        )
    }

    fn acks() -> (Acks, Tags) {
        let tags: Tags = Default::default();
        let acks = Acks {
            tags: tags.clone(),
            unacked: Default::default(),
            collided: None,
        };
        (acks, tags)
    }

    #[test]
    fn data_permits_are_released_at_the_puback_of_their_packet_id() {
        let (window, budget) = (Arc::new(Semaphore::new(2)), Arc::new(Semaphore::new(2)));
        let (mut acks, tags) = acks();
        // Order of requests: presence (QoS 0), data, event, data.
        tags.lock().unwrap().extend([
            None,
            Some(held(&window, &budget)),
            None,
            Some(held(&window, &budget)),
        ]);
        for pkid in [0, 1, 2, 3] {
            acks.on_event(&Event::Outgoing(Outgoing::Publish(pkid)));
        }
        assert_eq!(window.available_permits(), 0);
        // The event's PUBACK releases nothing.
        acks.on_event(&Event::Incoming(Packet::PubAck(PubAck::new(2))));
        assert_eq!(window.available_permits(), 0);
        acks.on_event(&Event::Incoming(Packet::PubAck(PubAck::new(3))));
        assert_eq!(window.available_permits(), 1);
        assert_eq!(budget.available_permits(), 1);
        acks.on_event(&Event::Incoming(Packet::PubAck(PubAck::new(1))));
        assert_eq!(window.available_permits(), 2);
        assert!(tags.lock().unwrap().is_empty());
    }

    #[test]
    fn a_collided_data_frame_keeps_its_permits_until_its_own_puback() {
        let (window, budget) = (Arc::new(Semaphore::new(2)), Arc::new(Semaphore::new(2)));
        let (mut acks, tags) = acks();
        tags.lock()
            .unwrap()
            .extend([Some(held(&window, &budget)), Some(held(&window, &budget))]);
        acks.on_event(&Event::Outgoing(Outgoing::Publish(1)));
        // The next request gets packet id 1 again while 1 is unacked.
        acks.on_event(&Event::Outgoing(Outgoing::AwaitAck(1)));
        assert!(tags.lock().unwrap().is_empty());
        // The first PUBACK for 1 releases the first frame, then the
        // collided frame goes out with id 1.
        acks.on_event(&Event::Incoming(Packet::PubAck(PubAck::new(1))));
        assert_eq!(window.available_permits(), 1);
        acks.on_event(&Event::Outgoing(Outgoing::Publish(1)));
        assert_eq!(window.available_permits(), 1);
        acks.on_event(&Event::Incoming(Packet::PubAck(PubAck::new(1))));
        assert_eq!(window.available_permits(), 2);
    }

    #[test]
    fn dropping_the_session_releases_all_permits() {
        let (window, budget) = (Arc::new(Semaphore::new(2)), Arc::new(Semaphore::new(2)));
        let (mut acks, tags) = acks();
        tags.lock()
            .unwrap()
            .extend([Some(held(&window, &budget)), Some(held(&window, &budget))]);
        acks.on_event(&Event::Outgoing(Outgoing::Publish(1)));
        drop(acks);
        drop(tags);
        assert_eq!(window.available_permits(), 2);
        assert_eq!(budget.available_permits(), 2);
    }

    #[test]
    fn a_data_frame_that_rumqttc_cannot_queue_leaves_no_tag() {
        let options = rumqttc::MqttOptions::new("t", "127.0.0.1", 1883);
        // A request queue of one, and no eventloop polls it.
        let (client, _eventloop) = AsyncClient::new(options, 1);
        let (publisher, _acks) = Publisher::new(client);
        let budget = Arc::new(Semaphore::new(2));
        let held = |p: &Publisher| {
            Held::new(
                budget.clone().try_acquire_owned().unwrap(),
                p.window().try_acquire_owned().unwrap(),
            )
        };
        assert!(publisher.try_publish_data("data/d/k", vec![1], held(&publisher)));
        assert!(!publisher.try_publish_data("data/d/k", vec![2], held(&publisher)));
        // Only the queued frame has a tag, and the dropped frame's permits
        // are back.
        assert_eq!(publisher.tags.lock().unwrap().len(), 1);
        assert_eq!(budget.available_permits(), 1);
        assert_eq!(publisher.window().available_permits(), DATA_WINDOW - 1);
    }

    #[test]
    fn the_window_takes_one_largest_frame() {
        assert_eq!(
            window_cost(crate::extensions::MAX_FRAME) as usize,
            DATA_WINDOW
        );
        assert!(2 * window_cost(1) as usize <= DATA_WINDOW);
        assert!(window_cost(crate::extensions::MAX_FRAME) + window_cost(0) > DATA_WINDOW as u32);
        // Events: the largest fits the window, and a full window of small
        // ones stays under rumqttc's 100 publishes in flight.
        assert!(event_cost(crate::extensions::MAX_FRAME) as usize <= DATA_WINDOW);
        assert!(DATA_WINDOW / event_cost(0) as usize <= 18);
        // Sized for one frame of 64 KiB, not more (Lee on PR #38).
        assert_eq!(crate::extensions::MAX_FRAME, 64 << 10);
        assert_eq!(DATA_WINDOW, 72 << 10);
        assert!(2 * window_cost(crate::extensions::MAX_FRAME / 2) as usize > DATA_WINDOW);
    }
}
