use crate::{fcc::FccOptions, proxy};
use actix_web::web::Bytes;
use log::debug;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    net::SocketAddrV4,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::{bytes::BytesMut, sync::CancellationToken};

pub(crate) const DEFAULT_MAX_STREAMS: usize = 64;
const BATCH_BYTES: usize = 16 * 1024;
const BATCH_RESERVE_SLACK: usize = 2048;
const BUFFER_CHUNKS: usize = 128;
const MAX_BURST_CHUNKS: usize = 512;
const PAT_LOOKBACK_CHUNKS: u64 = 64;
const TS_PACKET_LEN: usize = 188;
const BATCH_FLUSH: Duration = Duration::from_millis(2);

fn media_runtime() -> tokio::runtime::Handle {
    static MEDIA_RT: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    if let Some(rt) = MEDIA_RT.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 2))
            .unwrap_or(1);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .thread_name("iptv-media")
            .build()
            .ok()
    }) {
        rt.handle().clone()
    } else {
        tokio::runtime::Handle::current()
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SharedUdpKey {
    if_name: String,
    addr: SocketAddrV4,
}

impl fmt::Display for SharedUdpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.if_name.is_empty() {
            write!(f, "udp|{}", self.addr)
        } else {
            write!(f, "udp|{}|{}", self.if_name, self.addr)
        }
    }
}

#[derive(Clone)]
pub(crate) struct SharedProxyRegistry {
    inner: Arc<RegistryInner>,
}

struct RegistryInner {
    active_streams: AtomicUsize,
    max_streams: AtomicUsize,
    cancel: CancellationToken,
    active_sources: AtomicUsize,
    all_stopped: Notify,
    hubs: Mutex<HashMap<SharedUdpKey, Arc<SharedProxyHub>>>,
}

pub(crate) struct StreamPermit {
    inner: Arc<RegistryInner>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.inner.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ActiveSourceGuard {
    inner: Arc<RegistryInner>,
}

impl Drop for ActiveSourceGuard {
    fn drop(&mut self) {
        if self.inner.active_sources.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.all_stopped.notify_waiters();
        }
    }
}

pub(crate) struct SharedProxyHub {
    inner: Mutex<SharedProxyInner>,
    notify: Notify,
    zero_receivers: Notify,
    receivers: AtomicUsize,
}

struct SharedProxyInner {
    chunks: VecDeque<(u64, Bytes)>,
    next_seq: u64,
    last_pat_seq: Option<u64>,
    closed: bool,
    next_receiver_id: u64,
    receiver_cursors: Vec<(u64, u64)>,
}

pub(crate) struct SharedProxyReceiver {
    hub: Arc<SharedProxyHub>,
    id: u64,
    next_seq: u64,
}

#[derive(Debug)]
pub(crate) enum SharedProxyRecvError {
    Lagged(u64),
    Closed,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SharedProxySubscribeError {
    Busy,
    Poisoned,
    ShuttingDown,
}

pub(crate) struct UdpPumpContext {
    registry: SharedProxyRegistry,
    key: SharedUdpKey,
    hub: Arc<SharedProxyHub>,
    cancel: CancellationToken,
}

impl UdpPumpContext {
    pub(crate) fn hub(&self) -> &SharedProxyHub {
        &self.hub
    }

    pub(crate) fn cancel(&self) -> &CancellationToken {
        &self.cancel
    }

    pub(crate) fn zero_receivers(&self) -> &Notify {
        &self.hub.zero_receivers
    }

    pub(crate) fn should_stop(&self) -> bool {
        if self.cancel.is_cancelled() {
            return true;
        }
        if self.hub.receiver_count() > 0 {
            return false;
        }
        if let Ok(mut hubs) = self.registry.inner.hubs.lock() {
            if self.hub.receiver_count() > 0 {
                return false;
            }
            if hubs
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.hub))
            {
                hubs.remove(&self.key);
            }
        }
        true
    }
}

pub(crate) struct UdpBatcher<'a> {
    hub: &'a SharedProxyHub,
    pending: BytesMut,
    pending_since: Option<Instant>,
}

impl<'a> UdpBatcher<'a> {
    pub(crate) fn new(hub: &'a SharedProxyHub) -> Self {
        Self {
            hub,
            pending: BytesMut::with_capacity(BATCH_BYTES * 2),
            pending_since: None,
        }
    }

    pub(crate) fn push_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.pending.is_empty() {
            let min_cap = BATCH_BYTES + BATCH_RESERVE_SLACK;
            if self.pending.capacity() < min_cap {
                self.pending.reserve(min_cap - self.pending.capacity());
            }
            self.pending_since = Some(Instant::now());
        }
        self.pending.extend_from_slice(data);
        if self.pending.len() >= BATCH_BYTES {
            self.flush();
        }
    }

    pub(crate) fn flush(&mut self) {
        self.pending_since = None;
        if !self.pending.is_empty() {
            self.hub.push(self.pending.split().freeze());
        }
    }

    pub(crate) fn flush_if_expired(&mut self, now: Instant) {
        if self
            .pending_since
            .is_some_and(|started| now.saturating_duration_since(started) >= BATCH_FLUSH)
        {
            self.flush();
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    pub(crate) fn remaining_wait(&self, now: Instant) -> Duration {
        batch_wait(self.pending_since, now)
    }
}

impl SharedProxyRegistry {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_options(DEFAULT_MAX_STREAMS, CancellationToken::new())
    }

    pub(crate) fn with_options(max_streams: usize, cancel: CancellationToken) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                active_streams: AtomicUsize::new(0),
                max_streams: AtomicUsize::new(max_streams.max(1)),
                cancel,
                active_sources: AtomicUsize::new(0),
                all_stopped: Notify::new(),
                hubs: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub(crate) fn set_max_streams(&self, max_streams: usize) {
        self.inner
            .max_streams
            .store(max_streams.max(1), Ordering::Release);
    }

    pub(crate) fn cancel_token(&self) -> CancellationToken {
        self.inner.cancel.clone()
    }

    pub(crate) async fn shutdown(&self) {
        self.inner.cancel.cancel();
        loop {
            let notified = self.inner.all_stopped.notified();
            if self.inner.active_sources.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
    }

    pub(crate) fn try_acquire(&self) -> Result<StreamPermit, SharedProxySubscribeError> {
        if self.inner.cancel.is_cancelled() {
            return Err(SharedProxySubscribeError::ShuttingDown);
        }
        let limit = self.inner.max_streams.load(Ordering::Acquire);
        let mut current = self.inner.active_streams.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return Err(SharedProxySubscribeError::Busy);
            }
            match self.inner.active_streams.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(StreamPermit {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn subscribe_udp(
        &self,
        addr: SocketAddrV4,
        if_name: Option<String>,
        fcc: Option<FccOptions>,
    ) -> Result<SharedProxyReceiver, SharedProxySubscribeError> {
        if self.inner.cancel.is_cancelled() {
            return Err(SharedProxySubscribeError::ShuttingDown);
        }
        let key = shared_udp_key(if_name.as_deref(), addr);
        debug!(
            "Subscribe shared UDP key={} multicast={} interface={:?} fcc={:?}",
            key,
            addr,
            if_name,
            fcc.as_ref().map(|value| value.server)
        );
        if let Ok(hubs) = self.inner.hubs.lock()
            && let Some(hub) = hubs.get(&key)
        {
            return Ok(hub.subscribe());
        }

        let permit = self.try_acquire()?;
        let hub = Arc::new(SharedProxyHub::new());
        {
            let mut hubs = self
                .inner
                .hubs
                .lock()
                .map_err(|_| SharedProxySubscribeError::Poisoned)?;
            if self.inner.cancel.is_cancelled() {
                return Err(SharedProxySubscribeError::ShuttingDown);
            }
            if let Some(existing) = hubs.get(&key) {
                return Ok(existing.subscribe());
            }
            hubs.insert(key.clone(), Arc::clone(&hub));
        }

        let receiver = hub.subscribe();
        self.spawn_task(key, hub, move |ctx| {
            proxy::run_udp_source(addr, if_name, fcc, permit, ctx)
        });
        Ok(receiver)
    }

    fn spawn_task<F, Fut>(&self, key: SharedUdpKey, hub: Arc<SharedProxyHub>, f: F)
    where
        F: FnOnce(UdpPumpContext) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.inner.active_sources.fetch_add(1, Ordering::AcqRel);
        let guard = ActiveSourceGuard {
            inner: Arc::clone(&self.inner),
        };
        let registry = self.clone();
        let cancel = self.inner.cancel.clone();
        let ctx = UdpPumpContext {
            registry: registry.clone(),
            key: key.clone(),
            hub: Arc::clone(&hub),
            cancel,
        };
        media_runtime().spawn(async move {
            let _guard = guard;
            f(ctx).await;
            if let Ok(mut hubs) = registry.inner.hubs.lock()
                && hubs.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, &hub))
            {
                hubs.remove(&key);
            }
            hub.close();
        });
    }
}

fn batch_wait(pending_since: Option<Instant>, now: Instant) -> Duration {
    pending_since
        .map(|started| BATCH_FLUSH.saturating_sub(now.saturating_duration_since(started)))
        .unwrap_or(BATCH_FLUSH)
}

fn shared_udp_key(if_name: Option<&str>, addr: SocketAddrV4) -> SharedUdpKey {
    SharedUdpKey {
        if_name: if_name.unwrap_or_default().to_string(),
        addr,
    }
}

fn contains_mpegts_pat(data: &[u8]) -> bool {
    data.as_chunks::<TS_PACKET_LEN>().0.iter().any(|pkt| {
        pkt[0] == 0x47
            && (pkt[1] & 0x40) != 0
            && ((((pkt[1] & 0x1f) as u16) << 8) | (pkt[2] as u16)) == 0
    })
}

impl SharedProxyInner {
    fn update_cursor(&mut self, id: u64, next_seq: u64) {
        if let Some(entry) = self
            .receiver_cursors
            .iter_mut()
            .find(|(rx_id, _)| *rx_id == id)
        {
            entry.1 = next_seq;
        }
    }

    fn remove_cursor(&mut self, id: u64) {
        self.receiver_cursors.retain(|(rx_id, _)| *rx_id != id);
    }

    fn trim(&mut self) {
        while self.chunks.len() > MAX_BURST_CHUNKS {
            self.chunks.pop_front();
        }
        let min_cursor = self.receiver_cursors.iter().map(|&(_, seq)| seq).min();
        while self.chunks.len() > BUFFER_CHUNKS {
            let Some(front_seq) = self.chunks.front().map(|(s, _)| *s) else {
                break;
            };
            if min_cursor.is_some_and(|c| front_seq >= c) {
                break;
            }
            self.chunks.pop_front();
        }
        if let Some((first_seq, _)) = self.chunks.front()
            && self
                .last_pat_seq
                .is_some_and(|pat_seq| pat_seq < *first_seq)
        {
            self.last_pat_seq = None;
        }
    }
}

impl SharedProxyHub {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SharedProxyInner {
                chunks: VecDeque::with_capacity(BUFFER_CHUNKS),
                next_seq: 0,
                last_pat_seq: None,
                closed: false,
                next_receiver_id: 0,
                receiver_cursors: Vec::new(),
            }),
            notify: Notify::new(),
            zero_receivers: Notify::new(),
            receivers: AtomicUsize::new(0),
        }
    }

    fn subscribe(self: &Arc<Self>) -> SharedProxyReceiver {
        self.receivers.fetch_add(1, Ordering::AcqRel);
        let (id, start_seq) = self
            .inner
            .lock()
            .map(|mut inner| {
                let start_seq = if let Some(pat_seq) = inner.last_pat_seq
                    && let Some((first_seq, _)) = inner.chunks.front()
                    && pat_seq >= *first_seq
                    && inner.next_seq.saturating_sub(pat_seq) <= PAT_LOOKBACK_CHUNKS
                {
                    pat_seq
                } else {
                    inner.next_seq
                };
                let id = inner.next_receiver_id;
                inner.next_receiver_id += 1;
                inner.receiver_cursors.push((id, start_seq));
                (id, start_seq)
            })
            .unwrap_or((0, 0));
        SharedProxyReceiver {
            hub: Arc::clone(self),
            id,
            next_seq: start_seq,
        }
    }

    fn receiver_count(&self) -> usize {
        self.receivers.load(Ordering::Acquire)
    }

    fn push(&self, bytes: Bytes) {
        let has_pat = contains_mpegts_pat(&bytes);
        if let Ok(mut inner) = self.inner.lock() {
            let seq = inner.next_seq;
            inner.next_seq += 1;
            if has_pat {
                inner.last_pat_seq = Some(seq);
            }
            inner.chunks.push_back((seq, bytes));
            inner.trim();
        }
        self.notify.notify_waiters();
    }

    fn close(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.closed = true;
        }
        self.notify.notify_waiters();
    }
}

impl Drop for SharedProxyReceiver {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.hub.inner.lock() {
            inner.remove_cursor(self.id);
            inner.trim();
            drop(inner);
        }
        if self.hub.receivers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.hub.zero_receivers.notify_one();
        }
    }
}

impl SharedProxyReceiver {
    pub(crate) async fn recv(&mut self) -> Result<Bytes, SharedProxyRecvError> {
        loop {
            let notified = self.hub.notify.notified();
            {
                let mut inner = self
                    .hub
                    .inner
                    .lock()
                    .map_err(|_| SharedProxyRecvError::Closed)?;
                if let Some((first_seq, _)) = inner.chunks.front()
                    && self.next_seq < *first_seq
                {
                    let lagged = *first_seq - self.next_seq;
                    self.next_seq = *first_seq;
                    inner.update_cursor(self.id, self.next_seq);
                    inner.trim();
                    return Err(SharedProxyRecvError::Lagged(lagged));
                }
                if let Some((first_seq, _)) = inner.chunks.front() {
                    let offset = self.next_seq.saturating_sub(*first_seq) as usize;
                    if let Some((seq, bytes)) = inner.chunks.get(offset)
                        && *seq == self.next_seq
                    {
                        let bytes = bytes.clone();
                        self.next_seq += 1;
                        inner.update_cursor(self.id, self.next_seq);
                        if inner.chunks.len() > BUFFER_CHUNKS {
                            inner.trim();
                        }
                        return Ok(bytes);
                    }
                }
                if inner.closed {
                    return Err(SharedProxyRecvError::Closed);
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ts_packet(pusi: bool, pid: u16, fill: u8) -> [u8; TS_PACKET_LEN] {
        let mut pkt = [fill; TS_PACKET_LEN];
        pkt[0] = 0x47;
        pkt[1] = (if pusi { 0x40 } else { 0x00 }) | ((pid >> 8) as u8 & 0x1f);
        pkt[2] = (pid & 0xff) as u8;
        pkt[3] = 0x10;
        pkt
    }

    #[actix_web::test]
    async fn new_subscriber_starts_at_live_edge() {
        let hub = Arc::new(SharedProxyHub::new());
        hub.push(Bytes::from_static(b"old"));
        let mut receiver = hub.subscribe();
        hub.push(Bytes::from_static(b"live"));

        assert_eq!(receiver.recv().await.unwrap(), Bytes::from_static(b"live"));
    }

    #[actix_web::test]
    async fn new_subscriber_rewinds_to_recent_pat_chunk() {
        let hub = Arc::new(SharedProxyHub::new());
        let non_pat = Bytes::copy_from_slice(&make_ts_packet(true, 0x0100, 0xaa));
        let pat_no_pusi = Bytes::copy_from_slice(&make_ts_packet(false, 0x0000, 0xbb));
        let pat = Bytes::copy_from_slice(&make_ts_packet(true, 0x0000, 0xcc));
        let video = Bytes::copy_from_slice(&make_ts_packet(false, 0x0101, 0xdd));

        hub.push(non_pat);
        hub.push(pat_no_pusi);
        hub.push(pat.clone());
        hub.push(video.clone());

        let mut second_viewer = hub.subscribe();
        assert_eq!(second_viewer.recv().await.unwrap(), pat);
        assert_eq!(second_viewer.recv().await.unwrap(), video);
    }

    #[actix_web::test]
    async fn stale_pat_beyond_lookback_starts_at_live_edge() {
        let hub = Arc::new(SharedProxyHub::new());
        let pat = Bytes::copy_from_slice(&make_ts_packet(true, 0x0000, 0xcc));
        let filler = Bytes::copy_from_slice(&make_ts_packet(false, 0x0101, 0x11));

        hub.push(pat);
        for _ in 0..PAT_LOOKBACK_CHUNKS {
            hub.push(filler.clone());
        }

        // 1 PAT + 64 filler chunks => next_seq is 65, pat_seq is 0 (65 - 0 > 64).
        let mut late_viewer = hub.subscribe();
        let live = Bytes::copy_from_slice(&make_ts_packet(false, 0x0101, 0x22));
        hub.push(live.clone());
        assert_eq!(late_viewer.recv().await.unwrap(), live);
    }

    #[actix_web::test]
    async fn dropping_last_receiver_wakes_idle_source_immediately() {
        let registry = SharedProxyRegistry::new();
        let addr: SocketAddrV4 = "239.1.1.9:5000".parse().unwrap();
        let key = shared_udp_key(Some("eth0"), addr);
        let hub = Arc::new(SharedProxyHub::new());
        registry
            .inner
            .hubs
            .lock()
            .unwrap()
            .insert(key.clone(), Arc::clone(&hub));

        let receiver = hub.subscribe();
        registry.spawn_task(key.clone(), Arc::clone(&hub), |ctx| async move {
            loop {
                if ctx.should_stop() {
                    break;
                }
                tokio::select! {
                    _ = ctx.cancel().cancelled() => break,
                    _ = ctx.zero_receivers().notified() => {}
                }
            }
        });

        // Let the spawned task park on `tokio::select!` on the dedicated media runtime.
        tokio::task::yield_now().await;
        drop(receiver);

        tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                if !registry.inner.hubs.lock().unwrap().contains_key(&key)
                    && hub.inner.lock().unwrap().closed
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("idle source should exit promptly when last receiver drops");
    }

    #[actix_web::test]
    async fn shutdown_cancels_active_sources_and_blocks_new_acquires() {
        let registry = SharedProxyRegistry::with_options(2, CancellationToken::new());
        let p1 = registry.try_acquire().unwrap();
        let p2 = registry.try_acquire().unwrap();
        assert_eq!(
            registry.try_acquire().err(),
            Some(SharedProxySubscribeError::Busy)
        );

        // Hot-reloading max_streams expands capacity immediately without dropping p1/p2.
        registry.set_max_streams(3);
        let p3 = registry.try_acquire().unwrap();
        drop((p1, p2, p3));

        let addr: SocketAddrV4 = "239.1.1.10:5000".parse().unwrap();
        let key = shared_udp_key(Some("eth0"), addr);
        let hub = Arc::new(SharedProxyHub::new());
        registry
            .inner
            .hubs
            .lock()
            .unwrap()
            .insert(key.clone(), Arc::clone(&hub));
        let mut receiver = hub.subscribe();
        registry.spawn_task(key.clone(), Arc::clone(&hub), |ctx| async move {
            ctx.cancel().cancelled().await;
        });

        tokio::time::timeout(Duration::from_millis(500), registry.shutdown())
            .await
            .expect("shutdown should cancel active sources and return promptly");
        assert!(matches!(
            receiver.recv().await,
            Err(SharedProxyRecvError::Closed)
        ));
        assert_eq!(
            registry.try_acquire().err(),
            Some(SharedProxySubscribeError::ShuttingDown)
        );
    }

    #[actix_web::test]
    async fn reports_lag_after_buffer_rollover() {
        let hub = Arc::new(SharedProxyHub::new());
        let mut receiver = hub.subscribe();
        for _ in 0..=MAX_BURST_CHUNKS {
            hub.push(Bytes::from_static(b"packet"));
        }
        assert!(matches!(
            receiver.recv().await,
            Err(SharedProxyRecvError::Lagged(1))
        ));
    }

    #[actix_web::test]
    async fn burst_exceeding_steady_buffer_is_retained_without_lag_then_reclaimed() {
        let hub = Arc::new(SharedProxyHub::new());
        let mut receiver = hub.subscribe();
        const BURST_CHUNKS: usize = 300;
        const { assert!(BURST_CHUNKS > BUFFER_CHUNKS && BURST_CHUNKS < MAX_BURST_CHUNKS) };

        for i in 0..BURST_CHUNKS {
            hub.push(Bytes::from(i.to_string()));
        }
        assert_eq!(hub.inner.lock().unwrap().chunks.len(), BURST_CHUNKS);

        for i in 0..BURST_CHUNKS {
            let chunk = receiver
                .recv()
                .await
                .expect("burst chunk should arrive without lag");
            assert_eq!(chunk, Bytes::from(i.to_string()));
        }

        assert_eq!(hub.inner.lock().unwrap().chunks.len(), BUFFER_CHUNKS);
    }

    #[actix_web::test]
    async fn dropping_slow_receiver_reclaims_burst_chunks() {
        let hub = Arc::new(SharedProxyHub::new());
        let mut receiver_a = hub.subscribe();
        let receiver_b = hub.subscribe();
        const BURST_CHUNKS: usize = 300;

        for i in 0..BURST_CHUNKS {
            hub.push(Bytes::from(i.to_string()));
        }

        for i in 0..BURST_CHUNKS {
            let chunk = receiver_a
                .recv()
                .await
                .expect("receiver A should drain burst without lag");
            assert_eq!(chunk, Bytes::from(i.to_string()));
        }

        assert_eq!(hub.inner.lock().unwrap().chunks.len(), BURST_CHUNKS);
        drop(receiver_b);
        assert_eq!(hub.inner.lock().unwrap().chunks.len(), BUFFER_CHUNKS);
    }

    #[test]
    fn batch_deadline_is_not_reset_by_later_packets() {
        let started = Instant::now();

        assert_eq!(
            batch_wait(Some(started), started + Duration::from_millis(1)),
            Duration::from_millis(1)
        );
        assert_eq!(
            batch_wait(Some(started), started + BATCH_FLUSH),
            Duration::ZERO
        );
    }

    #[test]
    fn key_uses_only_interface_and_addr() {
        let addr = SocketAddrV4::new("239.1.1.1".parse().unwrap(), 5000);
        let other_addr = SocketAddrV4::new("239.1.1.2".parse().unwrap(), 5000);

        assert_eq!(
            shared_udp_key(Some("iptv0"), addr),
            shared_udp_key(Some("iptv0"), addr)
        );
        assert_eq!(shared_udp_key(None, addr), shared_udp_key(Some(""), addr));
        assert_ne!(
            shared_udp_key(Some("iptv0"), addr),
            shared_udp_key(Some("iptv1"), addr)
        );
        assert_ne!(
            shared_udp_key(Some("iptv0"), addr),
            shared_udp_key(Some("iptv0"), other_addr)
        );
    }
}
