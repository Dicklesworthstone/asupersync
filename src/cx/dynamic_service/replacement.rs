//! Service-owned, exact-generation worker replacement.
//!
//! The service already reaps completed owner entries, so its retained completion
//! is the authoritative predecessor receipt. The same name reservation covers
//! drainage, successor admission, and an unconsumed replacement receipt.

use super::{
    Arc, AtomicBool, BTreeMap, ChildName, Cx, DynamicChildCompletion, DynamicChildId,
    DynamicChildState, DynamicControlError, DynamicServiceChildInfo, DynamicServiceChildState,
    DynamicSupervisorClient, DynamicSupervisorError, DynamicWorkerConfig, Future,
    ManagedChildFactory, ManagedSupervisor, Mutex, Operation, Ordering, Record, Request, Response,
    Route, Shared, ShutdownPanics, Signal, UnstartedManagedSupervisor, Work, WorkerFactory,
    cancelled,
};
use crate::cx::{DynamicChildReplacement, DynamicSupervisor};

pub(super) struct Receipt<E> {
    value: Mutex<Option<Result<DynamicChildReplacement<E>, DynamicControlError>>>,
    published: AtomicBool,
    signal: Arc<Signal>,
}

impl<E> Receipt<E> {
    fn new(signal: Arc<Signal>) -> Self {
        Self {
            value: Mutex::new(None),
            published: AtomicBool::new(false),
            signal,
        }
    }

    fn publish(&self, value: Result<DynamicChildReplacement<E>, DynamicControlError>) {
        *self.value.lock() = Some(value);
        self.published.store(true, Ordering::Release);
        self.signal.notify();
    }

    fn take(&self) -> Option<Result<DynamicChildReplacement<E>, DynamicControlError>> {
        let value = self.value.lock().take();
        if value.is_some() {
            self.signal.notify();
        }
        value
    }

    fn consumed(&self) -> bool {
        self.published.load(Ordering::Acquire) && self.value.lock().is_none()
    }
}

pub(super) struct State<E> {
    pub(super) previous_id: DynamicChildId,
    receipt: Arc<Receipt<E>>,
    work: Option<Work<E>>,
    previous: Option<DynamicChildCompletion<E>>,
    observer: Option<Arc<Request<E>>>,
}

impl<E> State<E> {
    fn finish(&mut self, value: Result<DynamicChildReplacement<E>, DynamicControlError>) {
        self.receipt.publish(value);
        if let Some(request) = &self.observer {
            request.finish(Ok(Response::Replaced(Arc::clone(&self.receipt))));
        }
    }
}

impl<E: Send + 'static> DynamicSupervisorClient<E> {
    /// Replace one exact admitted tree without releasing its name between generations.
    ///
    /// The controller validates the old identity and claims the request before
    /// requesting its stop. Dropping or cancelling before that claim withdraws
    /// the command. After claim the operation belongs to the service: cancellation
    /// only stops observation, and the successor remains region-owned. Recover
    /// the receipt with [`Self::wait_replacement`] using the OLD identity.
    ///
    /// Old work, descendants and finalizers finish before any successor factory
    /// runs. Unrelated children keep progressing during that drain. The old
    /// completion and successor admission outcome are returned separately, even
    /// if the new configuration or admission fails. A successful admission is
    /// not application readiness. Parent shutdown prevents resurrection.
    ///
    /// A name retains child capacity until the replacement receipt is consumed,
    /// even if its successor has already finished and been joined. A second
    /// replacement is refused with `ReplacementPending` until that receipt is
    /// consumed. This is an operator replacement and does not itself consume an
    /// automatic-restart slot; successor restarts retain the shared policy.
    pub fn replace_child(
        &self,
        cx: &Cx,
        id: &DynamicChildId,
        replacement: ManagedSupervisor<E>,
    ) -> impl Future<Output = Result<DynamicChildReplacement<E>, DynamicControlError>> {
        let replacement = UnstartedManagedSupervisor::new(replacement);
        async move { self.replace(cx, id, Work::Tree(replacement)).await }
    }

    /// Replace an exact worker with a new factory under the same reserved name.
    ///
    /// Claim, cancellation, recovery and receipt retention are identical to
    /// [`Self::replace_child`]. The supplied factory is not invoked until the
    /// predecessor's actual region close has completed successfully.
    pub async fn replace_worker(
        &self,
        cx: &Cx,
        id: &DynamicChildId,
        config: DynamicWorkerConfig,
        factory: impl ManagedChildFactory<E>,
    ) -> Result<DynamicChildReplacement<E>, DynamicControlError> {
        self.replace(cx, id, Work::Worker(config, Box::new(factory)))
            .await
    }

    async fn replace(
        &self,
        cx: &Cx,
        id: &DynamicChildId,
        work: Work<E>,
    ) -> Result<DynamicChildReplacement<E>, DynamicControlError> {
        let operation = Operation::Replace(id.clone(), work, cx.clone());
        match self.submit(cx, operation)?.await? {
            Response::Replaced(receipt) => receipt.take().ok_or(DynamicControlError::StaleChild)?,
            _ => unreachable!("request and response kinds are paired internally"),
        }
    }

    /// Recover a claimed replacement by the exact OLD admission identity.
    ///
    /// This never submits another factory or repeats a stop. Concurrent observers
    /// compete for one retained receipt; after it is taken the old identity is
    /// stale. Dropping this wait does not consume the receipt. An abandoned
    /// original observer releases request credit, including at capacity one;
    /// the unclaimed receipt is instead bounded by its reserved child name.
    /// Retrieve it while the service is open. Shutdown retains any unconsumed
    /// predecessor completion in its ordinary child report and drains successors.
    pub async fn wait_replacement(
        &self,
        cx: &Cx,
        previous: &DynamicChildId,
    ) -> Result<DynamicChildReplacement<E>, DynamicControlError> {
        match self
            .submit(cx, Operation::WaitReplacement(previous.clone()))?
            .await?
        {
            Response::Replaced(receipt) => receipt.take().ok_or(DynamicControlError::StaleChild)?,
            _ => unreachable!("request and response kinds are paired internally"),
        }
    }
}

pub(super) fn begin<E>(
    records: &mut BTreeMap<ChildName, Record<E>>,
    id: DynamicChildId,
    work: Work<E>,
    caller: Cx,
    request: Arc<Request<E>>,
    panics: &mut ShutdownPanics,
) {
    let refusal = match records.get(id.name()) {
        None => Some(DynamicControlError::StaleChild),
        Some(record) if record.id != id || record.forgotten_start => {
            Some(DynamicControlError::StaleChild)
        }
        Some(record) if record.replacement.is_some() => {
            Some(DynamicControlError::ReplacementPending)
        }
        Some(record) => record
            .failure
            .as_ref()
            .map(|error| DynamicControlError::Child(Arc::clone(error))),
    };
    if let Some(error) = refusal {
        request.finish(Err(error));
        work.retire(panics);
        return;
    }
    if caller.checkpoint().is_err() {
        request.finish(Err(cancelled(&caller)));
        work.retire(panics);
        return;
    }
    // After checking caller cancellation, synchronize with observation drop.
    // An eligible request commits here: no cancellation/abandonment checks
    // follow this decision. The retained State then owns its stop and admission
    // independently of the original observation wait. A published child waiter
    // can still win the predecessor receipt below, refusing replacement instead.
    if request.reply.lock().abandoned {
        work.retire(panics);
        return;
    }
    let record = records
        .get_mut(id.name())
        .expect("validated current identity");
    let previous = if let Some(completion) = &record.completion {
        let Some(previous) = completion.take() else {
            request.finish(Err(DynamicControlError::StaleChild));
            work.retire(panics);
            return;
        };
        Some(previous)
    } else {
        None
    };
    record.completion = None;
    record.replacement = Some(State {
        previous_id: id,
        receipt: Arc::new(Receipt::new(Arc::clone(&request.signal))),
        work: Some(work),
        previous,
        observer: Some(request),
    });
    record.stop.store(true, Ordering::Release);
}

pub(super) fn release_observed<E>(records: &mut BTreeMap<ChildName, Record<E>>) {
    for record in records.values_mut() {
        if let Some(state) = &mut record.replacement {
            if state.observer.as_ref().is_some_and(|request| {
                let (abandoned, received) = request.disposition();
                abandoned || received
            }) {
                // Do this even while drainage is pending: a dropped observer
                // must not occupy the sole credit required to recover its result.
                state.observer = None;
            }
            if state.work.is_none() && state.receipt.consumed() {
                record.replacement = None;
            }
        }
    }
}

pub(super) fn ready<E>(records: &BTreeMap<ChildName, Record<E>>) -> Option<ChildName> {
    records.iter().find_map(|(name, record)| {
        record
            .replacement
            .as_ref()
            .filter(|state| {
                state.work.is_some()
                    && (state.previous.is_some()
                        || record.completion.is_some()
                        || record.failure.is_some())
            })
            .map(|_| name.clone())
    })
}

pub(super) fn deliver_waiters<E>(
    records: &BTreeMap<ChildName, Record<E>>,
    waits: &mut Vec<(DynamicChildId, Arc<Request<E>>)>,
) {
    waits.retain(|(id, request)| {
        if request.disposition().0 {
            return false;
        }
        let state = records
            .get(id.name())
            .and_then(|record| record.replacement.as_ref())
            .filter(|state| &state.previous_id == id);
        let result = match state {
            None => Some(Err(DynamicControlError::StaleChild)),
            Some(state) if state.receipt.published.load(Ordering::Acquire) => {
                Some(Ok(Response::Replaced(Arc::clone(&state.receipt))))
            }
            Some(_) => None,
        };
        if let Some(result) = result {
            request.finish(result);
            false
        } else {
            true
        }
    });
}

pub(super) async fn complete<E: Send + 'static>(
    owner: &mut DynamicSupervisor<E>,
    shared: &Arc<Shared<E>>,
    records: &mut BTreeMap<ChildName, Record<E>>,
    name: &ChildName,
    panics: &mut ShutdownPanics,
) {
    let record = records.get_mut(name).expect("reserved replacement name");
    let state = record.replacement.as_mut().expect("claimed replacement");
    let work = state.work.take().expect("replacement dispatched once");
    if let Some(error) = &record.failure {
        state.finish(Err(DynamicControlError::Child(Arc::clone(error))));
        work.retire(panics);
        return;
    }
    let previous = state.previous.take().or_else(|| {
        record
            .completion
            .as_ref()
            .and_then(|completion| completion.take())
    });
    let Some(previous) = previous else {
        state.finish(Err(DynamicControlError::StaleChild));
        work.retire(panics);
        return;
    };
    record.completion = None;
    // The record/name stays reserved throughout this await. The owner has
    // already reaped the predecessor only after its successful region close.
    // Its usual admission path preserves budget, shared restart domain and
    // parent-cancellation checks, including cancellation during the mint.
    let replacement = if shared.signal.stopping.load(Ordering::Acquire) {
        work.retire(panics);
        Err(DynamicSupervisorError::Closing)
    } else {
        match work {
            Work::Tree(supervisor) => owner.start_child_guarded(name.clone(), supervisor).await,
            Work::Worker(config, factory) => {
                owner
                    .start_worker(name.clone(), config, WorkerFactory(factory))
                    .await
            }
            Work::ControlledTree(_, _) => unreachable!("replacement has no hidden control receipt"),
        }
    };
    if let Ok(id) = &replacement {
        let stop = Arc::new(AtomicBool::new(false));
        record.id = id.clone();
        record.stop = Arc::clone(&stop);
        record.stop_sent = false;
        record.retired = false;
        record.forgotten_start = false;
        shared.mailbox.lock().routes.insert(
            name.clone(),
            Route {
                info: DynamicServiceChildInfo {
                    id: id.clone(),
                    state: DynamicServiceChildState::Live(DynamicChildState::Submitted),
                },
                stop,
            },
        );
    }
    state.finish(Ok(DynamicChildReplacement {
        previous,
        replacement,
    }));
}

pub(super) fn retire_pending<E>(
    records: &mut BTreeMap<ChildName, Record<E>>,
    panics: &mut ShutdownPanics,
) {
    for record in records.values_mut() {
        if let Some(state) = &mut record.replacement {
            if let Some(work) = state.work.take() {
                work.retire(panics);
            }
        }
    }
}

pub(super) fn retain_previous<E>(
    record: &mut Record<E>,
    reports: &mut Vec<DynamicChildCompletion<E>>,
) {
    if let Some(state) = &mut record.replacement {
        if let Some(previous) = state.previous.take() {
            reports.push(previous);
        }
        if let Some(Ok(receipt)) = state.receipt.take() {
            reports.push(receipt.previous);
        }
    }
}
