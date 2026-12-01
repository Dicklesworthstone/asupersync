//! Opt-in plan capture with **real futures** plus a direct interpreter.
//!
//! The structural [`PlanDag`] in [`super`] describes combinator
//! shapes for the e-graph rewrite engine, but its leaves are labels — it cannot
//! be *executed*. This module adds the missing half: a [`PlanCapture`] builder
//! whose leaves carry type-erased [`BoxFut`] slots, and an interpreter
//! ([`ExecPlan::execute`]) that drives those slots through the runtime's real
//! combinator machinery (`SelectAll` for races, the `join!` concurrent
//! `poll_fn` discipline for joins, [`crate::time::timeout`] for timeouts).
//!
//! # Design invariants
//!
//! * **Reuse, never reimplement.** Race nesting reuses the same
//!   [`SelectAll`] future that `Cx::race` drives;
//!   timeouts reuse [`crate::time::timeout`]; joins mirror the `join!` macro's
//!   concurrent `poll_fn` loop verbatim. A second scheduling engine would be a
//!   correctness disaster, so there is none — only the existing internals.
//! * **Semantically identical to direct nesting.** Executing a captured plan
//!   produces the same outcome, cancellation behavior (losers dropped), and
//!   obligation resolution as the equivalent hand-written combinator nesting.
//!   This equivalence is the proof obligation that the differential lab tests
//!   (tjrmwz.3) generalize.
//! * **Zero-cost when unused.** Nothing here touches the direct combinator
//!   paths. A program that never calls [`capture`] pays nothing.
//! * **One user-visible output type.** Leaves are erased to `BoxFut<'a, T>`,
//!   but the root is extracted as a concrete [`PlanValue<T>`] (`Scalar` for
//!   single-winner kinds, `Vector` for aggregating kinds). No `Any` ever
//!   escapes to the caller.
//!
//! # Interpreter overhead (honestly stated)
//!
//! The direct combinator paths are untouched, so a program that never captures
//! pays nothing (AC3). When a plan *is* executed, the interpreter's tax over the
//! equivalent hand-written nesting is:
//!
//! * a boxed producer per leaf plus the boxed recursive `eval` futures;
//!   explicit shared leaves additionally hold one reference-counted state and
//!   one cached result, with a lightweight subscriber per reachable reference;
//! * one extra `poll_fn`/`Future` indirection layer per interior node (each
//!   wake re-polls through the boxed `eval` future);
//! * the one-time arena→tree conversion (`ExecPlan::into_owned`) at the start
//!   of [`ExecPlan::execute`], which is `O(nodes)` and allocates the owned tree.
//!
//! Ordinary tree capture performs no per-poll allocation. Shared leaves allocate
//! their cached result once on completion; cloning that result follows the
//! caller's `Clone` implementation. There is no separate scheduler or worker.
//! The interpreter's allocations and indirection scale with the execution
//! structure, including repeated references to an explicit shared leaf.
//!
//! # Node kinds (the law-sheet-covered set)
//!
//! `race`, `join`, `timeout`, `first_ok`, and `quorum`. The first three map
//! 1:1 onto [`super::PlanNode`] and can be re-emitted as a structural
//! [`PlanDag`] via [`ExecPlan::try_structure`] for the rewrite
//! engine to consume (tjrmwz.2). `first_ok`/`quorum` execute here but have no
//! structural IR node yet; `try_structure` reports that honestly.

use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::combinator::SelectAll;
use crate::cx::{Cx, cap};
use crate::util::{DetHashMap, DetHashSet};

use super::{PlanDag, PlanId, PlanNode, RewriteCertificate, RewritePolicy, RewriteRule};

/// Type-erased, single-poll leaf future slot keyed (positionally) by node id.
///
/// Producers are one-shot: a captured plan executes exactly once. An explicit
/// shared leaf memoizes one producer instead of polling it after completion.
/// The erased `dyn Future` keeps the builder ergonomic (heterogeneous leaf
/// expressions collapse to one slot type) while the root stays concretely typed.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Success classifier for `first_ok`/`quorum` over the homogeneous leaf type.
///
/// A captured `first_ok`/`quorum` node has no intrinsic notion of "success"
/// for an arbitrary `T`, so the caller supplies one at capture time.
pub type SuccessPred<T> = Arc<dyn Fn(&T) -> bool + Send + Sync>;

/// Identifier for a node in an [`ExecPlan`] (index into the node arena).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(usize);

impl NodeId {
    /// Returns the underlying arena index.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// The single user-visible output of executing a captured plan.
///
/// Single-winner combinators (`leaf`, `race`, `timeout`, `first_ok`) resolve to
/// [`PlanValue::Scalar`]; aggregating combinators (`join`, `quorum`) resolve to
/// [`PlanValue::Vector`]. The variant is statically knowable from the root node
/// kind, so callers use [`PlanValue::into_scalar`]/[`PlanValue::into_vector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanValue<T> {
    /// A single value from a single-winner combinator.
    Scalar(T),
    /// Ordered values from an aggregating combinator.
    Vector(Vec<T>),
}

impl<T> PlanValue<T> {
    /// Extracts the scalar value, or errors if the root aggregated.
    pub fn into_scalar(self) -> Result<T, PlanExecError> {
        match self {
            Self::Scalar(t) => Ok(t),
            Self::Vector(_) => Err(PlanExecError::UnexpectedShape),
        }
    }

    /// Extracts the ordered values, or errors if the root was single-winner.
    pub fn into_vector(self) -> Result<Vec<T>, PlanExecError> {
        match self {
            Self::Vector(v) => Ok(v),
            Self::Scalar(_) => Err(PlanExecError::UnexpectedShape),
        }
    }

    /// Flattens this value into its constituent leaf values, in order.
    fn into_flat(self) -> Vec<T> {
        match self {
            Self::Scalar(t) => vec![t],
            Self::Vector(v) => v,
        }
    }
}

/// Errors raised while building or executing a captured plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanExecError {
    /// No root node was set before [`PlanCapture::finish`].
    MissingRoot,
    /// A node referenced a child id that was not present when the parent
    /// was captured. Children must precede their parent in the builder.
    MissingChild {
        /// The referencing parent.
        parent: NodeId,
        /// The dangling child id.
        child: NodeId,
    },
    /// A `join`/`race`/`first_ok`/`quorum` node had no children.
    EmptyChildren {
        /// The offending node.
        parent: NodeId,
    },
    /// An ordinary leaf or an interior node was referenced more than once.
    /// Only explicit shared leaves may have multiple incoming references.
    SharedNode {
        /// The node referenced more than once.
        node: NodeId,
    },
    /// A `quorum` threshold was zero or exceeded the child count.
    InvalidQuorum {
        /// The offending node.
        parent: NodeId,
        /// The requested threshold.
        required: usize,
        /// The available child count.
        available: usize,
    },
    /// A `timeout` node's deadline elapsed before its child completed.
    Timeout {
        /// The timed-out node.
        node: NodeId,
    },
    /// A `race` produced no result (the underlying `SelectAll` was empty —
    /// structurally impossible after validation, surfaced defensively).
    RaceProducedNothing,
    /// A `first_ok` node exhausted every child without a success.
    FirstOkExhausted {
        /// The offending node.
        node: NodeId,
    },
    /// A `quorum` node finished below threshold.
    QuorumNotMet {
        /// The offending node.
        node: NodeId,
        /// Successes achieved.
        achieved: usize,
        /// Successes required.
        required: usize,
    },
    /// [`PlanValue::into_scalar`]/[`into_vector`](PlanValue::into_vector) was
    /// called on the wrong shape, or a `first_ok`/`quorum` child resolved to an
    /// aggregate value (its success cannot be classified leaf-wise).
    UnexpectedShape,
    /// A `first_ok`/`quorum` node is present, so the plan has no structural
    /// [`PlanDag`] representation yet (tjrmwz.2 IR gap).
    NotRepresentable {
        /// The node with no structural counterpart.
        node: NodeId,
    },
}

impl std::fmt::Display for PlanExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRoot => write!(f, "captured plan has no root node"),
            Self::MissingChild { parent, child } => write!(
                f,
                "node {} references missing child {}",
                parent.index(),
                child.index()
            ),
            Self::EmptyChildren { parent } => {
                write!(f, "node {} has no children", parent.index())
            }
            Self::SharedNode { node } => write!(
                f,
                "ordinary node {} is referenced more than once (only explicit shared leaves may be reused)",
                node.index()
            ),
            Self::InvalidQuorum {
                parent,
                required,
                available,
            } => write!(
                f,
                "node {} quorum threshold {required} invalid for {available} children",
                parent.index()
            ),
            Self::Timeout { node } => write!(f, "node {} timed out", node.index()),
            Self::RaceProducedNothing => write!(f, "race produced no result"),
            Self::FirstOkExhausted { node } => {
                write!(
                    f,
                    "node {} first_ok exhausted with no success",
                    node.index()
                )
            }
            Self::QuorumNotMet {
                node,
                achieved,
                required,
            } => write!(
                f,
                "node {} quorum not met: {achieved}/{required}",
                node.index()
            ),
            Self::UnexpectedShape => write!(f, "captured plan produced an unexpected value shape"),
            Self::NotRepresentable { node } => write!(
                f,
                "node {} has no structural PlanDag representation",
                node.index()
            ),
        }
    }
}

impl std::error::Error for PlanExecError {}

/// A captured node in the flat builder arena.
enum CaptureNode<'a, T> {
    Leaf {
        label: String,
        fut: BoxFut<'a, T>,
    },
    SharedLeaf {
        label: String,
        leaf: SharedLeaf<'a, T>,
    },
    Join(Vec<NodeId>),
    Race(Vec<NodeId>),
    Timeout {
        child: NodeId,
        duration: Duration,
    },
    FirstOk {
        children: Vec<NodeId>,
        is_success: SuccessPred<T>,
    },
    Quorum {
        children: Vec<NodeId>,
        required: usize,
        is_success: SuccessPred<T>,
    },
}

// Shared leaves remain private to one inline execution. Every interpreter
// branch (including SelectAll and TimeoutFuture) forwards the same outer
// Context, so the producer's current waker wakes all surviving references by
// repolling the execution tree. No cross-task subscriber registry is needed.
struct SharedLeafState<'a, T> {
    source: Option<BoxFut<'a, T>>,
    value: Option<Rc<T>>,
}

// Erase the invariant RefCell lifetime behind a covariant object lifetime.
// Existing PlanCapture/ExecPlan lifetime-shortening coercions remain available.
trait SharedSource<T> {
    fn poll_shared(&self, cx: &mut Context<'_>) -> Poll<T>;
}

struct MemoizedLeaf<'a, T> {
    state: RefCell<SharedLeafState<'a, T>>,
    clone_value: fn(&T) -> T,
}

impl<T> SharedSource<T> for MemoizedLeaf<'_, T> {
    fn poll_shared(&self, cx: &mut Context<'_>) -> Poll<T> {
        let cached = {
            let state = self.state.borrow();
            state.value.as_ref().map(Rc::clone)
        };
        let value = if let Some(value) = cached {
            value
        } else {
            // User polling, Drop, Clone, and waker callbacks must never run
            // while the shared state is borrowed.
            let mut source = self
                .state
                .borrow_mut()
                .source
                .take()
                .expect("shared leaf producer cannot be polled reentrantly");
            match source.as_mut().poll(cx) {
                Poll::Pending => {
                    self.state.borrow_mut().source = Some(source);
                    return Poll::Pending;
                }
                Poll::Ready(value) => {
                    let value = Rc::new(value);
                    self.state.borrow_mut().value = Some(Rc::clone(&value));
                    drop(source);
                    // An earlier reference may have returned Pending in this
                    // traversal before a later one completed the producer.
                    // It must be polled again to observe the cached value.
                    cx.waker().wake_by_ref();
                    value
                }
            }
        };
        Poll::Ready((self.clone_value)(value.as_ref()))
    }
}

struct SharedLeaf<'a, T> {
    source: Rc<dyn SharedSource<T> + 'a>,
}

impl<'a, T> SharedLeaf<'a, T> {
    fn subscribe(&self) -> SharedLeafFuture<'a, T> {
        SharedLeafFuture {
            source: Rc::clone(&self.source),
            completed: false,
        }
    }
}

struct SharedLeafFuture<'a, T> {
    source: Rc<dyn SharedSource<T> + 'a>,
    completed: bool,
}

impl<T> Future for SharedLeafFuture<'_, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = self.get_mut();
        assert!(!this.completed, "shared leaf reference polled after completion");
        let result = this.source.poll_shared(cx);
        this.completed = result.is_ready();
        result
    }
}

/// Builder that captures a combinator plan whose leaves are real futures.
///
/// Ordinary leaves and interior nodes are used once. Explicit
/// [shared leaves](Self::shared_leaf) may be referenced by multiple branches:
/// one producer is polled lazily and its completed value is cloned per use.
///
/// The shapes mirror the direct combinator API so a captured plan reads like
/// the nesting it replaces. Construct with [`PlanCapture::new`] or, more
/// commonly, via the [`capture`] free function.
///
/// ```
/// use asupersync::plan::execute::PlanCapture;
///
/// let mut b: PlanCapture<u32> = PlanCapture::new();
/// let a = b.leaf(async { 1 });
/// let c = b.leaf(async { 2 });
/// let root = b.join([a, c]);
/// b.set_root(root);
/// let plan = b.finish().expect("valid tree");
/// assert_eq!(plan.node_count(), 3);
/// ```
pub struct PlanCapture<'a, T> {
    nodes: Vec<CaptureNode<'a, T>>,
    root: Option<NodeId>,
}

impl<T> Default for PlanCapture<'_, T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Captures an executable combinator plan, using the returned node as the root.
///
/// The closure records structure (and real leaf futures) through
/// [`PlanCapture`] and returns the root node; validation runs before the plan
/// is returned, so structural errors fail at capture time rather than at
/// execution.
///
/// ```
/// use asupersync::plan::execute::capture;
///
/// let plan = capture(|p| {
///     let a = p.leaf(async { 1u32 });
///     let b = p.leaf(async { 2u32 });
///     p.join([a, b])
/// })
/// .expect("captured plan should validate");
/// assert_eq!(plan.node_count(), 3);
/// ```
pub fn capture<'a, T, F>(build: F) -> Result<ExecPlan<'a, T>, PlanExecError>
where
    F: FnOnce(&mut PlanCapture<'a, T>) -> NodeId,
{
    let mut builder = PlanCapture::new();
    let root = build(&mut builder);
    builder.set_root(root);
    builder.finish()
}

impl<'a, T> PlanCapture<'a, T> {
    /// Creates an empty capture builder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            root: None,
        }
    }

    fn push(&mut self, node: CaptureNode<'a, T>) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        id
    }

    /// Captures a leaf future with an auto-generated label.
    pub fn leaf<F>(&mut self, fut: F) -> NodeId
    where
        F: Future<Output = T> + 'a,
    {
        let label = format!("leaf{}", self.nodes.len());
        self.push(CaptureNode::Leaf {
            label,
            fut: Box::pin(fut),
        })
    }

    /// Captures a leaf future with an explicit label (used by debug/structure).
    pub fn labeled_leaf<F>(&mut self, label: impl Into<String>, fut: F) -> NodeId
    where
        F: Future<Output = T> + 'a,
    {
        self.push(CaptureNode::Leaf {
            label: label.into(),
            fut: Box::pin(fut),
        })
    }

    /// Captures a lazily polled leaf whose result may be shared by branches.
    ///
    /// The returned id may occur more than once, including in the same join.
    /// All references drive one producer; after it completes, each use receives
    /// a clone of the cached result. Dropping one reference does not cancel
    /// surviving references. Dropping the last reference drops a pending
    /// producer, without protocol cancellation or asynchronous draining.
    ///
    /// Sharing is explicit: ordinary [leaves](Self::leaf) and interior nodes
    /// still reject repeated references. Only this opt-in API requires
    /// `T: Clone`; neither the producer nor its result needs to be `Send`.
    ///
    /// Certified capture preserves the number of references and does not apply
    /// `DedupRaceJoin`: factoring a pending shared producer across a race can
    /// change which residual branch wins.
    ///
    /// ```
    /// use asupersync::plan::execute::capture;
    ///
    /// let plan = capture(|p| {
    ///     let shared = p.shared_leaf(async { 7u32 });
    ///     p.join([shared, shared])
    /// }).expect("explicit sharing is valid");
    /// // Executing this plan returns Vector([7, 7]) from one producer.
    /// assert_eq!(plan.node_count(), 2);
    /// ```
    pub fn shared_leaf<F>(&mut self, fut: F) -> NodeId
    where
        F: Future<Output = T> + 'a,
        T: Clone + 'a,
    {
        let label = format!("leaf{}", self.nodes.len());
        self.labeled_shared_leaf(label, fut)
    }

    /// Captures a shared leaf with an explicit debug/structure label.
    ///
    /// See [`Self::shared_leaf`] for polling, cloning, and drop semantics.
    pub fn labeled_shared_leaf<F>(&mut self, label: impl Into<String>, fut: F) -> NodeId
    where
        F: Future<Output = T> + 'a,
        T: Clone + 'a,
    {
        self.push(CaptureNode::SharedLeaf {
            label: label.into(),
            leaf: SharedLeaf {
                source: Rc::new(MemoizedLeaf {
                    state: RefCell::new(SharedLeafState {
                        source: Some(Box::pin(fut)),
                        value: None,
                    }),
                    clone_value: T::clone,
                }),
            },
        })
    }

    /// Captures a `join` over all children (waits for all, aggregates in order).
    pub fn join(&mut self, children: impl IntoIterator<Item = NodeId>) -> NodeId {
        self.push(CaptureNode::Join(children.into_iter().collect()))
    }

    /// Captures a `race` over all children (first to complete wins, losers drop).
    pub fn race(&mut self, children: impl IntoIterator<Item = NodeId>) -> NodeId {
        self.push(CaptureNode::Race(children.into_iter().collect()))
    }

    /// Captures a `timeout` wrapping a single child.
    pub fn timeout(&mut self, child: NodeId, duration: Duration) -> NodeId {
        self.push(CaptureNode::Timeout { child, duration })
    }

    /// Captures a `first_ok`: the first observed completion whose scalar value
    /// satisfies `is_success`. Ready ties are resolved in input order.
    ///
    /// An unsuccessful scalar is discarded without waiting for other children.
    /// A child execution error or an aggregate value fails the node immediately.
    /// Remaining futures are dropped when a result is selected; they are not
    /// protocol-cancelled or asynchronously drained.
    pub fn first_ok<P>(
        &mut self,
        children: impl IntoIterator<Item = NodeId>,
        is_success: P,
    ) -> NodeId
    where
        P: Fn(&T) -> bool + Send + Sync + 'static,
    {
        self.push(CaptureNode::FirstOk {
            children: children.into_iter().collect(),
            is_success: Arc::new(is_success),
        })
    }

    /// Captures a `quorum`: succeeds once `required` children satisfy `is_success`.
    ///
    /// Selects the first `required` successful scalar completions and returns
    /// those values in input order. Ready ties are resolved in input order.
    /// Fails as soon as the remaining children cannot meet the threshold, or a
    /// child returns an execution error or an aggregate value. Remaining
    /// futures are dropped, not protocol-cancelled or asynchronously drained.
    pub fn quorum<P>(
        &mut self,
        children: impl IntoIterator<Item = NodeId>,
        required: usize,
        is_success: P,
    ) -> NodeId
    where
        P: Fn(&T) -> bool + Send + Sync + 'static,
    {
        self.push(CaptureNode::Quorum {
            children: children.into_iter().collect(),
            required,
            is_success: Arc::new(is_success),
        })
    }

    /// Sets the root node returned by the capture closure.
    pub fn set_root(&mut self, root: NodeId) {
        self.root = Some(root);
    }

    /// Validates structure and finalizes the executable plan.
    ///
    /// Validation checks: a root is set, every referenced child id precedes its
    /// parent in the append-only builder, no
    /// `join`/`race`/`first_ok`/`quorum` node is childless, every `quorum`
    /// threshold is in `1..=children`, and repeated references point only to
    /// explicit shared leaves. Ordinary leaves and interior nodes stay unique.
    pub fn finish(self) -> Result<ExecPlan<'a, T>, PlanExecError> {
        let Some(root) = self.root else {
            return Err(PlanExecError::MissingRoot);
        };

        let mut ref_count = vec![0usize; self.nodes.len()];
        for (idx, node) in self.nodes.iter().enumerate() {
            let parent = NodeId(idx);
            match node {
                CaptureNode::Leaf { .. } | CaptureNode::SharedLeaf { .. } => {}
                CaptureNode::Join(children)
                | CaptureNode::Race(children)
                | CaptureNode::FirstOk { children, .. } => {
                    if children.is_empty() {
                        return Err(PlanExecError::EmptyChildren { parent });
                    }
                    for &c in children {
                        bump_ref(&mut ref_count, &self.nodes, parent, c)?;
                    }
                }
                CaptureNode::Quorum {
                    children, required, ..
                } => {
                    if children.is_empty() {
                        return Err(PlanExecError::EmptyChildren { parent });
                    }
                    if *required == 0 || *required > children.len() {
                        return Err(PlanExecError::InvalidQuorum {
                            parent,
                            required: *required,
                            available: children.len(),
                        });
                    }
                    for &c in children {
                        bump_ref(&mut ref_count, &self.nodes, parent, c)?;
                    }
                }
                CaptureNode::Timeout { child, .. } => {
                    bump_ref(&mut ref_count, &self.nodes, parent, *child)?;
                }
            }
        }

        if root.index() >= self.nodes.len() {
            return Err(PlanExecError::MissingChild {
                parent: root,
                child: root,
            });
        }

        Ok(ExecPlan {
            nodes: self.nodes,
            root,
        })
    }
}

fn bump_ref<T>(
    ref_count: &mut [usize],
    nodes: &[CaptureNode<'_, T>],
    parent: NodeId,
    child: NodeId,
) -> Result<(), PlanExecError> {
    // A legitimate child was captured before its parent. An index borrowed
    // from another builder can otherwise create a self-edge or a forward edge
    // which becomes a cycle once more nodes are appended. Reference counts
    // alone do not detect a cycle whose nodes each have exactly one parent.
    if child.index() >= parent.index() {
        return Err(PlanExecError::MissingChild { parent, child });
    }
    let slot = ref_count
        .get_mut(child.index())
        .ok_or(PlanExecError::MissingChild { parent, child })?;
    *slot += 1;
    if *slot > 1 && !matches!(&nodes[child.index()], CaptureNode::SharedLeaf { .. }) {
        return Err(PlanExecError::SharedNode { node: child });
    }
    Ok(())
}

/// A validated, executable captured plan.
///
/// Build one with [`capture`] or [`PlanCapture::finish`], then run it with
/// [`ExecPlan::execute`] (or the typed [`execute_scalar`](ExecPlan::execute_scalar)
/// / [`execute_all`](ExecPlan::execute_all) helpers).
pub struct ExecPlan<'a, T> {
    nodes: Vec<CaptureNode<'a, T>>,
    root: NodeId,
}

/// An owned execution tree. Ordinary futures are disjoint; explicit shared
/// leaves retain references to their single producer and cached result.
enum OwnedNode<'a, T> {
    Leaf(BoxFut<'a, T>),
    SharedLeaf(SharedLeafFuture<'a, T>),
    Join(Vec<OwnedNode<'a, T>>),
    Race(Vec<OwnedNode<'a, T>>),
    Timeout {
        child: Box<OwnedNode<'a, T>>,
        duration: Duration,
        node: NodeId,
    },
    FirstOk {
        children: Vec<OwnedNode<'a, T>>,
        is_success: SuccessPred<T>,
        node: NodeId,
    },
    Quorum {
        children: Vec<OwnedNode<'a, T>>,
        required: usize,
        is_success: SuccessPred<T>,
        node: NodeId,
    },
}

enum LeafSlot<'a, T> {
    Unique(Option<BoxFut<'a, T>>),
    Shared(SharedLeaf<'a, T>),
}

impl<'a, T> ExecPlan<'a, T> {
    /// Returns the number of nodes in the plan.
    #[inline]
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Re-emits the structural [`PlanDag`] for the rewrite engine.
    ///
    /// Leaves, joins, races, and timeouts map onto [`super::PlanNode`].
    /// Repeated references to one shared leaf retain the same `PlanId`.
    /// `first_ok`/`quorum` have no structural node yet, so this returns
    /// [`PlanExecError::NotRepresentable`] when one is present.
    pub fn try_structure(&self) -> Result<PlanDag, PlanExecError> {
        let mut dag = PlanDag::new();
        let mut mapping = vec![None; self.nodes.len()];
        let root = self.structure_from(self.root, &mut dag, &mut mapping)?;
        dag.set_root(root);
        Ok(dag)
    }

    fn structure_from(
        &self,
        id: NodeId,
        dag: &mut PlanDag,
        mapping: &mut [Option<PlanId>],
    ) -> Result<PlanId, PlanExecError> {
        if let Some(existing) = mapping[id.index()] {
            return Ok(existing);
        }
        let plan_id = match &self.nodes[id.index()] {
            CaptureNode::Leaf { label, .. } | CaptureNode::SharedLeaf { label, .. } => {
                dag.leaf(label.clone())
            }
            CaptureNode::Join(children) => {
                let mapped = self.structure_children(children, dag, mapping)?;
                dag.join(mapped)
            }
            CaptureNode::Race(children) => {
                let mapped = self.structure_children(children, dag, mapping)?;
                dag.race(mapped)
            }
            CaptureNode::Timeout { child, duration } => {
                let mapped = self.structure_from(*child, dag, mapping)?;
                dag.timeout(mapped, *duration)
            }
            CaptureNode::FirstOk { .. } | CaptureNode::Quorum { .. } => {
                return Err(PlanExecError::NotRepresentable { node: id });
            }
        };
        mapping[id.index()] = Some(plan_id);
        Ok(plan_id)
    }

    fn structure_children(
        &self,
        children: &[NodeId],
        dag: &mut PlanDag,
        mapping: &mut [Option<PlanId>],
    ) -> Result<Vec<PlanId>, PlanExecError> {
        children
            .iter()
            .map(|&c| self.structure_from(c, dag, mapping))
            .collect()
    }

    fn into_owned(mut self) -> OwnedNode<'a, T> {
        // Validation guarantees unique ordinary nodes and in-range ids.
        // Shared templates stay in their slots until every reference has been
        // built; the slots then drop before execution begins.
        let mut slots: Vec<Option<CaptureNode<'a, T>>> = self.nodes.drain(..).map(Some).collect();
        take_owned(&mut slots, self.root)
    }

    /// Consumes the plan into (structural [`PlanDag`], leaf futures indexed
    /// densely, map from each leaf's `PlanId` to its leaf-store index).
    ///
    /// Only called after [`Self::try_structure`] confirms representability, so
    /// no `first_ok`/`quorum` node is ever encountered. The leaf-store index is
    /// stable across rewrites (rewrites preserve leaf `PlanId`s), which is what
    /// lets [`owned_from_dag`] re-associate the real futures afterward.
    fn dismantle(self) -> (PlanDag, Vec<LeafSlot<'a, T>>, DetHashMap<PlanId, usize>) {
        let mut slots: Vec<Option<CaptureNode<'a, T>>> = self.nodes.into_iter().map(Some).collect();
        let mut mapping = vec![None; slots.len()];
        let mut dag = PlanDag::new();
        let mut leaf_store = Vec::new();
        let mut leaf_pid_to_idx = DetHashMap::default();
        let root = dismantle_node(
            &mut slots,
            self.root,
            &mut dag,
            &mut leaf_store,
            &mut leaf_pid_to_idx,
            &mut mapping,
        );
        dag.set_root(root);
        (dag, leaf_store, leaf_pid_to_idx)
    }

    /// Executes the captured plan, reusing the real combinator internals.
    ///
    /// The result is the typed [`PlanValue<T>`] of the root node. See the
    /// module docs for the per-kind semantics and the equivalence guarantee.
    ///
    /// The returned future is intentionally `!Send`: like the `join!`/`race!`
    /// macro expansions it drives, it runs the captured combinators inline in a
    /// single task, so the leaf slots need not be `Send` (a captured plan may
    /// hold `Rc`-bearing leaf futures).
    #[allow(clippy::future_not_send)]
    pub async fn execute<Caps>(self, cx: &Cx<Caps>) -> Result<PlanValue<T>, PlanExecError>
    where
        Caps: cap::HasTime,
        T: 'a,
    {
        let owned = self.into_owned();
        eval(owned, cx).await
    }

    /// Executes and extracts a single scalar (errors if the root aggregates).
    #[allow(clippy::future_not_send)] // inline single-task driver; see `execute`
    pub async fn execute_scalar<Caps>(self, cx: &Cx<Caps>) -> Result<T, PlanExecError>
    where
        Caps: cap::HasTime,
        T: 'a,
    {
        self.execute(cx).await?.into_scalar()
    }

    /// Executes and extracts ordered values (errors if the root is single-winner).
    #[allow(clippy::future_not_send)] // inline single-task driver; see `execute`
    pub async fn execute_all<Caps>(self, cx: &Cx<Caps>) -> Result<Vec<T>, PlanExecError>
    where
        Caps: cap::HasTime,
        T: 'a,
    {
        self.execute(cx).await?.into_vector()
    }
}

fn take_owned<'a, T>(slots: &mut [Option<CaptureNode<'a, T>>], id: NodeId) -> OwnedNode<'a, T> {
    if let Some(CaptureNode::SharedLeaf { leaf, .. }) = &slots[id.index()] {
        return OwnedNode::SharedLeaf(leaf.subscribe());
    }
    let node = slots[id.index()]
        .take()
        .expect("validated plan: each ordinary node is taken exactly once");
    match node {
        CaptureNode::Leaf { fut, .. } => OwnedNode::Leaf(fut),
        CaptureNode::SharedLeaf { .. } => unreachable!("shared templates stay in their slots"),
        CaptureNode::Join(children) => {
            OwnedNode::Join(children.into_iter().map(|c| take_owned(slots, c)).collect())
        }
        CaptureNode::Race(children) => {
            OwnedNode::Race(children.into_iter().map(|c| take_owned(slots, c)).collect())
        }
        CaptureNode::Timeout { child, duration } => OwnedNode::Timeout {
            child: Box::new(take_owned(slots, child)),
            duration,
            node: id,
        },
        CaptureNode::FirstOk {
            children,
            is_success,
        } => OwnedNode::FirstOk {
            children: children.into_iter().map(|c| take_owned(slots, c)).collect(),
            is_success,
            node: id,
        },
        CaptureNode::Quorum {
            children,
            required,
            is_success,
        } => OwnedNode::Quorum {
            children: children.into_iter().map(|c| take_owned(slots, c)).collect(),
            required,
            is_success,
            node: id,
        },
    }
}

fn dismantle_node<'a, T>(
    slots: &mut [Option<CaptureNode<'a, T>>],
    id: NodeId,
    dag: &mut PlanDag,
    leaf_store: &mut Vec<LeafSlot<'a, T>>,
    leaf_pid_to_idx: &mut DetHashMap<PlanId, usize>,
    mapping: &mut [Option<PlanId>],
) -> PlanId {
    if let Some(existing) = mapping[id.index()] {
        return existing;
    }
    let node = slots[id.index()]
        .take()
        .expect("validated representable plan: each node is stored exactly once");
    let plan_id = match node {
        CaptureNode::Leaf { label, fut } => {
            let pid = dag.leaf(label);
            let idx = leaf_store.len();
            leaf_store.push(LeafSlot::Unique(Some(fut)));
            leaf_pid_to_idx.insert(pid, idx);
            pid
        }
        CaptureNode::SharedLeaf { label, leaf } => {
            let pid = dag.leaf(label);
            let idx = leaf_store.len();
            leaf_store.push(LeafSlot::Shared(leaf));
            leaf_pid_to_idx.insert(pid, idx);
            pid
        }
        CaptureNode::Join(children) => {
            let mut kids = Vec::with_capacity(children.len());
            for c in children {
                kids.push(dismantle_node(
                    slots, c, dag, leaf_store, leaf_pid_to_idx, mapping,
                ));
            }
            dag.join(kids)
        }
        CaptureNode::Race(children) => {
            let mut kids = Vec::with_capacity(children.len());
            for c in children {
                kids.push(dismantle_node(
                    slots, c, dag, leaf_store, leaf_pid_to_idx, mapping,
                ));
            }
            dag.race(kids)
        }
        CaptureNode::Timeout { child, duration } => {
            let c = dismantle_node(slots, child, dag, leaf_store, leaf_pid_to_idx, mapping);
            dag.timeout(c, duration)
        }
        CaptureNode::FirstOk { .. } | CaptureNode::Quorum { .. } => {
            unreachable!("dismantle runs only after try_structure confirms representability")
        }
    };
    mapping[id.index()] = Some(plan_id);
    plan_id
}

type EvalFut<'b, T> = Pin<Box<dyn Future<Output = Result<PlanValue<T>, PlanExecError>> + 'b>>;

fn eval<'a, 'b, T, Caps>(node: OwnedNode<'a, T>, cx: &'b Cx<Caps>) -> EvalFut<'b, T>
where
    'a: 'b,
    T: 'a,
    Caps: cap::HasTime,
{
    Box::pin(async move {
        match node {
            OwnedNode::Leaf(fut) => Ok(PlanValue::Scalar(fut.await)),
            OwnedNode::SharedLeaf(fut) => Ok(PlanValue::Scalar(fut.await)),

            OwnedNode::Join(children) => {
                // Mirror the `join!` macro: pin each child once, poll every
                // not-yet-ready branch on each wake, aggregate in input order.
                let futs: Vec<EvalFut<'b, T>> = children.into_iter().map(|c| eval(c, cx)).collect();
                let results = drive_all(futs).await;
                let mut flat = Vec::new();
                for r in results {
                    flat.extend(r?.into_flat());
                }
                Ok(PlanValue::Vector(flat))
            }

            OwnedNode::Race(children) => {
                // Reuse the exact race engine `Cx::race` uses: `SelectAll`
                // resolves to the first ready branch and drops (cancels) losers.
                let futs: Vec<EvalFut<'b, T>> = children.into_iter().map(|c| eval(c, cx)).collect();
                match SelectAll::new(futs).await {
                    Ok((inner, _idx)) => inner,
                    Err(_) => Err(PlanExecError::RaceProducedNothing),
                }
            }

            OwnedNode::Timeout {
                child,
                duration,
                node,
            } => {
                // Reuse `crate::time::timeout`; on elapse the child is dropped.
                let child_fut = eval(*child, cx);
                let now = cx.now();
                match crate::time::timeout(now, duration, child_fut).await {
                    Ok(inner) => inner,
                    Err(_elapsed) => Err(PlanExecError::Timeout { node }),
                }
            }

            OwnedNode::FirstOk {
                children,
                is_success,
                node,
            } => {
                let futs: Vec<EvalFut<'b, T>> = children.into_iter().map(|c| eval(c, cx)).collect();
                let selected = drive_successes(futs, 1, &is_success).await?;
                if let Some(scalar) = selected.into_iter().next() {
                    Ok(PlanValue::Scalar(scalar))
                } else {
                    Err(PlanExecError::FirstOkExhausted { node })
                }
            }

            OwnedNode::Quorum {
                children,
                required,
                is_success,
                node,
            } => {
                let futs: Vec<EvalFut<'b, T>> = children.into_iter().map(|c| eval(c, cx)).collect();
                let wins = drive_successes(futs, required, &is_success).await?;
                if wins.len() == required {
                    Ok(PlanValue::Vector(wins))
                } else {
                    Err(PlanExecError::QuorumNotMet {
                        node,
                        achieved: wins.len(),
                        required,
                    })
                }
            }
        }
    })
}

/// Selects successful completions without waiting for unrelated pending work.
/// A short result means the threshold became impossible. Completed slots are
/// retired once, and selected values are returned in their original input
/// order. As with the captured race, remaining futures are dropped on return;
/// this inline interpreter has no child cancellation contexts to drain.
#[allow(clippy::future_not_send)] // inline single-task driver; see `ExecPlan::execute`
async fn drive_successes<'f, T>(
    futs: Vec<EvalFut<'f, T>>,
    required: usize,
    is_success: &SuccessPred<T>,
) -> Result<Vec<T>, PlanExecError> {
    let mut remaining = futs.len();
    let mut futs: Vec<_> = futs.into_iter().map(Some).collect();
    let mut selected = Vec::new();
    poll_fn(|task_cx| {
        for (index, slot) in futs.iter_mut().enumerate() {
            let Some(fut) = slot.as_mut() else {
                continue;
            };
            let Poll::Ready(result) = fut.as_mut().poll(task_cx) else {
                continue;
            };
            // Do not poll a completed branch again, even while another branch
            // remains pending across several executor turns.
            *slot = None;
            remaining -= 1;
            let scalar = match result.and_then(PlanValue::into_scalar) {
                Ok(scalar) => scalar,
                Err(error) => return Poll::Ready(Err(error)),
            };
            if is_success(&scalar) {
                selected.push((index, scalar));
            }
            if selected.len() == required || selected.len() + remaining < required {
                return Poll::Ready(Ok(()));
            }
        }
        Poll::Pending
    })
    .await?;
    selected.sort_unstable_by_key(|(index, _)| *index);
    Ok(selected.into_iter().map(|(_, value)| value).collect())
}

/// Drives every future concurrently within one task and collects results in
/// input order. This is the `join!` macro's concurrent `poll_fn` discipline,
/// lifted to a runtime-sized `Vec` (each branch is already pinned as a
/// `BoxFut`, so a `Pending` branch never starves the others).
#[allow(clippy::future_not_send)] // inline single-task driver; see `ExecPlan::execute`
async fn drive_all<'f, R>(mut futs: Vec<Pin<Box<dyn Future<Output = R> + 'f>>>) -> Vec<R> {
    let mut outs: Vec<Option<R>> = (0..futs.len()).map(|_| None).collect();
    poll_fn(|task_cx| {
        let mut pending = false;
        for (i, fut) in futs.iter_mut().enumerate() {
            if outs[i].is_none() {
                match fut.as_mut().poll(task_cx) {
                    Poll::Ready(v) => outs[i] = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outs.into_iter()
        .map(|o| o.expect("drive_all resolved only after every branch was Ready"))
        .collect()
}

// ---------------------------------------------------------------------------
// Certified rewrite application (tjrmwz.2)
//
// The fail-closed ladder: capture (I1) -> structural PlanDag -> conservative
// certified rewrite (the e-graph engine, which already verifies side-conditions
// per rule) -> leaf-conservation guard -> execute the rewritten DAG, OR run the
// original plan unchanged. Optimization is *always* optional: the rewrite never
// turns into a hard error, only a logged fallback. The certificate is always
// surfaced.
// ---------------------------------------------------------------------------

/// The rule menu permitted for executable capture. The policy further gates
/// which rules fire (e.g. conservative capture disables commutativity).
///
/// DedupRaceJoin is excluded under every policy. Factoring a shared pending
/// producer out of a race lets the residual race select a winner before that
/// producer completes; the original branches cannot complete until then.
/// Structural side conditions do not establish equivalent winner timing, and
/// factoring also changes the number of user-defined result clones.
///
/// RaceAssoc is also excluded: nested SelectAll instances rotate independent
/// polling cursors after Pending. Flattening them can change the next winner.
const REWRITE_RULE_MENU: [RewriteRule; 4] = [
    RewriteRule::JoinAssoc,
    RewriteRule::JoinCommute,
    RewriteRule::RaceCommute,
    RewriteRule::TimeoutMin,
];

/// Outcome of [`capture_optimized`]: the executed value plus the machine-checkable
/// certificate describing the rewrite that was attempted.
#[derive(Debug)]
pub struct OptimizedExecution<T> {
    /// The root value — from the rewritten plan when `rewritten`, else the original.
    pub value: PlanValue<T>,
    /// The versioned rewrite certificate. `None` only when the plan has no
    /// structural IR (it contains `first_ok`/`quorum`); otherwise present and
    /// `is_identity()` when no rule fired.
    pub certificate: Option<RewriteCertificate>,
    /// Whether the *rewritten* DAG was executed (vs. the fail-closed fallback).
    pub rewritten: bool,
    /// Rules that fired during rewriting, in order.
    pub fired_rules: Vec<RewriteRule>,
    /// Why the original (unrewritten) plan ran, when it did.
    pub fallback_reason: Option<String>,
}

/// Captures a plan, applies the conservative *certified* rewrite pass, and
/// executes the result.
///
/// Falls closed to the original plan (never erroring on the optimization itself)
/// whenever the rewrite is absent, unverifiable, or not execution-safe. The
/// certificate is always surfaced.
///
/// Fail-closed conditions (each runs the original plan with a logged reason):
/// * the plan contains `first_ok`/`quorum` (no structural rewrite IR);
/// * no conservative rule fired (identity certificate);
/// * the rewritten DAG fails structural validation;
/// * replay under the requested policy fails to reproduce the exact rewritten DAG; or
/// * the rewrite changes a leaf's reference count, duplicates an ordinary
///   future, or shares an interior node (the execution-safety contract).
///
/// Shared leaves retain one producer and the same number of references. Each
/// completed reference receives one clone of the cached result.
/// Race/join factoring is excluded even when the policy permits distributivity:
/// moving a pending producer across a race can change its observed winner.
/// Nested races also retain their independent polling cursors: flattening can
/// select a different ready branch after an earlier Pending poll.
///
/// This is the conservative front door; [`capture_optimized_with_policy`] runs
/// the same certified ladder under a caller-chosen [`RewritePolicy`].
#[allow(clippy::future_not_send)] // inline single-task driver; see `ExecPlan::execute`
pub async fn capture_optimized<'a, T, Caps, F>(
    cx: &Cx<Caps>,
    build: F,
) -> Result<OptimizedExecution<T>, PlanExecError>
where
    F: FnOnce(&mut PlanCapture<'a, T>) -> NodeId,
    Caps: cap::HasTime,
    T: 'a,
{
    capture_optimized_with_policy(cx, build, RewritePolicy::conservative()).await
}

/// Runs the certified-rewrite ladder under an explicit [`RewritePolicy`].
///
/// Captures a plan, executes the rewritten DAG when (and only when) it is
/// verified and execution-safe, and otherwise fails closed to the original plan.
/// The fail-closed ladder is identical to [`capture_optimized`]; only the policy
/// offered to the engine changes. Use [`RewritePolicy::conservative`] for the
/// outcome-preserving default and [`RewritePolicy::assume_all`] for the
/// aggressive policy.
///
/// ## Why the aggressive policy stays gated: it can reorder outcomes
///
/// `assume_all()` is **not** outcome-preserving, even through [`capture`]. It
/// agrees with `conservative()` only while no rewrite perturbs a node's child
/// order. Ordinary tree capture's structuring DFS gives siblings ascending
/// `PlanId`s, but shared leaves may reuse an earlier id in a later branch,
/// allowing commutativity to fire immediately. `DedupRaceJoin` is excluded
/// from executable capture under every policy because factoring a pending
/// shared producer can change race winner timing and result-clone counts.
///
/// Even on an ordinary tree, a node-replacing rewrite — `TimeoutMin` collapsing
/// a nested timeout, or `JoinAssoc` flattening a subtree — pushes a
/// *fresh, higher-id*
/// node in place of a child. If that child has a `Join`/`Race` parent, the
/// parent's children are now out of order, and under `assume_all()` the
/// commutativity rule then canonicalizes them. Re-ordering a `Join`'s children
/// permutes its aggregated value; re-ordering a `Race`'s children can change the
/// index-0 winner outright. So the aggressive policy can change observable
/// outcomes on ordinary captured plans, which is exactly why it is feature-/
/// gate-guarded behind the I3 differential equivalence gate (tjrmwz.3) and never
/// defaults on. The `conservative()` path forbids commutativity entirely and so
/// is order-stable. See the
/// `plan_capture_optimized_policy_invariance_contract` integration test for the
/// reproducing fixtures (a `Join` permutation and a `Race` winner change).
#[allow(clippy::future_not_send)] // inline single-task driver; see `ExecPlan::execute`
pub async fn capture_optimized_with_policy<'a, T, Caps, F>(
    cx: &Cx<Caps>,
    build: F,
    policy: RewritePolicy,
) -> Result<OptimizedExecution<T>, PlanExecError>
where
    F: FnOnce(&mut PlanCapture<'a, T>) -> NodeId,
    Caps: cap::HasTime,
    T: 'a,
{
    // Label the fail-closed reason after the active policy so the logged reason
    // names the pass that declined to rewrite (preserves the conservative text).
    let policy_label = if policy == RewritePolicy::conservative() {
        "conservative"
    } else if policy == RewritePolicy::assume_all() {
        "aggressive"
    } else {
        "requested-policy"
    };

    let plan = capture(build)?;

    // Plans with first_ok/quorum have no structural IR: execute directly.
    match plan.try_structure() {
        Ok(_) => {}
        Err(PlanExecError::NotRepresentable { .. }) => {
            let value = plan.execute(cx).await?;
            return Ok(OptimizedExecution {
                value,
                certificate: None,
                rewritten: false,
                fired_rules: Vec::new(),
                fallback_reason: Some(
                    "plan contains first_ok/quorum; no structural rewrite IR".to_string(),
                ),
            });
        }
        Err(e) => return Err(e),
    }

    // Dismantle into (original structure, leaf futures by index, leaf-PlanId map).
    let (original_dag, mut leaf_store, leaf_pid_to_idx) = plan.dismantle();

    let mut rewritten_dag = original_dag.clone();
    let (report, certificate) = rewritten_dag.apply_rewrites_certified(policy, &REWRITE_RULE_MENU);
    let fired_rules: Vec<RewriteRule> = report.steps().iter().map(|step| step.rule).collect();

    // Decide the execution path, fail-closed.
    let (exec_dag, rewritten, fallback_reason) = if report.is_empty() {
        (
            &original_dag,
            false,
            Some(format!("no {policy_label} rewrite applied")),
        )
    } else if rewritten_dag.validate().is_err() {
        (
            &original_dag,
            false,
            Some("rewritten plan failed structural validation; ran original".to_string()),
        )
    } else if let Err(error) =
        super::certificate::verify_transition(&certificate, policy, &original_dag, &rewritten_dag)
    {
        (
            &original_dag,
            false,
            Some(format!(
                "rewrite certificate failed replay ({error:?}); ran original"
            )),
        )
    } else if leaves_conserved(&original_dag, &rewritten_dag, &leaf_pid_to_idx, &leaf_store) {
        (&rewritten_dag, true, None)
    } else {
        (
            &original_dag,
            false,
            Some(
                "rewrite not leaf-conserving (a one-shot leaf would be duplicated or dropped); ran original"
                    .to_string(),
            ),
        )
    };

    let root = exec_dag.root().ok_or(PlanExecError::MissingRoot)?;
    let owned = owned_from_dag(exec_dag, root, &mut leaf_store, &leaf_pid_to_idx)?;
    // Templates must not keep a pending producer alive after its final
    // executable reference is dropped by a winning race branch.
    drop(leaf_store);
    let value = eval(owned, cx).await?;

    Ok(OptimizedExecution {
        value,
        certificate: Some(certificate),
        rewritten,
        fired_rules,
        fallback_reason,
    })
}

/// Requires the same reachable leaf set and per-leaf reference counts before
/// and after rewriting. Only explicit shared leaves may recur; interior nodes
/// and ordinary futures remain unique. Counting references prevents rewrites
/// from adding or removing shared subscribers; only completed subscribers call
/// the shared result's user-defined Clone implementation.
fn leaves_conserved<T>(
    original: &PlanDag,
    rewritten: &PlanDag,
    leaf_pid_to_idx: &DetHashMap<PlanId, usize>,
    leaf_store: &[LeafSlot<'_, T>],
) -> bool {
    let (Some(original_root), Some(rewritten_root)) = (original.root(), rewritten.root()) else {
        return false;
    };
    let mut original_seen = DetHashSet::default();
    let mut rewritten_seen = DetHashSet::default();
    let mut original_leaves = Vec::new();
    let mut rewritten_leaves = Vec::new();
    if !collect_tree_leaves(
        original,
        original_root,
        &mut original_seen,
        &mut original_leaves,
        leaf_pid_to_idx,
        leaf_store,
    ) || !collect_tree_leaves(
        rewritten,
        rewritten_root,
        &mut rewritten_seen,
        &mut rewritten_leaves,
        leaf_pid_to_idx,
        leaf_store,
    ) {
        return false;
    }
    original_leaves.sort_unstable();
    rewritten_leaves.sort_unstable();
    original_leaves == rewritten_leaves
}

fn collect_tree_leaves<T>(
    dag: &PlanDag,
    id: PlanId,
    seen: &mut DetHashSet<PlanId>,
    leaf_indices: &mut Vec<usize>,
    leaf_pid_to_idx: &DetHashMap<PlanId, usize>,
    leaf_store: &[LeafSlot<'_, T>],
) -> bool {
    let first_visit = seen.insert(id);
    match dag.node(id) {
        None => false,
        Some(PlanNode::Leaf { .. }) => match leaf_pid_to_idx.get(&id) {
            Some(&idx) => {
                let allowed = match leaf_store.get(idx) {
                    Some(LeafSlot::Unique(_)) => first_visit,
                    Some(LeafSlot::Shared(_)) => true,
                    None => false,
                };
                if allowed {
                    leaf_indices.push(idx);
                }
                allowed
            }
            None => false,
        },
        Some(PlanNode::Join { children } | PlanNode::Race { children }) => {
            first_visit
                && children.iter().all(|&c| {
                    collect_tree_leaves(dag, c, seen, leaf_indices, leaf_pid_to_idx, leaf_store)
                })
        }
        Some(PlanNode::Timeout { child, .. }) => {
            first_visit
                && collect_tree_leaves(dag, *child, seen, leaf_indices, leaf_pid_to_idx, leaf_store)
        }
    }
}

/// Rebuilds an owned execution tree from a (possibly rewritten) [`PlanDag`],
/// moving ordinary futures and subscribing to shared leaves by their PlanId.
/// Reuses the single [`eval`] engine — no second interpreter.
fn owned_from_dag<'a, T>(
    dag: &PlanDag,
    id: PlanId,
    leaf_store: &mut [LeafSlot<'a, T>],
    leaf_pid_to_idx: &DetHashMap<PlanId, usize>,
) -> Result<OwnedNode<'a, T>, PlanExecError> {
    let node = NodeId(id.index());
    match dag.node(id).ok_or(PlanExecError::MissingChild {
        parent: node,
        child: node,
    })? {
        PlanNode::Leaf { .. } => {
            let idx = *leaf_pid_to_idx
                .get(&id)
                .ok_or(PlanExecError::MissingChild {
                    parent: node,
                    child: node,
                })?;
            match &mut leaf_store[idx] {
                LeafSlot::Unique(fut) => {
                    let fut = fut.take().ok_or(PlanExecError::SharedNode { node })?;
                    Ok(OwnedNode::Leaf(fut))
                }
                LeafSlot::Shared(leaf) => Ok(OwnedNode::SharedLeaf(leaf.subscribe())),
            }
        }
        PlanNode::Join { children } => {
            let mut kids = Vec::with_capacity(children.len());
            for &c in children {
                kids.push(owned_from_dag(dag, c, leaf_store, leaf_pid_to_idx)?);
            }
            Ok(OwnedNode::Join(kids))
        }
        PlanNode::Race { children } => {
            let mut kids = Vec::with_capacity(children.len());
            for &c in children {
                kids.push(owned_from_dag(dag, c, leaf_store, leaf_pid_to_idx)?);
            }
            Ok(OwnedNode::Race(kids))
        }
        PlanNode::Timeout { child, duration } => Ok(OwnedNode::Timeout {
            child: Box::new(owned_from_dag(dag, *child, leaf_store, leaf_pid_to_idx)?),
            duration: *duration,
            node,
        }),
    }
}
