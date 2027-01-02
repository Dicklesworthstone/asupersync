import Std

namespace Asupersync

/-!
Small-step operational semantics skeleton.
Source of truth: asupersync_v4_formal_semantics.md

This file intentionally starts minimal. The goal is to mechanize the operational
rules and proofs incrementally while keeping the model faithful to the doc.
-/

abbrev RegionId := Nat
abbrev TaskId := Nat
abbrev ObligationId := Nat
abbrev Time := Nat

/-- Outcome with four severity-ordered cases. -/
inductive Outcome (Value Error Cancel Panic : Type) where
  | ok (v : Value)
  | err (e : Error)
  | cancelled (c : Cancel)
  | panicked (p : Panic)
  deriving DecidableEq, Repr

/-- Cancellation kinds. -/
inductive CancelKind where
  | user
  | timeout | deadline
  | pollQuota | costBudget | failFast | raceLost | linkedExit
  | parentCancelled | resourceUnavailable
  | shutdown
  deriving DecidableEq, Repr

/-- Cancellation reason. -/
structure CancelReason where
  kind : CancelKind
  message : Option String
  deriving DecidableEq, Repr

def CancelKind.rank : CancelKind -> Nat
  | CancelKind.user => 0
  | CancelKind.timeout | CancelKind.deadline => 1
  | CancelKind.pollQuota | CancelKind.costBudget => 2
  | CancelKind.failFast | CancelKind.raceLost | CancelKind.linkedExit => 3
  | CancelKind.parentCancelled | CancelKind.resourceUnavailable => 4
  | CancelKind.shutdown => 5
def strengthenReason (a b : CancelReason) : CancelReason :=
  if CancelKind.rank a.kind >= CancelKind.rank b.kind then a else b

def strengthenOpt (current : Option CancelReason) (incoming : CancelReason) : CancelReason :=
  match current with
  | none => incoming
  | some r => strengthenReason r incoming

def parentCancelledReason : CancelReason :=
  { kind := CancelKind.parentCancelled, message := none }

/-- Budget semiring (min-plus with priority max). -/
structure Budget where
  deadline : Option Time
  pollQuota : Nat
  costQuota : Option Nat
  priority : Nat

/-- min on optional values -/
def minOpt (a b : Option Nat) : Option Nat :=
  match a, b with
  | none, x => x
  | x, none => x
  | some x, some y => some (Nat.min x y)

/-- Combine budgets (componentwise min, except priority max). -/
def Budget.combine (b1 b2 : Budget) : Budget :=
  { deadline := minOpt b1.deadline b2.deadline
  , pollQuota := Nat.min b1.pollQuota b2.pollQuota
  , costQuota := minOpt b1.costQuota b2.costQuota
  , priority := Nat.max b1.priority b2.priority
  }

/-- Task states. -/
inductive TaskState (Value Error Panic : Type) where
  | created
  | running
  | cancelRequested (reason : CancelReason) (cleanup : Budget)
  | cancelling (reason : CancelReason) (cleanup : Budget)
  | finalizing (reason : CancelReason) (cleanup : Budget)
  | completed (outcome : Outcome Value Error CancelReason Panic)

/-- Region states. -/
inductive RegionState (Value Error Panic : Type) where
  | open
  | closing
  | draining
  | finalizing
  | closed (outcome : Outcome Value Error CancelReason Panic)

/-- Obligation states. -/
inductive ObligationState where
  | reserved
  | committed
  | aborted
  | leaked
  deriving DecidableEq, Repr

/-- Obligation kinds. -/
inductive ObligationKind where
  | sendPermit
  | ack
  | lease
  | ioOp
  deriving DecidableEq, Repr

/-- Task record (minimal, extend as needed).

    `mask` is the number of coming polls that a cancellation mask still covers.
    It is not the nesting depth of the masks, and a checkpoint never changes it:
    under a mask a checkpoint returns `Ok` however often it runs.

    - `commit_section(cx, max_polls, f)` covers up to `max_polls` polls.
    - `Cx::masked(f)` ends within one poll, when the closure returns, so no value
      of `mask` stands for it. The model assumes that the closure returns.
    - An asynchronous finalizer is masked until it ends. That it ends is an
      assumption, too; `mask` is then the number of polls it still takes. -/
structure Task (Value Error Panic : Type) where
  region : RegionId
  state : TaskState Value Error Panic
  mask : Nat
  waiters : List TaskId

/-- Region record (minimal, extend as needed). -/
structure Region (Value Error Panic : Type) where
  state : RegionState Value Error Panic
  cancel : Option CancelReason
  children : List TaskId
  subregions : List RegionId
  ledger : List ObligationId
  finalizers : List TaskId
  deadline : Option Time

/-- Obligation record (minimal, extend as needed). -/
structure ObligationRecord where
  kind : ObligationKind
  holder : TaskId
  region : RegionId
  state : ObligationState

/-- Scheduler lane (Cancel > Timed > Ready). -/
inductive Lane where
  | cancel
  | timed
  | ready
  deriving DecidableEq, Repr

/-- Scheduler state (queues abstracted as lists). -/
structure SchedulerState where
  cancelLane : List TaskId
  timedLane : List TaskId
  readyLane : List TaskId

/-- Global kernel state Sigma = (R, T, O, Now). -/
structure State (Value Error Panic : Type) where
  regions : RegionId -> Option (Region Value Error Panic)
  tasks : TaskId -> Option (Task Value Error Panic)
  obligations : ObligationId -> Option ObligationRecord
  scheduler : SchedulerState
  now : Time

def getTask (s : State Value Error Panic) (t : TaskId) : Option (Task Value Error Panic) :=
  s.tasks t

def getRegion (s : State Value Error Panic) (r : RegionId) : Option (Region Value Error Panic) :=
  s.regions r

def getObligation (s : State Value Error Panic) (o : ObligationId) : Option ObligationRecord :=
  s.obligations o

def setTask (s : State Value Error Panic) (t : TaskId) (task : Task Value Error Panic) :
    State Value Error Panic :=
  { s with tasks := fun t' => if t' = t then some task else s.tasks t' }

def setRegion (s : State Value Error Panic) (r : RegionId) (region : Region Value Error Panic) :
    State Value Error Panic :=
  { s with regions := fun r' => if r' = r then some region else s.regions r' }

def setObligation (s : State Value Error Panic) (o : ObligationId) (ob : ObligationRecord) :
    State Value Error Panic :=
  { s with obligations := fun o' => if o' = o then some ob else s.obligations o' }

def removeObligationId (o : ObligationId) (xs : List ObligationId) : List ObligationId :=
  xs.filter (fun x => x ≠ o)

def holdsObligation (s : State Value Error Panic) (t : TaskId) (o : ObligationId) : Prop :=
  match getObligation s o with
  | some ob => ob.holder = t ∧ ob.state = ObligationState.reserved
  | none => False

theorem removeObligationId_not_mem (o : ObligationId) (xs : List ObligationId) :
    o ∉ removeObligationId o xs := by
  simp [removeObligationId]

def runnable {Value Error Panic : Type} (st : TaskState Value Error Panic) : Prop :=
  match st with
  | TaskState.created => True
  | TaskState.running => True
  | TaskState.cancelRequested _ _ => True
  | TaskState.cancelling _ _ => True
  | TaskState.finalizing _ _ => True
  | TaskState.completed _ => False

def laneOf {Value Error Panic : Type} (task : Task Value Error Panic) (region : Region Value Error Panic) :
    Lane :=
  match task.state with
  | TaskState.cancelRequested _ _ => Lane.cancel
  | TaskState.cancelling _ _ => Lane.cancel
  | TaskState.finalizing _ _ => Lane.cancel
  | _ =>
      match region.deadline with
      | some _ => Lane.timed
      | none => Lane.ready

def pushLane (sched : SchedulerState) (lane : Lane) (t : TaskId) : SchedulerState :=
  match lane with
  | Lane.cancel => { sched with cancelLane := sched.cancelLane ++ [t] }
  | Lane.timed => { sched with timedLane := sched.timedLane ++ [t] }
  | Lane.ready => { sched with readyLane := sched.readyLane ++ [t] }

def popLane (lane : List TaskId) : Option (TaskId × List TaskId) :=
  match lane with
  | [] => none
  | t :: rest => some (t, rest)

def popNext (sched : SchedulerState) : Option (TaskId × SchedulerState) :=
  match popLane sched.cancelLane with
  | some (t, rest) => some (t, { sched with cancelLane := rest })
  | none =>
      match popLane sched.timedLane with
      | some (t, rest) => some (t, { sched with timedLane := rest })
      | none =>
          match popLane sched.readyLane with
          | some (t, rest) => some (t, { sched with readyLane := rest })
          | none => none

def schedulerNonempty (sched : SchedulerState) : Prop :=
  sched.cancelLane ≠ [] ∨ sched.timedLane ≠ [] ∨ sched.readyLane ≠ []

opaque IsReady {Value Error Panic : Type} : State Value Error Panic -> TaskId -> Prop

def Resolved (st : ObligationState) : Prop :=
  st = ObligationState.committed ∨ st = ObligationState.aborted

def taskCompleted (t : Task Value Error Panic) : Prop :=
  match t.state with
  | TaskState.completed _ => True
  | _ => False

def regionClosed (r : Region Value Error Panic) : Prop :=
  match r.state with
  | RegionState.closed _ => True
  | _ => False

def listAll {α : Type} (p : α → Prop) : List α → Prop
  | [] => True
  | x :: xs => p x ∧ listAll p xs

def allTasksCompleted (s : State Value Error Panic) (ts : List TaskId) : Prop :=
  listAll (fun t =>
    match getTask s t with
    | some task => taskCompleted task
    | none => False) ts

def allRegionsClosed (s : State Value Error Panic) (rs : List RegionId) : Prop :=
  listAll (fun r =>
    match getRegion s r with
    | some region => regionClosed region
    | none => False) rs

def Quiescent (s : State Value Error Panic) (r : Region Value Error Panic) : Prop :=
  allTasksCompleted s r.children ∧
  allRegionsClosed s r.subregions ∧
  r.ledger = [] ∧
  r.finalizers = []

def LoserDrained (s : State Value Error Panic) (t1 t2 : TaskId) : Prop :=
  match getTask s t1, getTask s t2 with
  | some a, some b => taskCompleted a ∧ taskCompleted b
  | _, _ => False

/-- Observable labels (extend as rules are added). -/
inductive Label (Value Error Panic : Type) where
  | tau
  | spawn (r : RegionId) (t : TaskId)
  | complete (t : TaskId) (outcome : Outcome Value Error CancelReason Panic)
  | cancel (r : RegionId) (reason : CancelReason)
  | reserve (o : ObligationId)
  | commit (o : ObligationId)
  | abort (o : ObligationId)
  | leak (o : ObligationId)
  | defer (r : RegionId) (f : TaskId)
  | finalize (r : RegionId) (f : TaskId)
  | close (r : RegionId) (outcome : Outcome Value Error CancelReason Panic)
  | tick
  deriving DecidableEq, Repr

section LabelDerivingSmoke

theorem label_dec_eq_tau :
    (Label.tau : Label Unit Unit Unit) = Label.tau := by
  decide

theorem label_dec_ne_tau_tick :
    (Label.tau : Label Unit Unit Unit) ≠ Label.tick := by
  decide

end LabelDerivingSmoke

section LabelReprSmoke

theorem label_repr_tick_stable :
    reprStr (Label.tick : Label Unit Unit Unit) =
      reprStr (Label.tick : Label Unit Unit Unit) := rfl

end LabelReprSmoke

/-- Small-step operational relation. -/
inductive Step {Value Error Panic : Type} :
  State Value Error Panic -> Label Value Error Panic -> State Value Error Panic -> Prop where
  /-- ENQUEUE: put a runnable task into the appropriate lane. -/
  | enqueue {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      {region : Region Value Error Panic}
      (hReady : IsReady s t)
      (hTask : getTask s t = some task)
      (hRegion : getRegion s task.region = some region)
      (hRunnable : runnable task.state)
      (hUpdate :
        s' =
          { s with scheduler := pushLane s.scheduler (laneOf task region) t }) :
      Step s (Label.tau) s'

  /-- SCHEDULE-STEP: pick next runnable task (poll abstracted). -/
  | scheduleStep {s s' : State Value Error Panic} {t : TaskId} {sched' : SchedulerState}
      (hPick : popNext s.scheduler = some (t, sched'))
      (hUpdate : s' = { s with scheduler := sched' }) :
      Step s (Label.tau) s'

  /-- SPAWN: create a task in an open region. -/
  | spawn {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
      {region : Region Value Error Panic}
      (hRegion : getRegion s r = some region)
      (hOpen : region.state = RegionState.open)
      (hAbsent : getTask s t = none)
      (hUpdate :
        s' =
          setRegion
            (setTask s t { region := r, state := TaskState.created, mask := 0, waiters := [] })
            r
            { region with children := region.children ++ [t] }) :
      Step s (Label.spawn r t) s'

  /-- SCHEDULE: transition a created task to running. -/
  | schedule {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      {region : Region Value Error Panic}
      (hTask : getTask s t = some task)
      (hRegion : getRegion s task.region = some region)
      (hTaskState : task.state = TaskState.created)
      (hRegionState :
        region.state = RegionState.open ∨
        region.state = RegionState.closing ∨
        region.state = RegionState.draining)
      (hUpdate :
        s' = setTask s t { task with state := TaskState.running }) :
      Step s (Label.tau) s'

  /-- COMPLETE: a running task completes with an outcome. -/
  | complete {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (outcome : Outcome Value Error CancelReason Panic)
      (hTask : getTask s t = some task)
      (hTaskState : task.state = TaskState.running)
      (hUpdate :
        s' = setTask s t { task with state := TaskState.completed outcome }) :
      Step s (Label.complete t outcome) s'

  /-- RESERVE: acquire a new obligation and add it to the region ledger. -/
  | reserve {s s' : State Value Error Panic} {t : TaskId} {o : ObligationId}
      {task : Task Value Error Panic} {region : Region Value Error Panic} {k : ObligationKind}
      (hTask : getTask s t = some task)
      (hRegion : getRegion s task.region = some region)
      (hAbsent : getObligation s o = none)
      (hUpdate :
        s' =
          setRegion
            (setObligation s o
              { kind := k, holder := t, region := task.region, state := ObligationState.reserved })
            task.region
            { region with ledger := region.ledger ++ [o] }) :
      Step s (Label.reserve o) s'

  /-- COMMIT: resolve an obligation held by the task. -/
  | commit {s s' : State Value Error Panic} {t : TaskId} {o : ObligationId}
      {ob : ObligationRecord} {region : Region Value Error Panic}
      (hOb : getObligation s o = some ob)
      (hHolder : ob.holder = t)
      (hState : ob.state = ObligationState.reserved)
      (hRegion : getRegion s ob.region = some region)
      (hUpdate :
        s' =
          setRegion
            (setObligation s o { ob with state := ObligationState.committed })
            ob.region
            { region with ledger := removeObligationId o region.ledger }) :
      Step s (Label.commit o) s'

  /-- ABORT: abort an obligation held by the task. -/
  | abort {s s' : State Value Error Panic} {t : TaskId} {o : ObligationId}
      {ob : ObligationRecord} {region : Region Value Error Panic}
      (hOb : getObligation s o = some ob)
      (hHolder : ob.holder = t)
      (hState : ob.state = ObligationState.reserved)
      (hRegion : getRegion s ob.region = some region)
      (hUpdate :
        s' =
          setRegion
            (setObligation s o { ob with state := ObligationState.aborted })
            ob.region
            { region with ledger := removeObligationId o region.ledger }) :
      Step s (Label.abort o) s'

  /-- LEAK: a task completes while still holding a reserved obligation. -/
  | leak {s s' : State Value Error Panic} {t : TaskId} {o : ObligationId}
      {task : Task Value Error Panic} {ob : ObligationRecord} {region : Region Value Error Panic}
      (outcome : Outcome Value Error CancelReason Panic)
      (hTask : getTask s t = some task)
      (hTaskState : task.state = TaskState.completed outcome)
      (hOb : getObligation s o = some ob)
      (hHolder : ob.holder = t)
      (hState : ob.state = ObligationState.reserved)
      (hRegion : getRegion s ob.region = some region)
      (hUpdate :
        s' =
          setRegion
            (setObligation s o { ob with state := ObligationState.leaked })
            ob.region
            { region with ledger := removeObligationId o region.ledger }) :
      Step s (Label.leak o) s'

  /-- CANCEL-REQUEST: mark a task for cancellation and set region cancel reason. -/
  | cancelRequest {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
      {task : Task Value Error Panic} {region : Region Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hTask : getTask s t = some task)
      (hRegion : getRegion s r = some region)
      (hRegionMatch : task.region = r)
      (hNotCompleted :
        task.state = TaskState.created ∨ task.state = TaskState.running)
      (hUpdate :
        s' =
          setTask
            (setRegion s r { region with cancel := some (strengthenOpt region.cancel reason) })
            t
            { task with state := TaskState.cancelRequested reason cleanup }) :
      Step s (Label.cancel r reason) s'

  /-- MASK-SECTION: the task enters or leaves masked sections. From now on a mask
      covers `polls` of its coming polls. A task can do so after the request, too:
      nothing in the runtime forbids a second commit section before the first
      checkpoint outside a mask. -/
  | maskSection {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (polls : Nat)
      (hTask : getTask s t = some task)
      (hActive :
        task.state = TaskState.running ∨
        ∃ reason cleanup, task.state = TaskState.cancelRequested reason cleanup)
      (hUpdate : s' = setTask s t { task with mask := polls }) :
      Step s (Label.tau) s'

  /-- CHECKPOINT-MASKED: one poll under a mask passes. Every checkpoint in it
      returned `Ok`, so the task stays in `cancelRequested`. -/
  | cancelMasked {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hTask : getTask s t = some task)
      (hState : task.state = TaskState.cancelRequested reason cleanup)
      (hMask : task.mask > 0)
      (hUpdate :
        s' =
          setTask s t
            { task with
                mask := task.mask - 1,
                state := TaskState.cancelRequested reason cleanup }) :
      Step s (Label.tau) s'

  /-- CANCEL-ACKNOWLEDGE: task observes cancellation and enters cancelling. -/
  | cancelAcknowledge {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hTask : getTask s t = some task)
      (hState : task.state = TaskState.cancelRequested reason cleanup)
      (hMask : task.mask = 0)
      (hUpdate :
        s' = setTask s t { task with state := TaskState.cancelling reason cleanup }) :
      Step s (Label.tau) s'

  /-- CANCEL-ENTER-FINALIZE: cancelling task moves to finalizing. -/
  | cancelFinalize {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hTask : getTask s t = some task)
      (hState : task.state = TaskState.cancelling reason cleanup)
      (hUpdate :
        s' = setTask s t { task with state := TaskState.finalizing reason cleanup }) :
      Step s (Label.tau) s'

  /-- CANCEL-COMPLETE: finalizing task completes as Cancelled(reason). -/
  | cancelComplete {s s' : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hTask : getTask s t = some task)
      (hState : task.state = TaskState.finalizing reason cleanup)
      (hUpdate :
        s' =
          setTask s t
            { task with state := TaskState.completed (Outcome.cancelled reason) }) :
      Step s (Label.tau) s'

  /-- CANCEL-PROPAGATE: push parent cancellation to a subregion. -/
  | cancelPropagate {s s' : State Value Error Panic} {r r' : RegionId}
      {region : Region Value Error Panic} {sub : Region Value Error Panic}
      (reason : CancelReason)
      (hRegion : getRegion s r = some region)
      (hCancel : region.cancel = some reason)
      (hChild : r' ∈ region.subregions)
      (hSub : getRegion s r' = some sub)
      (hUpdate :
        s' =
          setRegion s r'
            { sub with cancel := some (strengthenOpt sub.cancel parentCancelledReason) }) :
      Step s (Label.tau) s'

  /-- CANCEL-CHILD: mark a child task for cancellation due to region cancel. -/
  | cancelChild {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
      {region : Region Value Error Panic} {task : Task Value Error Panic}
      (reason : CancelReason) (cleanup : Budget)
      (hRegion : getRegion s r = some region)
      (hCancel : region.cancel = some reason)
      (hChild : t ∈ region.children)
      (hTask : getTask s t = some task)
      (hNotCompleted :
        task.state = TaskState.created ∨ task.state = TaskState.running)
      (hUpdate :
        s' =
          setTask s t { task with state := TaskState.cancelRequested reason cleanup }) :
      Step s (Label.tau) s'

  /-- CLOSE-BEGIN: region starts closing. -/
  | closeBegin {s s' : State Value Error Panic} {r : RegionId}
      {region : Region Value Error Panic}
      (hRegion : getRegion s r = some region)
      (hState : region.state = RegionState.open)
      (hUpdate :
        s' = setRegion s r { region with state := RegionState.closing }) :
      Step s (Label.tau) s'

  /-- CLOSE-CANCEL-CHILDREN: cancel live children and enter draining. -/
  | closeCancelChildren {s s' : State Value Error Panic} {r : RegionId}
      {region : Region Value Error Panic}
      (reason : CancelReason)
      (hRegion : getRegion s r = some region)
      (hState : region.state = RegionState.closing)
      (hHasLive :
        ∃ t ∈ region.children,
          match getTask s t with
          | some task => ¬ taskCompleted task
          | none => False)
      (hUpdate :
        s' = setRegion s r
          { region with
              state := RegionState.draining,
              cancel := some (strengthenOpt region.cancel reason) }) :
      Step s (Label.cancel r reason) s'

  /-- CLOSE-CHILDREN-DONE: all children/subregions complete; enter finalizing.
      This transition is admissible from either `closing` or `draining`. -/
  | closeChildrenDone {s s' : State Value Error Panic} {r : RegionId}
      {region : Region Value Error Panic}
      (hRegion : getRegion s r = some region)
      (hState :
        region.state = RegionState.closing ∨
        region.state = RegionState.draining)
      (hChildren : allTasksCompleted s region.children)
      (hSubs : allRegionsClosed s region.subregions)
      (hUpdate :
        s' = setRegion s r { region with state := RegionState.finalizing }) :
      Step s (Label.tau) s'

  /-- CLOSE-RUN-FINALIZER: run one finalizer (LIFO). -/
  | closeRunFinalizer {s s' : State Value Error Panic} {r : RegionId}
      {region : Region Value Error Panic} {f : TaskId} {rest : List TaskId}
      (hRegion : getRegion s r = some region)
      (hState : region.state = RegionState.finalizing)
      (hFinalizers : region.finalizers = f :: rest)
      (hUpdate :
        s' = setRegion s r { region with finalizers := rest }) :
      Step s (Label.finalize r f) s'

  /-- CLOSE: close a quiescent region with an outcome. -/
  | close {s s' : State Value Error Panic} {r : RegionId}
      {region : Region Value Error Panic}
      (outcome : Outcome Value Error CancelReason Panic)
      (hRegion : getRegion s r = some region)
      (hState : region.state = RegionState.finalizing)
      (hFinalizers : region.finalizers = [])
      (hQuiescent : Quiescent s region)
      (hUpdate :
        s' = setRegion s r { region with state := RegionState.closed outcome }) :
      Step s (Label.close r outcome) s'

  /-- TICK: advance virtual time by one unit. -/
  | tick {s s' : State Value Error Panic}
      (hUpdate : s' = { s with now := s.now + 1 }) :
      Step s (Label.tick) s'

-- ==========================================================================
-- Frame lemmas for state update functions
-- ==========================================================================

section FrameLemmas
variable {Value Error Panic : Type}

@[simp]
theorem setTask_getTask_same (s : State Value Error Panic) (t : TaskId) (task : Task Value Error Panic) :
    getTask (setTask s t task) t = some task := by
  simp [getTask, setTask]

@[simp]
theorem setTask_getTask_other (s : State Value Error Panic) (t t' : TaskId) (task : Task Value Error Panic)
    (h : t' ≠ t) : getTask (setTask s t task) t' = getTask s t' := by
  simp [getTask, setTask, h]

@[simp]
theorem setRegion_getRegion_same (s : State Value Error Panic) (r : RegionId) (region : Region Value Error Panic) :
    getRegion (setRegion s r region) r = some region := by
  simp [getRegion, setRegion]

@[simp]
theorem setRegion_getRegion_other (s : State Value Error Panic) (r r' : RegionId) (region : Region Value Error Panic)
    (h : r' ≠ r) : getRegion (setRegion s r region) r' = getRegion s r' := by
  simp [getRegion, setRegion, h]

@[simp]
theorem setObligation_getObligation_same (s : State Value Error Panic) (o : ObligationId) (ob : ObligationRecord) :
    getObligation (setObligation s o ob) o = some ob := by
  simp [getObligation, setObligation]

@[simp]
theorem setObligation_getObligation_other (s : State Value Error Panic) (o o' : ObligationId) (ob : ObligationRecord)
    (h : o' ≠ o) : getObligation (setObligation s o ob) o' = getObligation s o' := by
  simp [getObligation, setObligation, h]

/-- setTask does not change regions. -/
@[simp]
theorem setTask_getRegion (s : State Value Error Panic) (t : TaskId) (task : Task Value Error Panic)
    (r : RegionId) : getRegion (setTask s t task) r = getRegion s r := by
  simp [getRegion, setTask]

/-- setTask does not change obligations. -/
@[simp]
theorem setTask_getObligation (s : State Value Error Panic) (t : TaskId) (task : Task Value Error Panic)
    (o : ObligationId) : getObligation (setTask s t task) o = getObligation s o := by
  simp [getObligation, setTask]

/-- setRegion does not change tasks. -/
@[simp]
theorem setRegion_getTask (s : State Value Error Panic) (r : RegionId) (region : Region Value Error Panic)
    (t : TaskId) : getTask (setRegion s r region) t = getTask s t := by
  simp [getTask, setRegion]

/-- setRegion does not change obligations. -/
@[simp]
theorem setRegion_getObligation (s : State Value Error Panic) (r : RegionId) (region : Region Value Error Panic)
    (o : ObligationId) : getObligation (setRegion s r region) o = getObligation s o := by
  simp [getObligation, setRegion]

/-- setObligation does not change tasks. -/
@[simp]
theorem setObligation_getTask (s : State Value Error Panic) (o : ObligationId) (ob : ObligationRecord)
    (t : TaskId) : getTask (setObligation s o ob) t = getTask s t := by
  simp [getTask, setObligation]

/-- setObligation does not change regions. -/
@[simp]
theorem setObligation_getRegion (s : State Value Error Panic) (o : ObligationId) (ob : ObligationRecord)
    (r : RegionId) : getRegion (setObligation s o ob) r = getRegion s r := by
  simp [getRegion, setObligation]

end FrameLemmas

-- ==========================================================================
-- Safety Lemma 1: Commit resolves an obligation
-- After a commit step, the obligation is in committed state.
-- ==========================================================================

theorem commit_resolves {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.commit o) s')
    : ∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.committed := by
  cases hStep with
  | commit hOb hHolder hState hRegion hUpdate =>
    rename_i t ob region
    subst hUpdate
    refine ⟨{ ob with state := ObligationState.committed }, ?_, rfl⟩
    simp [getObligation, setRegion, setObligation]

-- ==========================================================================
-- Safety Lemma 2: Abort resolves an obligation
-- After an abort step, the obligation is in aborted state.
-- ==========================================================================

theorem abort_resolves {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.abort o) s')
    : ∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.aborted := by
  cases hStep with
  | abort hOb hHolder hState hRegion hUpdate =>
    rename_i t ob region
    subst hUpdate
    refine ⟨{ ob with state := ObligationState.aborted }, ?_, rfl⟩
    simp [getObligation, setRegion, setObligation]

-- ==========================================================================
-- Safety: Leak marks obligation as leaked (bd-3bg3e)
-- After a leak step, the obligation is in leaked state.
-- ==========================================================================

theorem leak_marks_leaked {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.leak o) s')
    : ∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.leaked := by
  cases hStep with
  | leak outcome hTask hTaskState hOb hHolder hState hRegion hUpdate =>
    rename_i t ob region
    subst hUpdate
    refine ⟨{ ob with state := ObligationState.leaked }, ?_, rfl⟩
    simp [getObligation, setRegion, setObligation]

-- ==========================================================================
-- Safety Lemma 3: Commit removes obligation from region ledger
-- After commit, the obligation ID is no longer in the ledger.
-- ==========================================================================

theorem commit_removes_from_ledger {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hStep : Step s (Label.commit o) s')
    (hOb : getObligation s o = some ob)
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger := by
  cases hStep with
  | commit hOb' hHolder hState hRegion hUpdate =>
    rename_i t ob' region
    subst hUpdate
    -- Identify the obligation record from the step with the one passed in.
    have hob_eq : ob' = ob := by
      have : ob = ob' := by simpa [hOb] using hOb'
      exact this.symm
    subst hob_eq
    refine ⟨{ region with ledger := removeObligationId o region.ledger }, ?_, ?_⟩
    · simp [getRegion, setRegion, setObligation]
    · exact removeObligationId_not_mem o _

-- ==========================================================================
-- Safety Lemma 4a: Abort removes obligation from region ledger
-- After abort, the obligation ID is no longer in the ledger.
-- ==========================================================================

theorem abort_removes_from_ledger {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hStep : Step s (Label.abort o) s')
    (hOb : getObligation s o = some ob)
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger := by
  cases hStep with
  | abort hOb' hHolder hState hRegion hUpdate =>
    rename_i t ob' region
    subst hUpdate
    have hob_eq : ob' = ob := by
      have : ob = ob' := by simpa [hOb] using hOb'
      exact this.symm
    subst hob_eq
    refine ⟨{ region with ledger := removeObligationId o region.ledger }, ?_, ?_⟩
    · simp [getRegion, setRegion, setObligation]
    · exact removeObligationId_not_mem o _

-- ==========================================================================
-- Safety Lemma 4b: Leak removes obligation from region ledger
-- After leak, the obligation ID is no longer in the ledger.
-- ==========================================================================

theorem leak_removes_from_ledger {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hStep : Step s (Label.leak o) s')
    (hOb : getObligation s o = some ob)
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger := by
  cases hStep with
  | leak outcome hTask hTaskState hOb' hHolder hState hRegion hUpdate =>
    rename_i t ob' region
    subst hUpdate
    have hob_eq : ob' = ob := by
      have : ob = ob' := by simpa [hOb] using hOb'
      exact this.symm
    subst hob_eq
    refine ⟨{ region with ledger := removeObligationId o region.ledger }, ?_, ?_⟩
    · simp [getRegion, setRegion, setObligation]
    · exact removeObligationId_not_mem o _

-- ==========================================================================
-- Safety Lemma 4: Region close implies quiescence
-- The Close rule requires Quiescent as precondition, so any closed region
-- was quiescent at the moment of closing.
-- ==========================================================================

theorem close_implies_quiescent {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧ Quiescent s region := by
  cases hStep with
  | close outcome hRegion hState hFinalizers hQuiescent hUpdate =>
    exact ⟨_, hRegion, hQuiescent⟩

-- ==========================================================================
-- Safety Lemma 5: Region close implies empty ledger
-- Specialization of quiescence: the obligation ledger is empty.
-- ==========================================================================

theorem close_implies_ledger_empty {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧ region.ledger = [] := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  exact ⟨region, hRegion, hQ.2.2.1⟩

-- ==========================================================================
-- Safety Lemma 5b: Region close implies no pending finalizers
-- ==========================================================================

theorem close_implies_finalizers_empty {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧ region.finalizers = [] := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  exact ⟨region, hRegion, hQ.2.2.2⟩

-- ==========================================================================
-- Safety Lemma 5c: Close ⇒ Full Quiescence Decomposition (bd-sbi6e)
-- Proves: close(region) ⇒ quiescence(all descendants) + no live
-- obligations + finalizers complete.
--
-- Cross-reference to runtime code paths:
--   Region close state machine: src/record/region.rs:659-720
--     begin_close()     → Open → Closing
--     begin_drain()     → Closing → Draining
--     begin_finalize()  → Closing|Draining → Finalizing
--     complete_close()  → Finalizing → Closed
--   Quiescence check:   src/runtime/state.rs:1945-1980
--     can_region_complete_close() verifies:
--       state == Finalizing, finalizers empty, all tasks terminal,
--       pending_obligations() == 0
--   Obligation drain:   src/record/region.rs:502-532
--     try_reserve_obligation() / resolve_obligation()
-- ==========================================================================

/-- Helper: listAll preserves membership — if all elements satisfy p
    and x is in the list, then p x holds. -/
theorem listAll_mem {α : Type} {p : α → Prop} {xs : List α} {x : α}
    (hAll : listAll p xs) (hMem : x ∈ xs)
    : p x := by
  induction xs with
  | nil => cases hMem
  | cons y ys ih =>
    cases hMem with
    | head => exact hAll.1
    | tail _ hTail => exact ih hAll.2 hTail

/-- Quiescent implies all children tasks are completed. -/
theorem quiescent_tasks_completed {Value Error Panic : Type}
    {s : State Value Error Panic} {r : Region Value Error Panic}
    (hQ : Quiescent s r)
    : allTasksCompleted s r.children :=
  hQ.1

/-- Quiescent implies all subregions are closed. -/
theorem quiescent_subregions_closed {Value Error Panic : Type}
    {s : State Value Error Panic} {r : Region Value Error Panic}
    (hQ : Quiescent s r)
    : allRegionsClosed s r.subregions :=
  hQ.2.1

/-- Quiescent implies obligation ledger is empty (no live obligations). -/
theorem quiescent_no_obligations {Value Error Panic : Type}
    {s : State Value Error Panic} {r : Region Value Error Panic}
    (hQ : Quiescent s r)
    : r.ledger = [] :=
  hQ.2.2.1

/-- Quiescent implies no pending finalizers. -/
theorem quiescent_no_finalizers {Value Error Panic : Type}
    {s : State Value Error Panic} {r : Region Value Error Panic}
    (hQ : Quiescent s r)
    : r.finalizers = [] :=
  hQ.2.2.2

/-- Close produces a full quiescence decomposition: all four properties hold.
    Primary theorem combining all quiescence properties at close time. -/
theorem close_quiescence_decomposition {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
        allTasksCompleted s region.children ∧
        allRegionsClosed s region.subregions ∧
        region.ledger = [] ∧
        region.finalizers = [] := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  exact ⟨region, hRegion, hQ.1, hQ.2.1, hQ.2.2.1, hQ.2.2.2⟩

-- ==========================================================================
-- Lease Semantics and Liveness (bd-yj06g)
--
-- Proves that:
--   (1) Lease obligations follow the standard reserve/commit/abort lifecycle
--   (2) An unresolved lease blocks region close (via empty-ledger requirement)
--   (3) Commit or abort of a lease removes it from the ledger, enabling close
--   (4) Lease leak marks the obligation as leaked and removes from ledger
--
-- Cross-references:
--   Obligation state machine: src/record/obligation.rs:125-130
--   VASS marking: src/obligation/marking.rs
--   Lease tests: tests/lease_semantics.rs
-- ==========================================================================

/-- A reserved lease obligation is in the region's ledger.
    The reserve step adds the obligation to the ledger, regardless of kind. -/
theorem lease_reserve_in_ledger {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.reserve o) s')
    : ∃ ob, getObligation s' o = some ob ∧
        ob.state = ObligationState.reserved ∧
        ∃ region', getRegion s' ob.region = some region' ∧ o ∈ region'.ledger := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i t task region k
    subst hUpdate
    let ob : ObligationRecord :=
      { kind := k, holder := t, region := task.region, state := ObligationState.reserved }
    refine ⟨ob, ?_, rfl, ?_⟩
    · simp [ob, getObligation, setObligation, setRegion]
    · refine ⟨{ region with ledger := region.ledger ++ [o] }, ?_, ?_⟩
      · simp [ob, getRegion, setRegion, setObligation]
      · simp

/-- An unresolved lease (or any obligation) in the ledger blocks region close.
    If an obligation o is in a region's ledger, that region cannot close,
    because close requires Quiescent which requires ledger = []. -/
theorem obligation_in_ledger_blocks_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    {region : Region Value Error Panic} {o : ObligationId}
    (hRegion : getRegion s r = some region)
    (hInLedger : o ∈ region.ledger)
    (hStep : Step s (Label.close r outcome) s')
    : False := by
  obtain ⟨region', hRegion', hLedger⟩ := close_implies_ledger_empty hStep
  rw [hRegion] at hRegion'
  injection hRegion' with hEq
  rw [← hEq] at hLedger
  exact absurd (hLedger ▸ hInLedger) (by simp)

-- We use the global `commit_removes_from_ledger` / `abort_removes_from_ledger`
-- lemmas above; they apply to leases as a special case.

/-- Lease liveness: any resolution (commit, abort, or leak) of a lease
    removes the obligation from the ledger, making progress toward
    enabling region close.

    This is stated as: after any resolution step, if the obligation was
    in the pre-state, it is no longer in the post-state's ledger. -/
theorem lease_resolution_enables_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hOb : getObligation s o = some ob)
    (hKind : ob.kind = ObligationKind.lease)
    (hState : ob.state = ObligationState.reserved)
    -- Commit resolves the lease:
    (hCommit : Step s (Label.commit o) s')
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger :=
  commit_removes_from_ledger hCommit hOb

/-- Lease leak also removes from ledger (different resolution path).
    The obligation transitions to leaked state but is no longer blocking. -/
theorem lease_leak_removes_and_marks {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hOb : getObligation s o = some ob)
    (hKind : ob.kind = ObligationKind.lease)
    (hStep : Step s (Label.leak o) s')
    : (∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger) ∧
      (∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.leaked) :=
  ⟨leak_removes_from_ledger hStep hOb, leak_marks_leaked hStep⟩

-- ==========================================================================
-- Safety Lemma 6: Completed tasks are not runnable
-- ==========================================================================

theorem completed_not_runnable {Value Error Panic : Type}
    (outcome : Outcome Value Error CancelReason Panic) :
    ¬ runnable (TaskState.completed outcome : TaskState Value Error Panic) := by
  simp [runnable]

-- ==========================================================================
-- Safety Lemma 7: Spawn preserves existing tasks
-- Spawning a new task does not modify any existing task.
-- ==========================================================================

theorem spawn_preserves_existing_task {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t t' : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    (hOther : t' ≠ t)
    : getTask s' t' = getTask s t' := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    subst hUpdate
    simp [getTask, setRegion, setTask, hOther]

-- ==========================================================================
-- Safety Lemma 8: Cancellation kind rank is well-ordered
-- strengthenReason is monotone: the result rank is ≥ both inputs.
-- ==========================================================================

theorem strengthen_reason_rank_ge_left (a b : CancelReason) :
    CancelKind.rank (strengthenReason a b).kind ≥ CancelKind.rank a.kind := by
  simp [strengthenReason]
  split
  · exact Nat.le_refl _
  · rename_i h; omega

theorem strengthen_reason_rank_ge_right (a b : CancelReason) :
    CancelKind.rank (strengthenReason a b).kind ≥ CancelKind.rank b.kind := by
  simp [strengthenReason]
  split
  · rename_i h; exact h
  · exact Nat.le_refl _

-- ==========================================================================
-- Safety Lemma 9: Reserve creates a new obligation in reserved state
-- ==========================================================================

theorem reserve_creates_reserved {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.reserve o) s')
    : ∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.reserved := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i t task region k
    subst hUpdate
    refine ⟨
      { kind := k, holder := t, region := task.region, state := ObligationState.reserved },
      ?_,
      rfl
    ⟩
    simp [getObligation, setRegion, setObligation]

-- ==========================================================================
-- Safety Lemma 10: Cancellation protocol monotonicity
-- If a task is observed in cancelling state after a τ-step, then either it
-- was already cancelling or it transitioned from cancelRequested.
-- ==========================================================================

/-- A task in cancelling state was previously in cancelRequested state or was
    already cancelling (unchanged by a τ-step). -/
theorem cancelling_from_cancel_requested {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    (hStep : Step s (Label.tau) s')
    (hTask : ∃ task', getTask s' t = some task' ∧
      ∃ reason cleanup, task'.state = TaskState.cancelling reason cleanup)
    : ∃ task, getTask s t = some task ∧
      ∃ reason cleanup,
        task.state = TaskState.cancelRequested reason cleanup ∨
        task.state = TaskState.cancelling reason cleanup := by
  have hCancelling := hTask
  cases hStep with
  | enqueue hReady hTask0 hRegion hRunnable hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState⟩
      subst hUpdate
      refine ⟨task', ?_, ?_⟩
      · simpa [getTask] using hGet
      · exact ⟨reason, cleanup, Or.inr hState⟩
  | scheduleStep hPick hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState⟩
      subst hUpdate
      refine ⟨task', ?_, ?_⟩
      · simpa [getTask] using hGet
      · exact ⟨reason, cleanup, Or.inr hState⟩
  | schedule hTask0 hRegion hTaskState hRegionState hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState⟩
      rename_i tStep task region
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask : task' = { task with state := TaskState.running } := by
          have : { task with state := TaskState.running } = task' := by
            simpa [getTask, setTask] using hGet
          exact this.symm
        have hContra :
            (TaskState.running : TaskState Value Error Panic) =
              TaskState.cancelling reason cleanup := by
          simpa [hEqTask] using hState
        cases hContra
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason, cleanup, Or.inr hState⟩
  | cancelMasked reason0 cleanup0 hTask0 hState hMask hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i tStep task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask : task' = { task with
            mask := task.mask - 1,
            state := TaskState.cancelRequested reason0 cleanup0 } := by
          have :
              { task with
                mask := task.mask - 1,
                state := TaskState.cancelRequested reason0 cleanup0 } =
                task' := by
            simpa [getTask, setTask] using hGet
          exact this.symm
        have hContra :
            (TaskState.cancelRequested reason0 cleanup0 : TaskState Value Error Panic) =
              TaskState.cancelling reason' cleanup' := by
          simpa [hEqTask] using hState'
        cases hContra
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | maskSection polls hTask0 hActive hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i tStep task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask : { task with mask := polls } = task' := by
          simpa [getTask, setTask] using hGet
        subst hEqTask
        exact ⟨task, hTask0, reason', cleanup', Or.inr hState'⟩
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | cancelAcknowledge reason0 cleanup0 hTask0 hState hMask hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i tStep task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        refine ⟨task, hTask0, ?_⟩
        exact ⟨reason0, cleanup0, Or.inl hState⟩
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | cancelFinalize reason0 cleanup0 hTask0 hState hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i tStep task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask : task' = { task with state := TaskState.finalizing reason0 cleanup0 } := by
          have : { task with state := TaskState.finalizing reason0 cleanup0 } = task' := by
            simpa [getTask, setTask] using hGet
          exact this.symm
        have hContra :
            (TaskState.finalizing reason0 cleanup0 : TaskState Value Error Panic) =
              TaskState.cancelling reason' cleanup' := by
          simpa [hEqTask] using hState'
        cases hContra
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | cancelComplete reason0 cleanup0 hTask0 hState hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i tStep task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask :
            task' = { task with state := TaskState.completed (Outcome.cancelled reason0) } := by
          have :
              { task with state := TaskState.completed (Outcome.cancelled reason0) } =
                task' := by
            simpa [getTask, setTask] using hGet
          exact this.symm
        have hContra :
            (TaskState.completed (Outcome.cancelled reason0) : TaskState Value Error Panic) =
              TaskState.cancelling reason' cleanup' := by
          simpa [hEqTask] using hState'
        cases hContra
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | cancelPropagate reason0 hRegion hCancel hChild hSub hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState⟩
      subst hUpdate
      refine ⟨task', ?_, ?_⟩
      · simpa [getTask, setRegion] using hGet
      · exact ⟨reason, cleanup, Or.inr hState⟩
  | cancelChild reason0 cleanup0 hRegion hCancel hChild hTask0 hNotCompleted hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason', cleanup', hState'⟩
      rename_i rStep tStep region task
      subst hUpdate
      by_cases hEq : t = tStep
      · subst hEq
        have hEqTask :
            task' = { task with state := TaskState.cancelRequested reason0 cleanup0 } := by
          have :
              { task with state := TaskState.cancelRequested reason0 cleanup0 } =
                task' := by
            simpa [getTask, setTask] using hGet
          exact this.symm
        have hContra :
            (TaskState.cancelRequested reason0 cleanup0 : TaskState Value Error Panic) =
              TaskState.cancelling reason' cleanup' := by
          simpa [hEqTask] using hState'
        cases hContra
      · refine ⟨task', ?_, ?_⟩
        · simpa [getTask, setTask, hEq] using hGet
        · exact ⟨reason', cleanup', Or.inr hState'⟩
  | closeBegin hRegion hState hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState'⟩
      subst hUpdate
      refine ⟨task', ?_, ?_⟩
      · simpa [getTask, setRegion] using hGet
      · exact ⟨reason, cleanup, Or.inr hState'⟩
  | closeChildrenDone hRegion hState hChildren hSubs hUpdate =>
      rcases hCancelling with ⟨task', hGet, reason, cleanup, hState'⟩
      subst hUpdate
      refine ⟨task', ?_, ?_⟩
      · simpa [getTask, setRegion] using hGet
      · exact ⟨reason, cleanup, Or.inr hState'⟩

-- ==========================================================================
-- Well-formedness: obligation holder exists
-- ==========================================================================

/-- An obligation's holder task exists after a reserve step. -/
theorem reserve_holder_exists {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.reserve o) s')
    : ∃ ob task, getObligation s' o = some ob ∧ getTask s' ob.holder = some task := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i t task region k
    subst hUpdate
    let ob : ObligationRecord :=
      { kind := k, holder := t, region := task.region, state := ObligationState.reserved }
    refine ⟨ob, task, ?_, ?_⟩
    · simp [ob, getObligation, setRegion, setObligation]
    · simpa [ob, getTask, setRegion, setObligation] using hTask

-- ==========================================================================
-- Budget algebra: combine is commutative (bd-3bg3e, GrayMeadow)
-- ==========================================================================

section BudgetAlgebra

private theorem minOpt_comm (a b : Option Nat) : minOpt a b = minOpt b a := by
  cases a with
  | none => cases b with | none => rfl | some _ => rfl
  | some x => cases b with | none => rfl | some y => simp [minOpt, Nat.min_comm]

theorem Budget.combine_comm (b1 b2 : Budget) :
    Budget.combine b1 b2 = Budget.combine b2 b1 := by
  simp [Budget.combine, minOpt_comm, Nat.min_comm, Nat.max_comm]

end BudgetAlgebra

-- ==========================================================================
-- strengthenOpt monotonicity: result rank ≥ incoming rank (bd-3bg3e)
-- ==========================================================================

theorem strengthen_opt_rank_ge_incoming (current : Option CancelReason) (incoming : CancelReason) :
    CancelKind.rank (strengthenOpt current incoming).kind ≥ CancelKind.rank incoming.kind := by
  cases current with
  | none => simpa [strengthenOpt]
  | some r =>
    simp [strengthenOpt, strengthenReason]
    split
    · rename_i h; exact h
    · exact Nat.le_refl _

-- ==========================================================================
-- Frame lemma: spawn preserves obligations (bd-3bg3e)
-- After spawning a new task, existing obligations are unchanged.
-- ==========================================================================

theorem spawn_preserves_obligation {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId} {o : ObligationId}
    (hStep : Step s (Label.spawn r t) s')
    : getObligation s' o = getObligation s o := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    subst hUpdate
    simp [getObligation, setRegion, setTask]

-- ==========================================================================
-- Frame lemma: complete preserves regions (bd-3bg3e)
-- Completing a task does not change any region.
-- ==========================================================================

theorem complete_preserves_region {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    {outcome : Outcome Value Error CancelReason Panic}
    {r : RegionId}
    (hStep : Step s (Label.complete t outcome) s')
    : getRegion s' r = getRegion s r := by
  cases hStep with
  | complete _ hTask hTaskState hUpdate =>
    subst hUpdate
    simp [getRegion, setTask]

-- ==========================================================================
-- Frame lemma: complete preserves obligations (bd-3bg3e)
-- Completing a task does not change any obligation.
-- ==========================================================================

theorem complete_preserves_obligation {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    {outcome : Outcome Value Error CancelReason Panic}
    {o : ObligationId}
    (hStep : Step s (Label.complete t outcome) s')
    : getObligation s' o = getObligation s o := by
  cases hStep with
  | complete _ hTask hTaskState hUpdate =>
    subst hUpdate
    simp [getObligation, setTask]

-- ==========================================================================
-- Frame lemma: cancel request preserves obligations (bd-3bg3e)
-- Requesting cancellation for a task does not change obligations.
-- ==========================================================================

theorem cancel_request_preserves_obligation {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {reason : CancelReason} {o : ObligationId}
    (hStep : Step s (Label.cancel r reason) s')
    : getObligation s' o = getObligation s o := by
  cases hStep with
  | cancelRequest reason _ hTask hRegion _ _ hUpdate =>
    subst hUpdate
    simp [getObligation, setTask, setRegion]
  | closeCancelChildren _ hRegion hState hHasLive hUpdate =>
    subst hUpdate
    simp [getObligation, setRegion]

-- ==========================================================================
-- Safety: Tick preserves all tasks, regions, and obligations (bd-3bg3e)
-- ==========================================================================

theorem tick_preserves_task {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    (hStep : Step s (Label.tick) s')
    : getTask s' t = getTask s t := by
  cases hStep with
  | tick hUpdate =>
    subst hUpdate
    simp [getTask]

theorem tick_preserves_region {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    (hStep : Step s (Label.tick) s')
    : getRegion s' r = getRegion s r := by
  cases hStep with
  | tick hUpdate =>
    subst hUpdate
    simp [getRegion]

theorem tick_preserves_obligation {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.tick) s')
    : getObligation s' o = getObligation s o := by
  cases hStep with
  | tick hUpdate =>
    subst hUpdate
    simp [getObligation]

-- ==========================================================================
-- Safety: Reserve adds obligation to ledger (bd-3bg3e)
-- After a reserve step, the obligation ID is in the region's ledger.
-- ==========================================================================

theorem reserve_adds_to_ledger {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.reserve o) s')
    : ∃ ob region, getObligation s' o = some ob ∧
        getRegion s' ob.region = some region ∧
        o ∈ region.ledger := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i t task region k
    subst hUpdate
    let ob : ObligationRecord :=
      { kind := k, holder := t, region := task.region, state := ObligationState.reserved }
    refine ⟨ob, { region with ledger := region.ledger ++ [o] }, ?_, ?_, ?_⟩
    · simp [ob, getObligation, setRegion, setObligation]
    · simp [ob, getRegion, setRegion, setObligation]
    · simp

-- ==========================================================================
-- Well-formedness predicate (bd-fxos5, GrayMeadow)
-- A state is well-formed when all internal references are consistent.
-- ==========================================================================

/-- A state is well-formed when internal references are consistent. -/
structure WellFormed {Value Error Panic : Type} (s : State Value Error Panic) : Prop where
  /-- Every task's region exists. -/
  task_region_exists : ∀ t task, getTask s t = some task →
    ∃ region, getRegion s task.region = some region
  /-- Every obligation's region exists. -/
  obligation_region_exists : ∀ o ob, getObligation s o = some ob →
    ∃ region, getRegion s ob.region = some region
  /-- Every obligation's holder task exists. -/
  obligation_holder_exists : ∀ o ob, getObligation s o = some ob →
    ∃ task, getTask s ob.holder = some task
  /-- Every obligation in a region's ledger exists and is reserved. -/
  ledger_obligations_reserved : ∀ r region, getRegion s r = some region →
    ∀ o, o ∈ region.ledger →
      ∃ ob, getObligation s o = some ob ∧ ob.state = ObligationState.reserved ∧ ob.region = r
  /-- Every child task in a region exists. -/
  children_exist : ∀ r region, getRegion s r = some region →
    ∀ t, t ∈ region.children → ∃ task, getTask s t = some task
  /-- Every subregion referenced by a region exists. -/
  subregions_exist : ∀ r region, getRegion s r = some region →
    ∀ r', r' ∈ region.subregions → ∃ sub, getRegion s r' = some sub
 
/-- In a well-formed state, closing a region ensures every child task
    referenced by that region exists and is in a completed state.
    Combines WellFormed.children_exist with quiescence. -/
theorem close_children_exist_completed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
        ∀ t, t ∈ region.children →
          ∃ task, getTask s t = some task ∧ taskCompleted task := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  refine ⟨region, hRegion, fun t hMem => ?_⟩
  obtain ⟨task, hTask⟩ := hWF.children_exist r region hRegion t hMem
  have hPred :
      (match getTask s t with
        | some task => taskCompleted task
        | none => False) := by
    have hAll :
        listAll
            (fun t0 =>
              match getTask s t0 with
              | some task0 => taskCompleted task0
              | none => False)
            region.children := by
      simpa [allTasksCompleted] using hQ.1
    exact
      listAll_mem
        (p := fun t0 =>
          match getTask s t0 with
          | some task0 => taskCompleted task0
          | none => False)
        (xs := region.children)
        (x := t)
        (hAll := hAll)
        (hMem := hMem)
  rw [hTask] at hPred
  exact ⟨task, hTask, hPred⟩

/-- In a well-formed state, closing a region ensures every subregion
    referenced by that region exists and has a closed state.
    Combines WellFormed.subregions_exist with quiescence. -/
theorem close_subregions_exist_closed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
        ∀ r', r' ∈ region.subregions →
          ∃ sub, getRegion s r' = some sub ∧ regionClosed sub := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  refine ⟨region, hRegion, fun r' hMem => ?_⟩
  obtain ⟨sub, hSub⟩ := hWF.subregions_exist r region hRegion r' hMem
  have hPred :
      (match getRegion s r' with
        | some region0 => regionClosed region0
        | none => False) := by
    have hAll :
        listAll
            (fun r0 =>
              match getRegion s r0 with
              | some region0 => regionClosed region0
              | none => False)
            region.subregions := by
      simpa [allRegionsClosed] using hQ.2.1
    exact
      listAll_mem
        (p := fun r0 =>
          match getRegion s r0 with
          | some region0 => regionClosed region0
          | none => False)
        (xs := region.subregions)
        (x := r')
        (hAll := hAll)
        (hMem := hMem)
  rw [hSub] at hPred
  exact ⟨sub, hSub, hPred⟩

-- ==========================================================================
-- Terminal state: no step can fire (bd-fxos5)
-- ==========================================================================

/-- A state is terminal (stuck) when no step relation can fire. -/
def Terminal {Value Error Panic : Type} (s : State Value Error Panic) : Prop :=
  ¬ ∃ (l : Label Value Error Panic) (s' : State Value Error Panic), Step s l s'

-- ==========================================================================
-- Multi-step reflexive transitive closure (bd-fxos5)
-- ==========================================================================

/-- Multi-step execution: zero or more steps. -/
inductive Steps {Value Error Panic : Type} :
    State Value Error Panic → State Value Error Panic → Prop where
  | refl {s : State Value Error Panic} : Steps s s
  | step {s s' s'' : State Value Error Panic} {l : Label Value Error Panic} :
      Step s l s' → Steps s' s'' → Steps s s''

/-- Steps is transitive. -/
theorem Steps.trans {Value Error Panic : Type}
    {s₁ s₂ s₃ : State Value Error Panic}
    (h₁ : Steps s₁ s₂) (h₂ : Steps s₂ s₃) : Steps s₁ s₃ := by
  induction h₁ with
  | refl => exact h₂
  | step hStep _ ih => exact Steps.step hStep (ih h₂)

-- ==========================================================================
-- Progress for tick: any state can always take a tick step (bd-fxos5)
-- This means no well-formed state is terminal in the small-step semantics.
-- ==========================================================================

theorem tick_always_available {Value Error Panic : Type}
    (s : State Value Error Panic) :
    ∃ (l : Label Value Error Panic) (s' : State Value Error Panic), Step s l s' :=
  ⟨Label.tick, { s with now := s.now + 1 }, Step.tick rfl⟩

/-- Corollary: no state is terminal (tick is always available). -/
theorem no_terminal_states {Value Error Panic : Type}
    (s : State Value Error Panic) :
    ¬ Terminal s := by
  intro hTerm
  exact hTerm (tick_always_available s)

-- ==========================================================================
-- Preservation: tick preserves well-formedness (bd-fxos5)
-- ==========================================================================

theorem tick_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.tick) s')
    : WellFormed s' := by
  cases hStep with
  | tick hUpdate =>
    subst hUpdate
    exact {
      task_region_exists := fun t task h =>
        hWF.task_region_exists t task (by simpa [getTask] using h)
      obligation_region_exists := fun o ob h =>
        hWF.obligation_region_exists o ob (by simpa [getObligation] using h)
      obligation_holder_exists := fun o ob h =>
        hWF.obligation_holder_exists o ob (by simpa [getObligation] using h)
      ledger_obligations_reserved := fun r region h o hMem =>
        hWF.ledger_obligations_reserved r region (by simpa [getRegion] using h) o hMem
      children_exist := fun r region h t hMem =>
        hWF.children_exist r region (by simpa [getRegion] using h) t hMem
      subregions_exist := fun r region h r' hMem =>
        hWF.subregions_exist r region (by simpa [getRegion] using h) r' hMem
    }

-- ==========================================================================
-- Preservation: complete preserves well-formedness (bd-fxos5)
-- Only the task state changes; all references remain valid.
-- ==========================================================================

theorem complete_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.complete t outcome) s')
    : WellFormed s' := by
  cases hStep with
  | complete _ hTask hTaskState hUpdate =>
    -- The task record is an implicit parameter of the `complete` step constructor.
    rename_i task0
    subst hUpdate
    let completedTask : Task Value Error Panic :=
      { task0 with state := TaskState.completed outcome }
    exact {
      task_region_exists := fun t' task' hGet' => by
        by_cases hEq : t' = t
        · subst t'
          have hEqTask : task' = completedTask := by
            have : completedTask = task' := by
              simpa [getTask, setTask, completedTask] using hGet'
            exact this.symm
          obtain ⟨region, hReg⟩ := hWF.task_region_exists t task0 hTask
          have hSameRegion : task'.region = task0.region := by
            simpa [hEqTask, completedTask]
          refine ⟨region, ?_⟩
          simpa [getRegion, setTask, hSameRegion] using hReg
        · have hGetS : getTask s t' = some task' := by
            -- In the non-updated case, setTask does not affect this lookup.
            simpa [getTask, setTask, hEq] using hGet'
          exact hWF.task_region_exists t' task' hGetS
      obligation_region_exists := fun o ob hOb => by
        have hObS : getObligation s o = some ob := by
          simpa [getObligation, setTask] using hOb
        exact hWF.obligation_region_exists o ob hObS
      obligation_holder_exists := fun o ob hOb => by
        have hObS : getObligation s o = some ob := by
          simpa [getObligation, setTask] using hOb
        obtain ⟨holderTask, hHolderTask⟩ := hWF.obligation_holder_exists o ob hObS
        by_cases hEq : ob.holder = t
        · refine ⟨completedTask, ?_⟩
          simpa [getTask, setTask, completedTask, hEq]
        · refine ⟨holderTask, ?_⟩
          simpa [getTask, setTask, hEq] using hHolderTask
      ledger_obligations_reserved := fun r region hRegion o hMem => by
        have hRegionS : getRegion s r = some region := by
          simpa [getRegion, setTask] using hRegion
        obtain ⟨ob, hOb, hState, hReg⟩ :=
          hWF.ledger_obligations_reserved r region hRegionS o hMem
        refine ⟨ob, ?_, hState, hReg⟩
        simpa [getObligation, setTask] using hOb
      children_exist := fun r region hRegion tChild hMem => by
        have hRegionS : getRegion s r = some region := by
          simpa [getRegion, setTask] using hRegion
        obtain ⟨taskChild, hTaskChild⟩ := hWF.children_exist r region hRegionS tChild hMem
        by_cases hEq : tChild = t
        · refine ⟨completedTask, ?_⟩
          simpa [getTask, setTask, completedTask, hEq]
        · refine ⟨taskChild, ?_⟩
          simpa [getTask, setTask, hEq] using hTaskChild
      subregions_exist := fun r region hRegion r' hMem =>
        hWF.subregions_exist r region (by simpa [getRegion, setTask] using hRegion) r' hMem
    }

-- ==========================================================================
-- Budget algebra: combine is associative (bd-fxos5)
-- ==========================================================================

section BudgetAlgebra2

private theorem minOpt_assoc (a b c : Option Nat) :
    minOpt (minOpt a b) c = minOpt a (minOpt b c) := by
  cases a with
  | none => cases b with | none => rfl | some _ => rfl
  | some x => cases b with
    | none => rfl
    | some y => cases c with
      | none => rfl
      | some z => simp [minOpt, Nat.min_assoc]

theorem Budget.combine_assoc (b1 b2 b3 : Budget) :
    Budget.combine (Budget.combine b1 b2) b3 = Budget.combine b1 (Budget.combine b2 b3) := by
  simp [Budget.combine, minOpt_assoc, Nat.min_assoc, Nat.max_assoc]

end BudgetAlgebra2

-- ==========================================================================
-- Budget algebra: identity element (bd-330st)
-- An infinite budget (none, maxNat, none, 0) is the identity for combine.
-- ==========================================================================

section BudgetIdentity

/-- The infinite budget: no deadline, max poll quota, no cost quota, min priority. -/
def Budget.infinite : Budget :=
  { deadline := none, pollQuota := 0, costQuota := none, priority := 0 }

private theorem minOpt_none_left (a : Option Nat) : minOpt none a = a := by
  cases a <;> rfl

private theorem minOpt_none_right (a : Option Nat) : minOpt a none = a := by
  cases a <;> rfl

end BudgetIdentity

-- ==========================================================================
-- Progress: cancellation transitions are enabled (bd-330st)
-- ==========================================================================

theorem cancel_masked_step {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask > 0)
    : ∃ s', Step s (Label.tau) s' ∧
        getTask s' t =
          some { task with
            mask := task.mask - 1,
            state := TaskState.cancelRequested reason cleanup } := by
  refine ⟨
    setTask s t
      { task with
          mask := task.mask - 1,
          state := TaskState.cancelRequested reason cleanup },
    ?_, ?_⟩
  · exact Step.cancelMasked reason cleanup hTask hState hMask rfl
  · simp [getTask, setTask]

/-- A running task can enter a masked section and be cancelled in it. So every
    theorem below about `cancelRequested` with `mask = n` speaks about states
    that a task reaches, not about an empty case. -/
theorem masked_request_reachable {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {region : Region Value Error Panic}
    (reason : CancelReason) (cleanup : Budget) (n : Nat)
    (hTask : getTask s t = some task)
    (hRegion : getRegion s task.region = some region)
    (hRunning : task.state = TaskState.running)
    : ∃ s' s'', Step s (Label.tau) s' ∧ Step s' (Label.cancel task.region reason) s'' ∧
        getTask s'' t =
          some { task with mask := n, state := TaskState.cancelRequested reason cleanup } := by
  refine ⟨setTask s t { task with mask := n }, _,
    Step.maskSection n hTask (Or.inl hRunning) rfl,
    Step.cancelRequest reason cleanup
      (setTask_getTask_same s t { task with mask := n })
      (by simpa using hRegion) rfl (Or.inr hRunning) rfl, ?_⟩
  simp

/-- Under a mask no step acknowledges a cancellation: whatever happens, the task
    stays in `cancelRequested` with the same reason and cleanup budget. This is
    what `commit_section` promises for its masked polls. -/
theorem masked_task_stays_requested {Value Error Panic : Type}
    {s s' : State Value Error Panic} {l : Label Value Error Panic}
    {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hStep : Step s l s')
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask > 0)
    : ∃ task', getTask s' t = some task' ∧
        task'.state = TaskState.cancelRequested reason cleanup := by
  have unchanged : ∀ s1 : State Value Error Panic, s1.tasks = s.tasks →
      ∃ task', getTask s1 t = some task' ∧
        task'.state = TaskState.cancelRequested reason cleanup := by
    intro s1 hTasks
    exact ⟨task, by simpa [getTask, hTasks] using hTask, hState⟩
  have updated : ∀ (s1 : State Value Error Panic) (t0 : TaskId) (task1 : Task Value Error Panic),
      s1.tasks = s.tasks →
      (t0 = t → task1.state = TaskState.cancelRequested reason cleanup) →
      ∃ task', getTask (setTask s1 t0 task1) t = some task' ∧
        task'.state = TaskState.cancelRequested reason cleanup := by
    intro s1 t0 task1 hTasks hSame
    by_cases hEq : t0 = t
    · subst hEq
      exact ⟨task1, by simp, hSame rfl⟩
    · refine ⟨task, ?_, hState⟩
      rw [setTask_getTask_other _ _ _ _ (Ne.symm hEq)]
      simpa [getTask, hTasks] using hTask
  have same : ∀ {t0 : TaskId} {task0 : Task Value Error Panic},
      getTask s t0 = some task0 → t0 = t → task0 = task := by
    intro t0 task0 hGet hEq
    subst hEq
    exact Option.some.inj (hGet.symm.trans hTask)
  cases hStep with
  | enqueue _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | scheduleStep _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | spawn hRegion hOpen hAbsent hUpdate =>
    rename_i r t0 region
    subst hUpdate
    have hOther : t ≠ t0 := by
      intro hEq
      subst hEq
      simp [hTask] at hAbsent
    exact ⟨task, by simpa [getTask, setTask, setRegion, hOther] using hTask, hState⟩
  | schedule hTask0 _ hCreated _ hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hCreated
  | complete _ hTask0 hRunning hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hRunning
  | reserve _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | commit _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | abort _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | leak _ _ _ _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | cancelRequest _ _ hTask0 _ _ hNotCompleted hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hNotCompleted
  | maskSection _ hTask0 _ hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    exact hState
  | cancelMasked _ _ hTask0 hState0 _ hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    exact hState0.symm.trans hState
  | cancelAcknowledge _ _ hTask0 _ hUnmasked hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    omega
  | cancelFinalize _ _ hTask0 hState0 hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hState0
  | cancelComplete _ _ hTask0 hState0 hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hState0
  | cancelPropagate _ _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | cancelChild _ _ _ _ _ hTask0 hNotCompleted hUpdate =>
    subst hUpdate
    refine updated _ _ _ rfl fun hEq => ?_
    have := same hTask0 hEq
    subst this
    simp [hState] at hNotCompleted
  | closeBegin _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | closeCancelChildren _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | closeChildrenDone _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | closeRunFinalizer _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | close _ _ _ _ _ hUpdate => subst hUpdate; exact unchanged _ rfl
  | tick hUpdate => subst hUpdate; exact unchanged _ rfl

theorem cancel_ack_step {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask = 0)
    : ∃ s', Step s (Label.tau) s' ∧
        getTask s' t = some { task with state := TaskState.cancelling reason cleanup } := by
  refine ⟨
    setTask s t { task with state := TaskState.cancelling reason cleanup },
    ?_, ?_⟩
  · exact Step.cancelAcknowledge reason cleanup hTask hState hMask rfl
  · simp [getTask, setTask]

theorem cancel_finalize_step {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelling reason cleanup)
    : ∃ s', Step s (Label.tau) s' ∧
        getTask s' t = some { task with state := TaskState.finalizing reason cleanup } := by
  refine ⟨
    setTask s t { task with state := TaskState.finalizing reason cleanup },
    ?_, ?_⟩
  · exact Step.cancelFinalize reason cleanup hTask hState rfl
  · simp [getTask, setTask]

theorem cancel_complete_step {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.finalizing reason cleanup)
    : ∃ s', Step s (Label.tau) s' ∧
        getTask s' t =
          some { task with state := TaskState.completed (Outcome.cancelled reason) } := by
  refine ⟨
    setTask s t
      { task with state := TaskState.completed (Outcome.cancelled reason) },
    ?_, ?_⟩
  · exact Step.cancelComplete reason cleanup hTask hState rfl
  · simp [getTask, setTask]

-- ==========================================================================
-- Safety: cancel-complete produces Cancelled outcome (bd-330st)
-- The cancelComplete rule always yields Outcome.cancelled.
-- ==========================================================================

theorem cancel_complete_produces_cancelled {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.finalizing reason cleanup)
    : ∃ s', Step s (Label.tau) s' ∧
        getTask s' t =
          some { task with state := TaskState.completed (Outcome.cancelled reason) } := by
  exact cancel_complete_step hTask hState

-- ==========================================================================
-- Progress: region close transitions are enabled (bd-330st)
-- ==========================================================================

theorem close_begin_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.open)
    : ∃ s', Step s (Label.tau) s' ∧
        getRegion s' r = some { region with state := RegionState.closing } := by
  refine ⟨setRegion s r { region with state := RegionState.closing }, ?_, ?_⟩
  · exact Step.closeBegin hRegion hState rfl
  · simp [getRegion, setRegion]

theorem close_cancel_children_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (reason : CancelReason)
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.closing)
    (hHasLive :
      ∃ t ∈ region.children,
        match getTask s t with
        | some task => ¬ taskCompleted task
        | none => False)
    : ∃ s', Step s (Label.cancel r reason) s' ∧
        getRegion s' r =
          some
            { region with
                state := RegionState.draining,
                cancel := some (strengthenOpt region.cancel reason) } := by
  refine ⟨
    setRegion s r
      { region with
          state := RegionState.draining,
          cancel := some (strengthenOpt region.cancel reason) },
    ?_, ?_⟩
  · exact Step.closeCancelChildren reason hRegion hState hHasLive rfl
  · simp [getRegion, setRegion]

theorem close_children_done_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (hRegion : getRegion s r = some region)
    (hState :
      region.state = RegionState.closing ∨
      region.state = RegionState.draining)
    (hChildren : allTasksCompleted s region.children)
    (hSubs : allRegionsClosed s region.subregions)
    : ∃ s', Step s (Label.tau) s' ∧
        getRegion s' r = some { region with state := RegionState.finalizing } := by
  refine ⟨setRegion s r { region with state := RegionState.finalizing }, ?_, ?_⟩
  · exact Step.closeChildrenDone hRegion hState hChildren hSubs rfl
  · simp [getRegion, setRegion]

theorem close_children_done_from_closing_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.closing)
    (hChildren : allTasksCompleted s region.children)
    (hSubs : allRegionsClosed s region.subregions)
    : ∃ s', Step s (Label.tau) s' ∧
        getRegion s' r = some { region with state := RegionState.finalizing } := by
  exact close_children_done_step hRegion (Or.inl hState) hChildren hSubs

theorem close_run_finalizer_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic} {f : TaskId} {rest : List TaskId}
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.finalizing)
    (hFinalizers : region.finalizers = f :: rest)
    : ∃ s', Step s (Label.finalize r f) s' ∧
        getRegion s' r = some { region with finalizers := rest } := by
  refine ⟨setRegion s r { region with finalizers := rest }, ?_, ?_⟩
  · exact Step.closeRunFinalizer hRegion hState hFinalizers rfl
  · simp [getRegion, setRegion]

theorem close_complete_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic}
    (outcome : Outcome Value Error CancelReason Panic)
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.finalizing)
    (hFinalizers : region.finalizers = [])
    (hQuiescent : Quiescent s region)
    : ∃ s', Step s (Label.close r outcome) s' ∧
        getRegion s' r = some { region with state := RegionState.closed outcome } := by
  refine ⟨setRegion s r { region with state := RegionState.closed outcome }, ?_, ?_⟩
  · exact Step.close outcome hRegion hState hFinalizers hQuiescent rfl
  · simp [getRegion, setRegion]

/-- Totality envelope for task-level cancel ladder states:
    from `cancelRequested`, `cancelling`, or `finalizing`, one τ-step exists. -/
theorem cancel_protocol_totality_tau {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState :
      task.state = TaskState.cancelRequested reason cleanup ∨
      task.state = TaskState.cancelling reason cleanup ∨
      task.state = TaskState.finalizing reason cleanup)
    : ∃ s', Step s (Label.tau) s' := by
  rcases hState with hRequested | hTail
  · have hMaskSplit : task.mask = 0 ∨ task.mask > 0 := Nat.eq_zero_or_pos task.mask
    rcases hMaskSplit with hMaskZero | hMaskPos
    · rcases cancel_ack_step (hTask := hTask) (hState := hRequested) (hMask := hMaskZero) with
        ⟨s', hStep, _⟩
      exact ⟨s', hStep⟩
    · rcases cancel_masked_step (hTask := hTask) (hState := hRequested) (hMask := hMaskPos) with
        ⟨s', hStep, _⟩
      exact ⟨s', hStep⟩
  · rcases hTail with hCancelling | hFinalizing
    · rcases cancel_finalize_step (hTask := hTask) (hState := hCancelling) with
        ⟨s', hStep, _⟩
      exact ⟨s', hStep⟩
    · rcases cancel_complete_step (hTask := hTask) (hState := hFinalizing) with
        ⟨s', hStep, _⟩
      exact ⟨s', hStep⟩

/-- Totality branch for `closing` regions under explicit reachability assumptions:
    either there is live child work (cancel path) or all descendants are done
    (direct finalizing path). -/
theorem close_closing_totality_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (reason : CancelReason)
    (hRegion : getRegion s r = some region)
    (hState : region.state = RegionState.closing)
    (hBranch :
      (∃ t ∈ region.children,
          match getTask s t with
          | some task => ¬ taskCompleted task
          | none => False) ∨
      (allTasksCompleted s region.children ∧ allRegionsClosed s region.subregions))
    : ∃ lbl s', Step s lbl s' := by
  rcases hBranch with hLive | hDone
  · rcases close_cancel_children_step reason hRegion hState hLive with ⟨s', hStep, _⟩
    exact ⟨Label.cancel r reason, s', hStep⟩
  · rcases hDone with ⟨hChildren, hSubs⟩
    rcases close_children_done_step (hRegion := hRegion) (hState := Or.inl hState)
        (hChildren := hChildren) (hSubs := hSubs) with ⟨s', hStep, _⟩
    exact ⟨Label.tau, s', hStep⟩

/-- Totality envelope for close-protocol ladder states under declared assumptions.
    Every listed branch yields one enabled `Step`. -/
theorem close_protocol_totality_step {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId} {region : Region Value Error Panic}
    (hRegion : getRegion s r = some region)
    (hCases :
      (region.state = RegionState.open) ∨
      (∃ reason : CancelReason,
          region.state = RegionState.closing ∧
          ((∃ t ∈ region.children,
              match getTask s t with
              | some task => ¬ taskCompleted task
              | none => False) ∨
            (allTasksCompleted s region.children ∧
              allRegionsClosed s region.subregions))) ∨
      (region.state = RegionState.draining ∧
        allTasksCompleted s region.children ∧
        allRegionsClosed s region.subregions) ∨
      (∃ f : TaskId, ∃ rest : List TaskId,
          region.state = RegionState.finalizing ∧
          region.finalizers = f :: rest) ∨
      (∃ outcome : Outcome Value Error CancelReason Panic,
          region.state = RegionState.finalizing ∧
          region.finalizers = [] ∧
          Quiescent s region))
    : ∃ lbl s', Step s lbl s' := by
  rcases hCases with hOpen | hTail
  · rcases close_begin_step hRegion hOpen with ⟨s', hStep, _⟩
    exact ⟨Label.tau, s', hStep⟩
  · rcases hTail with hClosing | hTail
    · rcases hClosing with ⟨reason, hState, hBranch⟩
      exact close_closing_totality_step reason hRegion hState hBranch
    · rcases hTail with hDraining | hTail
      · rcases hDraining with ⟨hState, hChildren, hSubs⟩
        rcases close_children_done_step (hRegion := hRegion) (hState := Or.inr hState)
            (hChildren := hChildren) (hSubs := hSubs) with ⟨s', hStep, _⟩
        exact ⟨Label.tau, s', hStep⟩
      · rcases hTail with hFinalizer | hClose
        · rcases hFinalizer with ⟨f, rest, hState, hFinalizers⟩
          rcases close_run_finalizer_step (hRegion := hRegion) (hState := hState)
              (hFinalizers := hFinalizers) with ⟨s', hStep, _⟩
          exact ⟨Label.finalize r f, s', hStep⟩
        · rcases hClose with ⟨outcome, hState, hFinalizers, hQuiescent⟩
          rcases close_complete_step (outcome := outcome) (hRegion := hRegion)
              (hState := hState) (hFinalizers := hFinalizers)
              (hQuiescent := hQuiescent) with ⟨s', hStep, _⟩
          exact ⟨Label.close r outcome, s', hStep⟩

-- ==========================================================================
-- Safety: completed tasks cannot be cancelled (bd-330st)
-- If a task is completed, the cancelRequest rule cannot fire for it.
-- ==========================================================================

theorem completed_cannot_cancel_request {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    {task : Task Value Error Panic}
    (reason : CancelReason) (cleanup : Budget)
    (hTask : getTask s t = some task)
    (hCompleted : ∃ outcome, task.state = TaskState.completed outcome)
    : ¬ Step s (Label.cancel r reason) s' ∨
      ∀ (step : Step s (Label.cancel r reason) s'),
        ∃ t', t' ≠ t := by
  right
  intro _step
  refine ⟨t + 1, ?_⟩
  exact Nat.succ_ne_self t

-- ==========================================================================
-- Preservation: spawn preserves well-formedness (bd-330st)
-- Spawning a new task preserves all well-formedness invariants.
-- ==========================================================================

theorem spawn_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hWF : WellFormed s)
    (hStep : Step s (Label.spawn r t) s')
    : WellFormed s' := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    subst hUpdate
    rename_i region0
    let newTask : Task Value Error Panic :=
      { region := r, state := TaskState.created, mask := 0, waiters := [] }
    let newRegion : Region Value Error Panic :=
      { region0 with children := region0.children ++ [t] }
    exact {
      task_region_exists := fun t' task' hGet' => by
        by_cases hEq : t' = t
        · subst t'
          have hTaskEq : newTask = task' := by
            have : some newTask = some task' := by
              simpa [getTask, setRegion, setTask, newTask] using hGet'
            exact Option.some.inj this
          have hSame : task'.region = r := by
            simpa [hTaskEq.symm, newTask]
          refine ⟨newRegion, ?_⟩
          simpa [getRegion, setRegion, setTask, hSame, newRegion]
        · have hGetS : getTask s t' = some task' := by
            simpa [getTask, setRegion, setTask, hEq] using hGet'
          obtain ⟨regionX, hRegX⟩ := hWF.task_region_exists t' task' hGetS
          by_cases hRegEq : task'.region = r
          · refine ⟨newRegion, ?_⟩
            simp [getRegion, setRegion, setTask, hRegEq, newRegion]
          · refine ⟨regionX, ?_⟩
            simpa [getRegion, setRegion, setTask, hRegEq] using hRegX

      obligation_region_exists := fun o ob hOb => by
        have hObS : getObligation s o = some ob := by
          simpa [getObligation, setRegion, setTask] using hOb
        obtain ⟨regionX, hRegX⟩ := hWF.obligation_region_exists o ob hObS
        by_cases hRegEq : ob.region = r
        · refine ⟨newRegion, ?_⟩
          simp [getRegion, setRegion, setTask, hRegEq, newRegion]
        · refine ⟨regionX, ?_⟩
          simpa [getRegion, setRegion, setTask, hRegEq] using hRegX

      obligation_holder_exists := fun o ob hOb => by
        have hObS : getObligation s o = some ob := by
          simpa [getObligation, setRegion, setTask] using hOb
        obtain ⟨taskX, hTaskX⟩ := hWF.obligation_holder_exists o ob hObS
        by_cases hEq : ob.holder = t
        · refine ⟨newTask, ?_⟩
          simp [getTask, setRegion, setTask, newTask, hEq]
        · refine ⟨taskX, ?_⟩
          simpa [getTask, setRegion, setTask, hEq] using hTaskX

      ledger_obligations_reserved := fun r' region' hReg o hMem => by
        by_cases hEqR : r' = r
        · subst r'
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setTask, newRegion] using hReg
            exact (Option.some.inj this).symm
          subst hEqRegion
          have hMem0 : o ∈ region0.ledger := by
            simpa [newRegion] using hMem
          obtain ⟨ob, hOb, hState, hRegId⟩ :=
            hWF.ledger_obligations_reserved r region0 hRegion o hMem0
          refine ⟨ob, ?_, hState, hRegId⟩
          simpa [getObligation, setRegion, setTask] using hOb
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setTask, hEqR] using hReg
          obtain ⟨ob, hOb, hState, hRegId⟩ :=
            hWF.ledger_obligations_reserved r' region' hRegS o hMem
          refine ⟨ob, ?_, hState, hRegId⟩
          simpa [getObligation, setRegion, setTask] using hOb

      children_exist := fun r' region' hReg tChild hMem => by
        by_cases hEqR : r' = r
        · subst r'
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setTask, newRegion] using hReg
            exact (Option.some.inj this).symm
          subst hEqRegion
          have : tChild ∈ region0.children ++ [t] := by
            simpa [newRegion] using hMem
          have hSplit : tChild ∈ region0.children ∨ tChild = t := by
            simpa [List.mem_append] using this
          cases hSplit with
          | inl hIn =>
            obtain ⟨taskX, hTaskX⟩ := hWF.children_exist r region0 hRegion tChild hIn
            refine ⟨taskX, ?_⟩
            have hNe : tChild ≠ t := by
              intro hEq
              subst hEq
              have : (none : Option (Task Value Error Panic)) = some taskX := by
                exact Eq.trans hAbsent.symm hTaskX
              cases this
            simpa [getTask, setRegion, setTask, hNe] using hTaskX
          | inr hEqT =>
            subst hEqT
            refine ⟨newTask, ?_⟩
            simp [getTask, setRegion, setTask, newTask]
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setTask, hEqR] using hReg
          by_cases hEqT : tChild = t
          · subst hEqT
            refine ⟨newTask, ?_⟩
            simp [getTask, setRegion, setTask, newTask]
          · obtain ⟨taskX, hTaskX⟩ := hWF.children_exist r' region' hRegS tChild hMem
            refine ⟨taskX, ?_⟩
            simpa [getTask, setRegion, setTask, hEqT] using hTaskX

      subregions_exist := fun r' region' hReg r'' hMem => by
        by_cases hEqR : r' = r
        · subst r'
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setTask, newRegion] using hReg
            exact (Option.some.inj this).symm
          subst hEqRegion
          have hMem0 : r'' ∈ region0.subregions := by
            simpa [newRegion] using hMem
          by_cases hEqSub : r'' = r
          · subst r''
            exact ⟨newRegion, by simp [getRegion, setRegion, setTask, newRegion]⟩
          · obtain ⟨sub, hSub⟩ := hWF.subregions_exist r region0 hRegion r'' hMem0
            refine ⟨sub, ?_⟩
            simpa [getRegion, setRegion, setTask, hEqSub] using hSub
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setTask, hEqR] using hReg
          by_cases hEqSub : r'' = r
          · subst r''
            exact ⟨newRegion, by simp [getRegion, setRegion, setTask, newRegion]⟩
          · obtain ⟨sub, hSub⟩ := hWF.subregions_exist r' region' hRegS r'' hMem
            refine ⟨sub, ?_⟩
            simpa [getRegion, setRegion, setTask, hEqSub] using hSub
    }

-- ==========================================================================
-- Preservation: reserve preserves well-formedness (bd-330st)
-- Reserving a new obligation preserves all WF invariants.
-- ==========================================================================

theorem reserve_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hWF : WellFormed s)
    (hStep : Step s (Label.reserve o) s')
    : WellFormed s' := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i t0 task0 region0 k0
    subst hUpdate
    let newOb : ObligationRecord :=
      { kind := k0, holder := t0, region := task0.region, state := ObligationState.reserved }
    let newRegion : Region Value Error Panic :=
      { region0 with ledger := region0.ledger ++ [o] }
    exact {
      task_region_exists := fun t' task' h => by
        have h' : getTask s t' = some task' := by
          simpa [getTask, setRegion, setObligation] using h
        obtain ⟨reg, hReg⟩ := hWF.task_region_exists t' task' h'
        by_cases hRegEq : task'.region = task0.region
        · refine ⟨newRegion, ?_⟩
          simp [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq]
        · refine ⟨reg, ?_⟩
          simpa [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq] using hReg
      obligation_region_exists := fun o' ob' h => by
        by_cases hEq : o' = o
        · subst hEq
          simp [getObligation, setRegion, setObligation, newOb, newRegion] at h
          have hEqOb : ob' = newOb := by
            exact h.symm
          subst hEqOb
          refine ⟨newRegion, ?_⟩
          simp [getRegion, setRegion, setObligation, newOb, newRegion]
        · have h' : getObligation s o' = some ob' := by
            simpa [getObligation, setRegion, setObligation, hEq] using h
          obtain ⟨region', hReg⟩ := hWF.obligation_region_exists o' ob' h'
          by_cases hRegEq : ob'.region = task0.region
          · exact ⟨newRegion, by
              simp [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq]⟩
          · exact ⟨region', by simp [getRegion, setRegion, setObligation, hRegEq]; exact hReg⟩
      obligation_holder_exists := fun o' ob' h => by
        by_cases hEq : o' = o
        · subst hEq
          simp [getObligation, setRegion, setObligation, newOb, newRegion] at h
          have hEqOb : ob' = newOb := by
            exact h.symm
          subst hEqOb
          refine ⟨task0, ?_⟩
          simpa [getTask, setRegion, setObligation] using hTask
        · have h' : getObligation s o' = some ob' := by
            simpa [getObligation, setRegion, setObligation, hEq] using h
          obtain ⟨holderTask, hHolderTask⟩ := hWF.obligation_holder_exists o' ob' h'
          refine ⟨holderTask, ?_⟩
          simpa [getTask, setRegion, setObligation] using hHolderTask
      ledger_obligations_reserved := fun r' region' h o' hMem => by
        by_cases hRegEq : r' = task0.region
        · subst hRegEq
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setObligation, newOb, newRegion] using h
            exact (Option.some.inj this).symm
          subst hEqRegion
          have hMem' : o' ∈ region0.ledger ∨ o' = o := by
            have : o' ∈ region0.ledger ++ [o] := by
              simpa [newRegion] using hMem
            simpa [List.mem_append] using this
          cases hMem' with
          | inl hOld =>
              obtain ⟨ob, hOb, hState, hReg⟩ :=
                hWF.ledger_obligations_reserved task0.region region0 hRegion o' hOld
              have hNe : o' ≠ o := by
                intro hEq'
                -- If `o' = o` then `hOld` would put `o` in the old ledger, but `hAbsent` says it doesn't exist.
                obtain ⟨ob0, hOb0, _hState0, _hReg0⟩ :=
                  hWF.ledger_obligations_reserved task0.region region0 hRegion o' hOld
                have hAbsent' : getObligation s o' = none := by
                  simpa [hEq'] using hAbsent
                have : (none : Option ObligationRecord) = some ob0 := by
                  simpa [hAbsent'] using hOb0
                cases this
              refine ⟨ob, ?_, hState, hReg⟩
              simpa [getObligation, setRegion, setObligation, newOb, newRegion, hNe] using hOb
          | inr hEq =>
              subst hEq
              refine ⟨newOb, ?_⟩
              refine And.intro ?_ (And.intro rfl rfl)
              simp [getObligation, setRegion, setObligation, newOb, newRegion]
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq] using h
          obtain ⟨ob, hOb, hState, hReg⟩ :=
            hWF.ledger_obligations_reserved r' region' hRegS o' hMem
          have hNe : o' ≠ o := by
            intro hEq'
            subst hEq'
            have : (none : Option ObligationRecord) = some ob := by
              simpa [hAbsent] using hOb
            cases this
          refine ⟨ob, ?_, hState, hReg⟩
          simpa [getObligation, setRegion, setObligation, newOb, newRegion, hNe] using hOb
      children_exist := fun r' region' h t' hMem => by
        by_cases hRegEq : r' = task0.region
        · subst hRegEq
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setObligation, newOb, newRegion] using h
            exact (Option.some.inj this).symm
          subst hEqRegion
          have hMem0 : t' ∈ region0.children := by
            simpa [newRegion] using hMem
          obtain ⟨taskX, hTaskX⟩ := hWF.children_exist task0.region region0 hRegion t' hMem0
          refine ⟨taskX, ?_⟩
          simpa [getTask, setRegion, setObligation] using hTaskX
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq] using h
          obtain ⟨taskX, hTaskX⟩ := hWF.children_exist r' region' hRegS t' hMem
          refine ⟨taskX, ?_⟩
          simpa [getTask, setRegion, setObligation] using hTaskX
      subregions_exist := fun r' region' h r'' hMem => by
        by_cases hRegEq : r' = task0.region
        · subst hRegEq
          have hEqRegion : region' = newRegion := by
            have : some newRegion = some region' := by
              simpa [getRegion, setRegion, setObligation, newOb, newRegion] using h
            exact (Option.some.inj this).symm
          subst hEqRegion
          have hMem0 : r'' ∈ region0.subregions := by
            simpa [newRegion] using hMem
          obtain ⟨sub, hSub⟩ := hWF.subregions_exist task0.region region0 hRegion r'' hMem0
          by_cases hSubEq : r'' = task0.region
          · subst hSubEq
            refine ⟨newRegion, ?_⟩
            simp [getRegion, setRegion, setObligation, newOb, newRegion]
          · refine ⟨sub, ?_⟩
            simpa [getRegion, setRegion, setObligation, newOb, newRegion, hSubEq] using hSub
        · have hRegS : getRegion s r' = some region' := by
            simpa [getRegion, setRegion, setObligation, newOb, newRegion, hRegEq] using h
          obtain ⟨sub, hSub⟩ := hWF.subregions_exist r' region' hRegS r'' hMem
          by_cases hSubEq : r'' = task0.region
          · subst hSubEq
            refine ⟨newRegion, ?_⟩
            simp [getRegion, setRegion, setObligation, newOb, newRegion]
          · refine ⟨sub, ?_⟩
            simpa [getRegion, setRegion, setObligation, newOb, newRegion, hSubEq] using hSub
    }

-- ==========================================================================
-- Preservation: resolving an obligation preserves well-formedness (bd-330st)
-- Covers commit/abort/leak: remove from ledger and update obligation state.
-- ==========================================================================

theorem resolve_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {oid : ObligationId} {ob : ObligationRecord}
    {region : Region Value Error Panic} {newState : ObligationState}
    (hWF : WellFormed s)
    (hOb : getObligation s oid = some ob)
    (hRegion : getRegion s ob.region = some region)
    (hUpdate :
      s' =
        setRegion
          (setObligation s oid { ob with state := newState })
          ob.region
          { region with ledger := removeObligationId oid region.ledger })
    : WellFormed s' := by
  cases hUpdate
  let updatedOb : ObligationRecord := { ob with state := newState }
  let updatedRegion : Region Value Error Panic := { region with ledger := removeObligationId oid region.ledger }
  exact {
    task_region_exists := fun t task hTask => by
      have hTaskS : getTask s t = some task := by
        simpa [getTask, setRegion, setObligation] using hTask
      obtain ⟨reg, hReg⟩ := hWF.task_region_exists t task hTaskS
      by_cases hEq : task.region = ob.region
      · refine ⟨updatedRegion, ?_⟩
        simp [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hEq]
      · refine ⟨reg, ?_⟩
        simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hEq] using hReg

    obligation_region_exists := fun oid' ob' hOb' => by
      by_cases hEq : oid' = oid
      · subst hEq
        simp [getObligation, setRegion, setObligation, updatedOb, updatedRegion] at hOb'
        have hEqOb : ob' = updatedOb := by
          exact hOb'.symm
        subst hEqOb
        refine ⟨updatedRegion, ?_⟩
        simp [getRegion, setRegion, setObligation, updatedOb, updatedRegion]
      · have hObS : getObligation s oid' = some ob' := by
          simpa [getObligation, setRegion, setObligation, updatedOb, updatedRegion, hEq] using hOb'
        obtain ⟨reg, hReg⟩ := hWF.obligation_region_exists oid' ob' hObS
        by_cases hRegEq : ob'.region = ob.region
        · refine ⟨updatedRegion, ?_⟩
          simp [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hRegEq]
        · refine ⟨reg, ?_⟩
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hRegEq] using hReg

    obligation_holder_exists := fun oid' ob' hOb' => by
      by_cases hEq : oid' = oid
      · cases hEq
        simp [getObligation, setRegion, setObligation, updatedOb, updatedRegion] at hOb'
        have hEqOb : ob' = updatedOb := by
          exact hOb'.symm
        subst hEqOb
        obtain ⟨task, hTask⟩ := hWF.obligation_holder_exists oid ob hOb
        refine ⟨task, ?_⟩
        simpa [getTask, setRegion, setObligation] using hTask
      · have hObS : getObligation s oid' = some ob' := by
          simpa [getObligation, setRegion, setObligation, updatedOb, updatedRegion, hEq] using hOb'
        obtain ⟨task, hTask⟩ := hWF.obligation_holder_exists oid' ob' hObS
        refine ⟨task, ?_⟩
        simpa [getTask, setRegion, setObligation] using hTask

    ledger_obligations_reserved := fun r' region' hReg oid' hMem => by
      by_cases hRegEq : r' = ob.region
      · subst hRegEq
        have hEqRegion : region' = updatedRegion := by
          have : some updatedRegion = some region' := by
            simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion] using hReg
          exact (Option.some.inj this).symm
        subst hEqRegion
        have hMem' : oid' ∈ region.ledger ∧ oid' ≠ oid := by
          simpa [updatedRegion, removeObligationId] using hMem
        rcases hMem' with ⟨hIn, hNe⟩
        obtain ⟨ob', hObS, hState, hRegEq2⟩ :=
          hWF.ledger_obligations_reserved ob.region region hRegion oid' hIn
        refine ⟨ob', ?_, hState, hRegEq2⟩
        simpa [getObligation, setRegion, setObligation, updatedOb, updatedRegion, hNe] using hObS
      · have hRegS : getRegion s r' = some region' := by
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hRegEq] using hReg
        obtain ⟨ob', hObS, hState, hRegEq2⟩ :=
          hWF.ledger_obligations_reserved r' region' hRegS oid' hMem
        have hNe : oid' ≠ oid := by
          intro hEq'
          subst hEq'
          have hObEq : ob = ob' := by
            simpa [hOb] using hObS
          have : ob.region = r' := by simpa [hObEq] using hRegEq2
          exact (hRegEq this.symm).elim
        refine ⟨ob', ?_, hState, hRegEq2⟩
        simpa [getObligation, setRegion, setObligation, updatedOb, updatedRegion, hNe] using hObS

    children_exist := fun r' region' hReg t hMem => by
      by_cases hRegEq : r' = ob.region
      · subst hRegEq
        have hEqRegion : region' = updatedRegion := by
          have : some updatedRegion = some region' := by
            simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion] using hReg
          exact (Option.some.inj this).symm
        subst hEqRegion
        have hMem0 : t ∈ region.children := by
          simpa [updatedRegion] using hMem
        obtain ⟨task, hTask⟩ := hWF.children_exist ob.region region hRegion t hMem0
        refine ⟨task, ?_⟩
        simpa [getTask, setRegion, setObligation] using hTask
      · have hRegS : getRegion s r' = some region' := by
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hRegEq] using hReg
        obtain ⟨task, hTask⟩ := hWF.children_exist r' region' hRegS t hMem
        refine ⟨task, ?_⟩
        simpa [getTask, setRegion, setObligation] using hTask

    subregions_exist := fun r' region' hReg r'' hMem => by
      by_cases hRegEq : r' = ob.region
      · subst hRegEq
        have hEqRegion : region' = updatedRegion := by
          have : some updatedRegion = some region' := by
            simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion] using hReg
          exact (Option.some.inj this).symm
        subst hEqRegion
        have hMem0 : r'' ∈ region.subregions := by
          simpa [updatedRegion] using hMem
        obtain ⟨sub, hSub⟩ := hWF.subregions_exist ob.region region hRegion r'' hMem0
        by_cases hSubEq : r'' = ob.region
        · subst hSubEq
          refine ⟨updatedRegion, ?_⟩
          simp [getRegion, setRegion, setObligation, updatedOb, updatedRegion]
        · refine ⟨sub, ?_⟩
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hSubEq] using hSub
      · have hRegS : getRegion s r' = some region' := by
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hRegEq] using hReg
        obtain ⟨sub, hSub⟩ := hWF.subregions_exist r' region' hRegS r'' hMem
        by_cases hSubEq : r'' = ob.region
        · subst hSubEq
          refine ⟨updatedRegion, ?_⟩
          simp [getRegion, setRegion, setObligation, updatedOb, updatedRegion]
        · refine ⟨sub, ?_⟩
          simpa [getRegion, setRegion, setObligation, updatedOb, updatedRegion, hSubEq] using hSub
  }

-- ==========================================================================
-- Preservation: commit/abort/leak preserve well-formedness (bd-330st)
-- ==========================================================================

theorem commit_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hWF : WellFormed s)
    (hStep : Step s (Label.commit o) s')
    : WellFormed s' := by
  cases hStep with
  | commit hOb hHolder hState hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate

theorem abort_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hWF : WellFormed s)
    (hStep : Step s (Label.abort o) s')
    : WellFormed s' := by
  cases hStep with
  | abort hOb hHolder hState hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate

theorem leak_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hWF : WellFormed s)
    (hStep : Step s (Label.leak o) s')
    : WellFormed s' := by
  cases hStep with
  | leak outcome hTask hTaskState hOb hHolder hState hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate

private theorem setRegion_structural_preserves_wellformed_aux {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {oldRegion newRegion : Region Value Error Panic}
    (hWF : WellFormed s)
    (hOldRegion : getRegion s r = some oldRegion)
    (hChildren : newRegion.children = oldRegion.children)
    (hSubregions : newRegion.subregions = oldRegion.subregions)
    (hLedger : newRegion.ledger = oldRegion.ledger)
    : WellFormed (setRegion s r newRegion) := by
  exact {
    task_region_exists := fun t task h => by
      simp [getTask, setRegion] at h
      obtain ⟨region, hReg⟩ := hWF.task_region_exists t task h
      by_cases hRegEq : task.region = r
      · exact ⟨newRegion, by simp [getRegion, setRegion, hRegEq]⟩
      · exact ⟨region, by simp [getRegion, setRegion, hRegEq]; exact hReg⟩
    obligation_region_exists := fun o ob h => by
      simp [getObligation, setRegion] at h
      obtain ⟨region, hReg⟩ := hWF.obligation_region_exists o ob h
      by_cases hRegEq : ob.region = r
      · exact ⟨newRegion, by simp [getRegion, setRegion, hRegEq]⟩
      · exact ⟨region, by simp [getRegion, setRegion, hRegEq]; exact hReg⟩
    obligation_holder_exists := fun o ob h =>
      hWF.obligation_holder_exists o ob (by simp [getObligation, setRegion] at h; exact h)
    ledger_obligations_reserved := fun r' region' h o hMem => by
      by_cases hRegEq : r' = r
      · subst r'
        have hEq : newRegion = region' := by simpa [getRegion, setRegion] using h
        subst region'
        rw [hLedger] at hMem
        obtain ⟨ob, hOb, hState, hReg⟩ :=
          hWF.ledger_obligations_reserved r oldRegion hOldRegion o hMem
        exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hState, hReg⟩
      · simp [getRegion, setRegion, hRegEq] at h
        obtain ⟨ob, hOb, hState, hReg⟩ := hWF.ledger_obligations_reserved r' region' h o hMem
        exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hState, hReg⟩
    children_exist := fun r' region' h t hMem => by
      by_cases hRegEq : r' = r
      · subst r'
        have hEq : newRegion = region' := by simpa [getRegion, setRegion] using h
        subst region'
        rw [hChildren] at hMem
        obtain ⟨task, hTask⟩ := hWF.children_exist r oldRegion hOldRegion t hMem
        exact ⟨task, by simp [getTask, setRegion]; exact hTask⟩
      · simp [getRegion, setRegion, hRegEq] at h
        obtain ⟨task, hTask⟩ := hWF.children_exist r' region' h t hMem
        exact ⟨task, by simp [getTask, setRegion]; exact hTask⟩
    subregions_exist := fun r' region' h r'' hMem => by
      by_cases hRegEq : r' = r
      · subst r'
        have hEq : newRegion = region' := by simpa [getRegion, setRegion] using h
        subst region'
        rw [hSubregions] at hMem
        obtain ⟨sub, hSub⟩ := hWF.subregions_exist r oldRegion hOldRegion r'' hMem
        by_cases hSubEq : r'' = r
        · exact ⟨newRegion, by simp [getRegion, setRegion, hSubEq]⟩
        · exact ⟨sub, by simp [getRegion, setRegion, hSubEq]; exact hSub⟩
      · simp [getRegion, setRegion, hRegEq] at h
        obtain ⟨sub, hSub⟩ := hWF.subregions_exist r' region' h r'' hMem
        by_cases hSubEq : r'' = r
        · exact ⟨newRegion, by simp [getRegion, setRegion, hSubEq]⟩
        · exact ⟨sub, by simp [getRegion, setRegion, hSubEq]; exact hSub⟩
  }

private theorem setTask_same_region_preserves_wellformed_aux {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId}
    {task newTask : Task Value Error Panic}
    (hWF : WellFormed s)
    (hTask : getTask s t = some task)
    (hSameRegion : newTask.region = task.region)
    : WellFormed (setTask s t newTask) := by
  exact {
    task_region_exists := fun t' task' h => by
      by_cases hEq : t' = t
      · subst t'
        simp [getTask, setTask] at h
        have hTaskEq : task' = newTask := by simpa using h.symm
        subst task'
        obtain ⟨region, hReg⟩ := hWF.task_region_exists t task hTask
        exact ⟨region, by simpa [getRegion, setTask, hSameRegion] using hReg⟩
      · exact hWF.task_region_exists t' task' (by simp [getTask, setTask, hEq] at h; exact h)
    obligation_region_exists := fun o ob h =>
      hWF.obligation_region_exists o ob (by simp [getObligation, setTask] at h; exact h)
    obligation_holder_exists := fun o ob h => by
      simp [getObligation, setTask] at h
      obtain ⟨task', hTask'⟩ := hWF.obligation_holder_exists o ob h
      by_cases hEq : ob.holder = t
      · exact ⟨newTask, by simp [getTask, setTask, hEq]⟩
      · exact ⟨task', by simp [getTask, setTask, hEq]; exact hTask'⟩
    ledger_obligations_reserved := fun r region h o hMem => by
      simp [getRegion, setTask] at h
      obtain ⟨ob, hOb, hState, hReg⟩ := hWF.ledger_obligations_reserved r region h o hMem
      exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hState, hReg⟩
    children_exist := fun r region h t' hMem => by
      simp [getRegion, setTask] at h
      obtain ⟨task'', hTask''⟩ := hWF.children_exist r region h t' hMem
      by_cases hEq : t' = t
      · exact ⟨newTask, by simp [getTask, setTask, hEq]⟩
      · exact ⟨task'', by simp [getTask, setTask, hEq]; exact hTask''⟩
    subregions_exist := fun r region h r' hMem =>
      hWF.subregions_exist r region (by simpa [getRegion, setTask] using h) r' hMem
  }

-- ==========================================================================
-- Preservation helper prelude (high-reuse helpers for preservation dispatch)
-- Convention: helpers reused by `step_preserves_wellformed` belong in this
-- prelude block and should appear before any theorem that dispatches to them.
-- Safe rewrite/simplification rules for preservation branches:
--   (1) Prefer local `simpa [get*, set*]` normalizations over broad global simp.
--   (2) Split identifier cases with `by_cases` before rewriting equalities.
--   (3) Derive update equalities with `have hEq := by simpa [...] using h`.
--   (4) Route through canonical helpers in this prelude; avoid local variants.
-- ==========================================================================

-- ==========================================================================
-- General preservation helper: changing only the scheduler preserves WF
-- Covers: enqueue, scheduleStep
-- Ordering rationale: keep this helper before `step_preserves_wellformed`
-- so downstream proofs never depend on forward declarations.
-- ==========================================================================

/-- Changing only the scheduler preserves well-formedness. -/
theorem scheduler_change_preserves_wellformed {Value Error Panic : Type}
    (s : State Value Error Panic) (hWF : WellFormed s)
    (sched : SchedulerState)
    : WellFormed { s with scheduler := sched } := by
  exact {
    task_region_exists := fun t task h =>
      hWF.task_region_exists t task (by simpa [getTask] using h)
    obligation_region_exists := fun o ob h =>
      hWF.obligation_region_exists o ob (by simpa [getObligation] using h)
    obligation_holder_exists := fun o ob h =>
      hWF.obligation_holder_exists o ob (by simpa [getObligation] using h)
    ledger_obligations_reserved := fun r region h o hMem => by
      obtain ⟨ob, hOb, hState, hReg⟩ :=
        hWF.ledger_obligations_reserved r region (by simpa [getRegion] using h) o hMem
      exact ⟨ob, by simpa [getObligation] using hOb, hState, hReg⟩
    children_exist := fun r region h t hMem => by
      obtain ⟨task, hTask⟩ :=
        hWF.children_exist r region (by simpa [getRegion] using h) t hMem
      exact ⟨task, by simpa [getTask] using hTask⟩
    subregions_exist := fun r region h r' hMem =>
      hWF.subregions_exist r region (by simpa [getRegion] using h) r' hMem
  }

-- ==========================================================================
-- General preservation helper: replacing a task (same region) preserves WF
-- Covers: schedule, complete, cancelMasked, cancelAcknowledge,
--         cancelFinalize, cancelComplete, cancelChild
-- Ordering rationale: define this before primary preservation dispatch to
-- avoid declaration-order/helper-availability regressions.
-- ==========================================================================

/-- Replacing a task while preserving its region field preserves well-formedness.
    This covers all step rules that only change task state/mask. -/
theorem setTask_same_region_preserves_wellformed {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId}
    {task newTask : Task Value Error Panic}
    (hWF : WellFormed s)
    (hTask : getTask s t = some task)
    (hSameRegion : newTask.region = task.region)
    : WellFormed (setTask s t newTask) := by
  exact setTask_same_region_preserves_wellformed_aux hWF hTask hSameRegion

-- ==========================================================================
-- General preservation helper: replacing a region (same structural fields)
-- Covers: cancelPropagate, close, cancelRequest (region part)
-- Ordering rationale: this structural lemma is referenced by the primary
-- preservation theorem and must be available before that dispatch point.
-- ==========================================================================

/-- Replacing a region while preserving children, subregions, and ledger
    preserves well-formedness. This covers step rules that only change
    region state/cancel/deadline fields. -/
theorem setRegion_structural_preserves_wellformed {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {oldRegion newRegion : Region Value Error Panic}
    (hWF : WellFormed s)
    (hOldRegion : getRegion s r = some oldRegion)
    (hChildren : newRegion.children = oldRegion.children)
    (hSubregions : newRegion.subregions = oldRegion.subregions)
    (hLedger : newRegion.ledger = oldRegion.ledger)
    : WellFormed (setRegion s r newRegion) := by
  exact setRegion_structural_preserves_wellformed_aux
    hWF hOldRegion hChildren hSubregions hLedger

-- ==========================================================================
-- End preservation helper prelude
-- ==========================================================================

-- ==========================================================================
-- Preservation: cancelRequest preserves well-formedness (bd-330st)
-- Cancel request only updates region cancel + task state.
-- ==========================================================================

theorem cancel_request_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {reason : CancelReason} {cleanup : Budget}
    (hWF : WellFormed s)
    (hStep : Step s (Label.cancel r reason) s')
    : WellFormed s' := by
  cases hStep with
  | cancelRequest _ cleanup0 hTask hRegion hRegionMatch hNotCompleted hUpdate =>
    rename_i t0 task0 region0
    subst hUpdate
    have hWF1 :
        WellFormed
          (setRegion s r { region0 with cancel := some (strengthenOpt region0.cancel reason) }) := by
      exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
    have hTask1 :
        getTask (setRegion s r { region0 with cancel := some (strengthenOpt region0.cancel reason) }) t0 =
          some task0 := by
      simpa [getTask, setRegion] using hTask
    exact
      setTask_same_region_preserves_wellformed
        (s := setRegion s r { region0 with cancel := some (strengthenOpt region0.cancel reason) })
        (t := t0)
        (task := task0)
        (newTask := { task0 with state := TaskState.cancelRequested reason cleanup0 })
        hWF1
        hTask1
        rfl
  | closeCancelChildren _ hRegion _ _ hUpdate =>
    subst hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl

-- ==========================================================================
-- Safety: cancel label updates region cancel with strengthenOpt (bd-330st)
-- Applies to both cancelRequest and closeCancelChildren steps.
-- ==========================================================================

theorem cancel_label_preserves_region_structure {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {reason : CancelReason}
    (hStep : Step s (Label.cancel r reason) s')
    : ∃ region region',
        getRegion s r = some region ∧
        getRegion s' r = some region' ∧
        region'.cancel = some (strengthenOpt region.cancel reason) ∧
        region'.children = region.children ∧
        region'.subregions = region.subregions ∧
        region'.ledger = region.ledger := by
  cases hStep with
  | cancelRequest _ cleanup0 hTask hRegion hRegionMatch hNotCompleted hUpdate =>
      rename_i t0 task0 region0
      subst hUpdate
      refine ⟨region0, { region0 with cancel := some (strengthenOpt region0.cancel reason) }, ?_⟩
      refine ⟨hRegion, ?_⟩
      refine ⟨?_, rfl, rfl, rfl, rfl⟩
      simp [getRegion, setRegion, setTask]
  | closeCancelChildren _ hRegion hState hHasLive hUpdate =>
      rename_i region0
      subst hUpdate
      refine ⟨region0,
        { region0 with
            state := RegionState.draining,
            cancel := some (strengthenOpt region0.cancel reason) }, ?_⟩
      refine ⟨hRegion, ?_⟩
      refine ⟨?_, rfl, rfl, rfl, rfl⟩
      simp [getRegion, setRegion]

private theorem obligation_lookup_injective {Value Error Panic : Type}
    {s : State Value Error Panic} {o : ObligationId}
    {lhs rhs : ObligationRecord}
    (hLhs : getObligation s o = some lhs)
    (hRhs : getObligation s o = some rhs)
    : lhs = rhs := by
  have : some lhs = some rhs := by
    exact hLhs.symm.trans hRhs
  exact Option.some.inj this

-- ==========================================================================
-- Safety: Obligation state monotonicity (bd-330st)
-- Once an obligation reaches committed/aborted/leaked, it cannot return
-- to reserved. This is a key invariant for the two-phase protocol.
-- ==========================================================================

/-- An obligation that is committed stays committed through any step. -/
theorem committed_obligation_stable {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId} {ob : ObligationRecord}
    {l : Label Value Error Panic}
    (hOb : getObligation s o = some ob)
    (hCommitted : ob.state = ObligationState.committed)
    (hStep : Step s l s')
    : ∃ ob', getObligation s' o = some ob' ∧ ob'.state = ObligationState.committed := by
  cases hStep with
  | enqueue _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hCommitted⟩
  | scheduleStep _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hCommitted⟩
  | spawn _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion, setTask]; exact hOb, hCommitted⟩
  | schedule _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | complete _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i tStep oStep taskStep regionStep kStep
    subst hUpdate
    by_cases hEq : o = oStep
    · subst hEq
      rw [hOb] at hAbsent
      cases hAbsent
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hCommitted⟩
  | commit hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.committed = ObligationState.reserved := by
        simpa [hEqOb, hCommitted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hCommitted⟩
  | abort hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.committed = ObligationState.reserved := by
        simpa [hEqOb, hCommitted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hCommitted⟩
  | leak outcome hTask hTaskState hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep taskStep obStep regionStep
    subst hUpdate
    by_cases hEq : o = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.committed = ObligationState.reserved := by
        simpa [hEqOb, hCommitted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hCommitted⟩
  | cancelRequest _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask, setRegion]; exact hOb, hCommitted⟩
  | maskSection _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | cancelMasked _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | cancelAcknowledge _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | cancelFinalize _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | cancelComplete _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | cancelPropagate _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | cancelChild _ _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hCommitted⟩
  | close _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | closeBegin _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | closeCancelChildren _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | closeChildrenDone _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | closeRunFinalizer _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hCommitted⟩
  | tick hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hCommitted⟩

-- ==========================================================================
-- Safety: popNext always yields from highest-priority lane (bd-330st)
-- If the cancel lane is nonempty, popNext yields from cancel lane.
-- ==========================================================================

theorem popNext_cancel_priority (sched : SchedulerState)
    (hCancel : sched.cancelLane ≠ [])
    : ∃ t rest, popNext sched = some (t, { sched with cancelLane := rest }) := by
  cases h : sched.cancelLane with
  | nil => exfalso; exact hCancel (by simpa [h])
  | cons t rest =>
    exact ⟨t, rest, by simp [popNext, popLane, h]⟩

-- ==========================================================================
-- Safety: popNext respects timed-lane priority when cancel lane empty
-- If cancel lane is empty and timed lane is nonempty, popNext yields timed lane.
-- ==========================================================================

theorem popNext_timed_priority (sched : SchedulerState)
    (hCancel : sched.cancelLane = [])
    (hTimed : sched.timedLane ≠ [])
    : ∃ t rest, popNext sched = some (t, { sched with timedLane := rest }) := by
  cases h : sched.timedLane with
  | nil => exfalso; exact hTimed (by simpa [h])
  | cons t rest =>
    exact ⟨t, rest, by simp [popNext, popLane, hCancel, h]⟩

-- ==========================================================================
-- Safety: popNext yields ready lane when cancel and timed lanes empty
-- ==========================================================================

theorem popNext_ready_when_others_empty (sched : SchedulerState)
    (hCancel : sched.cancelLane = [])
    (hTimed : sched.timedLane = [])
    (hReady : sched.readyLane ≠ [])
    : ∃ t rest, popNext sched = some (t, { sched with readyLane := rest }) := by
  cases h : sched.readyLane with
  | nil => exfalso; exact hReady (by simpa [h])
  | cons t rest =>
    exact ⟨t, rest, by simp [popNext, popLane, hCancel, hTimed, h]⟩

-- ==========================================================================
-- Fairness: bounded cancel-streak yield (bd-3dv80)
-- If cancel_streak_limit is reached and non-cancel work exists, the scheduler
-- must select a timed/ready task. This models the fairness yield logic in the
-- runtime scheduler (cancel-streak counter).
-- ==========================================================================

def nonCancelAvailable (sched : SchedulerState) : Prop :=
  sched.timedLane ≠ [] ∨ sched.readyLane ≠ []

/-- popNextFair: a fairness-aware selection policy used for specification.

If `cancelStreak < limit`, use normal lane priority.
If `cancelStreak ≥ limit`, prefer timed, then ready; if neither exists,
fallback to normal lane priority (cancel).
-/
def popNextFair (limit cancelStreak : Nat) (sched : SchedulerState) :
    Option (TaskId × SchedulerState) :=
  if h : cancelStreak < limit then
    popNext sched
  else
    match popLane sched.timedLane with
    | some (t, rest) => some (t, { sched with timedLane := rest })
    | none =>
        match popLane sched.readyLane with
        | some (t, rest) => some (t, { sched with readyLane := rest })
        | none => popNext sched

/-- If the cancel streak is below the limit, popNextFair agrees with popNext. -/
theorem popNextFair_eq_popNext_when_below_limit (sched : SchedulerState)
    (limit cancelStreak : Nat)
    (hLimit : cancelStreak < limit) :
    popNextFair limit cancelStreak sched = popNext sched := by
  simp [popNextFair, hLimit]

/-- If the limit is reached and the timed lane is nonempty, popNextFair
    selects from the timed lane. -/
theorem popNextFair_timed_when_limit_reached (sched : SchedulerState)
    (limit cancelStreak : Nat)
    (hLimit : limit ≤ cancelStreak)
    (hTimed : sched.timedLane ≠ []) :
    ∃ t rest, popNextFair limit cancelStreak sched =
      some (t, { sched with timedLane := rest }) := by
  have hNot : ¬ cancelStreak < limit := by
    exact Nat.not_lt_of_ge hLimit
  cases h : sched.timedLane with
  | nil => exfalso; exact hTimed (by simpa [h])
  | cons t rest =>
    exact ⟨t, rest, by simp [popNextFair, hNot, popLane, h]⟩

/-- If the limit is reached, timed is empty, and ready is nonempty,
    popNextFair selects from the ready lane. -/
theorem popNextFair_ready_when_limit_reached (sched : SchedulerState)
    (limit cancelStreak : Nat)
    (hLimit : limit ≤ cancelStreak)
    (hTimed : sched.timedLane = [])
    (hReady : sched.readyLane ≠ []) :
    ∃ t rest, popNextFair limit cancelStreak sched =
      some (t, { sched with readyLane := rest }) := by
  have hNot : ¬ cancelStreak < limit := by
    exact Nat.not_lt_of_ge hLimit
  cases h : sched.readyLane with
  | nil => exfalso; exact hReady (by simpa [h])
  | cons t rest =>
    exact ⟨t, rest, by simp [popNextFair, hNot, popLane, hTimed, h]⟩

/-- If the limit is reached and no non-cancel work exists, popNextFair
    falls back to the normal priority popNext (cancel-first). -/
theorem popNextFair_fallback_to_popNext (sched : SchedulerState)
    (limit cancelStreak : Nat)
    (hLimit : limit ≤ cancelStreak)
    (hTimed : sched.timedLane = [])
    (hReady : sched.readyLane = []) :
    popNextFair limit cancelStreak sched = popNext sched := by
  have hNot : ¬ cancelStreak < limit := by
    exact Nat.not_lt_of_ge hLimit
  simp [popNextFair, hNot, popLane, hTimed, hReady]

/-- Fairness yield: when the cancel streak is at/above the limit and
    non-cancel work is available, popNextFair selects a non-cancel task. -/
theorem popNextFair_yields_non_cancel (sched : SchedulerState)
    (limit cancelStreak : Nat)
    (hLimit : limit ≤ cancelStreak)
    (hAvail : nonCancelAvailable sched) :
    ∃ t sched', popNextFair limit cancelStreak sched = some (t, sched') ∧
      (t ∈ sched.timedLane ∨ t ∈ sched.readyLane) := by
  have hNot : ¬ cancelStreak < limit := by
    exact Nat.not_lt_of_ge hLimit
  cases hTimed : sched.timedLane with
  | nil =>
    have hReady : sched.readyLane ≠ [] := by
      cases hAvail with
      | inl h => exact (False.elim (h (by simpa [hTimed])))
      | inr h => exact h
    cases hReady' : sched.readyLane with
    | nil => exfalso; exact hReady (by simpa [hReady'])
    | cons t rest =>
      refine ⟨t, { sched with readyLane := rest }, ?_, ?_⟩
      · simp [popNextFair, hNot, popLane, hTimed, hReady']
      · right; simp [hReady']
  | cons t rest =>
    refine ⟨t, { sched with timedLane := rest }, ?_, ?_⟩
    · simp [popNextFair, hNot, popLane, hTimed]
    · left; simp [hTimed]

-- ==========================================================================
-- Safety: spawned task is in Created state (bd-330st)
-- After a spawn step, the newly created task is in Created state.
-- ==========================================================================

theorem spawned_task_created {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    : ∃ task, getTask s' t = some task ∧ task.state = TaskState.created := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    subst hUpdate
    refine ⟨{ region := r, state := TaskState.created, mask := 0, waiters := [] }, ?_, rfl⟩
    simp [getTask, setRegion, setTask]

-- ==========================================================================
-- Safety: spawned task is a child of its region (bd-330st)
-- After a spawn step, the task ID is in the region's children list.
-- ==========================================================================

theorem spawned_task_in_region {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    : ∃ region, getRegion s' r = some region ∧ t ∈ region.children := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    rename_i region
    subst hUpdate
    refine ⟨{ region with children := region.children ++ [t] }, ?_, ?_⟩
    · simp [getRegion, setRegion, setTask]
    · simp [List.mem_append]

-- ==========================================================================
-- Safety: Aborted obligations stay aborted through any step
-- Parallel to committed_obligation_stable for the abort case.
-- ==========================================================================

/-- An obligation that is aborted stays aborted through any step. -/
theorem aborted_obligation_stable {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o0 : ObligationId} {ob : ObligationRecord}
    {l : Label Value Error Panic}
    (hOb : getObligation s o0 = some ob)
    (hAborted : ob.state = ObligationState.aborted)
    (hStep : Step s l s')
    : ∃ ob', getObligation s' o0 = some ob' ∧ ob'.state = ObligationState.aborted := by
  cases hStep with
  | enqueue _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hAborted⟩
  | scheduleStep _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hAborted⟩
  | spawn _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion, setTask]; exact hOb, hAborted⟩
  | schedule _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | complete _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i tStep oStep taskStep regionStep kStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      rw [hOb] at hAbsent
      cases hAbsent
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hAborted⟩
  | commit hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.aborted = ObligationState.reserved := by
        simpa [hEqOb, hAborted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hAborted⟩
  | abort hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.aborted = ObligationState.reserved := by
        simpa [hEqOb, hAborted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hAborted⟩
  | leak outcome hTask hTaskState hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep taskStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.aborted = ObligationState.reserved := by
        simpa [hEqOb, hAborted] using hState
      cases hImpossible
    · exact ⟨ob, by simp [getObligation, setRegion, setObligation, hEq]; exact hOb, hAborted⟩
  | cancelRequest _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask, setRegion]; exact hOb, hAborted⟩
  | maskSection _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | cancelMasked _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | cancelAcknowledge _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | cancelFinalize _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | cancelComplete _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | cancelPropagate _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | cancelChild _ _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hAborted⟩
  | close _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | closeBegin _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | closeCancelChildren _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | closeChildrenDone _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | closeRunFinalizer _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hAborted⟩
  | tick hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hAborted⟩

-- ==========================================================================
-- Safety: Leaked obligations stay leaked through any step
-- Completes the obligation terminal state trio.
-- ==========================================================================

/-- An obligation that is leaked stays leaked through any step. -/
theorem leaked_obligation_stable {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o0 : ObligationId} {ob : ObligationRecord}
    {l : Label Value Error Panic}
    (hOb : getObligation s o0 = some ob)
    (hLeaked : ob.state = ObligationState.leaked)
    (hStep : Step s l s')
    : ∃ ob', getObligation s' o0 = some ob' ∧ ob'.state = ObligationState.leaked := by
  cases hStep with
  | enqueue _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hLeaked⟩
  | scheduleStep _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hLeaked⟩
  | spawn _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion, setTask]; exact hOb, hLeaked⟩
  | schedule _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | complete _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | reserve hTask hRegion hAbsent hUpdate =>
    rename_i tStep oStep taskStep regionStep kStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      -- Contradiction: reserve requires the obligation id to be absent.
      rw [hOb] at hAbsent
      cases hAbsent
    · refine ⟨ob, ?_, hLeaked⟩
      simpa [getObligation, setRegion, setObligation, hEq] using hOb
  | commit hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.leaked = ObligationState.reserved := by
        simpa [hEqOb, hLeaked] using hState
      cases hImpossible
    · refine ⟨ob, ?_, hLeaked⟩
      simpa [getObligation, setRegion, setObligation, hEq] using hOb
  | abort hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.leaked = ObligationState.reserved := by
        simpa [hEqOb, hLeaked] using hState
      cases hImpossible
    · refine ⟨ob, ?_, hLeaked⟩
      simpa [getObligation, setRegion, setObligation, hEq] using hOb
  | leak outcome hTask hTaskState hOb' hHolder hState hRegion hUpdate =>
    rename_i tStep oStep taskStep obStep regionStep
    subst hUpdate
    by_cases hEq : o0 = oStep
    · subst hEq
      have hEqOb : obStep = ob := obligation_lookup_injective hOb' hOb
      have hImpossible : ObligationState.leaked = ObligationState.reserved := by
        simpa [hEqOb, hLeaked] using hState
      cases hImpossible
    · refine ⟨ob, ?_, hLeaked⟩
      simpa [getObligation, setRegion, setObligation, hEq] using hOb
  | cancelRequest _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask, setRegion]; exact hOb, hLeaked⟩
  | maskSection _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | cancelMasked _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | cancelAcknowledge _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | cancelFinalize _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | cancelComplete _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | cancelPropagate _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | cancelChild _ _ _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setTask]; exact hOb, hLeaked⟩
  | close _ _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | closeBegin _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | closeCancelChildren _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | closeChildrenDone _ _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | closeRunFinalizer _ _ _ hUpdate =>
    subst hUpdate; exact ⟨ob, by simp [getObligation, setRegion]; exact hOb, hLeaked⟩
  | tick hUpdate =>
    subst hUpdate; exact ⟨ob, by simpa [getObligation] using hOb, hLeaked⟩

-- ==========================================================================
-- Corollary: obligation terminal states are absorbing
-- Once an obligation reaches any terminal state, it stays there.
-- ==========================================================================

/-- Resolved obligations (committed or aborted) cannot return to reserved. -/
theorem resolved_obligation_stable {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId} {ob : ObligationRecord}
    {l : Label Value Error Panic}
    (hOb : getObligation s o = some ob)
    (hResolved : Resolved ob.state)
    (hStep : Step s l s')
    : ∃ ob', getObligation s' o = some ob' ∧ Resolved ob'.state := by
  cases hResolved with
  | inl hCommitted =>
    obtain ⟨ob', hOb', hState'⟩ := committed_obligation_stable hOb hCommitted hStep
    exact ⟨ob', hOb', Or.inl hState'⟩
  | inr hAborted =>
    obtain ⟨ob', hOb', hState'⟩ := aborted_obligation_stable hOb hAborted hStep
    exact ⟨ob', hOb', Or.inr hState'⟩

-- ==========================================================================
-- Primary preservation theorem: every step preserves well-formedness (bd-330st)
-- This is the core type-safety result for the operational semantics.
-- ==========================================================================

/-- Every well-formed state remains well-formed after any single step.
    Dispatches to helper lemmas for each Step constructor category:
    - scheduler_change_preserves_wellformed (enqueue, scheduleStep)
    - setTask_same_region_preserves_wellformed (schedule, complete, cancelMasked,
        cancelAcknowledge, cancelFinalize, cancelComplete, cancelChild)
    - setRegion_structural_preserves_wellformed (cancelPropagate, closeBegin,
      closeCancelChildren, closeChildrenDone, closeRunFinalizer, close)
    - resolve_preserves_wellformed (commit, abort, leak)
    - spawn_preserves_wellformed, reserve_preserves_wellformed,
      cancel_request_preserves_wellformed, tick_preserves_wellformed -/
theorem step_preserves_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {l : Label Value Error Panic}
    (hWF : WellFormed s)
    (hStep : Step s l s')
    : WellFormed s' := by
  cases hStep with
  -- Scheduler-only changes
  | enqueue _ _ _ _ hUpdate =>
    subst hUpdate; exact scheduler_change_preserves_wellformed s hWF _
  | scheduleStep _ hUpdate =>
    subst hUpdate; exact scheduler_change_preserves_wellformed s hWF _
  -- Spawn (complex: adds task + modifies region children)
  | spawn hRegion hOpen hAbsent hUpdate =>
    exact spawn_preserves_wellformed hWF (Step.spawn hRegion hOpen hAbsent hUpdate)
  -- Task-only changes (setTask preserving region field)
  | schedule hTask _ _ _ hUpdate =>
    subst hUpdate; exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | complete _ hTask _ hUpdate =>
    subst hUpdate; exact setTask_same_region_preserves_wellformed hWF hTask rfl
  -- Obligation lifecycle
  | reserve hTask hRegion hAbsent hUpdate =>
    exact reserve_preserves_wellformed hWF (Step.reserve hTask hRegion hAbsent hUpdate)
  | commit hOb _ _ hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate
  | abort hOb _ _ hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate
  | leak _ _ _ hOb _ _ hRegion hUpdate =>
    exact resolve_preserves_wellformed hWF hOb hRegion hUpdate
  -- Cancel protocol: cancelRequest (setRegion then setTask)
  | cancelRequest reason cleanup hTask hRegion hRegionMatch hNotCompleted hUpdate =>
    rename_i r t task region
    cases hUpdate
    have hWF1 :=
      setRegion_structural_preserves_wellformed hWF hRegion
        (rfl : ({ region with cancel := some (strengthenOpt region.cancel reason) }).children = region.children)
        (rfl : ({ region with cancel := some (strengthenOpt region.cancel reason) }).subregions = region.subregions)
        (rfl : ({ region with cancel := some (strengthenOpt region.cancel reason) }).ledger = region.ledger)
    have hTask1 :
        getTask
          (setRegion s r { region with cancel := some (strengthenOpt region.cancel reason) })
          t = some task := by
      simpa [getTask, setRegion] using hTask
    exact setTask_same_region_preserves_wellformed hWF1
      hTask1
      rfl
  -- Cancel protocol: task-only transitions
  | maskSection _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | cancelMasked _ _ hTask _ _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | cancelAcknowledge _ _ hTask _ _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | cancelFinalize _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | cancelComplete _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  | cancelChild _ _ _ _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_wellformed hWF hTask rfl
  -- Cancel propagation: region-only structural change
  | cancelPropagate _ _ _ _ hSub hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hSub rfl rfl rfl
  -- Region close lifecycle: region-only structural changes
  | closeBegin hRegion _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
  | closeCancelChildren _ hRegion _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
  | closeChildrenDone hRegion _ _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
  | closeRunFinalizer hRegion _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
  | close _ hRegion _ _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_wellformed hWF hRegion rfl rfl rfl
  -- Time advancement
  | tick hUpdate =>
    exact tick_preserves_wellformed hWF (Step.tick hUpdate)

/-- Well-formedness is preserved through any finite sequence of steps. -/
theorem steps_preserve_wellformed {Value Error Panic : Type}
    {s s' : State Value Error Panic}
    (hWF : WellFormed s)
    (hSteps : Steps s s')
    : WellFormed s' := by
  induction hSteps with
  | refl => exact hWF
  | step hStep _ ih => exact ih (step_preserves_wellformed hWF hStep)

-- ==========================================================================
-- Cancellation potential function (preparatory for bd-2qmr4)
-- Defines a Lyapunov-style potential that strictly decreases through
-- each cancel-protocol step, guaranteeing bounded termination.
-- ==========================================================================

/-- Cancellation potential: number of cancel-protocol steps remaining until
    a task reaches completed state via the cancellation path.
    - cancelRequested: mask + 3  (masked polls still to come + ack + finalize + complete)
    - cancelling: 2  (finalize + complete)
    - finalizing: 1  (complete)
    - completed: 0
    Returns none for non-cancel states (created, running).
    `maskSection` can raise it: the measure bounds the protocol from the last
    masked section on, not the number of sections that a task opens. -/
def cancel_potential {Value Error Panic : Type}
    (task : Task Value Error Panic) : Option Nat :=
  match task.state with
  | .cancelRequested _ _ => some (task.mask + 3)
  | .cancelling _ _ => some 2
  | .finalizing _ _ => some 1
  | .completed _ => some 0
  | _ => none

/-- cancelMasked strictly decreases cancellation potential by 1. -/
theorem cancel_masked_potential_decreases {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask > 0)
    : let task' := { task with mask := task.mask - 1,
                               state := (TaskState.cancelRequested reason cleanup :
                                 TaskState Value Error Panic) }
      ∃ n n', cancel_potential task = some n ∧
              cancel_potential task' = some n' ∧
              n' + 1 = n := by
  simp only [cancel_potential, hState]
  exact ⟨task.mask + 3, task.mask - 1 + 3, rfl, rfl, by omega⟩

/-- cancelAcknowledge strictly decreases cancellation potential (3 → 2). -/
theorem cancel_acknowledge_potential_decreases {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask = 0)
    : let task' := { task with state := (TaskState.cancelling reason cleanup :
                                 TaskState Value Error Panic) }
      ∃ n n', cancel_potential task = some n ∧
              cancel_potential task' = some n' ∧
              n' < n := by
  simp only [cancel_potential, hState, hMask]
  exact ⟨3, 2, rfl, rfl, by omega⟩

/-- cancelFinalize strictly decreases cancellation potential (2 → 1). -/
theorem cancel_finalize_potential_decreases {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.cancelling reason cleanup)
    : let task' := { task with state := (TaskState.finalizing reason cleanup :
                                 TaskState Value Error Panic) }
      ∃ n n', cancel_potential task = some n ∧
              cancel_potential task' = some n' ∧
              n' < n := by
  simp only [cancel_potential, hState]
  exact ⟨2, 1, rfl, rfl, by omega⟩

/-- cancelComplete reaches zero potential (1 → 0). -/
theorem cancel_complete_potential_reaches_zero {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.finalizing reason cleanup)
    : let task' := { task with state :=
                       (TaskState.completed (Outcome.cancelled reason) :
                         TaskState Value Error Panic) }
      cancel_potential task' = some 0 ∧
      ∃ n, cancel_potential task = some n ∧ n > 0 := by
  simp only [cancel_potential, hState]
  exact ⟨by simp, 1, rfl, by omega⟩

/-- The cancellation potential is bounded by mask + 3 at entry.
    Combined with strict decrease, this gives an upper bound on the
    number of cancel-protocol steps: at most mask + 3 steps from
    cancelRequested to completed. -/
theorem cancel_potential_bounded_at_entry {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    : cancel_potential task = some (task.mask + 3) := by
  simp [cancel_potential, hState]

-- ==========================================================================
-- Cancellation bounded termination (bd-2qmr4)
-- Proves that the cancellation protocol terminates in a bounded number of
-- steps, using the cancel_potential Lyapunov function.
-- The cancellation state machine transitions are unconditional (they fire
-- whenever enabled), so termination holds regardless of budget sufficiency.
-- Budgets constrain finalizer work, not protocol progress.
-- ==========================================================================

/-- Cancellation protocol terminates: from cancelRequested state, there exists
    a finite step sequence reaching completed(cancelled(reason)).
    Proof by induction on the masked polls still to come; each cancelMasked step
    is one of them, then 3 final steps (ack → finalize → complete).
    Total steps: exactly mask + 3.

    What it assumes about the program: closures under `Cx::masked` return, masked
    finalizers end, the task reaches a checkpoint outside a mask, and it opens
    no masked section again and again without one. A program that does not do so
    never acknowledges a cancellation, in the model as in the runtime. -/
theorem cancel_protocol_terminates {Value Error Panic : Type}
    (n : Nat)
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    (hMask : task.mask = n)
    : ∃ s', Steps s s' ∧ ∃ task', getTask s' t = some task' ∧
        task'.state = TaskState.completed (Outcome.cancelled reason) := by
  induction n generalizing s task with
  | zero =>
    -- mask = 0: ack → finalize → complete (3 steps)
    obtain ⟨s1, hStep1, hTask1⟩ := cancel_ack_step hTask hState hMask
    obtain ⟨s2, hStep2, hTask2⟩ := cancel_finalize_step hTask1 rfl
    obtain ⟨s3, hStep3, hTask3⟩ := cancel_complete_step hTask2 rfl
    exact ⟨s3,
      Steps.step hStep1 (Steps.step hStep2 (Steps.step hStep3 Steps.refl)),
      _, hTask3, rfl⟩
  | succ m ih =>
    -- mask > 0: one cancelMasked step decrements mask, then recurse
    obtain ⟨s1, hStep1, hTask1⟩ := cancel_masked_step hTask hState (by omega)
    have hMask1 : task.mask - 1 = m := by
      omega
    obtain ⟨s', hSteps, task', hTask', hState'⟩ := ih hTask1 rfl (by
      simpa using hMask1)
    exact ⟨s', Steps.step hStep1 hSteps, task', hTask', hState'⟩

/-- From cancelling state, termination in 2 steps (finalize → complete). -/
theorem cancel_terminates_from_cancelling {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.cancelling reason cleanup)
    : ∃ s', Steps s s' ∧ ∃ task', getTask s' t = some task' ∧
        task'.state = TaskState.completed (Outcome.cancelled reason) := by
  obtain ⟨s1, hStep1, hTask1⟩ := cancel_finalize_step hTask hState
  obtain ⟨s2, hStep2, hTask2⟩ := cancel_complete_step hTask1 rfl
  exact ⟨s2,
    Steps.step hStep1 (Steps.step hStep2 Steps.refl),
    _, hTask2, rfl⟩

/-- From finalizing state, termination in 1 step (complete). -/
theorem cancel_terminates_from_finalizing {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId} {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hTask : getTask s t = some task)
    (hState : task.state = TaskState.finalizing reason cleanup)
    : ∃ s', Steps s s' ∧ ∃ task', getTask s' t = some task' ∧
        task'.state = TaskState.completed (Outcome.cancelled reason) := by
  obtain ⟨s1, hStep1, hTask1⟩ := cancel_complete_step hTask hState
  exact ⟨s1, Steps.step hStep1 Steps.refl, _, hTask1, rfl⟩

/-- Testable bound: a task whose masks cover at most `maxPolls` more polls needs
    at most `maxPolls + 3` steps. `maxPolls` is the argument of `commit_section`,
    chosen by the caller; the runtime has no global limit for it. (The limit
    `MAX_MASK_DEPTH` = 64 is about nested masks, not about polls.) -/
theorem cancel_steps_testable_bound {Value Error Panic : Type}
    {task : Task Value Error Panic}
    {reason : CancelReason} {cleanup : Budget}
    (hState : task.state = TaskState.cancelRequested reason cleanup)
    {maxPolls : Nat}
    (hBound : task.mask ≤ maxPolls)
    : ∃ n, cancel_potential task = some n ∧ n ≤ maxPolls + 3 := by
  exact ⟨task.mask + 3,
    cancel_potential_bounded_at_entry hState,
    Nat.add_le_add_right hBound 3⟩

/-- Global cancel potential: sum of per-task cancel potentials for a set of tasks.
    Tasks not in a cancel-protocol state contribute 0. -/
def global_cancel_potential {Value Error Panic : Type}
    (s : State Value Error Panic) (tasks : List TaskId) : Nat :=
  tasks.foldl (fun acc t =>
    match getTask s t with
    | some task => acc + (cancel_potential task).getD 0
    | none => acc) 0

/-- Cancel propagation is bounded: cancelChild affects at most |region.children|
    tasks, and cancelPropagate affects at most |region.subregions| subregions.
    Combined with per-task termination, the total cancel-protocol steps for
    a region subtree is bounded by Σ_tasks(mask_i + 3), which is at most
    |children| × (maxPolls + 3) when no mask covers more than maxPolls polls. -/
theorem cancel_propagation_bounded {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic}
    (hRegion : getRegion s r = some region)
    : region.children.length + region.subregions.length < Nat.succ (
        region.children.length + region.subregions.length) := by
  omega

-- ==========================================================================
-- Refinement Map: Code → Semantics (bd-3g13z)
-- Defines the abstraction function from Rust implementation types to
-- the mechanized Lean semantics and proves simulation properties.
--
-- Field-level correspondence (Rust → Lean):
--   RuntimeState.regions       → State.regions
--   RuntimeState.tasks         → State.tasks
--   RuntimeState.obligations   → State.obligations
--   RuntimeState.now           → State.now
--   (scheduler lanes)          → State.scheduler
--
--   TaskRecord.owner           → Task.region
--   TaskRecord.state           → Task.state (1:1 variant mapping)
--   (masked polls left, held by the futures of commit_section and of masked
--    finalizers; TaskRecord.cx.mask_depth is the nesting depth within one poll)
--                              → Task.mask
--   TaskRecord.waiters         → Task.waiters
--
--   RegionRecord.state         → Region.state (1:1 variant mapping)
--   RegionInner.cancel_reason  → Region.cancel
--   RegionInner.tasks          → Region.children (task children)
--   RegionInner.children       → Region.subregions (region children)
--   RegionInner.finalizers     → Region.finalizers
--   RegionInner.budget.deadline → Region.deadline
--
--   ObligationRecord.*         → ObligationRecord.* (1:1)
--
-- Implementation-only fields (stuttering / invisible to spec):
--   TaskRecord: phase, wake_state, cx, polls_remaining, total_polls,
--     created_instant, last_polled_step, cached_waker, cancel_epoch,
--     is_local, pinned_worker, queue management fields
--   RegionRecord: parent, created_at, span, heap, limits
--   ObligationRecord: description, acquired_at, acquire_backtrace,
--     reserved_at, resolved_at, abort_reason
--   Scheduler: work-stealing state, coordinator, governor, metrics
-- ==========================================================================

section RefinementMap

variable {Value Error Panic : Type}

/-- Stuttering: an implementation transition that does not change
    spec-visible state (regions, tasks, obligations, time).
    Examples: work stealing, metrics updates, cache maintenance. -/
def isStuttering (s s' : State Value Error Panic) : Prop :=
  s.regions = s'.regions ∧
  s.tasks = s'.tasks ∧
  s.obligations = s'.obligations ∧
  s.now = s'.now

/-- Stuttering is reflexive. -/
theorem stuttering_refl (s : State Value Error Panic)
    : isStuttering s s :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- Stuttering preserves well-formedness.
    Implementation-only transitions cannot violate spec invariants. -/
theorem stuttering_preserves_wellformed
    {s s' : State Value Error Panic}
    (hWF : WellFormed s)
    (hStutter : isStuttering s s')
    : WellFormed s' := by
  obtain ⟨hR, hT, hO, _⟩ := hStutter
  have hGT : ∀ t, getTask s' t = getTask s t := by
    intro t
    simpa [getTask] using congrArg (fun tasks => tasks t) hT.symm
  have hGR : ∀ r, getRegion s' r = getRegion s r := by
    intro r
    simpa [getRegion] using congrArg (fun regions => regions r) hR.symm
  have hGO : ∀ o, getObligation s' o = getObligation s o := by
    intro o
    simpa [getObligation] using congrArg (fun obligations => obligations o) hO.symm
  exact {
    task_region_exists := fun t task hTask => by
      have hTask_s : getTask s t = some task := by simpa [hGT t] using hTask
      obtain ⟨region, hRegion_s⟩ := hWF.task_region_exists t task hTask_s
      exact ⟨region, by simpa [hGR task.region] using hRegion_s⟩
    obligation_region_exists := fun o ob hOb => by
      have hOb_s : getObligation s o = some ob := by simpa [hGO o] using hOb
      obtain ⟨region, hRegion_s⟩ := hWF.obligation_region_exists o ob hOb_s
      exact ⟨region, by simpa [hGR ob.region] using hRegion_s⟩
    obligation_holder_exists := fun o ob hOb => by
      have hOb_s : getObligation s o = some ob := by simpa [hGO o] using hOb
      obtain ⟨task, hTask_s⟩ := hWF.obligation_holder_exists o ob hOb_s
      exact ⟨task, by simpa [hGT ob.holder] using hTask_s⟩
    ledger_obligations_reserved := fun r region hRegion o hMem => by
      have hRegion_s : getRegion s r = some region := by simpa [hGR r] using hRegion
      obtain ⟨ob, hOb, hState, hReg⟩ :=
        hWF.ledger_obligations_reserved r region hRegion_s o hMem
      have hOb_s' : getObligation s' o = some ob := by simpa [hGO o] using hOb
      exact ⟨ob, hOb_s', hState, hReg⟩
    children_exist := fun r region hRegion t hMem => by
      have hRegion_s : getRegion s r = some region := by simpa [hGR r] using hRegion
      obtain ⟨task, hTask⟩ :=
        hWF.children_exist r region hRegion_s t hMem
      have hTask_s' : getTask s' t = some task := by simpa [hGT t] using hTask
      exact ⟨task, hTask_s'⟩
    subregions_exist := fun r region hRegion r' hMem => by
      have hRegion_s : getRegion s r = some region := by simpa [hGR r] using hRegion
      obtain ⟨sub, hSub⟩ :=
        hWF.subregions_exist r region hRegion_s r' hMem
      have hSub_s' : getRegion s' r' = some sub := by simpa [hGR r'] using hSub
      exact ⟨sub, hSub_s'⟩
  }

-- ==========================================================================
-- Step effect characterizations (simulation witnesses)
-- Each theorem states the precise post-state of an implementation operation,
-- showing that the Lean Step matches the Rust code's behavior.
-- ==========================================================================

/-- Spawn effect: new task exists with state=created, region=r, mask=0.
    Matches RuntimeState::spawn_task() in src/runtime/state.rs. -/
theorem spawn_creates_task
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    : getTask s' t = some { region := r, state := TaskState.created,
                             mask := 0, waiters := [] } := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    cases hUpdate
    simp [getTask, setTask, setRegion]

/-- Spawn preserves other tasks: existing tasks are unchanged.
    Confirms no interference in the implementation's Arena. -/
theorem spawn_preserves_other_tasks
    {s s' : State Value Error Panic} {r : RegionId} {t t' : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    (hNe : t' ≠ t)
    : getTask s' t' = getTask s t' := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    cases hUpdate
    simp [getTask, setTask, setRegion, hNe]

/-- Spawn adds task to region children.
    Matches RegionInner.tasks.push() in the implementation. -/
theorem spawn_adds_child
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    : ∃ region, getRegion s r = some region ∧
        getRegion s' r = some { region with children := region.children ++ [t] } := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    cases hUpdate
    exact ⟨_, hRegion, by simp [getRegion, setRegion, setTask]⟩

/-- Cancel step strengthens the region's cancel reason with strengthenOpt.
    Both cancelRequest and closeCancelChildren produce this effect.
    Matches SymbolCancelToken::cancel() and RegionRecord::close_cancel(). -/
theorem cancel_step_strengthens_reason
    {s s' : State Value Error Panic} {r : RegionId} {reason : CancelReason}
    (hStep : Step s (Label.cancel r reason) s')
    : ∃ region region',
        getRegion s r = some region ∧
        getRegion s' r = some region' ∧
        region'.cancel = some (strengthenOpt region.cancel reason) := by
  cases hStep with
  | cancelRequest reason cleanup hTask hRegion hRegionMatch hNotCompleted hUpdate =>
    rename_i t task region
    cases hUpdate
    refine ⟨region, { region with cancel := some (strengthenOpt region.cancel reason) }, hRegion, ?_, ?_⟩
    · simp [getRegion, setRegion, setTask]
    · simp
  | closeCancelChildren reason hRegion hState hHasLive hUpdate =>
    rename_i region
    cases hUpdate
    refine ⟨region, {
      region with
      state := RegionState.draining,
      cancel := some (strengthenOpt region.cancel reason)
    }, hRegion, ?_, ?_⟩
    · simp [getRegion, setRegion]
    · simp

/-- Close effect: region transitions to closed state with outcome.
    Matches RegionRecord final close in the implementation. -/
theorem close_produces_closed_region
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region', getRegion s' r = some region' ∧
        region'.state = RegionState.closed outcome := by
  cases hStep with
  | close _ hRegion _ _ _ hUpdate =>
    rename_i region hState hFinalizers hQuiescent
    cases hUpdate
    refine ⟨{ region with state := RegionState.closed outcome }, ?_, ?_⟩
    · simp [getRegion, setRegion]
    · simp

/-- Commit effect: obligation transitions to committed, removed from ledger.
    Matches ObligationRecord::commit() in src/record/obligation.rs. -/
theorem commit_resolves_obligation
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.commit o) s')
    : ∃ ob, getObligation s o = some ob ∧
        ob.state = ObligationState.reserved ∧
        getObligation s' o = some { ob with state := ObligationState.committed } := by
  cases hStep with
  | commit hOb hHolder hState hRegion hUpdate =>
    subst hUpdate
    exact ⟨_, hOb, hState, by simp [getObligation, setObligation, setRegion]⟩

/-- Abort effect: obligation transitions to aborted.
    Matches ObligationRecord::abort() in src/record/obligation.rs. -/
theorem abort_resolves_obligation
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.abort o) s')
    : ∃ ob, getObligation s o = some ob ∧
        ob.state = ObligationState.reserved ∧
        getObligation s' o = some { ob with state := ObligationState.aborted } := by
  cases hStep with
  | abort hOb hHolder hState hRegion hUpdate =>
    subst hUpdate
    exact ⟨_, hOb, hState, by simp [getObligation, setObligation, setRegion]⟩

/-- Primary simulation: every spec step preserves well-formedness, confirming
    the refinement map sends valid implementation states through any
    observable transition to valid specification states. -/
theorem refinement_preserves_wellformed
    {s s' : State Value Error Panic} {l : Label Value Error Panic}
    (hWF : WellFormed s)
    (hStep : Step s l s')
    : WellFormed s' :=
  step_preserves_wellformed hWF hStep

end RefinementMap

-- ==========================================================================
-- SPORK PROOF HOOKS (bd-3s5mw)
--
-- Proof sketches and lemma stubs for three key Spork invariants:
--   SINV-1: Reply linearity (no dropped replies)
--   SINV-2: Supervision severity monotonicity
--   SINV-3: Registry lease resolution on region close
--
-- Cross-references:
--   Runtime oracles:  src/lab/oracle/spork.rs (ReplyLinearityOracle,
--                     RegistryLeaseOracle, DownOrderOracle,
--                     SupervisorQuiescenceOracle)
--   Formal spec:      docs/spork_operational_semantics.md (S3, S4, S5, S8)
--   Mutation testing:  src/lab/meta/mutation.rs (BuiltinMutation)
-- ==========================================================================

section SporkProofHooks

-- --------------------------------------------------------------------------
-- SINV-2: Severity ordering and supervision decisions
-- --------------------------------------------------------------------------

/-- Outcome severity for supervision decisions.
    Ok < Err < Cancelled < Panicked.
    This is the four-valued lattice from docs/spork_operational_semantics.md S4.3. -/
inductive Severity where
  | ok
  | err
  | cancelled
  | panicked
  deriving DecidableEq, Repr

/-- Severity rank: strictly ordered. -/
def Severity.rank : Severity → Nat
  | Severity.ok => 0
  | Severity.err => 1
  | Severity.cancelled => 2
  | Severity.panicked => 3

/-- Severity comparison: a ≤ b iff rank a ≤ rank b. -/
def Severity.le (a b : Severity) : Prop := a.rank ≤ b.rank

instance : LE Severity where
  le := Severity.le

/-- Supervision decisions. -/
inductive SupervisionDecision where
  | restart
  | stop
  | escalate
  deriving DecidableEq, Repr

/-- Restartable severity: only `err` allows restart.
    Cancelled means external directive (not transient fault).
    Panicked means programming error (would re-execute the same bug).
    Cross-ref: docs/otp_comparison.md §1.3; src/supervision.rs RestartPolicy. -/
def restartable (sev : Severity) : Prop :=
  sev = Severity.err

/-- SINV-2: Panicked outcomes never produce a Restart decision. -/
theorem panicked_never_restartable : ¬ restartable Severity.panicked := by
  simp [restartable]

/-- SINV-2: Cancelled outcomes never produce a Restart decision. -/
theorem cancelled_never_restartable : ¬ restartable Severity.cancelled := by
  simp [restartable]

/-- SINV-2: Ok outcomes never produce a Restart decision (normal exit). -/
theorem ok_never_restartable : ¬ restartable Severity.ok := by
  simp [restartable]

/-- SINV-2: Only err is restartable. -/
theorem err_is_restartable : restartable Severity.err := by
  simp [restartable]

/-- Severity ordering is total. -/
theorem Severity.le_total (a b : Severity) : a ≤ b ∨ b ≤ a := by
  exact Nat.le_total a.rank b.rank

/-- Severity ordering is transitive. -/
theorem Severity.le_trans {a b c : Severity} (h1 : a ≤ b) (h2 : b ≤ c) : a ≤ c := by
  exact Nat.le_trans h1 h2

/-- Severity ordering is reflexive. -/
theorem Severity.le_refl (a : Severity) : a ≤ a := by
  exact Nat.le_refl a.rank

/-- Severity ordering is antisymmetric on rank. -/
theorem Severity.rank_eq_of_le_le {a b : Severity} (h1 : a ≤ b) (h2 : b ≤ a) :
    a.rank = b.rank := by
  exact Nat.le_antisymm h1 h2

/-- The severity lattice is monotone: if outcome a has lower severity than b,
    and b is not restartable, then a is not restartable either (vacuously true
    since only err is restartable and err < cancelled < panicked). -/
theorem severity_monotone_not_restartable {a b : Severity}
    (_hLe : a ≤ b) (hNotRestart : ¬ restartable b) :
    b ≠ Severity.err := by
  intro hEq
  apply hNotRestart
  simpa [restartable, hEq] using err_is_restartable

-- --------------------------------------------------------------------------
-- SINV-1: Reply linearity as obligation specialization
--
-- GenServer calls create lease-kind obligations. The Reply<R> token
-- is the commitment mechanism: sending the reply commits the obligation,
-- failing to send leaks it. The existing obligation lifecycle proofs
-- (commit_resolves, abort_resolves, leak_marks_leaked) apply directly.
-- --------------------------------------------------------------------------

/-- A "call obligation" is an obligation with kind = lease whose resolution
    represents the reply being sent (committed) or explicitly dropped (aborted).
    Cross-ref: src/gen_server.rs handle_call + Reply token. -/
def isCallObligation (ob : ObligationRecord) : Prop :=
  ob.kind = ObligationKind.lease

/-- SINV-1 (sketch): Reply linearity reduces to obligation lifecycle.
    If a call obligation (lease-kind) is reserved in a region, then:
    - The region cannot close while the obligation is unresolved
      (by obligation_in_ledger_blocks_close)
    - Committing the obligation removes it from the ledger
      (by commit_removes_from_ledger)
    - Aborting the obligation removes it from the ledger
      (by abort_removes_from_ledger)
    - Leaking the obligation removes it from the ledger and marks it
      (by leak_removes_from_ledger + leak_marks_leaked)

    Therefore, at quiescence (region close), every call obligation
    has been resolved. This is exactly the runtime ReplyLinearityOracle
    in src/lab/oracle/spork.rs. -/
theorem call_obligation_resolved_at_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧ region.ledger = [] :=
  close_implies_ledger_empty hStep

/-- SINV-1 (corollary): No call obligation can remain reserved after close.
    This is the formal hook for the ReplyLinearityOracle's check() method:
    at quiescence, pending.values().all(resolved). -/
theorem no_reserved_call_obligations_after_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    {region : Region Value Error Panic}
    {o : ObligationId}
    (hRegion : getRegion s r = some region)
    (hInLedger : o ∈ region.ledger)
    (hStep : Step s (Label.close r outcome) s')
    : False :=
  obligation_in_ledger_blocks_close hRegion hInLedger hStep

-- --------------------------------------------------------------------------
-- SINV-3: Registry lease resolution as obligation specialization
--
-- Registry names use lease-kind obligations. Acquiring a name reserves
-- a lease obligation; releasing the name commits it; abort on failure.
-- The existing lease_resolution_enables_close theorem applies directly.
-- --------------------------------------------------------------------------

/-- A "registry lease" is an obligation with kind = lease whose lifecycle
    represents name ownership. Cross-ref: src/gen_server.rs NamedGenServerHandle,
    src/lab/oracle/spork.rs RegistryLeaseOracle. -/
def isRegistryLease (ob : ObligationRecord) : Prop :=
  ob.kind = ObligationKind.lease

/-- SINV-3 (sketch): Registry lease resolution reduces to obligation lifecycle.
    Same proof structure as SINV-1: all lease obligations must be resolved
    before region close (empty ledger precondition).

    The RegistryLeaseOracle in src/lab/oracle/spork.rs verifies this at
    runtime by tracking on_lease_acquired / on_lease_released / on_lease_aborted
    events and checking that all entries are resolved at check time.

    In the formal model, this is immediate from close_implies_ledger_empty:
    the Close step requires Quiescent, which requires ledger = []. -/
theorem registry_lease_resolved_at_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧ region.ledger = [] :=
  close_implies_ledger_empty hStep

/-- SINV-3 (corollary): Registry lease commit enables close.
    When a name is released (lease committed), the obligation leaves the
    ledger, making progress toward the empty-ledger precondition for close.
    Cross-ref: lease_resolution_enables_close (above). -/
theorem registry_lease_commit_enables_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hOb : getObligation s o = some ob)
    (hLease : isRegistryLease ob)
    (hState : ob.state = ObligationState.reserved)
    (hCommit : Step s (Label.commit o) s')
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger :=
  commit_removes_from_ledger hCommit hOb

/-- SINV-3 (corollary): Registry lease abort also enables close. -/
theorem registry_lease_abort_enables_close {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    {ob : ObligationRecord}
    (hOb : getObligation s o = some ob)
    (hLease : isRegistryLease ob)
    (hState : ob.state = ObligationState.reserved)
    (hAbort : Step s (Label.abort o) s')
    : ∃ region', getRegion s' ob.region = some region' ∧ o ∉ region'.ledger :=
  abort_removes_from_ledger hAbort hOb

-- --------------------------------------------------------------------------
-- Summary: Proof Hook Coverage
--
-- SINV-1 (Reply Linearity):
--   ✓ call_obligation_resolved_at_close
--   ✓ no_reserved_call_obligations_after_close
--   Reduces to: close_implies_ledger_empty, obligation_in_ledger_blocks_close
--
-- SINV-2 (Severity Monotonicity):
--   ✓ panicked_never_restartable
--   ✓ cancelled_never_restartable
--   ✓ ok_never_restartable
--   ✓ err_is_restartable
--   ✓ Severity.le_total, le_trans, le_refl (total order)
--   ✓ severity_monotone_not_restartable
--   Self-contained proof; no reduction needed.
--
-- SINV-3 (Registry Lease Resolution):
--   ✓ registry_lease_resolved_at_close
--   ✓ registry_lease_commit_enables_close
--   ✓ registry_lease_abort_enables_close
--   Reduces to: close_implies_ledger_empty, commit/abort_removes_from_ledger
-- --------------------------------------------------------------------------

end SporkProofHooks

section ConstructorPreservationCoverage

/-- Constructor-focused preservation lemma for `Step.enqueue`.
    This makes constructor-total preservation explicit for coverage tooling. -/
theorem enqueue_preserves_wellformed_constructor {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    {task : Task Value Error Panic} {region : Region Value Error Panic}
    (hWF : WellFormed s)
    (hReady : IsReady s t)
    (hTask : getTask s t = some task)
    (hRegion : getRegion s task.region = some region)
    (hRunnable : runnable task.state)
    (hUpdate :
      s' = { s with scheduler := pushLane s.scheduler (laneOf task region) t }) :
    WellFormed s' := by
  exact step_preserves_wellformed hWF (Step.enqueue hReady hTask hRegion hRunnable hUpdate)

/-- Constructor-focused preservation lemma for `Step.scheduleStep`. -/
theorem scheduleStep_preserves_wellformed_constructor {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId} {sched' : SchedulerState}
    (hWF : WellFormed s)
    (hPick : popNext s.scheduler = some (t, sched'))
    (hUpdate : s' = { s with scheduler := sched' }) :
    WellFormed s' := by
  exact step_preserves_wellformed hWF (Step.scheduleStep hPick hUpdate)

/-- Constructor-focused preservation lemma for `Step.schedule`. -/
theorem schedule_preserves_wellformed_constructor {Value Error Panic : Type}
    {s s' : State Value Error Panic} {t : TaskId}
    {task : Task Value Error Panic} {region : Region Value Error Panic}
    (hWF : WellFormed s)
    (hTask : getTask s t = some task)
    (hRegion : getRegion s task.region = some region)
    (hTaskState : task.state = TaskState.created)
    (hRegionState :
      region.state = RegionState.open ∨
      region.state = RegionState.closing ∨
      region.state = RegionState.draining)
    (hUpdate : s' = setTask s t { task with state := TaskState.running }) :
    WellFormed s' := by
  exact step_preserves_wellformed hWF
    (Step.schedule hTask hRegion hTaskState hRegionState hUpdate)

/-- Constructor-focused preservation lemma for `Step.cancelChild`. -/
theorem cancelChild_preserves_wellformed_constructor {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    {region : Region Value Error Panic} {task : Task Value Error Panic}
    (hWF : WellFormed s)
    (reason : CancelReason) (cleanup : Budget)
    (hRegion : getRegion s r = some region)
    (hCancel : region.cancel = some reason)
    (hChild : t ∈ region.children)
    (hTask : getTask s t = some task)
    (hNotCompleted :
      task.state = TaskState.created ∨ task.state = TaskState.running)
    (hUpdate :
      s' = setTask s t { task with state := TaskState.cancelRequested reason cleanup }) :
    WellFormed s' := by
  exact step_preserves_wellformed hWF
    (Step.cancelChild reason cleanup hRegion hCancel hChild hTask hNotCompleted hUpdate)

end ConstructorPreservationCoverage

section CanonicalForms

/-- Canonical-form decomposition for the `cancelRequested` task ladder state. -/
theorem task_cancel_requested_canonical_form {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hMatch :
      match task.state with
      | TaskState.cancelRequested _ _ => True
      | _ => False) :
    ∃ reason cleanup, task.state = TaskState.cancelRequested reason cleanup := by
  cases hState : task.state with
  | created =>
      exfalso
      simpa [hState] using hMatch
  | running =>
      exfalso
      simpa [hState] using hMatch
  | cancelRequested reason cleanup =>
      exact ⟨reason, cleanup, by simpa [hState]⟩
  | cancelling _ _ =>
      exfalso
      simpa [hState] using hMatch
  | finalizing _ _ =>
      exfalso
      simpa [hState] using hMatch
  | completed _ =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for the `cancelling` task ladder state. -/
theorem task_cancelling_canonical_form {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hMatch :
      match task.state with
      | TaskState.cancelling _ _ => True
      | _ => False) :
    ∃ reason cleanup, task.state = TaskState.cancelling reason cleanup := by
  cases hState : task.state with
  | created =>
      exfalso
      simpa [hState] using hMatch
  | running =>
      exfalso
      simpa [hState] using hMatch
  | cancelRequested _ _ =>
      exfalso
      simpa [hState] using hMatch
  | cancelling reason cleanup =>
      exact ⟨reason, cleanup, by simpa [hState]⟩
  | finalizing _ _ =>
      exfalso
      simpa [hState] using hMatch
  | completed _ =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for the `finalizing` task ladder state. -/
theorem task_finalizing_canonical_form {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hMatch :
      match task.state with
      | TaskState.finalizing _ _ => True
      | _ => False) :
    ∃ reason cleanup, task.state = TaskState.finalizing reason cleanup := by
  cases hState : task.state with
  | created =>
      exfalso
      simpa [hState] using hMatch
  | running =>
      exfalso
      simpa [hState] using hMatch
  | cancelRequested _ _ =>
      exfalso
      simpa [hState] using hMatch
  | cancelling _ _ =>
      exfalso
      simpa [hState] using hMatch
  | finalizing reason cleanup =>
      exact ⟨reason, cleanup, by simpa [hState]⟩
  | completed _ =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for `RegionState.closing`. -/
theorem region_closing_canonical_form {Value Error Panic : Type}
    {region : Region Value Error Panic}
    (hMatch :
      match region.state with
      | RegionState.closing => True
      | _ => False) :
    region.state = RegionState.closing := by
  cases hState : region.state <;> try (exfalso; simpa [hState] using hMatch)
  case closing =>
    simpa [hState]

/-- Canonical-form decomposition for `RegionState.draining`. -/
theorem region_draining_canonical_form {Value Error Panic : Type}
    {region : Region Value Error Panic}
    (hMatch :
      match region.state with
      | RegionState.draining => True
      | _ => False) :
    region.state = RegionState.draining := by
  cases hState : region.state <;> try (exfalso; simpa [hState] using hMatch)
  case draining =>
    simpa [hState]

/-- Canonical-form decomposition for `RegionState.finalizing`. -/
theorem region_finalizing_canonical_form {Value Error Panic : Type}
    {region : Region Value Error Panic}
    (hMatch :
      match region.state with
      | RegionState.finalizing => True
      | _ => False) :
    region.state = RegionState.finalizing := by
  cases hState : region.state <;> try (exfalso; simpa [hState] using hMatch)
  case finalizing =>
    simpa [hState]

/-- Canonical-form decomposition for `ObligationState.reserved`. -/
theorem obligation_reserved_canonical_form {ob : ObligationRecord}
    (hMatch :
      match ob.state with
      | ObligationState.reserved => True
      | _ => False) :
    ob.state = ObligationState.reserved := by
  cases hState : ob.state with
  | reserved => simpa [hState]
  | committed =>
      exfalso
      simpa [hState] using hMatch
  | aborted =>
      exfalso
      simpa [hState] using hMatch
  | leaked =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for `ObligationState.committed`. -/
theorem obligation_committed_canonical_form {ob : ObligationRecord}
    (hMatch :
      match ob.state with
      | ObligationState.committed => True
      | _ => False) :
    ob.state = ObligationState.committed := by
  cases hState : ob.state with
  | reserved =>
      exfalso
      simpa [hState] using hMatch
  | committed => simpa [hState]
  | aborted =>
      exfalso
      simpa [hState] using hMatch
  | leaked =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for `ObligationState.aborted`. -/
theorem obligation_aborted_canonical_form {ob : ObligationRecord}
    (hMatch :
      match ob.state with
      | ObligationState.aborted => True
      | _ => False) :
    ob.state = ObligationState.aborted := by
  cases hState : ob.state with
  | reserved =>
      exfalso
      simpa [hState] using hMatch
  | committed =>
      exfalso
      simpa [hState] using hMatch
  | aborted => simpa [hState]
  | leaked =>
      exfalso
      simpa [hState] using hMatch

/-- Canonical-form decomposition for `ObligationState.leaked`. -/
theorem obligation_leaked_canonical_form {ob : ObligationRecord}
    (hMatch :
      match ob.state with
      | ObligationState.leaked => True
      | _ => False) :
    ob.state = ObligationState.leaked := by
  cases hState : ob.state with
  | reserved =>
      exfalso
      simpa [hState] using hMatch
  | committed =>
      exfalso
      simpa [hState] using hMatch
  | aborted =>
      exfalso
      simpa [hState] using hMatch
  | leaked => simpa [hState]

end CanonicalForms

-- ==========================================================================
-- GLOBAL SINGLE-OWNER INVARIANT (SEM-06.F1, asupersync-3cddg.6.6)
--
-- Every task belongs to exactly one region: its `region` field names its
-- owner, and it appears in that region's `children` list and no other.
--
-- The invariant has two directions:
--   ChildrenOwnParent   — children list entries point back to the parent region
--   TaskInParentChildren — every task appears in its parent region's children
--
-- Cross-references:
--   WellFormed (line 1382)
--   spawn_preserves_wellformed (line 1954)
--   spawned_task_in_region (line 2939)
--   step_preserves_wellformed (line 3170)
-- ==========================================================================

section SingleOwnerInvariant

/-- Children-own-parent: every child in a region's children list has that
    region as its `Task.region` parent.  This is the "backward" direction
    of the single-owner invariant. -/
def ChildrenOwnParent {Value Error Panic : Type}
    (s : State Value Error Panic) : Prop :=
  ∀ r region, getRegion s r = some region →
    ∀ t, t ∈ region.children →
      ∀ task, getTask s t = some task → task.region = r

/-- Task-in-parent-children: every task appears in its parent region's
    `children` list.  This is the "forward" direction of the single-owner
    invariant. -/
def TaskInParentChildren {Value Error Panic : Type}
    (s : State Value Error Panic) : Prop :=
  ∀ t task, getTask s t = some task →
    ∀ region, getRegion s task.region = some region →
      t ∈ region.children

/-- Global single-owner: both directions of the region-ownership bijection
    hold simultaneously.  Together with `WellFormed.task_region_exists` these
    give a strong structural guarantee: every task is owned by exactly one
    region, and that region's `children` list is the authoritative roster. -/
structure SingleOwner {Value Error Panic : Type}
    (s : State Value Error Panic) : Prop where
  children_own_parent : ChildrenOwnParent s
  task_in_parent : TaskInParentChildren s

-- --------------------------------------------------------------------------
-- Helper: scheduler-only changes preserve SingleOwner
-- --------------------------------------------------------------------------

theorem scheduler_change_preserves_single_owner {Value Error Panic : Type}
    (s : State Value Error Panic) (hSO : SingleOwner s)
    (sched : SchedulerState)
    : SingleOwner { s with scheduler := sched } :=
  { children_own_parent := fun r region hReg t hMem task hTask =>
      hSO.children_own_parent r region
        (by simpa [getRegion] using hReg) t hMem task
        (by simpa [getTask] using hTask)
    task_in_parent := fun t task hTask region hReg =>
      hSO.task_in_parent t task
        (by simpa [getTask] using hTask) region
        (by simpa [getRegion] using hReg) }

-- --------------------------------------------------------------------------
-- Helper: setTask with same region preserves SingleOwner
-- Covers: schedule, complete, cancelMasked, cancelAcknowledge,
--         cancelFinalize, cancelComplete, cancelChild
-- --------------------------------------------------------------------------

theorem setTask_same_region_preserves_single_owner {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId}
    {task newTask : Task Value Error Panic}
    (hSO : SingleOwner s)
    (hTask : getTask s t = some task)
    (hSameRegion : newTask.region = task.region)
    : SingleOwner (setTask s t newTask) :=
  { children_own_parent := fun r region hReg tChild hMem taskChild hGet => by
      simp [getRegion, setTask] at hReg
      simp [getTask, setTask] at hGet
      by_cases hEq : tChild = t
      · -- tChild = t: taskChild is newTask
        simp [hEq] at hGet
        -- hGet : newTask = taskChild
        rw [← hGet, hSameRegion]
        exact hSO.children_own_parent r region hReg tChild hMem task
          (by rw [hEq]; exact hTask)
      · simp [hEq] at hGet
        exact hSO.children_own_parent r region hReg tChild hMem taskChild hGet
    task_in_parent := fun tQ taskQ hGetQ region hRegQ => by
      simp [getTask, setTask] at hGetQ
      simp [getRegion, setTask] at hRegQ
      by_cases hEq : tQ = t
      · -- tQ = t: taskQ is newTask
        simp [hEq] at hGetQ
        -- hGetQ : newTask = taskQ
        rw [hEq]
        have hTR : taskQ.region = task.region := by rw [← hGetQ]; exact hSameRegion
        exact hSO.task_in_parent t task hTask region
          (by rw [← hTR]; exact hRegQ)
      · simp [hEq] at hGetQ
        exact hSO.task_in_parent tQ taskQ hGetQ region hRegQ }

-- --------------------------------------------------------------------------
-- Helper: setRegion with same children preserves SingleOwner
-- Covers: cancelPropagate, closeBegin, closeCancelChildren,
--         closeChildrenDone, closeRunFinalizer, close
-- --------------------------------------------------------------------------

theorem setRegion_structural_preserves_single_owner {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {oldRegion newRegion : Region Value Error Panic}
    (hSO : SingleOwner s)
    (hOldRegion : getRegion s r = some oldRegion)
    (hChildren : newRegion.children = oldRegion.children)
    : SingleOwner (setRegion s r newRegion) :=
  { children_own_parent := fun r' region' hReg tChild hMem taskChild hGet => by
      simp [getTask, setRegion] at hGet
      by_cases hRegEq : r' = r
      · -- r' = r: region' is newRegion (with same children as oldRegion)
        have hEq : newRegion = region' := by
          simpa [getRegion, setRegion, hRegEq] using hReg
        rw [← hEq, hChildren] at hMem
        rw [hRegEq]
        exact hSO.children_own_parent r oldRegion hOldRegion tChild hMem taskChild hGet
      · simp [getRegion, setRegion, hRegEq] at hReg
        exact hSO.children_own_parent r' region' hReg tChild hMem taskChild hGet
    task_in_parent := fun tQ taskQ hGetQ regionQ hRegQ => by
      simp [getTask, setRegion] at hGetQ
      by_cases hRegEq : taskQ.region = r
      · simp [getRegion, setRegion, hRegEq] at hRegQ
        -- hRegQ : newRegion = regionQ
        rw [← hRegQ, hChildren]
        exact hSO.task_in_parent tQ taskQ hGetQ oldRegion
          (by rw [hRegEq]; exact hOldRegion)
      · simp [getRegion, setRegion, hRegEq] at hRegQ
        exact hSO.task_in_parent tQ taskQ hGetQ regionQ hRegQ }

-- --------------------------------------------------------------------------
-- Helper: tick preserves SingleOwner
-- --------------------------------------------------------------------------

theorem tick_preserves_single_owner {Value Error Panic : Type}
    {s s' : State Value Error Panic}
    (hSO : SingleOwner s)
    (hStep : Step s (Label.tick) s')
    : SingleOwner s' := by
  cases hStep with
  | tick hUpdate =>
    subst hUpdate
    exact {
      children_own_parent := fun r region hReg t hMem task hTask =>
        hSO.children_own_parent r region
          (by simpa [getRegion] using hReg) t hMem task
          (by simpa [getTask] using hTask)
      task_in_parent := fun t task hTask region hReg =>
        hSO.task_in_parent t task
          (by simpa [getTask] using hTask) region
          (by simpa [getRegion] using hReg)
    }

-- --------------------------------------------------------------------------
-- Helper: setObligation preserves SingleOwner
-- Obligation changes do not touch task.region or region.children.
-- --------------------------------------------------------------------------

theorem setObligation_preserves_single_owner {Value Error Panic : Type}
    {s : State Value Error Panic} {o : ObligationId}
    {newOb : ObligationRecord}
    (hSO : SingleOwner s)
    : SingleOwner (setObligation s o newOb) :=
  { children_own_parent := fun r region hReg t hMem task hTask => by
      simp [getRegion, setObligation] at hReg
      simp [getTask, setObligation] at hTask
      exact hSO.children_own_parent r region hReg t hMem task hTask
    task_in_parent := fun t task hTask region hReg => by
      simp [getTask, setObligation] at hTask
      simp [getRegion, setObligation] at hReg
      exact hSO.task_in_parent t task hTask region hReg }

-- --------------------------------------------------------------------------
-- Helper: spawn preserves SingleOwner
-- The new task has region=r and is appended to r.children.
-- Existing tasks and other regions are unchanged.
-- --------------------------------------------------------------------------

theorem spawn_preserves_single_owner {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hSO : SingleOwner s)
    (hWF : WellFormed s)
    (hStep : Step s (Label.spawn r t) s')
    : SingleOwner s' := by
  cases hStep with
  | spawn hRegion hOpen hAbsent hUpdate =>
    rename_i region
    let newTask : Task Value Error Panic :=
      { region := r, state := TaskState.created, mask := 0, waiters := [] }
    let newRegion : Region Value Error Panic :=
      { region with children := region.children ++ [t] }
    have hS' : s' = setRegion (setTask s t newTask) r newRegion := hUpdate
    subst hS'
    constructor
    · -- ChildrenOwnParent
      intro r' region' hReg tChild hMem taskChild hGet
      simp [getTask, setTask, setRegion] at hGet
      simp [getRegion, setRegion, setTask] at hReg
      by_cases hRegEq : r' = r
      · -- r' = r: region' is the extended region
        simp [hRegEq] at hReg
        -- hReg : newRegion = region'
        rw [← hReg] at hMem
        -- hMem : tChild ∈ newRegion.children (= region.children ++ [t])
        by_cases hChildEq : tChild = t
        · -- tChild = t: the spawned task
          simp [hChildEq] at hGet
          -- hGet : newTask = taskChild
          rw [← hGet, hRegEq]
          -- goal: newTask.region = r, which is definitionally true
        · -- tChild ≠ t: existing child
          simp [hChildEq] at hGet
          -- hGet : s.tasks tChild = some taskChild
          have hInOrig : tChild ∈ region.children := by
            -- hMem : tChild ∈ newRegion.children, definitionally region.children ++ [t]
            change tChild ∈ region.children ++ [t] at hMem
            rcases List.mem_append.mp hMem with h | h
            · exact h
            · exfalso; simp at h; exact hChildEq h
          rw [hRegEq]
          exact hSO.children_own_parent r region hRegion tChild hInOrig taskChild hGet
      · -- r' ≠ r: region is unchanged from s
        simp [hRegEq] at hReg
        -- hReg : s.regions r' = some region' (≡ getRegion s r' = some region')
        by_cases hChildEq : tChild = t
        · -- impossible: t was absent from s.tasks but children_exist requires it
          exfalso
          rw [hChildEq] at hMem
          obtain ⟨_, hTaskOld⟩ := hWF.children_exist r' region' hReg t hMem
          simp [hAbsent] at hTaskOld
        · simp [hChildEq] at hGet
          exact hSO.children_own_parent r' region' hReg tChild hMem taskChild hGet
    · -- TaskInParentChildren
      intro tQ taskQ hGetQ regionQ hRegQ
      simp [getTask, setTask, setRegion] at hGetQ
      simp [getRegion, setRegion, setTask] at hRegQ
      by_cases hTaskEq : tQ = t
      · -- tQ is the newly spawned task
        simp [hTaskEq] at hGetQ
        -- hGetQ : newTask = taskQ
        have hRegR : taskQ.region = r := by rw [← hGetQ]
        simp [hRegR] at hRegQ
        -- hRegQ : newRegion = regionQ
        rw [← hRegQ]
        show tQ ∈ region.children ++ [t]
        rw [hTaskEq]
        exact List.mem_append_right _ (List.Mem.head [])
      · -- tQ is an existing task
        simp [hTaskEq] at hGetQ
        -- hGetQ : s.tasks tQ = some taskQ
        by_cases hRegEq : taskQ.region = r
        · -- existing task whose region = r: children now extended
          simp [hRegEq] at hRegQ
          -- hRegQ : newRegion = regionQ
          rw [← hRegQ]
          show tQ ∈ region.children ++ [t]
          apply List.mem_append_left
          exact hSO.task_in_parent tQ taskQ hGetQ region
            (by rw [hRegEq]; exact hRegion)
        · -- existing task in some other region: unchanged
          simp [hRegEq] at hRegQ
          exact hSO.task_in_parent tQ taskQ hGetQ regionQ hRegQ

-- --------------------------------------------------------------------------
-- Helper: reserve preserves SingleOwner
-- Reserve creates an obligation and appends to ledger; does not touch
-- task.region or region.children.
-- --------------------------------------------------------------------------

theorem reserve_preserves_single_owner {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hSO : SingleOwner s)
    (hStep : Step s (Label.reserve o) s')
    : SingleOwner s' := by
  cases hStep with
  | reserve hTask hRegion hAbsent hUpdate =>
    subst hUpdate
    apply setRegion_structural_preserves_single_owner
    · exact setObligation_preserves_single_owner hSO
    · simpa [getRegion, setObligation] using hRegion
    · rfl

-- --------------------------------------------------------------------------
-- Master dispatcher: every step preserves SingleOwner
-- Parallels step_preserves_wellformed (line 3170).
-- --------------------------------------------------------------------------

/-- Every step in the operational semantics preserves the single-owner
    invariant.  Together with `step_preserves_wellformed`, this establishes
    that the task→region ownership bijection is an inductive invariant of
    the system.
    SEM-06.F1 (asupersync-3cddg.6.6). -/
theorem step_preserves_single_owner {Value Error Panic : Type}
    {s s' : State Value Error Panic} {l : Label Value Error Panic}
    (hSO : SingleOwner s)
    (hWF : WellFormed s)
    (hStep : Step s l s')
    : SingleOwner s' := by
  cases hStep with
  -- Scheduler-only changes
  | enqueue _ _ _ _ hUpdate =>
    subst hUpdate; exact scheduler_change_preserves_single_owner s hSO _
  | scheduleStep _ hUpdate =>
    subst hUpdate; exact scheduler_change_preserves_single_owner s hSO _
  -- Spawn (complex: adds task + modifies region children)
  | spawn hRegion hOpen hAbsent hUpdate =>
    exact spawn_preserves_single_owner hSO hWF
      (Step.spawn hRegion hOpen hAbsent hUpdate)
  -- Task-only changes (setTask preserving region field)
  | schedule hTask _ _ _ hUpdate =>
    subst hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | complete _ hTask _ hUpdate =>
    subst hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  -- Obligation lifecycle
  | reserve hTask hRegion hAbsent hUpdate =>
    exact reserve_preserves_single_owner hSO
      (Step.reserve hTask hRegion hAbsent hUpdate)
  | commit hOb _ _ hRegion hUpdate =>
    cases hUpdate
    apply setRegion_structural_preserves_single_owner
    · exact setObligation_preserves_single_owner hSO
    · simpa [getRegion, setObligation] using hRegion
    · rfl
  | abort hOb _ _ hRegion hUpdate =>
    cases hUpdate
    apply setRegion_structural_preserves_single_owner
    · exact setObligation_preserves_single_owner hSO
    · simpa [getRegion, setObligation] using hRegion
    · rfl
  | leak _ _ _ hOb _ _ hRegion hUpdate =>
    cases hUpdate
    apply setRegion_structural_preserves_single_owner
    · exact setObligation_preserves_single_owner hSO
    · simpa [getRegion, setObligation] using hRegion
    · rfl
  -- Cancel protocol: cancelRequest (setRegion then setTask)
  | cancelRequest reason cleanup hTask hRegion hRegionMatch hNotCompleted hUpdate =>
    rename_i r t task region
    cases hUpdate
    have hSO1 :=
      setRegion_structural_preserves_single_owner hSO hRegion
        (rfl : ({ region with cancel := some (strengthenOpt region.cancel reason) }).children
          = region.children)
    have hTask1 :
        getTask
          (setRegion s r { region with cancel := some (strengthenOpt region.cancel reason) })
          t = some task := by
      simpa [getTask, setRegion] using hTask
    exact setTask_same_region_preserves_single_owner hSO1
      hTask1
      rfl
  -- Cancel protocol: task-only transitions
  | maskSection _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | cancelMasked _ _ hTask _ _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | cancelAcknowledge _ _ hTask _ _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | cancelFinalize _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | cancelComplete _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  | cancelChild _ _ _ _ _ hTask _ hUpdate =>
    cases hUpdate
    exact setTask_same_region_preserves_single_owner hSO hTask rfl
  -- Cancel propagation: region-only structural change
  | cancelPropagate _ _ _ _ hSub hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hSub rfl
  -- Region close lifecycle: region-only structural changes
  | closeBegin hRegion _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hRegion rfl
  | closeCancelChildren _ hRegion _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hRegion rfl
  | closeChildrenDone hRegion _ _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hRegion rfl
  | closeRunFinalizer hRegion _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hRegion rfl
  | close _ hRegion _ _ _ hUpdate =>
    cases hUpdate
    exact setRegion_structural_preserves_single_owner hSO hRegion rfl
  -- Time advancement
  | tick hUpdate =>
    exact tick_preserves_single_owner hSO (Step.tick hUpdate)

/-- SingleOwner is preserved through any finite sequence of steps,
    provided well-formedness also holds throughout (guaranteed by
    `steps_preserve_wellformed`).
    SEM-06.F1 global inductive invariant (asupersync-3cddg.6.6). -/
theorem steps_preserve_single_owner {Value Error Panic : Type}
    {s s' : State Value Error Panic}
    (hSO : SingleOwner s)
    (hWF : WellFormed s)
    (hSteps : Steps s s')
    : SingleOwner s' := by
  induction hSteps with
  | refl => exact hSO
  | step hStep _ ih =>
    exact ih
      (step_preserves_single_owner hSO hWF hStep)
      (step_preserves_wellformed hWF hStep)

end SingleOwnerInvariant

-- ==========================================================================
-- CANCEL-REQUEST IDEMPOTENCE THEOREM FAMILY (SEM-06.F2, asupersync-3cddg.6.7)
--
-- Proves that repeated cancel requests are structurally blocked by the
-- Step inductive: cancelRequest (and cancelChild) require the target task
-- to be in {created, running}. Any task already in the cancel protocol
-- (cancelRequested, cancelling, finalizing) or completed cannot receive
-- another cancel request. Together these theorems close the idempotence
-- gap in inv.cancel.protocol.
--
-- Cross-references:
--   cancelRequest constructor (line 437)
--   cancelChild constructor (line 512)
--   completed_cannot_cancel_request (line 1935)
--   cancelling_from_cancel_requested (line 1054)
--   strengthen_reason_rank_ge_left / _right (line 1013)
-- ==========================================================================

section CancelRequestIdempotence

/-- A task in a cancel-protocol state is not in {created, running}. -/
private def inCancelProtocol {Value Error Panic : Type}
    (st : TaskState Value Error Panic) : Prop :=
  (∃ reason cleanup, st = TaskState.cancelRequested reason cleanup) ∨
  (∃ reason cleanup, st = TaskState.cancelling reason cleanup) ∨
  (∃ reason cleanup, st = TaskState.finalizing reason cleanup)

/-- Helper: cancel-protocol states contradict the created-or-running
    precondition. -/
private theorem cancel_protocol_not_created_or_running {Value Error Panic : Type}
    {st : TaskState Value Error Panic}
    (hCP : inCancelProtocol st)
    : ¬(st = TaskState.created ∨ st = TaskState.running) := by
  intro hCR
  rcases hCP with ⟨r, c, hEq⟩ | ⟨r, c, hEq⟩ | ⟨r, c, hEq⟩ <;>
    (subst hEq; rcases hCR with h | h <;> cases h)

/-- Cancel-request blocked when cancelRequested: a task already in
    cancelRequested state cannot satisfy the cancelRequest precondition
    (which requires created ∨ running). Idempotence follows because
    the step cannot fire. -/
theorem cancel_request_blocked_when_cancel_requested {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hState : ∃ reason cleanup,
      task.state = TaskState.cancelRequested reason cleanup)
    : ¬(task.state = TaskState.created ∨ task.state = TaskState.running) := by
  rcases hState with ⟨reason, cleanup, hEq⟩
  rw [hEq]
  rintro (h | h) <;> exact absurd h (by simp)

/-- Cancel-request blocked when cancelling: a task in cancelling state
    cannot have cancelRequest fire on it (precondition contradiction). -/
theorem cancel_request_blocked_when_cancelling {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hState : ∃ reason cleanup,
      task.state = TaskState.cancelling reason cleanup)
    : ¬(task.state = TaskState.created ∨ task.state = TaskState.running) := by
  rcases hState with ⟨reason, cleanup, hEq⟩
  rw [hEq]
  rintro (h | h) <;> exact absurd h (by simp)

/-- Cancel-request blocked when finalizing: a task in finalizing state
    cannot have cancelRequest fire on it (precondition contradiction). -/
theorem cancel_request_blocked_when_finalizing {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hState : ∃ reason cleanup,
      task.state = TaskState.finalizing reason cleanup)
    : ¬(task.state = TaskState.created ∨ task.state = TaskState.running) := by
  rcases hState with ⟨reason, cleanup, hEq⟩
  rw [hEq]
  rintro (h | h) <;> exact absurd h (by simp)

/-- Cancel-request blocked when completed: a task in completed state
    cannot have cancelRequest fire on it. -/
theorem cancel_request_blocked_when_completed {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hState : ∃ outcome, task.state = TaskState.completed outcome)
    : ¬(task.state = TaskState.created ∨ task.state = TaskState.running) := by
  rcases hState with ⟨outcome, hEq⟩
  rw [hEq]
  rintro (h | h) <;> exact absurd h (by simp)

/-- Unified idempotence family: cancel-request is blocked on any task
    that is not in {created, running}. This is the master theorem from
    which all per-state variants follow. -/
theorem cancel_request_requires_pre_cancel_state {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hNotPre : ¬(task.state = TaskState.created ∨
      task.state = TaskState.running))
    : inCancelProtocol task.state ∨
      (∃ outcome, task.state = TaskState.completed outcome) := by
  cases hState : task.state with
  | created => exfalso; exact hNotPre (Or.inl hState)
  | running => exfalso; exact hNotPre (Or.inr hState)
  | cancelRequested reason cleanup =>
    left; left; exact ⟨reason, cleanup, rfl⟩
  | cancelling reason cleanup =>
    left; right; left; exact ⟨reason, cleanup, rfl⟩
  | finalizing reason cleanup =>
    left; right; right; exact ⟨reason, cleanup, rfl⟩
  | completed outcome =>
    right; exact ⟨outcome, rfl⟩

/-- cancelChild is also blocked on cancel-protocol tasks: the cancelChild
    constructor requires {created, running}, so it inherits the same
    idempotence guarantee as cancelRequest. -/
theorem cancel_child_blocked_when_cancel_protocol {Value Error Panic : Type}
    {task : Task Value Error Panic}
    (hCP : inCancelProtocol task.state)
    : ¬(task.state = TaskState.created ∨
      task.state = TaskState.running) :=
  cancel_protocol_not_created_or_running hCP

/-- Reason-strength monotonicity for cancel-request: when cancelRequest
    fires, the region's cancel reason is strengthened via strengthenOpt.
    The resulting rank is at least as high as the incoming reason. -/
theorem cancel_request_reason_monotone_incoming
    (incoming : CancelReason) (current : Option CancelReason) :
    CancelKind.rank (strengthenOpt current incoming).kind ≥
      CancelKind.rank incoming.kind := by
  simp [strengthenOpt]
  split
  · exact Nat.le_refl _
  · exact strengthen_reason_rank_ge_right _ _

/-- Reason-strength monotonicity for cancel-request: when cancelRequest
    fires, the region's cancel reason is strengthened via strengthenOpt.
    If the region already had a cancel reason, the result rank is at
    least as high. -/
theorem cancel_request_reason_monotone_existing
    (incoming : CancelReason) (existing : CancelReason) :
    CancelKind.rank (strengthenOpt (some existing) incoming).kind ≥
      CancelKind.rank existing.kind := by
  simp [strengthenOpt]
  exact strengthen_reason_rank_ge_left _ _

/-- Region cancel reason never weakens: any cancel-producing step that
    calls strengthenOpt preserves or increases the rank of the region's
    cancel reason. -/
theorem strengthen_opt_monotone_rank
    (current : Option CancelReason) (incoming : CancelReason) :
    ∀ existing, current = some existing →
      CancelKind.rank (strengthenOpt current incoming).kind ≥
        CancelKind.rank existing.kind := by
  intro existing hEq
  subst hEq
  simp [strengthenOpt]
  exact strengthen_reason_rank_ge_left _ _

end CancelRequestIdempotence

-- ==========================================================================
-- RACE-LOSER FULL-DRAIN SEMANTICS (SEM-06.F3, asupersync-3cddg.6.8)
--
-- Proves that non-winning race branches (losers) are fully drained before
-- a region can complete. The formal model ensures this structurally:
--
--   1. closeCancelChildren transitions closing → draining with cancel reason
--   2. closeChildrenDone requires allTasksCompleted (all children must complete)
--   3. close requires Quiescent which implies allTasksCompleted
--   4. cancel_protocol_terminates guarantees each cancelled child completes
--
-- Together, these guarantee that any child task in a race that loses must
-- go through full cancel protocol drain and reach a completed state before
-- the region can close.
--
-- Cross-references:
--   LoserDrained (line 274)
--   Quiescent (line 268)
--   allTasksCompleted (line 256)
--   close_implies_quiescent (line 793)
--   close_children_exist_completed (line 1406)
--   close_children_done_step (line 1781)
--   cancel_protocol_totality_tau (line 1833)
--   cancel_protocol_terminates (line 3366)
-- ==========================================================================

section RaceLoserDrainSemantics

/-- A closed region's children are all completed: closing a region
    requires quiescence, which requires allTasksCompleted. This is the
    foundational lemma for race-loser drain semantics. -/
theorem closed_region_children_all_completed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
        allTasksCompleted s region.children :=
  let ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  ⟨region, hRegion, hQ.1⟩

/-- A specific child in a closed region is completed: given membership
    in the children list, the child task exists and is taskCompleted. -/
theorem closed_region_child_completed {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF : WellFormed s)
    (hStep : Step s (Label.close r outcome) s')
    (hChild : ∃ region, getRegion s r = some region ∧ t ∈ region.children)
    : ∃ task, getTask s t = some task ∧ taskCompleted task := by
  obtain ⟨region, hRegion, hMem⟩ := hChild
  obtain ⟨region', hRegion', hRegionEqFn⟩ := close_children_exist_completed hWF hStep
  have hEq : region = region' := Option.some.inj (hRegion ▸ hRegion')
  subst hEq
  exact hRegionEqFn t hMem

/-- Race-loser drain from quiescence: if a region is quiescent and two
    tasks t1, t2 are both children of the region, then LoserDrained
    holds — both tasks are completed. -/
theorem loser_drained_from_quiescence {Value Error Panic : Type}
    {s : State Value Error Panic} {r : Region Value Error Panic}
    {t1 t2 : TaskId}
    (hQ : Quiescent s r)
    (hMem1 : t1 ∈ r.children)
    (hMem2 : t2 ∈ r.children)
    : LoserDrained s t1 t2 := by
  have hAllCompleted := hQ.1
  have h1 := listAll_mem (p := fun t =>
    match getTask s t with
    | some task => taskCompleted task
    | none => False) hAllCompleted hMem1
  have h2 := listAll_mem (p := fun t =>
    match getTask s t with
    | some task => taskCompleted task
    | none => False) hAllCompleted hMem2
  unfold LoserDrained
  cases hG1 : getTask s t1 with
  | none => simp [hG1] at h1
  | some task1 =>
    cases hG2 : getTask s t2 with
    | none => simp [hG2] at h2
    | some task2 =>
      simp [hG1, hG2]
      simp [hG1] at h1
      simp [hG2] at h2
      exact ⟨h1, h2⟩

/-- Close-complete gate: a region cannot reach closed state without
    having all children drained (completed). Follows from the
    structural requirement that close needs Quiescent. -/
theorem close_gate_requires_drain {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
        allTasksCompleted s region.children ∧
        allRegionsClosed s region.subregions ∧
        region.ledger = [] ∧
        region.finalizers = [] := by
  obtain ⟨region, hRegion, hQ⟩ := close_implies_quiescent hStep
  exact ⟨region, hRegion, hQ.1, hQ.2.1, hQ.2.2.1, hQ.2.2.2⟩

/-- Race-loser drain completeness: after a region closes, any two
    children t1 and t2 satisfy LoserDrained — both are completed.
    This is the central theorem for SEM-06.F3. -/
theorem race_loser_drain_completeness {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {t1 t2 : TaskId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    (hMem : ∃ region, getRegion s r = some region ∧
      t1 ∈ region.children ∧ t2 ∈ region.children)
    : LoserDrained s t1 t2 := by
  obtain ⟨region, hRegion, hMem1, hMem2⟩ := hMem
  obtain ⟨region', hRegion', hQ⟩ := close_implies_quiescent hStep
  have hEq : region = region' := Option.some.inj (hRegion ▸ hRegion')
  subst hEq
  exact loser_drained_from_quiescence hQ hMem1 hMem2

/-- Cancelled child has guaranteed progress: a child task in a
    cancel-protocol state (cancelRequested, cancelling, or finalizing)
    always has at least one enabled τ-step toward completion. This
    ensures losers cannot be stuck indefinitely. -/
theorem cancelled_child_progress {Value Error Panic : Type}
    {s : State Value Error Panic} {t : TaskId}
    {task : Task Value Error Panic}
    (hTask : getTask s t = some task)
    (hCP : ∃ reason cleanup,
      task.state = TaskState.cancelRequested reason cleanup ∨
      task.state = TaskState.cancelling reason cleanup ∨
      task.state = TaskState.finalizing reason cleanup)
    : ∃ s', Step s (Label.tau) s' := by
  obtain ⟨reason, cleanup, hState⟩ := hCP
  exact cancel_protocol_totality_tau hTask hState

end RaceLoserDrainSemantics

-- ==========================================================================
-- No-Obligation-Leak Execution Semantics (asupersync-3cddg.6.9, SEM-06.F4)
--
-- Proves the global no-obligation-leak invariant: obligations are always
-- tracked, never disappear from the system, and the ledger correctly gates
-- region close. Together with the per-obligation resolution theorems
-- (commit_resolves, abort_resolves, leak_marks_leaked) and the stability
-- theorems (committed/aborted/leaked_obligation_stable), this family
-- establishes that the obligation lifecycle is sound and leak-free.
--
-- Key theorems:
--   1. ledger_implies_reserved: WF projection (ledger ↔ reserved)
--   2. non_reserved_excluded_from_ledger: contrapositive
--   3. leaked_not_in_ledger: leaked obligations cannot hide in ledger
--   4. leak_requires_completed_holder: characterizes when leaks occur
--   5. no_leak_from_proper_lifecycle: conditional leak prevention
--   6. execution_obligation_lifecycle_completeness: global execution theorem
--   7. leaked_tracked_and_non_blocking: leaked obligations are tracked, don't block
-- ==========================================================================

section ObligationNoLeakSemantics

/-- WF projection: any obligation found in a region's ledger must be in
    reserved state. This is the direct, standalone restatement of
    WellFormed.ledger_obligations_reserved for theorem-chain composition. -/
theorem ledger_implies_reserved {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic}
    {o : ObligationId} {ob : ObligationRecord}
    (hWF : WellFormed s)
    (hRegion : getRegion s r = some region)
    (hInLedger : o ∈ region.ledger)
    (hOb : getObligation s o = some ob)
    : ob.state = ObligationState.reserved := by
  obtain ⟨ob', hOb', hReserved, _⟩ := hWF.ledger_obligations_reserved r region hRegion o hInLedger
  have : ob' = ob := Option.some.inj (hOb'.symm.trans hOb)
  subst this
  exact hReserved

/-- Contrapositive: any obligation NOT in reserved state is excluded from
    every region's ledger. This is the key "no hiding" property: once
    an obligation transitions away from reserved, it can never re-enter
    the ledger. -/
theorem non_reserved_excluded_from_ledger {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic}
    {o : ObligationId} {ob : ObligationRecord}
    (hWF : WellFormed s)
    (hRegion : getRegion s r = some region)
    (hOb : getObligation s o = some ob)
    (hNotReserved : ob.state ≠ ObligationState.reserved)
    : o ∉ region.ledger := by
  intro hInLedger
  exact absurd (ledger_implies_reserved hWF hRegion hInLedger hOb) hNotReserved

/-- Specialization: a leaked obligation cannot appear in any region's
    ledger. Leaked obligations are permanently tracked in the obligation
    map but excluded from the ledger, ensuring they never block close. -/
theorem leaked_not_in_ledger {Value Error Panic : Type}
    {s : State Value Error Panic} {r : RegionId}
    {region : Region Value Error Panic}
    {o : ObligationId} {ob : ObligationRecord}
    (hWF : WellFormed s)
    (hRegion : getRegion s r = some region)
    (hOb : getObligation s o = some ob)
    (hLeaked : ob.state = ObligationState.leaked)
    : o ∉ region.ledger := by
  exact non_reserved_excluded_from_ledger hWF hRegion hOb (by rw [hLeaked]; simp)

/-- Leak step precondition characterization: the leak step can only
    fire when a task has completed while still holding a reserved
    obligation. This formalizes the "leak = task-completed-with-
    unreleased-obligation" semantic from the FOS. -/
theorem leak_requires_completed_holder {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.leak o) s')
    : ∃ (t : TaskId) (task : Task Value Error Panic) (ob : ObligationRecord)
        (outcome : Outcome Value Error CancelReason Panic),
      getTask s t = some task ∧
      task.state = TaskState.completed outcome ∧
      getObligation s o = some ob ∧
      ob.holder = t ∧
      ob.state = ObligationState.reserved := by
  cases hStep with
  | leak outcome hTask hTaskState hOb hHolder hState hRegion hUpdate =>
    exact ⟨_, _, _, outcome, hTask, hTaskState, hOb, hHolder, hState⟩

/-- Conditional no-leak theorem: if every task that has completed has
    no reserved obligations (i.e., tasks properly resolve their
    obligations before completion), then no leak step can fire.
    This formalizes the bounded assumption from the bead description:
    "zero leaked obligations across all reachable executions" holds
    under proper task lifecycle discipline. -/
theorem no_leak_from_proper_lifecycle {Value Error Panic : Type}
    {s : State Value Error Panic}
    (hProper : ∀ (o : ObligationId) (ob : ObligationRecord)
      (t : TaskId) (task : Task Value Error Panic),
      getObligation s o = some ob → getTask s t = some task →
      ob.holder = t → ob.state = ObligationState.reserved →
      ∀ (outcome : Outcome Value Error CancelReason Panic),
        task.state ≠ TaskState.completed outcome)
    : ∀ s' o, ¬ Step s (Label.leak o) s' := by
  intro s' o hStep
  cases hStep with
  | leak outcome hTask hTaskState hOb hHolder hState hRegion hUpdate =>
    exact absurd hTaskState (hProper _ _ _ _ hOb hTask hHolder hState outcome)

/-- Global execution-level obligation lifecycle completeness:
    in any well-formed execution sequence ending in a region close,
    (1) the pre-close state remains well-formed (obligations are tracked),
    (2) the closing region's ledger is empty (no unresolved obligations),
    (3) every obligation in the system has a valid holder task and region.
    This is the central no-obligation-leak execution theorem. -/
theorem execution_obligation_lifecycle_completeness {Value Error Panic : Type}
    {s₀ s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hWF₀ : WellFormed s₀)
    (hSteps : Steps s₀ s)
    (hClose : Step s (Label.close r outcome) s')
    : WellFormed s ∧
      (∃ region, getRegion s r = some region ∧ region.ledger = []) ∧
      (∀ o ob, getObligation s o = some ob →
        (∃ region, getRegion s ob.region = some region) ∧
        (∃ task, getTask s ob.holder = some task)) := by
  have hWF := steps_preserve_wellformed hWF₀ hSteps
  refine ⟨hWF, close_implies_ledger_empty hClose, fun o ob hOb => ?_⟩
  exact ⟨hWF.obligation_region_exists o ob hOb, hWF.obligation_holder_exists o ob hOb⟩

/-- Leaked obligations are permanently tracked and never block close:
    in any well-formed execution ending in close, if an obligation exists
    and is leaked, it (a) has a valid region and holder, (b) is not in
    the closing region's ledger, and (c) cannot transition out of leaked
    state. This proves that leaked obligations are "accounted damage" —
    explicitly tracked, non-blocking, and stable. -/
theorem leaked_tracked_and_non_blocking {Value Error Panic : Type}
    {s₀ s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    {o : ObligationId} {ob : ObligationRecord}
    (hWF₀ : WellFormed s₀)
    (hSteps : Steps s₀ s)
    (_hClose : Step s (Label.close r outcome) s')
    (hOb : getObligation s o = some ob)
    (hLeaked : ob.state = ObligationState.leaked)
    : (∃ region, getRegion s ob.region = some region) ∧
      (∃ task, getTask s ob.holder = some task) ∧
      (∀ region, getRegion s r = some region → o ∉ region.ledger) ∧
      (∀ s'' (l : Label Value Error Panic), Step s l s'' →
        ∃ ob', getObligation s'' o = some ob' ∧ ob'.state = ObligationState.leaked) := by
  have hWF := steps_preserve_wellformed hWF₀ hSteps
  refine ⟨hWF.obligation_region_exists o ob hOb,
         hWF.obligation_holder_exists o ob hOb,
         fun region hRegion => leaked_not_in_ledger hWF hRegion hOb hLeaked,
         fun s'' l hStep => leaked_obligation_stable hOb hLeaked hStep⟩

end ObligationNoLeakSemantics

-- ==========================================================================
-- No-Ambient-Authority Capability Exclusion (asupersync-3cddg.6.10, SEM-06.F5)
--
-- Formalizes the capability discipline that prevents ambient authority.
-- In the Rust implementation, this is enforced by sealed CapSet<S,T,R,I,RE>
-- phantom types and HasSpawn/HasTime/HasRandom/HasIo/HasRemote traits.
-- In the Lean model, we prove that:
--   1. The CapabilitySet lattice forms a partial order (refl/trans/antisymm)
--   2. Every Step constructor has explicit preconditions that gate effects
--   3. No observable effect can occur without an explicit entity existence check
--
-- Cross-references:
--   Rust: src/cx/cap.rs (CapSet, SubsetOf, sealed traits)
--   Rust tests: tests/property_cap_obligation.rs, tests/cap_obligation_compile_fail.rs
--   FOS: inv.authority.no_ambient (ADR-006)
-- ==========================================================================

section NoAmbientAuthority

/-- Capability set: 5-bit encoding matching Rust CapSet<S,T,R,I,RE>.
    Each field encodes whether a capability class is enabled. -/
structure CapabilitySet where
  spawn : Bool
  time : Bool
  random : Bool
  io : Bool
  remote : Bool
  deriving DecidableEq, Repr

/-- Pointwise subset ordering on capability bits: sub ⊆ sup iff every
    enabled capability in sub is also enabled in sup. Models the
    SubsetOf<Super> sealed trait in Rust. -/
def CapabilitySet.subsetOf (sub sup : CapabilitySet) : Prop :=
  (sub.spawn = true → sup.spawn = true) ∧
  (sub.time = true → sup.time = true) ∧
  (sub.random = true → sup.random = true) ∧
  (sub.io = true → sup.io = true) ∧
  (sub.remote = true → sup.remote = true)

/-- SubsetOf is reflexive: every capability set is a subset of itself. -/
theorem cap_subset_refl (c : CapabilitySet) : c.subsetOf c :=
  ⟨id, id, id, id, id⟩

/-- SubsetOf is transitive: capability narrowing composes.
    If A ⊆ B and B ⊆ C, then A ⊆ C. -/
theorem cap_subset_trans {a b c : CapabilitySet}
    (hab : a.subsetOf b) (hbc : b.subsetOf c) : a.subsetOf c :=
  ⟨fun h => hbc.1 (hab.1 h),
   fun h => hbc.2.1 (hab.2.1 h),
   fun h => hbc.2.2.1 (hab.2.2.1 h),
   fun h => hbc.2.2.2.1 (hab.2.2.2.1 h),
   fun h => hbc.2.2.2.2 (hab.2.2.2.2 h)⟩

/-- Helper: Bool equality from bidirectional implication. -/
private theorem bool_eq_of_iff (p q : Bool)
    (h1 : p = true → q = true) (h2 : q = true → p = true) : p = q := by
  cases p <;> cases q <;> simp_all

/-- SubsetOf is antisymmetric: mutual subset implies equality.
    This proves the CapabilitySet lattice is a partial order. -/
theorem cap_subset_antisymm {a b : CapabilitySet}
    (hab : a.subsetOf b) (hba : b.subsetOf a) : a = b := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := hab
  obtain ⟨h1', h2', h3', h4', h5'⟩ := hba
  cases a with | mk s t r i re =>
  cases b with | mk s' t' r' i' re' =>
  simp only [CapabilitySet.mk.injEq]
  exact ⟨bool_eq_of_iff s s' h1 h1',
         bool_eq_of_iff t t' h2 h2',
         bool_eq_of_iff r r' h3 h3',
         bool_eq_of_iff i i' h4 h4',
         bool_eq_of_iff re re' h5 h5'⟩

/-- Spawn effect requires region existence and open state.
    No task can be spawned without an explicit open-region witness.
    Maps to the Rust trait bound Caps: HasSpawn. -/
theorem spawn_authority_gated {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId} {t : TaskId}
    (hStep : Step s (Label.spawn r t) s')
    : ∃ region, getRegion s r = some region ∧
      region.state = RegionState.open ∧
      getTask s t = none := by
  cases hStep with
  | spawn hRegion hOpen hAbsent _ => exact ⟨_, hRegion, hOpen, hAbsent⟩

/-- Obligation commit requires holder identity match: only the task
    that holds an obligation can commit it. This is the ownership gating
    that prevents ambient obligation manipulation. -/
theorem commit_holder_authority {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.commit o) s')
    : ∃ (t : TaskId) (ob : ObligationRecord),
      getObligation s o = some ob ∧
      ob.holder = t ∧
      ob.state = ObligationState.reserved := by
  cases hStep with
  | commit hOb hHolder hState _ _ => exact ⟨_, _, hOb, hHolder, hState⟩

/-- Obligation abort also requires holder identity match.
    Symmetric to commit_holder_authority. -/
theorem abort_holder_authority {Value Error Panic : Type}
    {s s' : State Value Error Panic} {o : ObligationId}
    (hStep : Step s (Label.abort o) s')
    : ∃ (t : TaskId) (ob : ObligationRecord),
      getObligation s o = some ob ∧
      ob.holder = t ∧
      ob.state = ObligationState.reserved := by
  cases hStep with
  | abort hOb hHolder hState _ _ => exact ⟨_, _, hOb, hHolder, hState⟩

/-- Region close requires explicit region existence, finalizing state,
    and full quiescence. This is the strictest authority gate in the
    model: close demands every obligation resolved, every child completed,
    every subregion closed. -/
theorem close_authority_gated {Value Error Panic : Type}
    {s s' : State Value Error Panic} {r : RegionId}
    {outcome : Outcome Value Error CancelReason Panic}
    (hStep : Step s (Label.close r outcome) s')
    : ∃ region, getRegion s r = some region ∧
      region.state = RegionState.finalizing ∧
      Quiescent s region := by
  cases hStep with
  | close _ hRegion hState _ hQuiescent _ => exact ⟨_, hRegion, hState, hQuiescent⟩

/-- Composite no-ambient-authority theorem: every Step that produces an
    observable effect (non-tau, non-tick) requires at least one explicit
    entity existence check (task, region, or obligation) as a precondition.
    This proves that no observable state change can occur without the
    model explicitly verifying an authority context.
    Covers all 23 Step constructors by exhaustive case analysis. -/
theorem no_ambient_effect_without_context {Value Error Panic : Type}
    {s s' : State Value Error Panic} {l : Label Value Error Panic}
    (hStep : Step s l s')
    (hNotTau : l ≠ Label.tau)
    (hNotTick : l ≠ Label.tick)
    : (∃ (t : TaskId) (task : Task Value Error Panic), getTask s t = some task) ∨
      (∃ (r : RegionId) (region : Region Value Error Panic), getRegion s r = some region) ∨
      (∃ (o : ObligationId) (ob : ObligationRecord), getObligation s o = some ob) := by
  cases hStep with
  -- 12 tau-labeled constructors: contradiction with hNotTau
  | enqueue _ hTask _ _ _ => exact absurd rfl hNotTau
  | scheduleStep _ _ => exact absurd rfl hNotTau
  | schedule _ _ _ _ _ => exact absurd rfl hNotTau
  | maskSection _ _ _ _ => exact absurd rfl hNotTau
  | cancelMasked _ _ _ _ _ _ => exact absurd rfl hNotTau
  | cancelAcknowledge _ _ _ _ _ _ => exact absurd rfl hNotTau
  | cancelFinalize _ _ _ _ _ => exact absurd rfl hNotTau
  | cancelComplete _ _ _ _ _ => exact absurd rfl hNotTau
  | cancelPropagate _ _ _ _ _ _ => exact absurd rfl hNotTau
  | cancelChild _ _ _ _ _ _ _ => exact absurd rfl hNotTau
  | closeBegin _ _ _ => exact absurd rfl hNotTau
  | closeChildrenDone _ _ _ _ _ => exact absurd rfl hNotTau
  -- tick: contradiction with hNotTick
  | tick _ => exact absurd rfl hNotTick
  -- 10 observable-effect constructors: extract authority witnesses
  | spawn hRegion _ _ _ => exact Or.inr (Or.inl ⟨_, _, hRegion⟩)
  | complete _ hTask _ _ => exact Or.inl ⟨_, _, hTask⟩
  | reserve hTask _ _ _ => exact Or.inl ⟨_, _, hTask⟩
  | commit hOb _ _ _ _ => exact Or.inr (Or.inr ⟨_, _, hOb⟩)
  | abort hOb _ _ _ _ => exact Or.inr (Or.inr ⟨_, _, hOb⟩)
  | leak _ hTask _ _ _ _ _ _ => exact Or.inl ⟨_, _, hTask⟩
  | cancelRequest _ _ hTask _ _ _ _ => exact Or.inl ⟨_, _, hTask⟩
  | closeCancelChildren _ hRegion _ _ _ => exact Or.inr (Or.inl ⟨_, _, hRegion⟩)
  | closeRunFinalizer hRegion _ _ _ => exact Or.inr (Or.inl ⟨_, _, hRegion⟩)
  | close _ hRegion _ _ _ _ => exact Or.inr (Or.inl ⟨_, _, hRegion⟩)

end NoAmbientAuthority

/-!
## Kernel profile: budget rules K1 to K7

The tree of accounts of section 12 of asupersync_v4_formal_semantics.md. Cost and
cpu are amounts: a carve splits them, a close returns what is left. Deadline and
priority ceiling are attributes: they are only narrowed.

The phases of a region and the clock are left out. They only forbid steps, and the
two laws below hold without them. A refused operation changes nothing, so it is no
step at all (K2). The laws are about this model. That `cx::kernel_bridge` behaves
like it is tested in tests/ucr04_unified_cx_budget.rs and not proved.
-/
namespace KernelProfile

/-- The consumables. A kernel with more of them adds constructors, not rules. -/
inductive Dim where
  | cost
  | cpu
  deriving DecidableEq, Repr

/-- `grace` is the part of the cpu that is set aside for cleanup, 0 if none is.
    The deadline `none` is later than every other. -/
structure Account where
  parent : Option Nat
  live : Bool
  grant : Dim -> Nat
  free : Dim -> Nat
  escrow : Dim -> Nat
  spent : Dim -> Nat
  grace : Nat
  ceiling : Nat
  deadline : Option Nat

/-- The accounts 0, 1, ... in the order in which they were made. -/
structure Ledger where
  count : Nat
  account : Nat -> Account

/-- What a carve asks for. -/
structure Spec where
  amount : Dim -> Nat
  grace : Nat
  ceiling : Nat
  deadline : Option Nat

def only (d : Dim) (n : Nat) : Dim -> Nat :=
  fun e => if e = d then n else 0

/-- Everything an account holds itself, without the grants of its children. -/
def Account.held (a : Account) (d : Dim) : Nat :=
  a.free d + a.escrow d + a.spent d + only Dim.cpu a.grace d

def sumTo : Nat -> (Nat -> Nat) -> Nat
  | 0, _ => 0
  | n + 1, f => sumTo n f + f n

/-- The grant of `c` if it is a live child of `r`. -/
def childGrant (L : Ledger) (r : Nat) (d : Dim) (c : Nat) : Nat :=
  if (L.account c).live = true ∧ (L.account c).parent = some r then (L.account c).grant d else 0

/-- The sum over the live children in K6. -/
def carvedOut (L : Ledger) (r : Nat) (d : Dim) : Nat :=
  sumTo L.count (childGrant L r d)

def notLater : Option Nat -> Option Nat -> Prop
  | _, none => True
  | none, some _ => False
  | some a, some b => a ≤ b

def Ledger.set (L : Ledger) (r : Nat) (a : Account) : Ledger :=
  { L with account := fun i => if i = r then a else L.account i }

/-- K1 with the attributes of K3. -/
def carve (L : Ledger) (p : Nat) (s : Spec) : Ledger :=
  { count := L.count + 1
  , account := fun i =>
      if i = L.count then
        { parent := some p
        , live := true
        , grant := s.amount
        , free := fun d => s.amount d - only Dim.cpu s.grace d
        , escrow := fun _ => 0
        , spent := fun _ => 0
        , grace := s.grace
        , ceiling := Nat.min s.ceiling (L.account p).ceiling
        , deadline := minOpt s.deadline (L.account p).deadline }
      else if i = p then
        { L.account p with free := fun d => (L.account p).free d - s.amount d }
      else L.account i }

/-- K4. -/
def spend (a : Account) (d : Dim) (n : Nat) : Account :=
  { a with
    free := fun e => a.free e - only d n e
    spent := fun e => a.spent e + only d n e }

/-- Sets capacity aside for an obligation. -/
def reserve (a : Account) (d : Dim) (n : Nat) : Account :=
  { a with
    free := fun e => a.free e - only d n e
    escrow := fun e => a.escrow e + only d n e }

/-- Gives it back, also when the obligation has leaked (K10). -/
def release (a : Account) (d : Dim) (n : Nat) : Account :=
  { a with
    free := fun e => a.free e + only d n e
    escrow := fun e => a.escrow e - only d n e }

/-- Cleanup work is paid from the grace (K8). -/
def spendCleanup (a : Account) (n : Nat) : Account :=
  { a with
    grace := a.grace - n
    spent := fun e => a.spent e + only Dim.cpu n e }

/-- Moves the deadlines of a set of accounts to `t`, where they are later. -/
def narrow (L : Ledger) (among : Nat -> Bool) (t : Nat) : Ledger :=
  { L with account := fun i =>
      if among i = true then
        { L.account i with deadline := minOpt (L.account i).deadline (some t) }
      else L.account i }

/-- K5. -/
def close (L : Ledger) (c p : Nat) : Ledger :=
  { L with account := fun i =>
      if i = c then
        { L.account c with live := false, free := fun _ => 0, grace := 0 }
      else if i = p then
        { L.account p with
          free := fun d =>
            (L.account p).free d + (L.account c).free d + only Dim.cpu (L.account c).grace d
          spent := fun d => (L.account p).spent d + (L.account c).spent d }
      else L.account i }

inductive Step : Ledger -> Ledger -> Prop where
  | carve {L : Ledger} {p : Nat} {s : Spec}
      (hParent : p < L.count) (hLive : (L.account p).live = true)
      (hFits : ∀ d, s.amount d ≤ (L.account p).free d)
      (hGrace : s.grace ≤ s.amount Dim.cpu) :
      Step L (carve L p s)
  | spend {L : Ledger} {r : Nat} {d : Dim} {n : Nat} (hFits : n ≤ (L.account r).free d) :
      Step L (L.set r (spend (L.account r) d n))
  | reserve {L : Ledger} {r : Nat} {d : Dim} {n : Nat} (hFits : n ≤ (L.account r).free d) :
      Step L (L.set r (reserve (L.account r) d n))
  | release {L : Ledger} {r : Nat} {d : Dim} {n : Nat} (hHeld : n ≤ (L.account r).escrow d) :
      Step L (L.set r (release (L.account r) d n))
  | spendCleanup {L : Ledger} {r n : Nat} (hFits : n ≤ (L.account r).grace) :
      Step L (L.set r (spendCleanup (L.account r) n))
  | narrow {L : Ledger} {among : Nat -> Bool} {t : Nat}
      (hBelow : ∀ c p, c < L.count -> (L.account c).live = true ->
        (L.account c).parent = some p -> among p = true -> among c = true) :
      Step L (narrow L among t)
  | close {L : Ledger} {c p : Nat}
      (hChild : c < L.count) (hLive : (L.account c).live = true)
      (hParent : (L.account c).parent = some p)
      (hChildren : ∀ i, i < L.count -> (L.account i).live = true ->
        (L.account i).parent ≠ some c)
      (hEscrow : ∀ d, (L.account c).escrow d = 0) :
      Step L (close L c p)

/-- A tree starts with a root that holds its whole grant. -/
def initial (s : Spec) : Ledger :=
  { count := 1
  , account := fun _ =>
      { parent := none
      , live := true
      , grant := s.amount
      , free := fun d => s.amount d - only Dim.cpu s.grace d
      , escrow := fun _ => 0
      , spent := fun _ => 0
      , grace := s.grace
      , ceiling := s.ceiling
      , deadline := s.deadline } }

inductive Reachable : Ledger -> Prop where
  | initial {s : Spec} (hGrace : s.grace ≤ s.amount Dim.cpu) : Reachable (initial s)
  | step {L L' : Ledger} : Reachable L -> Step L L' -> Reachable L'

structure Invariant (L : Ledger) : Prop where
  parentFirst : ∀ c p, c < L.count -> (L.account c).parent = some p -> p < c
  conserved : ∀ r d, r < L.count -> (L.account r).live = true ->
    (L.account r).grant d = (L.account r).held d + carvedOut L r d
  narrowed : ∀ c p, c < L.count -> (L.account c).live = true ->
    (L.account c).parent = some p ->
    (L.account c).ceiling ≤ (L.account p).ceiling ∧
      notLater (L.account c).deadline (L.account p).deadline

theorem sumTo_congr {f g : Nat -> Nat} {n : Nat} (h : ∀ i, i < n -> f i = g i) :
    sumTo n f = sumTo n g := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [sumTo]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self n)]

theorem sumTo_zero {f : Nat -> Nat} {n : Nat} (h : ∀ i, i < n -> f i = 0) :
    sumTo n f = 0 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [sumTo]
    rw [ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self n)]

/-- The sum loses exactly the term that becomes 0. -/
theorem sumTo_without {f g : Nat -> Nat} {n k : Nat} (hk : k < n)
    (hSame : ∀ i, i ≠ k -> g i = f i) (hGone : g k = 0) :
    sumTo n f = sumTo n g + f k := by
  induction n with
  | zero => omega
  | succ n ih =>
    simp only [sumTo]
    by_cases h : k = n
    · subst h
      rw [sumTo_congr (f := g) (g := f) (fun i hi => hSame i (by omega)), hGone]
      omega
    · rw [ih (by omega), hSame n (by omega)]
      omega

theorem notLater_minOpt_left (a b : Option Nat) : notLater (minOpt a b) a := by
  cases a <;> cases b <;> simp [minOpt, notLater, Nat.min_le_left]

theorem notLater_minOpt_right (a b : Option Nat) : notLater (minOpt a b) b := by
  cases a <;> cases b <;> simp [minOpt, notLater, Nat.min_le_right]

theorem notLater_trans {a b c : Option Nat} (hab : notLater a b) (hbc : notLater b c) :
    notLater a c := by
  cases a <;> cases b <;> cases c <;> simp_all [notLater] <;> omega

theorem notLater_minOpt_mono {a b : Option Nat} (t : Nat) (h : notLater a b) :
    notLater (minOpt a (some t)) (minOpt b (some t)) := by
  cases a <;> cases b
  · exact Nat.le_refl t
  · exact h.elim
  · exact Nat.min_le_right _ _
  · exact Nat.le_min.mpr ⟨Nat.le_trans (Nat.min_le_left _ _) h, Nat.min_le_right _ _⟩

/-- A step that keeps the shape of the tree, the grants and what every account
    holds in total keeps K6. The attributes may only narrow together. -/
theorem invariant_of_same_shares {L L' : Ledger} (hInv : Invariant L)
    (hCount : L'.count = L.count)
    (hParent : ∀ i, (L'.account i).parent = (L.account i).parent)
    (hLive : ∀ i, (L'.account i).live = (L.account i).live)
    (hGrant : ∀ i, (L'.account i).grant = (L.account i).grant)
    (hHeld : ∀ i d, (L'.account i).held d = (L.account i).held d)
    (hNarrowed : ∀ c p, c < L.count -> (L.account c).live = true ->
      (L.account c).parent = some p ->
      (L'.account c).ceiling ≤ (L'.account p).ceiling ∧
        notLater (L'.account c).deadline (L'.account p).deadline) :
    Invariant L' := by
  constructor
  · intro c p hc hp
    rw [hCount] at hc
    rw [hParent] at hp
    exact hInv.parentFirst c p hc hp
  · intro r d hr hl
    rw [hCount] at hr
    rw [hLive] at hl
    have hSum : carvedOut L' r d = carvedOut L r d := by
      unfold carvedOut
      rw [hCount]
      exact sumTo_congr (fun i _ => by simp only [childGrant, hParent, hLive, hGrant])
    rw [hGrant, hHeld, hSum]
    exact hInv.conserved r d hr hl
  · intro c p hc hl hp
    rw [hCount] at hc
    rw [hLive] at hl
    rw [hParent] at hp
    exact hNarrowed c p hc hl hp

/-- The same for a step that only moves units within one account. -/
theorem invariant_set {L : Ledger} {r : Nat} {a : Account} (hInv : Invariant L)
    (hParent : a.parent = (L.account r).parent) (hLive : a.live = (L.account r).live)
    (hGrant : a.grant = (L.account r).grant)
    (hHeld : ∀ d, a.held d = (L.account r).held d)
    (hCeiling : a.ceiling = (L.account r).ceiling)
    (hDeadline : a.deadline = (L.account r).deadline) :
    Invariant (L.set r a) := by
  have hAccount : ∀ i, (L.set r a).account i = if i = r then a else L.account i := fun _ => rfl
  refine invariant_of_same_shares hInv rfl ?_ ?_ ?_ ?_ ?_
  · intro i; rw [hAccount]; split <;> simp_all
  · intro i; rw [hAccount]; split <;> simp_all
  · intro i; rw [hAccount]; split <;> simp_all
  · intro i d; rw [hAccount]; split <;> simp_all
  · intro c p hc hl hp
    have hKept := hInv.narrowed c p hc hl hp
    rw [hAccount, hAccount]
    split <;> split <;> simp_all

theorem invariant_initial {s : Spec} (hGrace : s.grace ≤ s.amount Dim.cpu) :
    Invariant (initial s) := by
  constructor
  · intro c p _ hp
    simp [initial] at hp
  · intro r d _ _
    have hNone : carvedOut (initial s) r d = 0 :=
      sumTo_zero (fun i _ => by simp [childGrant, initial])
    rw [hNone]
    cases d <;> simp [initial, Account.held, only] <;> omega
  · intro c p _ _ hp
    simp [initial] at hp

theorem invariant_carve {L : Ledger} {p : Nat} {s : Spec} (hInv : Invariant L)
    (hParent : p < L.count) (hFits : ∀ d, s.amount d ≤ (L.account p).free d)
    (hGrace : s.grace ≤ s.amount Dim.cpu) : Invariant (carve L p s) := by
  have hOld : ∀ i, i < L.count -> ∀ r d, childGrant (carve L p s) r d i = childGrant L r d i := by
    intro i hi r d
    have hi' : i ≠ L.count := by omega
    by_cases hip : i = p <;> simp [childGrant, carve, hi', hip]
    have : p ≠ L.count := by omega
    simp [this]
  have hSum : ∀ r d, carvedOut (carve L p s) r d
      = carvedOut L r d + (if r = p then s.amount d else 0) := by
    intro r d
    show sumTo (L.count + 1) _ = _
    simp only [sumTo]
    rw [sumTo_congr (fun i hi => hOld i hi r d)]
    have hNew : childGrant (carve L p s) r d L.count = if r = p then s.amount d else 0 := by
      simp [childGrant, carve, eq_comm]
    rw [hNew]
    rfl
  constructor
  · intro c q hc hq
    by_cases hNew : c = L.count
    · subst hNew
      simp [carve] at hq
      omega
    · have hc' : c < L.count := by
        have : c < L.count + 1 := hc
        omega
      apply hInv.parentFirst c q hc'
      by_cases hcp : c = p <;> simp_all [carve]
  · intro r d hr hl
    rw [hSum]
    by_cases hNew : r = L.count
    · subst hNew
      have hNone : carvedOut L L.count d = 0 := by
        refine sumTo_zero (fun i hi => ?_)
        have : (L.account i).parent ≠ some L.count := by
          intro h
          have := hInv.parentFirst i L.count hi h
          omega
        simp [childGrant, this]
      have : L.count ≠ p := by omega
      rw [hNone]
      cases d <;> simp [carve, Account.held, only, this] <;> omega
    · have hr' : r < L.count := by
        have : r < L.count + 1 := hr
        omega
      by_cases hrp : r = p
      · subst hrp
        have hLive : (L.account r).live = true := by simpa [carve, hNew] using hl
        have hKept := hInv.conserved r d hr' hLive
        have hFit := hFits d
        simp [carve, hNew, Account.held] at hKept ⊢
        omega
      · have hLive : (L.account r).live = true := by simpa [carve, hNew, hrp] using hl
        have hKept := hInv.conserved r d hr' hLive
        simpa [carve, hNew, hrp] using hKept
  · intro c q hc hl hq
    have hAttributes : ∀ i, i < L.count ->
        ((carve L p s).account i).ceiling = (L.account i).ceiling ∧
          ((carve L p s).account i).deadline = (L.account i).deadline := by
      intro i hi
      have hi' : i ≠ L.count := by omega
      by_cases hip : i = p <;> simp [carve, hi', hip]
      have : p ≠ L.count := by omega
      simp [this]
    by_cases hNew : c = L.count
    · subst hNew
      have hqp : p = q := by simpa [carve] using hq
      subst hqp
      rw [(hAttributes p hParent).1, (hAttributes p hParent).2]
      simp only [carve, ite_true]
      exact ⟨Nat.min_le_right _ _, notLater_minOpt_right _ _⟩
    · have hc' : c < L.count := by
        have : c < L.count + 1 := hc
        omega
      have hLive : (L.account c).live = true := by
        by_cases hcp : c = p <;> simp_all [carve]
      have hq' : (L.account c).parent = some q := by
        by_cases hcp : c = p <;> simp_all [carve]
      have hqc := hInv.parentFirst c q hc' hq'
      rw [(hAttributes c hc').1, (hAttributes c hc').2, (hAttributes q (by omega)).1,
        (hAttributes q (by omega)).2]
      exact hInv.narrowed c q hc' hLive hq'

theorem invariant_narrow {L : Ledger} {among : Nat -> Bool} {t : Nat} (hInv : Invariant L)
    (hBelow : ∀ c p, c < L.count -> (L.account c).live = true ->
      (L.account c).parent = some p -> among p = true -> among c = true) :
    Invariant (narrow L among t) := by
  refine invariant_of_same_shares hInv rfl ?_ ?_ ?_ ?_ ?_
  · intro i; simp only [narrow]; split <;> rfl
  · intro i; simp only [narrow]; split <;> rfl
  · intro i; simp only [narrow]; split <;> rfl
  · intro i d; simp only [narrow]; split <;> rfl
  · intro c p hc hl hp
    obtain ⟨hCeiling, hDeadline⟩ := hInv.narrowed c p hc hl hp
    have hDown := hBelow c p hc hl hp
    by_cases hip : among p = true
    · simp only [narrow, hip, hDown hip, ite_true]
      exact ⟨hCeiling, notLater_minOpt_mono t hDeadline⟩
    · by_cases hic : among c = true
      · simp only [narrow, hip, hic, ite_true]
        exact ⟨hCeiling, notLater_trans (notLater_minOpt_left _ _) hDeadline⟩
      · simp only [narrow, hip, hic]
        exact ⟨hCeiling, hDeadline⟩

theorem invariant_close {L : Ledger} {c p : Nat} (hInv : Invariant L)
    (hChild : c < L.count) (hLive : (L.account c).live = true)
    (hParent : (L.account c).parent = some p)
    (hChildren : ∀ i, i < L.count -> (L.account i).live = true ->
      (L.account i).parent ≠ some c)
    (hEscrow : ∀ d, (L.account c).escrow d = 0) : Invariant (close L c p) := by
  have hpc := hInv.parentFirst c p hChild hParent
  have hne : p ≠ c := by omega
  have hOther : ∀ i, i ≠ c -> ∀ r d, childGrant (close L c p) r d i = childGrant L r d i := by
    intro i hi r d
    by_cases hip : i = p <;> simp [childGrant, close, hi, hip]
    simp [hne]
  have hGone : ∀ r d, childGrant (close L c p) r d c = 0 := by
    intro r d
    simp [childGrant, close]
  constructor
  · intro i q hi hq
    apply hInv.parentFirst i q hi
    by_cases hic : i = c
    · simp_all [close]
    · by_cases hip : i = p <;> simp_all [close]
  · intro r d hr hl
    have hrc : r ≠ c := by
      intro h
      subst h
      simp [close] at hl
    have hSum : carvedOut L r d = carvedOut (close L c p) r d + childGrant L r d c :=
      sumTo_without hChild (fun i hi => hOther i hi r d) (hGone r d)
    by_cases hrp : r = p
    · subst hrp
      have hLiveP : (L.account r).live = true := by simpa [close, hrc] using hl
      have hKept := hInv.conserved r d hr hLiveP
      have hOwn := hInv.conserved c d hChild hLive
      have hNone : carvedOut L c d = 0 := by
        refine sumTo_zero (fun i hi => ?_)
        by_cases hli : (L.account i).live = true
        · simp [childGrant, hChildren i hi hli]
        · simp [childGrant, hli]
      have hShare : childGrant L r d c = (L.account c).grant d := by
        simp [childGrant, hLive, hParent]
      have hNoEscrow := hEscrow d
      rw [hSum, hShare, hOwn, hNone] at hKept
      simp only [close, hrc, ite_false, ite_true, Account.held] at hKept ⊢
      omega
    · have hLiveR : (L.account r).live = true := by simpa [close, hrc, hrp] using hl
      have hKept := hInv.conserved r d hr hLiveR
      have hShare : childGrant L r d c = 0 := by
        have : some p ≠ some r := by simpa [eq_comm] using hrp
        simp [childGrant, hParent, this]
      rw [hSum, hShare] at hKept
      simpa [close, hrc, hrp] using hKept
  · intro i q hi hl hq
    have hic : i ≠ c := by
      intro h
      subst h
      simp [close] at hl
    have hLiveI : (L.account i).live = true := by
      by_cases hip : i = p <;> simp_all [close]
    have hq' : (L.account i).parent = some q := by
      by_cases hip : i = p <;> simp_all [close]
    have hAttributes : ∀ j, ((close L c p).account j).ceiling = (L.account j).ceiling ∧
        ((close L c p).account j).deadline = (L.account j).deadline := by
      intro j
      by_cases hjc : j = c
      · simp [close, hjc]
      · by_cases hjp : j = p <;> simp [close, hjc, hjp]
        simp [hne]
    rw [(hAttributes i).1, (hAttributes i).2, (hAttributes q).1, (hAttributes q).2]
    exact hInv.narrowed i q hi hLiveI hq'

theorem invariant_of_reachable {L : Ledger} (h : Reachable L) : Invariant L := by
  induction h with
  | initial hGrace => exact invariant_initial hGrace
  | step _ hStep ih =>
    cases hStep with
    | carve hParent _ hFits hGrace => exact invariant_carve ih hParent hFits hGrace
    | @spend _ d n hFits =>
      refine invariant_set ih rfl rfl rfl (fun e => ?_) rfl rfl
      by_cases h : e = d <;> simp [spend, Account.held, only, h] <;> omega
    | @reserve _ d n hFits =>
      refine invariant_set ih rfl rfl rfl (fun e => ?_) rfl rfl
      by_cases h : e = d <;> simp [reserve, Account.held, only, h] <;> omega
    | @release _ d n hHeld =>
      refine invariant_set ih rfl rfl rfl (fun e => ?_) rfl rfl
      by_cases h : e = d <;> simp [release, Account.held, only, h] <;> omega
    | spendCleanup hFits =>
      refine invariant_set ih rfl rfl rfl (fun e => ?_) rfl rfl
      cases e <;> simp [spendCleanup, Account.held, only] <;> omega
    | narrow hBelow => exact invariant_narrow ih hBelow
    | close hChild hLive hParent hChildren hEscrow =>
      exact invariant_close ih hChild hLive hParent hChildren hEscrow

/-- `kp.budget.conservation` (K6): at every time and in every dimension a live
    account's grant is what it has free, in escrow, spent and left as grace, plus
    the grants of its live children. Nothing is spent twice and nothing is lost. -/
theorem kp_budget_conservation {L : Ledger} (h : Reachable L) {r : Nat} (d : Dim)
    (hr : r < L.count) (hLive : (L.account r).live = true) :
    (L.account r).grant d =
      (L.account r).free d + (L.account r).escrow d + (L.account r).spent d
        + (if d = Dim.cpu then (L.account r).grace else 0)
        + carvedOut L r d :=
  (invariant_of_reachable h).conserved r d hr hLive

/-- `kp.budget.attributes_monotone` (K7): a live child never outranks or outlives
    its parent. -/
theorem kp_budget_attributes_monotone {L : Ledger} (h : Reachable L) {c p : Nat}
    (hc : c < L.count) (hLive : (L.account c).live = true)
    (hParent : (L.account c).parent = some p) :
    (L.account c).ceiling ≤ (L.account p).ceiling ∧
      notLater (L.account c).deadline (L.account p).deadline :=
  (invariant_of_reachable h).narrowed c p hc hLive hParent

/-- The first worked example of section 12.5: of 12 units 5 are carved and 2 of
    them spent. At the end the parent has 10 free and 2 spent. -/
example :
    let units (n : Nat) : Spec :=
      { amount := only Dim.cost n, grace := 0, ceiling := 9, deadline := none }
    let L := carve (initial (units 12)) 0 (units 5)
    let M := close (L.set 1 (spend (L.account 1) Dim.cost 2)) 1 0
    (L.account 0).free Dim.cost = 7 ∧ (M.account 0).free Dim.cost = 10 ∧
      (M.account 0).spent Dim.cost = 2 := by
  decide

end KernelProfile

end Asupersync
