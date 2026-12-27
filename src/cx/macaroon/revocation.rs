//! Taking capability tokens back (asupersync-bi2462.241).
//!
//! A [`MacaroonToken`] is a bearer token. Until its own caveats expire, whoever holds it can use
//! it and can hand out narrower children of it. A [`RevocationSet`] names tokens that a verifier
//! refuses from now on, each with everything that was derived from it.
//!
//! # Names
//!
//! A token is named by [`MacaroonToken::replay_key`]. The signature of a child is an HMAC under
//! the signature of its parent, so a verifier that recomputes the chain meets every ancestor and
//! asks for each of them. That is the whole cascade: a child needs no entry of its own.
//!
//! Two children of one parent with the same caveats are the same token. Give them a
//! [delegation id](MacaroonToken::try_add_delegation_id) to be able to revoke only one.
//!
//! # Between processes
//!
//! The process that revokes holds an [issuer](RevocationSet::issuer) set and publishes it as
//! signed epochs. The others hold [followers](RevocationSet::follower). A follower takes only
//! epochs with a higher number and the right signature, and refuses every token once its newest
//! epoch is older than it allows: silence must not keep a revoked token alive.

use super::{Caveat, CaveatPredicate, Hex, MacaroonToken, VerificationError, token_key};
use crate::security::AuthenticationTag;
use crate::security::key::AuthKey;
use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

const MAGIC: &[u8; 8] = b"ASUPREV\x01";
const DOMAIN: &[u8] = b"asupersync.macaroon-revocation-epoch.v1";
const KEY_SIZE: usize = 32;
/// Magic, number, time of issue, count.
const HEADER_SIZE: usize = 8 + 8 + 8 + 4;
/// Token key, whether it expires, when.
const ENTRY_SIZE: usize = KEY_SIZE + 1 + 8;
const TAG_SIZE: usize = 32;

/// How many revoked tokens a [`RevocationSet`] names at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationLimits {
    /// Revoked tokens in total.
    pub max_revoked: usize,
    /// Tokens without a `TimeBefore` caveat among those revoked here. They are never forgotten.
    /// With zero there is no room for them, so verifiers refuse every token that never expires.
    pub max_revoked_without_expiry: usize,
}

impl Default for RevocationLimits {
    fn default() -> Self {
        Self {
            max_revoked: 65_536,
            max_revoked_without_expiry: 1_024,
        }
    }
}

/// One moment on two clocks. They may be the same clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationClocks {
    /// The clock that the issuer stamps its epochs with, in milliseconds.
    pub issuer_ms: u64,
    /// The clock of [`VerificationContext::current_time_ms`](super::VerificationContext), which
    /// for spawns is the clock of the runtime. It must not go back: an epoch would then be good
    /// for longer.
    pub verifier_ms: u64,
}

/// Why a revocation or an epoch was not taken. The set is then as it was before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevocationError {
    /// The token does not verify under the given key, so nothing it says can be relied on.
    #[error("the token to revoke does not verify under the given key")]
    InvalidToken,
    /// There is no room for another revoked token. It is still valid; change the root key.
    #[error("the set already names {limit} revoked tokens")]
    Full {
        /// [`RevocationLimits::max_revoked`].
        limit: usize,
    },
    /// There is no room for another token that never expires. Change the root key.
    #[error("the set already names {limit} revoked tokens that never expire")]
    FullWithoutExpiry {
        /// [`RevocationLimits::max_revoked_without_expiry`].
        limit: usize,
    },
    /// Only the issuer revokes and signs.
    #[error("this set follows an issuer; revoke there")]
    Follower,
    /// The issuer's own set takes no epochs.
    #[error("this set is the issuer's own and takes no epochs")]
    Issuer,
    /// The bytes are no epoch.
    #[error("malformed revocation epoch")]
    Malformed,
    /// The epoch was not signed with the expected key.
    #[error("wrong signature on a revocation epoch")]
    WrongSignature,
    /// The epoch is one that is known already, or an older one.
    #[error("revocation epoch {offered} is not newer than {current}")]
    NotNewer {
        /// Number of the refused epoch.
        offered: u64,
        /// Number of the epoch in force.
        current: u64,
    },
}

/// Why [`MacaroonToken::verify_unrevoked_for_identifier`] refused a token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocableVerificationError {
    /// The token is not valid, whether revoked or not.
    Token(VerificationError),
    /// The token, one of its ancestors, or a discharge or an ancestor of it is revoked.
    Revoked {
        /// [`MacaroonToken::replay_key`] of the revoked token.
        token_key: [u8; 32],
    },
    /// The token or a discharge has no `TimeBefore` caveat, and the set has no room for such
    /// tokens ([`RevocationLimits::max_revoked_without_expiry`] is zero).
    NoExpiry,
    /// The verifier has no epoch that is new enough, or the context does not state a time.
    Stale {
        /// The newest epoch that it has; zero for none.
        epoch: u64,
    },
}

impl RevocableVerificationError {
    /// The rule that refused the token, for logs: a constant that says nothing about the token.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Token(VerificationError::InvalidSignature) => "signature",
            Self::Token(VerificationError::UnexpectedIdentifier { .. }) => "identifier",
            Self::Token(VerificationError::CaveatFailed { .. }) => "caveat",
            Self::Token(VerificationError::MissingDischarge { .. }) => "missing discharge",
            Self::Token(VerificationError::DischargeInvalid { .. }) => "invalid discharge",
            Self::Token(VerificationError::DischargeChainTooDeep { .. }) => "discharge depth",
            Self::Token(VerificationError::WeakCaveatKey) => "weak caveat key",
            Self::Revoked { .. } => "revoked",
            Self::NoExpiry => "no expiry",
            Self::Stale { .. } => "stale revocations",
        }
    }
}

impl From<VerificationError> for RevocableVerificationError {
    fn from(error: VerificationError) -> Self {
        Self::Token(error)
    }
}

impl fmt::Display for RevocableVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),
            Self::Revoked { token_key } => {
                write!(f, "macaroon revoked through token {}", Hex(token_key))
            }
            Self::NoExpiry => f.write_str("macaroon never expires and could not be revoked"),
            Self::Stale { epoch: 0 } => f.write_str("no revocation epoch is known"),
            Self::Stale { epoch } => write!(f, "revocation epoch {epoch} is too old"),
        }
    }
}

impl std::error::Error for RevocableVerificationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Token(error) => Some(error),
            _ => None,
        }
    }
}

/// The names that a verification met on the way to one token: its ancestors, oldest first, and
/// its own.
#[derive(Default)]
pub(super) struct Lineage {
    keys: Vec<[u8; KEY_SIZE]>,
    expires: bool,
}

impl Lineage {
    /// Adds the token that CAVEAT made, or the one without caveats.
    pub(super) fn add(&mut self, identifier: &str, signature: &AuthKey, caveat: Option<&Caveat>) {
        self.keys.push(token_key(identifier, signature.as_bytes()));
        self.expires |= matches!(
            caveat.and_then(Caveat::predicate),
            Some(CaveatPredicate::TimeBefore(_))
        );
    }
}

/// The revoked tokens that a verifier knows of. A clone is another handle to the same set.
///
/// Revocation is final: nothing takes a name out of the set again before the token has expired.
#[derive(Clone)]
pub struct RevocationSet {
    shared: Arc<Shared>,
}

struct Shared {
    limits: RevocationLimits,
    /// The issuer's own set follows nobody.
    follows: Option<Follows>,
    /// Spawn admission reads this under the locks of the runtime. While it is held, no other
    /// lock is taken and no foreign code runs.
    state: RwLock<State>,
}

struct Follows {
    epoch_key: AuthKey,
    max_age_ms: u64,
}

#[derive(Default)]
struct State {
    epoch: u64,
    /// On the verifier's clock. Only for followers.
    fresh_until_ms: Option<u64>,
    /// Token key, and when that token expires by itself.
    revoked: BTreeMap<[u8; KEY_SIZE], Option<u64>>,
}

impl RevocationSet {
    /// An empty set for the process that revokes. It also serves verifiers in that process, which
    /// need no epochs.
    #[must_use]
    pub fn issuer(limits: RevocationLimits) -> Self {
        Self::new(limits, None, State::default())
    }

    /// Continues as issuer after a restart from the last epoch that was signed.
    ///
    /// An issuer that starts at zero again is ignored by its followers, and has forgotten what it
    /// revoked. Store each epoch before it is sent.
    ///
    /// # Errors
    ///
    /// [`RevocationError`] if LAST_EPOCH is not an epoch signed with this key, or is too large.
    pub fn resume(
        epoch_key: &AuthKey,
        last_epoch: &[u8],
        limits: RevocationLimits,
    ) -> Result<Self, RevocationError> {
        let epoch = Epoch::decode(epoch_key, last_epoch, limits.max_revoked)?;
        let state = State {
            epoch: epoch.number,
            fresh_until_ms: None,
            revoked: epoch.revoked,
        };
        Ok(Self::new(limits, None, state))
    }

    /// A set for a verifier that is told by an issuer. It refuses every token until it has
    /// [accepted](Self::accept_epoch) an epoch, and again when MAX_AGE has passed since the
    /// newest one was issued.
    #[must_use]
    pub fn follower(epoch_key: AuthKey, max_age: Duration, limits: RevocationLimits) -> Self {
        let follows = Follows {
            epoch_key,
            max_age_ms: u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX),
        };
        Self::new(limits, Some(follows), State::default())
    }

    fn new(limits: RevocationLimits, follows: Option<Follows>, state: State) -> Self {
        Self {
            shared: Arc::new(Shared {
                limits,
                follows,
                state: RwLock::new(state),
            }),
        }
    }

    /// Revokes TOKEN and everything that is or will be derived from it.
    ///
    /// When this returns, no verification that starts afterwards accepts such a token. One that is
    /// running meanwhile gives the answer of the moment at which it reads the set, which is its
    /// last step. What was admitted before goes on.
    ///
    /// ROOT_KEY is the key that the token was minted with; for a discharge, its caveat key. The
    /// expiry of the token decides when it is forgotten, and only a verified token states it
    /// truthfully.
    ///
    /// # Errors
    ///
    /// [`RevocationError`]; the token then is still valid.
    pub fn revoke(&self, root_key: &AuthKey, token: &MacaroonToken) -> Result<(), RevocationError> {
        if !token.verify_signature(root_key) {
            return Err(RevocationError::InvalidToken);
        }
        self.revoke_key(token.replay_key(), token.expires_before_ms())
    }

    /// Revokes a token of which only the [key](MacaroonToken::replay_key) and the
    /// [expiry](MacaroonToken::expires_before_ms) were kept, as [`revoke`](Self::revoke) does.
    ///
    /// The later expiry counts when a token is revoked twice, and none is the latest of all. The
    /// caller answers for it: a token that is forgotten too early is valid again.
    ///
    /// # Errors
    ///
    /// [`RevocationError`]; the token then is still valid.
    pub fn revoke_key(
        &self,
        token_key: [u8; 32],
        expires_before_ms: Option<u64>,
    ) -> Result<(), RevocationError> {
        if self.shared.follows.is_some() {
            return Err(RevocationError::Follower);
        }
        let limits = self.shared.limits;
        let mut state = self.shared.state.write();
        let known = state.revoked.get(&token_key).copied();
        let expiry = known.map_or(expires_before_ms, |known| later(known, expires_before_ms));
        if known.is_none() && state.revoked.len() >= limits.max_revoked {
            return Err(RevocationError::Full {
                limit: limits.max_revoked,
            });
        }
        if expiry.is_none() && known != Some(None) {
            let kept = state.revoked.values().filter(|expiry| expiry.is_none());
            if kept.count() >= limits.max_revoked_without_expiry {
                return Err(RevocationError::FullWithoutExpiry {
                    limit: limits.max_revoked_without_expiry,
                });
            }
        }
        state.revoked.insert(token_key, expiry);
        Ok(())
    }

    /// Forgets the tokens that have expired at NOW_MS and returns how many those were.
    ///
    /// NOW_MS is a time on the clock of the tokens' `TimeBefore` caveats that every verifier has
    /// reached. A verifier whose clock is behind would accept a token that is forgotten too early.
    pub fn forget_expired(&self, now_ms: u64) -> usize {
        let mut state = self.shared.state.write();
        let before = state.revoked.len();
        state.revoked.retain(|_, expiry| lives(*expiry, now_ms));
        before - state.revoked.len()
    }

    /// The whole set as the next epoch, for the followers and for [`resume`](Self::resume).
    ///
    /// Sign one regularly, also when nothing was revoked: followers live by the time of issue.
    /// Whoever has EPOCH_KEY can revoke tokens and can keep followers waiting, but can neither
    /// mint a token nor make a revoked one valid again. The root key of the tokens may be used.
    ///
    /// # Errors
    ///
    /// [`RevocationError::Follower`]: only the issuer signs.
    pub fn sign_epoch(
        &self,
        epoch_key: &AuthKey,
        issued_at_ms: u64,
    ) -> Result<Vec<u8>, RevocationError> {
        if self.shared.follows.is_some() {
            return Err(RevocationError::Follower);
        }
        // Verifications go on while a large set is copied.
        let state = self.shared.state.upgradable_read();
        let epoch = Epoch {
            // At the end of the numbers followers take no more epochs, and so refuse every token.
            number: state.epoch.saturating_add(1),
            issued_at_ms,
            revoked: state.revoked.clone(),
        };
        RwLockUpgradableReadGuard::upgrade(state).epoch = epoch.number;
        Ok(epoch.encode(epoch_key))
    }

    /// Takes over an epoch of the issuer and returns its number.
    ///
    /// The epoch must have a higher number than the last one. The same one again is refused too:
    /// it says nothing about what has been revoked since. How long it is good for follows from the
    /// time at which it was issued, not from the time at which it arrived, so epochs that were held
    /// back do not look fresh. If the issuer's clock is ahead, its age counts from now.
    ///
    /// Tokens that an earlier epoch named stay revoked until they expire on this verifier's clock.
    ///
    /// # Errors
    ///
    /// [`RevocationError`]; the epoch in force stays in force until it is too old.
    pub fn accept_epoch(
        &self,
        signed: &[u8],
        now: RevocationClocks,
    ) -> Result<u64, RevocationError> {
        let Some(follows) = &self.shared.follows else {
            return Err(RevocationError::Issuer);
        };
        let limit = self.shared.limits.max_revoked;
        let Epoch {
            number,
            issued_at_ms,
            mut revoked,
        } = Epoch::decode(&follows.epoch_key, signed, limit)?;
        // Verifications go on while two large sets are merged.
        let state = self.shared.state.upgradable_read();
        if number <= state.epoch {
            return Err(RevocationError::NotNewer {
                offered: number,
                current: state.epoch,
            });
        }
        for (key, expiry) in &state.revoked {
            if lives(*expiry, now.verifier_ms) {
                revoked
                    .entry(*key)
                    .and_modify(|stated| *stated = later(*stated, *expiry))
                    .or_insert(*expiry);
            }
        }
        if revoked.len() > limit {
            return Err(RevocationError::Full { limit });
        }
        let age = now.issuer_ms.saturating_sub(issued_at_ms);
        let mut state = RwLockUpgradableReadGuard::upgrade(state);
        state.epoch = number;
        state.fresh_until_ms = follows
            .max_age_ms
            .checked_sub(age)
            .map(|left| now.verifier_ms.saturating_add(left));
        let old = std::mem::replace(&mut state.revoked, revoked);
        drop(state);
        drop(old);
        Ok(number)
    }

    /// Number of the newest epoch that was signed or accepted; zero for none.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.shared.state.read().epoch
    }

    /// How many revoked tokens the set names. Their descendants are not counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared.state.read().revoked.len()
    }

    /// Whether the set names no token.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The last step of a verification: one look at the set, for the token and its discharges.
    pub(super) fn judge(
        &self,
        now_ms: Option<u64>,
        lineages: &[Lineage],
    ) -> Result<(), RevocableVerificationError> {
        let unforgettable = self.shared.limits.max_revoked_without_expiry == 0;
        if unforgettable && lineages.iter().any(|lineage| !lineage.expires) {
            return Err(RevocableVerificationError::NoExpiry);
        }
        let state = self.shared.state.read();
        let mut keys = lineages.iter().flat_map(|lineage| &lineage.keys);
        if let Some(key) = keys.find(|key| state.revoked.contains_key(*key)) {
            return Err(RevocableVerificationError::Revoked { token_key: *key });
        }
        let fresh = self.shared.follows.is_none()
            || now_ms
                .zip(state.fresh_until_ms)
                .is_some_and(|(now, until)| now <= until);
        if fresh {
            Ok(())
        } else {
            Err(RevocableVerificationError::Stale { epoch: state.epoch })
        }
    }
}

impl fmt::Debug for RevocationSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.state.read();
        f.debug_struct("RevocationSet")
            .field("follower", &self.shared.follows.is_some())
            .field("limits", &self.shared.limits)
            .field("epoch", &state.epoch)
            .field("fresh_until_ms", &state.fresh_until_ms)
            .field("revoked", &state.revoked.len())
            .finish()
    }
}

/// The later of two expiries, where none is never.
fn later(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.zip(b).map(|(a, b)| a.max(b))
}

/// Whether a token with this expiry can still pass its own `TimeBefore` caveat at NOW_MS.
fn lives(expiry: Option<u64>, now_ms: u64) -> bool {
    expiry.is_none_or(|expiry| now_ms < expiry)
}

/// ```text
/// magic, number: u64, issued at: u64, count: u32,
/// count times, ascending: token key, expires: 0 or 1, at: u64 (0 if never)
/// HMAC-SHA256 tag
/// ```
/// Numbers are little-endian, as in the tokens.
struct Epoch {
    number: u64,
    issued_at_ms: u64,
    revoked: BTreeMap<[u8; KEY_SIZE], Option<u64>>,
}

impl Epoch {
    /// The root key of the tokens may serve as EPOCH_KEY. Minting is an HMAC under that key over a
    /// text that somebody else may choose, so epochs need a key that no minted token can reveal.
    fn signing_key(epoch_key: &AuthKey) -> AuthKey {
        epoch_key.derive_with_salt(DOMAIN, b"sign")
    }

    fn encode(&self, epoch_key: &AuthKey) -> Vec<u8> {
        let size = HEADER_SIZE + self.revoked.len() * ENTRY_SIZE + TAG_SIZE;
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.number.to_le_bytes());
        bytes.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        // A set of more than four billion tokens does not fit into memory, let alone here.
        let count = u32::try_from(self.revoked.len()).unwrap_or(u32::MAX);
        bytes.extend_from_slice(&count.to_le_bytes());
        for (key, expiry) in &self.revoked {
            bytes.extend_from_slice(key);
            bytes.push(u8::from(expiry.is_some()));
            bytes.extend_from_slice(&expiry.unwrap_or(0).to_le_bytes());
        }
        let key = Self::signing_key(epoch_key);
        let tag = AuthenticationTag::compute_for_domain_payload(&key, DOMAIN, &bytes);
        bytes.extend_from_slice(tag.as_bytes());
        bytes
    }

    /// Looks at nothing but the length before the signature is right.
    fn decode(
        epoch_key: &AuthKey,
        signed: &[u8],
        max_revoked: usize,
    ) -> Result<Self, RevocationError> {
        let malformed = RevocationError::Malformed;
        let entries = signed
            .len()
            .checked_sub(HEADER_SIZE + TAG_SIZE)
            .ok_or(malformed)?;
        if entries % ENTRY_SIZE != 0 {
            return Err(malformed);
        }
        let (body, tag) = signed.split_last_chunk::<TAG_SIZE>().ok_or(malformed)?;
        let key = Self::signing_key(epoch_key);
        if !AuthenticationTag::from_bytes(*tag).verify_domain_payload(&key, DOMAIN, body) {
            return Err(RevocationError::WrongSignature);
        }
        if entries / ENTRY_SIZE > max_revoked {
            return Err(RevocationError::Full { limit: max_revoked });
        }

        let (magic, rest) = body.split_first_chunk::<8>().ok_or(malformed)?;
        let (number, rest) = rest.split_first_chunk::<8>().ok_or(malformed)?;
        let (issued_at, rest) = rest.split_first_chunk::<8>().ok_or(malformed)?;
        let (count, rest) = rest.split_first_chunk::<4>().ok_or(malformed)?;
        let counted = usize::try_from(u32::from_le_bytes(*count)) == Ok(entries / ENTRY_SIZE);
        if magic != MAGIC || !counted {
            return Err(malformed);
        }
        let mut revoked = BTreeMap::new();
        for entry in rest.chunks_exact(ENTRY_SIZE) {
            let (key, state) = entry.split_first_chunk::<KEY_SIZE>().ok_or(malformed)?;
            let (expires, at) = state.split_first_chunk::<1>().ok_or(malformed)?;
            let at = u64::from_le_bytes(at.try_into().map_err(|_| malformed)?);
            let expiry = match (expires[0], at) {
                (0, 0) => None,
                (1, at) => Some(at),
                _ => return Err(malformed),
            };
            let ascending = revoked
                .last_key_value()
                .is_none_or(|(last, _): (&[u8; KEY_SIZE], _)| last < key);
            if !ascending {
                return Err(malformed);
            }
            revoked.insert(*key, expiry);
        }
        Ok(Self {
            number: u64::from_le_bytes(*number),
            issued_at_ms: u64::from_le_bytes(*issued_at),
            revoked,
        })
    }
}

#[cfg(test)]
#[path = "revocation_tests.rs"]
mod tests;
