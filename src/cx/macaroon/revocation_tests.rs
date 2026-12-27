use super::*;
use crate::cx::macaroon::VerificationContext;
use crate::util::DetRng;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};

type Refusal = RevocableVerificationError;

const IDENTIFIER: &str = "spawn:region_7";
const HOUR_MS: u64 = 3_600_000;

fn root_key() -> AuthKey {
    AuthKey::from_seed(241)
}

fn epoch_key() -> AuthKey {
    AuthKey::from_seed(242)
}

fn mint() -> MacaroonToken {
    MacaroonToken::mint(&root_key(), IDENTIFIER, "test")
}

fn before(token: &MacaroonToken, deadline_ms: u64) -> MacaroonToken {
    let caveat = CaveatPredicate::TimeBefore(deadline_ms);
    token.clone().try_add_caveat(caveat).unwrap()
}

fn delegated(token: &MacaroonToken, id: u8) -> MacaroonToken {
    token.clone().try_add_delegation_id([id; 16]).unwrap()
}

fn issuer() -> RevocationSet {
    RevocationSet::issuer(RevocationLimits::default())
}

fn follower(max_age_ms: u64) -> RevocationSet {
    let max_age = Duration::from_millis(max_age_ms);
    RevocationSet::follower(epoch_key(), max_age, RevocationLimits::default())
}

fn both(ms: u64) -> RevocationClocks {
    RevocationClocks {
        issuer_ms: ms,
        verifier_ms: ms,
    }
}

fn check(set: &RevocationSet, token: &MacaroonToken, now_ms: u64) -> Result<(), Refusal> {
    let context = VerificationContext::new().with_time(now_ms);
    token.verify_unrevoked_for_identifier(&root_key(), IDENTIFIER, &context, &[], set)
}

fn revoked(token: &MacaroonToken) -> Result<(), Refusal> {
    Err(Refusal::Revoked {
        token_key: token.replay_key(),
    })
}

#[test]
fn revoking_a_token_refuses_it_and_its_descendants_and_nobody_else() {
    let parent = before(&mint(), HOUR_MS);
    let child = delegated(&parent, 1);
    let grandchild = before(&child, HOUR_MS / 2);
    let sibling = delegated(&parent, 2);
    let set = issuer();
    for token in [&parent, &child, &grandchild, &sibling] {
        assert_eq!(check(&set, token, 0), Ok(()));
    }

    set.revoke(&root_key(), &child).unwrap();
    assert_eq!(set.len(), 1);
    assert_eq!(check(&set, &child, 0), revoked(&child));
    assert_eq!(check(&set, &grandchild, 0), revoked(&child));
    assert_eq!(check(&set, &parent, 0), Ok(()));
    assert_eq!(check(&set, &sibling, 0), Ok(()));

    // The other functions keep their behaviour: they do not know of the set.
    let old = before(&parent, HOUR_MS / 2);
    set.revoke(&root_key(), &old).unwrap();
    assert_eq!(check(&set, &old, 0), revoked(&old));
    let context = VerificationContext::new().with_time(0);
    let (key, id) = (root_key(), IDENTIFIER);
    assert_eq!(old.verify(&key, &context), Ok(()));
    assert_eq!(old.verify_for_identifier(&key, id, &context), Ok(()));
    assert_eq!(old.verify_with_discharges(&key, &context, &[]), Ok(()));
    assert_eq!(
        old.verify_with_discharges_for_identifier(&key, id, &context, &[]),
        Ok(())
    );
    #[cfg(not(target_arch = "wasm32"))]
    assert_eq!(
        old.verify_with_protected_discharges_for_identifier(&key, id, &context, &[]),
        Ok(())
    );
}

/// The expected answer comes from the caveats alone: a token descends from another one exactly if
/// that one's caveats are a prefix of its own. Few different caveats make many equal children.
#[test]
fn in_ten_thousand_random_trees_a_token_is_valid_exactly_if_no_ancestor_is_revoked() {
    let caveats = [
        CaveatPredicate::TimeBefore(HOUR_MS),
        CaveatPredicate::RegionScope(7),
        CaveatPredicate::Custom("operation".into(), "spawn".into()),
    ];
    let context = VerificationContext::new()
        .with_time(1)
        .with_region(7)
        .with_custom("operation", "spawn");
    let (mut valid, mut refused, mut by_an_ancestor, mut twins) = (0, 0, 0, 0);
    for seed in 1..=10_000 {
        let mut rng = DetRng::new(seed);
        let mut tree = vec![mint()];
        for _ in 0..rng.next_usize(8) {
            let parent = &tree[rng.next_usize(tree.len())];
            let caveat = caveats[rng.next_usize(caveats.len())].clone();
            tree.push(parent.clone().try_add_caveat(caveat).unwrap());
        }
        let issuer = issuer();
        let targets: Vec<_> = (0..rng.next_usize(4))
            .map(|_| tree[rng.next_usize(tree.len())].clone())
            .collect();
        for target in &targets {
            issuer.revoke(&root_key(), target).unwrap();
        }
        // Every eighth tree asks a set that was told by a signed epoch.
        let set = if seed % 8 == 0 {
            let follower = follower(HOUR_MS);
            let epoch = issuer.sign_epoch(&epoch_key(), 1).unwrap();
            follower.accept_epoch(&epoch, both(1)).unwrap();
            follower
        } else {
            issuer
        };
        for (index, token) in tree.iter().enumerate() {
            let result =
                token.verify_unrevoked_for_identifier(&root_key(), IDENTIFIER, &context, &[], &set);
            let source = targets
                .iter()
                .filter(|target| token.caveats().starts_with(target.caveats()))
                .min_by_key(|target| target.caveat_count());
            assert_eq!(
                result,
                source.map_or(Ok(()), revoked),
                "seed {seed}, token {index}"
            );
            valid += u32::from(source.is_none());
            refused += u32::from(source.is_some());
            by_an_ancestor +=
                u32::from(source.is_some_and(|source| source.caveats() != token.caveats()));
            twins += u32::from(
                tree[..index]
                    .iter()
                    .any(|other| other.caveats() == token.caveats()),
            );
        }
    }
    // Every case that matters came up often.
    for count in [valid, refused, by_an_ancestor, twins] {
        assert!(
            count > 1_000,
            "{valid} {refused} {by_an_ancestor} {twins} are too few"
        );
    }
}

#[test]
fn a_verification_answers_for_the_moment_of_its_last_step() {
    let parent = mint();
    let child = delegated(&parent, 1);
    let set = issuer();
    let walk = |token: &MacaroonToken| {
        let mut walk = super::super::DischargeWalk {
            require_protected: true,
            lineages: Some(Vec::new()),
            ..Default::default()
        };
        let context = VerificationContext::new();
        token
            .verify_with_discharges_inner(&root_key(), &context, &[], None, None, &mut walk)
            .unwrap();
        walk.lineages.unwrap()
    };

    // The revocation comes when everything but the last step is done.
    let earlier = walk(&child);
    assert_eq!(set.judge(None, &earlier), Ok(()));
    set.revoke(&root_key(), &parent).unwrap();
    assert_eq!(set.judge(None, &earlier), revoked(&parent));
}

#[test]
fn once_a_revocation_has_returned_no_thread_accepts_the_token() {
    const READERS: usize = 4;
    let parent = mint();
    let child = delegated(&parent, 1);
    let set = issuer();
    let returned = AtomicBool::new(false);
    let started = Barrier::new(READERS + 1);
    std::thread::scope(|scope| {
        for _ in 0..READERS {
            scope.spawn(|| {
                let first = check(&set, &child, 0);
                started.wait();
                assert_eq!(first, Ok(()));
                let mut refused = false;
                loop {
                    let had_returned = returned.load(Ordering::SeqCst);
                    let result = check(&set, &child, 0);
                    assert!(result.is_err() || !(had_returned || refused));
                    refused |= result.is_err();
                    if had_returned {
                        assert_eq!(result, revoked(&parent));
                        break;
                    }
                }
            });
        }
        started.wait();
        let result = set.revoke(&root_key(), &parent);
        returned.store(true, Ordering::SeqCst);
        result.unwrap();
    });
}

#[test]
fn an_invalid_token_is_told_nothing_about_revocations() {
    let parent = mint();
    let mut forged = delegated(&parent, 1);
    let set = issuer();
    set.revoke(&root_key(), &parent).unwrap();
    forged
        .caveats
        .push(Caveat::first_party(CaveatPredicate::TimeAfter(0)));
    assert_eq!(
        check(&set, &forged, 0),
        Err(Refusal::Token(VerificationError::InvalidSignature))
    );
    let result = parent.verify_unrevoked_for_identifier(
        &root_key(),
        "spawn:region_8",
        &VerificationContext::new(),
        &[],
        &set,
    );
    assert_eq!(result.unwrap_err().rule(), "identifier");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_discharge_is_revoked_under_its_caveat_key() {
    let caveat_key = AuthKey::from_seed(9);
    let token = mint()
        .add_protected_third_party_caveat("auth", "login", &caveat_key, [3; 24])
        .unwrap();
    let login = MacaroonToken::mint(&caveat_key, "login", "auth");
    let narrowed = before(&login, HOUR_MS);
    let bound = token.bind_for_request(&narrowed).unwrap();
    let context = VerificationContext::new().with_time(0);
    let check = |set: &RevocationSet| {
        token.verify_unrevoked_for_identifier(
            &root_key(),
            IDENTIFIER,
            &context,
            std::slice::from_ref(&bound),
            set,
        )
    };
    let set = issuer();
    assert_eq!(check(&set), Ok(()));

    // The bound one has another signature, which no verifier compares with the set.
    assert_eq!(
        set.revoke(&caveat_key, &bound),
        Err(RevocationError::InvalidToken)
    );
    set.revoke(&caveat_key, &narrowed).unwrap();
    assert_eq!(check(&set), revoked(&narrowed));

    // The cascade holds for discharges as well.
    let set = issuer();
    set.revoke(&caveat_key, &login).unwrap();
    assert_eq!(check(&set), revoked(&login));

    // A discharge that never expires could not be forgotten either.
    let strict = RevocationSet::issuer(RevocationLimits {
        max_revoked_without_expiry: 0,
        ..RevocationLimits::default()
    });
    assert_eq!(check(&strict), Err(Refusal::NoExpiry));
}

#[test]
fn a_legacy_third_party_caveat_is_refused() {
    let caveat_key = AuthKey::from_seed(9);
    let token = mint().add_third_party_caveat("auth", "login", &caveat_key);
    let login = MacaroonToken::mint(&caveat_key, "login", "auth");
    let discharges = [token.bind_for_request(&login).unwrap()];
    let context = VerificationContext::new();
    let (key, id) = (root_key(), IDENTIFIER);
    assert_eq!(
        token.verify_with_discharges_for_identifier(&key, id, &context, &discharges),
        Ok(())
    );
    assert_eq!(
        token.verify_unrevoked_for_identifier(&key, id, &context, &discharges, &issuer()),
        Err(Refusal::Token(VerificationError::InvalidSignature))
    );
}

#[test]
fn only_the_new_function_accepts_a_delegation_id() {
    let parent = mint();
    let caveat = CaveatPredicate::RegionScope(7);
    let twins = [(); 2].map(|()| parent.clone().try_add_caveat(caveat.clone()).unwrap());
    assert_eq!(twins[0].replay_key(), twins[1].replay_key());
    let [first, second] = [delegated(&parent, 1), delegated(&parent, 2)];
    assert_ne!(first.replay_key(), second.replay_key());

    let context = VerificationContext::new();
    let result = first.verify_for_identifier(&root_key(), IDENTIFIER, &context);
    assert!(matches!(
        result,
        Err(VerificationError::CaveatFailed { index: 0, .. })
    ));
    let sent = MacaroonToken::from_binary(&first.to_binary()).unwrap();
    assert_eq!(check(&issuer(), &sent, 0), Ok(()));

    // Only ids as the function writes them: nothing else hides behind the reserved key.
    let key = "asupersync.delegation-id";
    for value in [
        "",
        "00",
        &"0A".repeat(16),
        &"0g".repeat(16),
        &"00".repeat(17),
    ] {
        let other = CaveatPredicate::Custom(key.into(), value.into());
        let token = parent.clone().try_add_caveat(other).unwrap();
        assert_eq!(check(&issuer(), &token, 0).unwrap_err().rule(), "caveat");
    }
}

#[test]
fn a_revoked_token_is_forgotten_only_when_it_has_expired() {
    let set = issuer();
    let short = before(&before(&mint(), 1_000), 5_000);
    let forever = delegated(&mint(), 1);
    assert_eq!(short.expires_before_ms(), Some(1_000));
    assert_eq!(forever.expires_before_ms(), None);
    set.revoke(&root_key(), &short).unwrap();
    set.revoke(&root_key(), &forever).unwrap();

    assert_eq!(set.forget_expired(999), 0);
    assert_eq!(check(&set, &short, 999), revoked(&short));
    assert_eq!(set.forget_expired(1_000), 1);
    assert_eq!(check(&set, &short, 1_000).unwrap_err().rule(), "caveat");
    assert_eq!(set.forget_expired(u64::MAX), 0);
    assert_eq!(check(&set, &forever, u64::MAX), revoked(&forever));
}

#[test]
fn a_token_with_a_forged_expiry_is_not_revoked_with_it() {
    let set = issuer();
    let token = before(&mint(), HOUR_MS);
    let mut forged = token.clone();
    forged
        .caveats
        .push(Caveat::first_party(CaveatPredicate::TimeBefore(1)));
    assert_eq!(
        set.revoke(&root_key(), &forged),
        Err(RevocationError::InvalidToken)
    );
    assert_eq!(
        set.revoke(&epoch_key(), &token),
        Err(RevocationError::InvalidToken)
    );
    assert!(set.is_empty());

    // Said twice, the later expiry counts, whatever the order.
    for (first, second) in [(5, 9), (9, 5)] {
        let set = issuer();
        set.revoke_key(token.replay_key(), Some(first)).unwrap();
        set.revoke_key(token.replay_key(), Some(second)).unwrap();
        assert_eq!((set.len(), set.forget_expired(8)), (1, 0));
        assert_eq!(set.forget_expired(9), 1);
    }
}

#[test]
fn tokens_without_an_expiry_are_counted_or_refused() {
    let limits = RevocationLimits {
        max_revoked: 3,
        max_revoked_without_expiry: 1,
    };
    let set = RevocationSet::issuer(limits);
    let forever: Vec<_> = (0..3).map(|id| delegated(&mint(), id)).collect();
    let short: Vec<_> = (0..3)
        .map(|id| before(&delegated(&mint(), id), HOUR_MS))
        .collect();
    set.revoke(&root_key(), &forever[0]).unwrap();
    set.revoke(&root_key(), &forever[0]).unwrap();
    let refused = Err(RevocationError::FullWithoutExpiry { limit: 1 });
    assert_eq!(set.revoke(&root_key(), &forever[1]), refused);
    set.revoke(&root_key(), &short[1]).unwrap();
    // An entry that expires does not become one that never does past the limit.
    assert_eq!(set.revoke_key(short[1].replay_key(), None), refused);
    set.revoke(&root_key(), &short[2]).unwrap();
    assert_eq!(
        set.revoke(&root_key(), &short[0]),
        Err(RevocationError::Full { limit: 3 })
    );
    // Full or not, a token that is named already can be named again, and what failed changed nothing.
    set.revoke(&root_key(), &short[2]).unwrap();
    assert_eq!(set.len(), 3);
    assert_eq!(check(&set, &forever[1], 0), Ok(()));
    assert_eq!(set.forget_expired(HOUR_MS), 2);

    let strict = RevocationSet::issuer(RevocationLimits {
        max_revoked_without_expiry: 0,
        ..limits
    });
    assert_eq!(check(&strict, &forever[1], 0), Err(Refusal::NoExpiry));
    assert_eq!(check(&strict, &before(&forever[1], 1), 0), Ok(()));
}

#[test]
fn a_follower_takes_only_newer_epochs_with_the_right_signature() {
    let parent = before(&mint(), HOUR_MS);
    let child = delegated(&parent, 1);
    let sibling = delegated(&mint(), 2);
    let source = issuer();
    let older = source.sign_epoch(&epoch_key(), 10).unwrap();
    source.revoke(&root_key(), &parent).unwrap();
    let signed = source.sign_epoch(&epoch_key(), 20).unwrap();
    assert_eq!(source.epoch(), 2);

    let set = follower(HOUR_MS);
    assert_eq!(check(&set, &sibling, 20), Err(Refusal::Stale { epoch: 0 }));
    assert_eq!(set.accept_epoch(&signed, both(20)), Ok(2));
    let state = format!("{set:?}");
    let unchanged = |set: &RevocationSet| {
        assert_eq!(format!("{set:?}"), state);
        assert_eq!(check(set, &child, 20), revoked(&parent));
        assert_eq!(check(set, &sibling, 20), Ok(()));
    };
    unchanged(&set);

    for (bytes, offered) in [(&older, 1), (&signed, 2)] {
        assert_eq!(
            set.accept_epoch(bytes, both(30)),
            Err(RevocationError::NotNewer {
                offered,
                current: 2
            })
        );
        unchanged(&set);
    }

    // The next epoch, signed with another key, or changed at any place.
    let next = source.sign_epoch(&epoch_key(), 30).unwrap();
    let stranger = source.sign_epoch(&root_key(), 30).unwrap();
    let wrong = Err(RevocationError::WrongSignature);
    assert_eq!(set.accept_epoch(&stranger, both(30)), wrong);
    for at in 0..next.len() {
        let mut changed = next.clone();
        changed[at] ^= 1;
        assert_eq!(set.accept_epoch(&changed, both(30)), wrong, "byte {at}");
    }
    for length in 0..next.len() {
        assert!(set.accept_epoch(&next[..length], both(30)).is_err());
    }
    for extra in [1, ENTRY_SIZE] {
        let longer = [next.as_slice(), &vec![0; extra]].concat();
        assert!(set.accept_epoch(&longer, both(30)).is_err());
    }
    unchanged(&set);
    assert_eq!(set.accept_epoch(&next, both(30)), Ok(3));
}

#[test]
fn only_one_form_of_an_epoch_is_accepted() {
    fn sign(mut body: Vec<u8>) -> Vec<u8> {
        let key = Epoch::signing_key(&epoch_key());
        let tag = AuthenticationTag::compute_for_domain_payload(&key, DOMAIN, &body);
        body.extend_from_slice(tag.as_bytes());
        body
    }
    let source = issuer();
    source.revoke_key([1; 32], Some(HOUR_MS)).unwrap();
    source.revoke_key([2; 32], None).unwrap();
    let signed = source.sign_epoch(&epoch_key(), 0).unwrap();
    let body = signed[..signed.len() - TAG_SIZE].to_vec();
    assert_eq!(sign(body.clone()), signed);
    assert_eq!(follower(1).accept_epoch(&signed, both(0)), Ok(1));

    let second = HEADER_SIZE + ENTRY_SIZE;
    let changes: [(&str, usize, u8); 6] = [
        ("magic", 7, 2),
        ("count", HEADER_SIZE - 4, 1),
        ("expires, but neither yes nor no", HEADER_SIZE + KEY_SIZE, 2),
        ("never expires, at some time", second + KEY_SIZE + 1, 1),
        ("not in order", second, 0),
        ("no expiry, but a time", HEADER_SIZE + KEY_SIZE, 0),
    ];
    for (what, at, value) in changes {
        let mut changed = body.clone();
        assert_ne!(changed[at], value, "{what}");
        changed[at] = value;
        assert_eq!(
            follower(1).accept_epoch(&sign(changed), both(0)),
            Err(RevocationError::Malformed),
            "{what}"
        );
    }
    let mut twice = body;
    twice.copy_within(HEADER_SIZE..second, second);
    assert_eq!(
        follower(1).accept_epoch(&sign(twice), both(0)),
        Err(RevocationError::Malformed)
    );
}

#[test]
fn a_follower_whose_epoch_is_too_old_refuses_every_token() {
    let token = mint();
    let source = issuer();
    let set = follower(1_000);
    let clocks = |issuer_ms, verifier_ms| RevocationClocks {
        issuer_ms,
        verifier_ms,
    };
    // The two clocks have nothing to do with each other: 700,000 there is 100 here.
    let first = source.sign_epoch(&epoch_key(), 700_000).unwrap();
    set.accept_epoch(&first, clocks(700_400, 500)).unwrap();
    assert_eq!(check(&set, &token, 1_100), Ok(()));
    assert_eq!(check(&set, &token, 1_101), Err(Refusal::Stale { epoch: 1 }));
    // Without a time nobody can tell.
    let context = VerificationContext::new();
    let result =
        token.verify_unrevoked_for_identifier(&root_key(), IDENTIFIER, &context, &[], &set);
    assert_eq!(result, Err(Refusal::Stale { epoch: 1 }));

    // An epoch that was held back brings its revocations, but nothing is fresh through it.
    let victim = delegated(&token, 1);
    source.revoke(&root_key(), &victim).unwrap();
    let late = source.sign_epoch(&epoch_key(), 701_000).unwrap();
    set.accept_epoch(&late, clocks(702_001, 2_101)).unwrap();
    assert_eq!(check(&set, &token, 2_101), Err(Refusal::Stale { epoch: 2 }));
    assert_eq!(check(&set, &victim, 2_101), revoked(&victim));

    // If the issuer's clock is ahead, the age counts from the arrival and not from later.
    let ahead = source.sign_epoch(&epoch_key(), 900_000).unwrap();
    set.accept_epoch(&ahead, clocks(703_000, 3_100)).unwrap();
    assert_eq!(check(&set, &token, 4_100), Ok(()));
    assert_eq!(check(&set, &token, 4_101), Err(Refusal::Stale { epoch: 3 }));
}

#[test]
fn a_follower_forgets_only_what_has_expired_on_its_own_clock() {
    let short = before(&mint(), 1_000);
    let source = issuer();
    let set = follower(HOUR_MS);
    source.revoke(&root_key(), &short).unwrap();
    let first = source.sign_epoch(&epoch_key(), 0).unwrap();
    set.accept_epoch(&first, both(0)).unwrap();

    // The issuer is ahead and has forgotten the token while this verifier would still accept it.
    assert_eq!(source.forget_expired(1_000), 1);
    let second = source.sign_epoch(&epoch_key(), 0).unwrap();
    set.accept_epoch(&second, both(999)).unwrap();
    assert_eq!(check(&set, &short, 999), revoked(&short));
    let third = source.sign_epoch(&epoch_key(), 0).unwrap();
    set.accept_epoch(&third, both(1_000)).unwrap();
    assert!(set.is_empty());
}

#[test]
fn an_epoch_that_does_not_fit_changes_nothing() {
    let source = issuer();
    for id in 1..=3 {
        source.revoke_key([id; 32], Some(HOUR_MS)).unwrap();
    }
    let limits = RevocationLimits {
        max_revoked: 3,
        ..RevocationLimits::default()
    };
    let set = RevocationSet::follower(epoch_key(), Duration::from_secs(1), limits);
    let first = source.sign_epoch(&epoch_key(), 0).unwrap();
    set.accept_epoch(&first, both(0)).unwrap();

    let full = Err(RevocationError::Full { limit: 3 });
    source.revoke_key([4; 32], Some(HOUR_MS)).unwrap();
    let too_long = source.sign_epoch(&epoch_key(), 0).unwrap();
    assert_eq!(set.accept_epoch(&too_long, both(0)), full);
    // Three more fit by themselves, but not beside those that have not expired yet.
    let other = RevocationSet::resume(&epoch_key(), &too_long, RevocationLimits::default());
    let other = other.unwrap();
    assert_eq!(other.forget_expired(HOUR_MS), 4);
    other.revoke_key([5; 32], None).unwrap();
    let others = other.sign_epoch(&epoch_key(), 0).unwrap();
    assert_eq!(set.accept_epoch(&others, both(0)), full);
    assert_eq!((set.epoch(), set.len()), (1, 3));
    assert_eq!(set.accept_epoch(&others, both(HOUR_MS)), Ok(3));
    assert_eq!(set.len(), 1);
}

#[test]
fn an_issuer_continues_from_its_last_epoch() {
    let token = delegated(&mint(), 1);
    let source = issuer();
    source.revoke(&root_key(), &token).unwrap();
    let last = source.sign_epoch(&epoch_key(), 5).unwrap();
    let set = follower(HOUR_MS);
    set.accept_epoch(&last, both(5)).unwrap();
    drop(source);

    let limits = RevocationLimits::default();
    assert_eq!(
        RevocationSet::resume(&root_key(), &last, limits).unwrap_err(),
        RevocationError::WrongSignature
    );
    let source = RevocationSet::resume(&epoch_key(), &last, limits).unwrap();
    assert_eq!((source.epoch(), source.len()), (1, 1));
    // It needs no epochs itself, however old the last one is.
    assert_eq!(check(&source, &token, u64::MAX), revoked(&token));
    assert_eq!(check(&source, &mint(), u64::MAX), Ok(()));
    let next = source.sign_epoch(&epoch_key(), 6).unwrap();
    assert_eq!(set.accept_epoch(&next, both(6)), Ok(2));
}

#[test]
fn issuer_and_follower_keep_to_their_roles() {
    let set = follower(1);
    assert_eq!(
        set.revoke(&root_key(), &mint()),
        Err(RevocationError::Follower)
    );
    assert_eq!(
        set.sign_epoch(&epoch_key(), 0),
        Err(RevocationError::Follower)
    );
    let source = issuer();
    let epoch = source.sign_epoch(&epoch_key(), 0).unwrap();
    assert_eq!(
        source.accept_epoch(&epoch, both(0)),
        Err(RevocationError::Issuer)
    );
}

#[test]
fn a_clone_is_the_same_set() {
    let (token, set) = (mint(), issuer());
    set.clone().revoke(&root_key(), &token).unwrap();
    assert_eq!(check(&set, &token, 0), revoked(&token));
}

#[test]
fn texts_name_the_token_by_its_key_and_never_show_the_token() {
    let token = mint();
    let refusal = revoked(&token).unwrap_err();
    let key = Hex(&token.replay_key()).to_string();
    assert_eq!(key.len(), 64);
    assert_eq!(
        refusal.to_string(),
        format!("macaroon revoked through token {key}")
    );
    let signature = Hex(token.signature().as_bytes()).to_string();
    let set = follower(5);
    let texts = [format!("{refusal:?} {refusal}"), format!("{set:?}")].concat();
    assert!(!texts.contains(&signature) && !texts.contains(IDENTIFIER));
    assert!(texts.contains("follower: true"), "{texts}");
    assert_eq!(refusal.rule(), "revoked");
    assert_eq!(Refusal::Stale { epoch: 0 }.rule(), "stale revocations");
    assert_eq!(Refusal::NoExpiry.rule(), "no expiry");
}
