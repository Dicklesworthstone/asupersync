//! Global names: find a computation by name across the nodes of a cluster.
//!
//! Each node publishes the names of its own tasks. Other nodes learn them from
//! the owner's catalog, and a name goes away when its task ends. A lookup
//! reports what this node knows. It proves neither a quorum nor that no other
//! node uses the same name. Run with `cargo run --example global_names`.
//!
//! Both nodes live in this process, and the catalog is handed over directly.
//! `distributed::global_names::native` sends it over mutual TLS (feature `tls`).

use asupersync::channel::oneshot;
use asupersync::distributed::global_names::{GlobalNameConfig, GlobalNameRegistry};
use asupersync::distributed::membership::authority::{
    MembershipControllerLimits, MembershipFloor, MembershipUpdate,
};
use asupersync::distributed::membership::owned::OwnedMembershipController;
use asupersync::distributed::membership::{MembershipEvent, MembershipKind};
use asupersync::remote::NodeId;
use asupersync::security::AuthKey;
use asupersync::{Cx, main};
use std::time::Duration;

/// Who belongs to the cluster. The authority signs every statement about a
/// member; names of nodes that are not members are refused.
fn membership(cx: &Cx, nodes: [&str; 2]) -> OwnedMembershipController {
    let authority = NodeId::new("authority");
    // A fixed key for the example. Use 32 random bytes in production.
    let key = || AuthKey::from_seed(1);
    let epoch = 1;
    let controller = OwnedMembershipController::new(
        authority.clone(),
        epoch,
        key(),
        nodes
            .map(|node| MembershipFloor {
                node: NodeId::new(node),
                incarnation: 0,
                sequence: 0,
            })
            .to_vec(),
        MembershipControllerLimits {
            max_members: 2,
            max_lease_ids: 16,
        },
        cx.timer_driver().expect("the runtime has a clock"),
    )
    .expect("configure the membership");
    for node in nodes {
        let statement = MembershipUpdate {
            event: MembershipEvent {
                node: NodeId::new(node),
                incarnation: 1,
                kind: MembershipKind::Alive,
            },
            sequence: 1,
        }
        .authenticated_bytes(&authority, epoch, &key())
        .expect("sign the statement");
        controller
            .apply_authenticated(&authority, &statement)
            .expect("accept the member");
    }
    controller
}

#[main]
async fn main(cx: &Cx) {
    let members = membership(cx, ["east", "west"]);
    let running = members.clone();
    let mut membership_driver = cx
        .spawn(move |cx| async move { running.run(&cx).await })
        .expect("spawn the membership driver");

    // At most 8 names per node; look for ended tasks every 20 ms.
    let config = GlobalNameConfig::new(8, 8, Duration::from_millis(20)).expect("valid limits");
    let node = |name: &str, peer: &str| {
        GlobalNameRegistry::new(
            NodeId::new(name),
            1,
            [NodeId::new(peer)],
            members.clone(),
            config.clone(),
        )
        .expect("configure the node")
    };
    let east = node("east", "west");
    let west = node("west", "east");
    let mut drivers = Vec::new();
    for registry in [east.clone(), west.clone()] {
        drivers.push(
            cx.spawn(move |cx| async move { registry.run(&cx).await })
                .expect("spawn the name driver"),
        );
    }
    east.wait_running(cx).await.expect("east runs");
    west.wait_running(cx).await.expect("west runs");

    // A task on "east" publishes a name for the computation "billing.run".
    let (registered, mut lease) = oneshot::channel();
    let (finish, mut finished) = oneshot::channel::<()>();
    let owner = east.clone();
    let mut billing = cx
        .spawn(move |cx| async move {
            let lease = owner
                .register_global(&cx, "billing", "billing.run")
                .await
                .expect("register the name");
            assert!(registered.send_blocking(lease).is_ok());
            finished.recv(&cx).await.expect("the signal to finish");
        })
        .expect("spawn the billing task");
    let lease = lease.recv(cx).await.expect("the name is registered");
    let on_west = || {
        west.whereis_global(cx, "billing")
            .expect("look up the name")
    };
    assert!(on_west().is_none(), "west has not heard of the name yet");

    // "west" accepts the catalog because its owner is a member.
    let catalog = east.snapshot(cx).expect("read east's catalog");
    west.apply_authenticated_snapshot(cx, &NodeId::new("east"), &catalog)
        .expect("accept east's catalog");
    let found = on_west().expect("west knows the name now");
    println!(
        "west: \"billing\" is {} on {}",
        found.target.computation(),
        found.target.node().as_str()
    );

    // The name ends with its task, although the lease is still held here.
    finish.send_blocking(()).expect("let the task finish");
    billing.join(cx).await.expect("the billing task ended");
    assert!(lease.ended().await.is_drained());
    assert!(
        east.whereis_global(cx, "billing")
            .expect("look up")
            .is_none()
    );
    println!("east: \"billing\" ended with its task");

    // "west" goes on answering from the old catalog until it gets the new one.
    assert!(on_west().is_some());
    let catalog = east.snapshot(cx).expect("read east's catalog");
    west.apply_authenticated_snapshot(cx, &NodeId::new("east"), &catalog)
        .expect("accept east's catalog");
    assert!(on_west().is_none());
    println!("west: \"billing\" is gone after the next catalog");

    east.request_shutdown();
    west.request_shutdown();
    for driver in &mut drivers {
        let report = driver.join(cx).await.expect("the name driver ended");
        report.expect("the names were given back");
    }
    members.close();
    let driver = membership_driver.join(cx).await;
    driver.expect("the driver ended").expect("no clock failure");
}
