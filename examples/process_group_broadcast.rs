//! Process groups: every member receives each broadcast.
//!
//! `ManagedProcessGroup` keeps one controller task per group. A member joins
//! with its own `Cx` and leaves when its task ends, even after a panic. The
//! group exists in this process only, and a broadcast is a sequence of
//! deliveries with a report per member, not an atomic multicast. Run with
//! `cargo run --example process_group_broadcast`.

use asupersync::channel::oneshot;
use asupersync::main;
use asupersync::remote::NodeId;
use asupersync::spork::process_group::{
    BroadcastBackpressurePolicy, GroupName, ManagedProcessGroup, ManagedProcessGroupConfig,
};

#[main]
async fn main(cx: &asupersync::Cx) {
    // At most 8 members, 4 waiting messages for each, 8 open requests and 16
    // remembered membership events.
    let group = ManagedProcessGroup::<String>::open(
        cx,
        GroupName::new("cache-nodes").expect("valid group name"),
        NodeId::new("local"),
        ManagedProcessGroupConfig::new(8, 4, 8, 16),
    )
    .await
    .expect("open the group");

    let mut members = Vec::new();
    for number in 1..=3 {
        let client = group.client();
        let (joined, mut has_joined) = oneshot::channel();
        let member = cx
            .spawn(move |cx| async move {
                let mut membership = client.join(&cx).await.expect("join the group");
                assert!(joined.send_blocking(()).is_ok());
                let message = membership.recv(&cx).await.expect("receive the broadcast");
                format!("member {number} received \"{message}\"")
            })
            .expect("spawn a member");
        has_joined.recv(cx).await.expect("the member joined");
        members.push(member);
    }

    let report = group
        .client()
        .broadcast(cx, &"reload".to_owned(), BroadcastBackpressurePolicy::Wait)
        .await
        .expect("broadcast");
    assert!(report.is_all_delivered(), "{report:?}");
    println!("delivered to {} members", report.recipients.len());

    for mut member in members {
        println!("{}", member.join(cx).await.expect("the member finished"));
    }

    // Closing the group waits for its controller and gives every lease back.
    let exit = group.shutdown().await;
    assert!(exit.close.is_ok(), "{:?}", exit.close);
    let report = exit.task_outcome.expect("the controller finished");
    assert_eq!(report.settlement_failures, 0);
    assert_eq!(report.left + report.down, report.joined);
    println!("{} joined, none left behind", report.joined);
}
