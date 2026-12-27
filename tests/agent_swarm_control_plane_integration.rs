//! Integration tests for Agent Swarm Control Plane.
//!
//! Tests the core agent admission, resource allocation, validation coordination,
//! and proof aggregation workflows under realistic multi-agent scenarios.

use asupersync::agent_swarm::control_plane::AgentCredentials;
use asupersync::agent_swarm::{
    AdmissionPriority, AgentAdmissionRequest, AgentAdmissionResult, AgentAuthPolicy,
    AgentSwarmControlPlane, ControlPlaneConfig, ResourceRequirements, SystemPressure,
};
use asupersync::cx::Cx;
use std::time::{Duration, SystemTime};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

const TEST_AUTH_KEY: &str = "agent-swarm-control-plane-test-auth-key-32-bytes-minimum";

fn test_auth_policy() -> AgentAuthPolicy {
    AgentAuthPolicy {
        token_hmac_key: TEST_AUTH_KEY.to_string(),
        token_lifetime: Duration::from_secs(900),
        credential_lifetime: Duration::from_secs(900),
        max_clock_skew: Duration::from_secs(30),
        trusted_issuers: Vec::new(),
    }
}

fn agent_auth_token(agent_id: &str) -> String {
    test_auth_policy()
        .issue_auth_token(
            &agent_id.to_string(),
            SystemTime::now(),
            Duration::from_secs(300),
        )
        .expect("test auth policy should issue token")
}

/// Test basic agent admission and resource allocation.
#[test]
fn test_agent_admission_basic() -> TestResult {
    asupersync::test_utils::init_test_logging();

    let cx = Cx::for_testing();
    let cx = &cx;
    futures_lite::future::block_on(async {
        // Create control plane configuration
        let config = create_test_config();
        let control_plane = AgentSwarmControlPlane::new(config)?;

        // Create an agent admission request
        let admission_request = AgentAdmissionRequest {
            agent_id: "test-agent-1".to_string(),
            resource_requirements: ResourceRequirements {
                cpu_cores: 2.0,
                memory_bytes: 1024 * 1024 * 1024,   // 1GB
                disk_bytes: 5 * 1024 * 1024 * 1024, // 5GB
                network_bandwidth: 100_000,         // 100KB/s
                estimated_duration: Some(Duration::from_secs(3600)),
            },
            required_capabilities: vec![],
            priority: AdmissionPriority::Normal,
            requested_at: SystemTime::now(),
            admission_timeout: Some(Duration::from_secs(300)),
            auth_token: Some(agent_auth_token("test-agent-1")),
            agent_credentials: None,
        };

        // Admit the agent
        let result = control_plane.admit_agent(cx, admission_request).await?;

        // Verify admission was successful
        match result {
            AgentAdmissionResult::Admitted {
                session_id,
                allocated_resources,
                agent_region: _,
            } => {
                assert!(session_id.starts_with("session-test-agent-1"));
                assert_eq!(allocated_resources.cpu_cores, 2.0);
                assert_eq!(allocated_resources.memory_bytes, 1024 * 1024 * 1024);
            }
            AgentAdmissionResult::Rejected { reason, .. } => {
                panic!("Agent admission unexpectedly rejected: {:?}", reason);
            }
        }

        // Check control plane metrics
        let metrics = control_plane.metrics(cx).await?;
        assert_eq!(metrics.total_agents_admitted, 1);
        assert_eq!(metrics.active_agent_count, 1);
        assert_eq!(metrics.total_agents_rejected, 0);

        Ok::<(), asupersync::Error>(())
    })?;

    Ok(())
}

/// Test forged bearer tokens are rejected before resource allocation.
#[test]
fn test_agent_admission_rejects_forged_token() -> TestResult {
    asupersync::test_utils::init_test_logging();

    let cx = Cx::for_testing();
    let cx = &cx;
    futures_lite::future::block_on(async {
        let config = create_test_config();
        let control_plane = AgentSwarmControlPlane::new(config)?;

        let admission_request = AgentAdmissionRequest {
            agent_id: "test-agent-forged".to_string(),
            resource_requirements: ResourceRequirements {
                cpu_cores: 1.0,
                memory_bytes: 512 * 1024 * 1024,
                disk_bytes: 1024 * 1024 * 1024,
                network_bandwidth: 50_000,
                estimated_duration: Some(Duration::from_secs(600)),
            },
            required_capabilities: vec![],
            priority: AdmissionPriority::Normal,
            requested_at: SystemTime::now(),
            admission_timeout: Some(Duration::from_secs(300)),
            auth_token: Some("agent_token_test-agent-forged".to_string()),
            agent_credentials: None,
        };

        let result = control_plane.admit_agent(cx, admission_request).await?;
        match result {
            AgentAdmissionResult::Rejected { reason, .. } => assert_eq!(
                reason,
                asupersync::agent_swarm::AdmissionRejectionReason::Unauthorized
            ),
            AgentAdmissionResult::Admitted { .. } => panic!("forged token was admitted"),
        }

        let metrics = control_plane.metrics(cx).await?;
        assert_eq!(metrics.total_agents_rejected, 1);
        assert_eq!(metrics.active_agent_count, 0);

        Ok::<(), asupersync::Error>(())
    })?;

    Ok(())
}

/// Test agent admission under system pressure.
#[test]
fn test_agent_admission_under_pressure() -> TestResult {
    asupersync::test_utils::init_test_logging();

    let cx = Cx::for_testing();
    let cx = &cx;
    futures_lite::future::block_on(async {
        let config = create_test_config();
        let control_plane = AgentSwarmControlPlane::new(config)?;

        // Simulate high system pressure
        let high_pressure = SystemPressure {
            cpu_pressure: 0.9,
            memory_pressure: 0.85,
            disk_pressure: 0.8,
            network_pressure: 0.75,
            validation_pressure: 0.7,
            overall_pressure: 0.85,
            measured_at: SystemTime::now(),
        };

        control_plane.update_pressure(cx, high_pressure).await?;

        // Create an agent admission request
        let admission_request = AgentAdmissionRequest {
            agent_id: "test-agent-pressure".to_string(),
            resource_requirements: ResourceRequirements {
                cpu_cores: 4.0,
                memory_bytes: 2 * 1024 * 1024 * 1024, // 2GB
                disk_bytes: 10 * 1024 * 1024 * 1024,  // 10GB
                network_bandwidth: 1_000_000,         // 1MB/s
                estimated_duration: Some(Duration::from_secs(7200)),
            },
            required_capabilities: vec![],
            priority: AdmissionPriority::Low,
            requested_at: SystemTime::now(),
            admission_timeout: Some(Duration::from_secs(300)),
            auth_token: Some(agent_auth_token("test-agent-pressure")),
            agent_credentials: None,
        };

        // Attempt to admit the agent
        let result = control_plane.admit_agent(cx, admission_request).await?;

        // Verify admission was rejected due to system pressure
        match result {
            AgentAdmissionResult::Rejected {
                reason,
                retry_after,
            } => {
                assert_eq!(
                    reason,
                    asupersync::agent_swarm::AdmissionRejectionReason::SystemPressure
                );
                assert!(retry_after.is_some());
            }
            AgentAdmissionResult::Admitted { .. } => {
                panic!("Agent admission should have been rejected under high pressure");
            }
        }

        // Check metrics show rejection
        let metrics = control_plane.metrics(cx).await?;
        assert_eq!(metrics.total_agents_rejected, 1);

        Ok::<(), asupersync::Error>(())
    })?;

    Ok(())
}

/// Test multiple concurrent agent admissions.
#[test]
fn test_concurrent_agent_admissions() -> TestResult {
    asupersync::test_utils::init_test_logging();

    let cx = Cx::for_testing();
    let cx = &cx;
    futures_lite::future::block_on(async {
        let config = create_test_config();
        let control_plane = AgentSwarmControlPlane::new(config)?;

        // Create multiple admission requests
        let mut admission_requests = vec![];

        for i in 0..5 {
            let agent_id = format!("concurrent-agent-{}", i);
            let admission_request = AgentAdmissionRequest {
                agent_id: agent_id.clone(),
                resource_requirements: ResourceRequirements {
                    cpu_cores: 1.0,
                    memory_bytes: 512 * 1024 * 1024,    // 512MB
                    disk_bytes: 2 * 1024 * 1024 * 1024, // 2GB
                    network_bandwidth: 50_000,          // 50KB/s
                    estimated_duration: Some(Duration::from_secs(1800)),
                },
                required_capabilities: vec![],
                priority: AdmissionPriority::Normal,
                requested_at: SystemTime::now(),
                admission_timeout: Some(Duration::from_secs(300)),
                auth_token: Some(agent_auth_token(&agent_id)),
                agent_credentials: None,
            };

            admission_requests.push(admission_request);
        }

        // Wait for all admissions to complete
        let f0 = control_plane.admit_agent(cx, admission_requests[0].clone());
        let f1 = control_plane.admit_agent(cx, admission_requests[1].clone());
        let f2 = control_plane.admit_agent(cx, admission_requests[2].clone());
        let f3 = control_plane.admit_agent(cx, admission_requests[3].clone());
        let f4 = control_plane.admit_agent(cx, admission_requests[4].clone());
        let ((r0, r1), (r2, r3)) = futures_lite::future::zip(
            futures_lite::future::zip(f0, f1),
            futures_lite::future::zip(f2, f3),
        )
        .await;
        let r4 = f4.await;
        let results = vec![r0, r1, r2, r3, r4];

        // Count successful and failed admissions
        let mut admitted_count = 0;
        let mut rejected_count = 0;

        for result in results {
            match result? {
                AgentAdmissionResult::Admitted { .. } => admitted_count += 1,
                AgentAdmissionResult::Rejected { .. } => rejected_count += 1,
            }
        }

        // Verify some agents were admitted (exact number depends on resource policies)
        assert!(
            admitted_count > 0,
            "At least some agents should be admitted"
        );
        assert_eq!(
            admitted_count + rejected_count,
            5,
            "All requests should be processed"
        );

        // Check final metrics
        let metrics = control_plane.metrics(cx).await?;
        assert_eq!(metrics.total_agents_admitted as usize, admitted_count);
        assert_eq!(metrics.total_agents_rejected as usize, rejected_count);

        Ok::<(), asupersync::Error>(())
    })?;

    Ok(())
}

/// Test control plane graceful shutdown.
#[test]
fn test_control_plane_shutdown() -> TestResult {
    asupersync::test_utils::init_test_logging();

    let cx = Cx::for_testing();
    let cx = &cx;
    futures_lite::future::block_on(async {
        let config = create_test_config();
        let control_plane = AgentSwarmControlPlane::new(config)?;

        // Admit a few agents first
        for i in 0..3 {
            let admission_request = AgentAdmissionRequest {
                agent_id: format!("shutdown-test-agent-{}", i),
                resource_requirements: ResourceRequirements {
                    cpu_cores: 0.5,
                    memory_bytes: 256 * 1024 * 1024, // 256MB
                    disk_bytes: 1024 * 1024 * 1024,  // 1GB
                    network_bandwidth: 25_000,       // 25KB/s
                    estimated_duration: Some(Duration::from_secs(600)),
                },
                required_capabilities: vec![],
                priority: AdmissionPriority::Normal,
                requested_at: SystemTime::now(),
                admission_timeout: Some(Duration::from_secs(300)),
                auth_token: Some(agent_auth_token(&format!("shutdown-test-agent-{}", i))),
                agent_credentials: None,
            };

            control_plane.admit_agent(cx, admission_request).await?;
        }

        // Verify agents were admitted
        let metrics_before = control_plane.metrics(cx).await?;
        assert_eq!(metrics_before.active_agent_count, 3);

        // Graceful shutdown
        control_plane.shutdown(cx).await?;

        let metrics_after = control_plane.metrics(cx).await?;
        assert_eq!(metrics_after.active_agent_count, 0);

        Ok::<(), asupersync::Error>(())
    })?;

    Ok(())
}

/// Create a test configuration for the control plane.
fn create_test_config() -> ControlPlaneConfig {
    use asupersync::agent_swarm::control_plane::{
        AdmissionConfig, CpuAllocationPolicy, DiskAllocationPolicy, HandoffVerifierConfig,
        LanePolicies, MemoryAllocationPolicy, NetworkAllocationPolicy, PressureMonitorConfig,
        PressureThresholds, ProofAggregatorConfig, ProofRoutingConfig, ResourcePolicies,
        ValidationCoordinatorConfig,
    };
    use std::collections::HashMap;

    ControlPlaneConfig {
        admission_config: AdmissionConfig {
            max_concurrent_agents: 10,
            resource_policies: ResourcePolicies {
                cpu_policy: CpuAllocationPolicy {
                    max_cores_per_agent: 8.0,
                    reservation_strategy: "fair-share".to_string(),
                },
                memory_policy: MemoryAllocationPolicy {
                    max_memory_per_agent: 8 * 1024 * 1024 * 1024, // 8GB
                    oom_protection: true,
                },
                disk_policy: DiskAllocationPolicy {
                    max_disk_per_agent: 50 * 1024 * 1024 * 1024, // 50GB
                    cleanup_strategy: "lru".to_string(),
                },
                network_policy: NetworkAllocationPolicy {
                    max_bandwidth_per_agent: 10_000_000, // 10MB/s
                    qos_enabled: true,
                },
            },
            auth_policy: test_auth_policy(),
        },
        validation_config: ValidationCoordinatorConfig {
            max_validation_lanes: 8,
            lane_policies: LanePolicies {
                lane_assignment_strategy: "priority-queue".to_string(),
                max_lanes_per_agent: 2,
            },
            proof_routing: ProofRoutingConfig {
                routing_strategy: "load-balance".to_string(),
                proof_retention_policy: "30-days".to_string(),
            },
        },
        handoff_config: HandoffVerifierConfig {
            session_timeout: Duration::from_secs(3600),
            verification_policy: "strict".to_string(),
        },
        proof_config: ProofAggregatorConfig {
            max_beads_per_aggregation: 100,
            aggregation_timeout: Duration::from_secs(300),
            enable_validation: true,
            max_evidence_age: Duration::from_secs(3600),
            max_commit_age: Duration::from_secs(86_400),
            require_remote_rch: true,
            redact_sensitive: true,
            output_retention_days: 30,
        },
        pressure_config: PressureMonitorConfig {
            monitoring_interval: Duration::from_secs(30),
            pressure_thresholds: {
                let mut thresholds = HashMap::new();
                thresholds.insert(
                    "cpu".to_string(),
                    PressureThresholds {
                        warning_threshold: 0.7,
                        critical_threshold: 0.85,
                        emergency_threshold: 0.95,
                    },
                );
                thresholds.insert(
                    "memory".to_string(),
                    PressureThresholds {
                        warning_threshold: 0.75,
                        critical_threshold: 0.90,
                        emergency_threshold: 0.98,
                    },
                );
                thresholds
            },
        },
    }
}

// ---------------------------------------------------------------------------
// Who may sign in, and with which priority
// ---------------------------------------------------------------------------

/// A small request without any proof of who sends it.
fn anonymous(agent_id: &str, priority: AdmissionPriority) -> AgentAdmissionRequest {
    AgentAdmissionRequest {
        agent_id: agent_id.to_string(),
        resource_requirements: ResourceRequirements {
            cpu_cores: 1.0,
            memory_bytes: 1024 * 1024,
            disk_bytes: 0,
            network_bandwidth: 0,
            estimated_duration: None,
        },
        required_capabilities: vec![],
        priority,
        requested_at: SystemTime::now(),
        admission_timeout: None,
        auth_token: None,
        agent_credentials: None,
    }
}

/// The same with a token of the control plane.
fn with_token(agent_id: &str, priority: AdmissionPriority) -> AgentAdmissionRequest {
    AgentAdmissionRequest {
        auth_token: Some(agent_auth_token(agent_id)),
        ..anonymous(agent_id, priority)
    }
}

/// The same with credentials that `key` signs. The issuer is one that the policy trusts.
fn with_credentials(
    agent_id: &str,
    priority: AdmissionPriority,
    key: &nkeys::KeyPair,
) -> AgentAdmissionRequest {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    };
    let request = anonymous(agent_id, priority);
    let seconds = request
        .requested_at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = format!(
        "asupersync-agent-swarm-credential-v1\nagent_id:{agent_id}\nrequested_at:{seconds}\n\
         certificate_sha256:{}\nissuer:{ISSUER}\n",
        hex(&Sha256::digest(b"a certificate"))
    );
    let signature = key.sign(payload.as_bytes()).unwrap();
    AgentAdmissionRequest {
        agent_credentials: Some(AgentCredentials {
            certificate: "a certificate".to_string(),
            public_key: key.public_key(),
            signature: format!("nkey_ed25519.{}", hex(&signature)),
            issuer: Some(ISSUER.to_string()),
        }),
        ..request
    }
}

const ISSUER: &str = "the-build-farm";

fn control_plane() -> AgentSwarmControlPlane {
    let mut config = create_test_config();
    config.admission_config.auth_policy.trusted_issuers = vec![ISSUER.to_string()];
    AgentSwarmControlPlane::new(config).unwrap()
}

/// What the control plane answers, in one word.
fn answer(control_plane: &AgentSwarmControlPlane, request: AgentAdmissionRequest) -> String {
    let cx = Cx::for_testing();
    let admission = control_plane.admit_agent(&cx, request);
    match futures_lite::future::block_on(admission).unwrap() {
        AgentAdmissionResult::Admitted { .. } => "Admitted".to_string(),
        AgentAdmissionResult::Rejected { reason, .. } => format!("{reason:?}"),
    }
}

/// Compares the answers of a scenario with the expected ones, and prints a row for each.
struct Answers {
    bead_id: &'static str,
    scenario_id: &'static str,
    test: &'static str,
    wrong: Vec<String>,
}

impl Answers {
    fn expect(
        &mut self,
        step: &str,
        control_plane: &AgentSwarmControlPlane,
        request: AgentAdmissionRequest,
        expected: &str,
    ) {
        let began = std::time::Instant::now();
        let asked = format!("{} asks for {:?}", request.agent_id, request.priority);
        let observed = answer(control_plane, request);
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_string());
        let mut row = serde_json::json!({
            "schema_version": 1,
            "bead_id": self.bead_id,
            "scenario_id": self.scenario_id,
            "test": self.test,
            "step": step,
            "asked": asked,
            "expected_outcome": "passed",
            "observed_outcome": if observed == expected { "passed" } else { "failed" },
            "answer": observed,
            "duration_ms": u64::try_from(began.elapsed().as_millis()).unwrap(),
            "replay_pointer":
                format!("E2E_BASE={commit} scripts/run_telemetry_compat_e2e.sh {}", self.test),
            "commit": commit,
        });
        if observed != expected {
            let error = format!("{step}: {asked}, {observed} instead of {expected}");
            row["error"] = error.clone().into();
            self.wrong.push(error);
        }
        println!("E2E_ROW {row}");
    }

    fn end(self) {
        assert!(self.wrong.is_empty(), "{}", self.wrong.join("\n"));
    }
}

/// br-asupersync-bi2462.287: `Critical` went to every agent whose name begins with
/// `critical_agent_`, so whoever gave out names gave out priorities.
#[test]
fn e2e_obs_05_a_name_alone_gives_no_priority() {
    use AdmissionPriority::{Critical, High, Low, Normal};

    let mut answers = Answers {
        bead_id: "asupersync-bi2462.287",
        scenario_id: "E2E-OBS-05",
        test: "e2e_obs_05_a_name_alone_gives_no_priority",
        wrong: Vec::new(),
    };
    let list = || {
        [
            ("builder-7", Critical),
            ("builder-8", High),
            ("builder-9", Low),
            ("banned_builder", Critical),
        ]
        .map(|(agent_id, highest)| (agent_id.to_string(), highest))
    };
    for (agent_id, priority, expected) in [
        ("critical_agent_x", Critical, "Unauthorized"),
        ("critical_agent_x", High, "Unauthorized"),
        ("high_agent_x", High, "Unauthorized"),
        ("critical_agent_x", Normal, "Admitted"),
        ("high_agent_x", Low, "Admitted"),
        ("builder-7", Critical, "Admitted"),
        ("builder-7", High, "Admitted"),
        ("builder-8", High, "Admitted"),
        ("builder-8", Critical, "Unauthorized"),
        ("builder-9", High, "Unauthorized"),
        ("builder-9", Normal, "Admitted"),
        ("banned_builder", Critical, "Unauthorized"),
        ("banned_builder", Normal, "Unauthorized"),
    ] {
        answers.expect(
            "with a list",
            &control_plane().with_agent_priorities(list()),
            with_token(agent_id, priority),
            expected,
        );
    }
    // Released behaviour, which stays until the owner decides otherwise.
    for (agent_id, priority, expected) in [
        ("critical_agent_x", Critical, "Admitted"),
        ("high_agent_x", High, "Admitted"),
        ("high_agent_x", Critical, "Unauthorized"),
        ("builder-7", Critical, "Unauthorized"),
    ] {
        answers.expect(
            "control: without a list the name decides",
            &control_plane(),
            with_token(agent_id, priority),
            expected,
        );
    }
    answers.end();
}

/// br-asupersync-bi2462.318: the signature of credentials was checked with the key inside the same
/// credentials, so a key pair made on the spot was enough to sign in under any name.
#[test]
fn e2e_obs_05_credentials_count_only_under_the_key_that_is_known_for_the_agent() {
    use AdmissionPriority::{Critical, Normal};

    let mut answers = Answers {
        bead_id: "asupersync-bi2462.318",
        scenario_id: "E2E-OBS-05",
        test: "e2e_obs_05_credentials_count_only_under_the_key_that_is_known_for_the_agent",
        wrong: Vec::new(),
    };
    let own = nkeys::KeyPair::new_user();
    let made_on_the_spot = nkeys::KeyPair::new_user();
    let known = || [("builder-7".to_string(), own.public_key())];
    let list = || [("builder-7".to_string(), Critical)];

    let with_keys = || control_plane().with_agent_keys(known());
    let request = with_credentials("builder-7", Normal, &own);
    answers.expect("its own key", &with_keys(), request, "Admitted");
    let request = with_credentials("builder-7", Normal, &made_on_the_spot);
    answers.expect("a new key", &with_keys(), request, "Unauthorized");
    let request = with_credentials("nobody", Normal, &own);
    answers.expect("another agent's key", &with_keys(), request, "Unauthorized");
    let request = with_token("builder-8", Normal);
    answers.expect("a token", &with_keys(), request, "Admitted");
    let mut request = with_credentials("builder-7", Normal, &made_on_the_spot);
    request.auth_token = Some(agent_auth_token("builder-7"));
    answers.expect(
        "a token and a new key",
        &with_keys(),
        request,
        "Unauthorized",
    );

    // A list of priorities needs a proven name.
    let both = with_keys().with_agent_priorities(list());
    let only_a_list = || control_plane().with_agent_priorities(list());
    let request = with_credentials("builder-7", Critical, &own);
    answers.expect("listed, its own key", &both, request, "Admitted");
    let request = with_credentials("builder-7", Critical, &own);
    answers.expect(
        "listed, key not known",
        &only_a_list(),
        request,
        "Unauthorized",
    );
    let request = with_token("builder-7", Critical);
    answers.expect("listed, a token", &only_a_list(), request, "Admitted");

    // Released behaviour, which stays until the owner decides otherwise.
    let step = "control: no known keys, a new key";
    let request = with_credentials("builder-7", Normal, &made_on_the_spot);
    answers.expect(step, &control_plane(), request, "Admitted");
    let request = with_credentials("critical_agent_x", Critical, &made_on_the_spot);
    answers.expect(step, &control_plane(), request, "Admitted");
    answers.end();
}

#[cfg(test)]
mod agent_swarm_e2e_tests {
    use super::*;

    /// End-to-end test simulating a realistic agent swarm workflow.
    #[test]
    fn test_e2e_agent_swarm_workflow() -> TestResult {
        asupersync::test_utils::init_test_logging();

        let cx = Cx::for_testing();
        let cx = &cx;
        futures_lite::future::block_on(async {
            let config = create_test_config();
            let control_plane = AgentSwarmControlPlane::new(config)?;

            // Phase 1: Normal operations - admit several agents
            let mut admitted_agents = vec![];

            for i in 0..4 {
                let admission_request = AgentAdmissionRequest {
                    agent_id: format!("e2e-agent-{}", i),
                    resource_requirements: ResourceRequirements {
                        cpu_cores: 1.5,
                        memory_bytes: 1024 * 1024 * 1024,   // 1GB
                        disk_bytes: 3 * 1024 * 1024 * 1024, // 3GB
                        network_bandwidth: 100_000,         // 100KB/s
                        estimated_duration: Some(Duration::from_secs(2400)),
                    },
                    required_capabilities: vec![],
                    priority: AdmissionPriority::Normal,
                    requested_at: SystemTime::now(),
                    admission_timeout: Some(Duration::from_secs(300)),
                    auth_token: Some(agent_auth_token(&format!("e2e-agent-{}", i))),
                    agent_credentials: None,
                };

                match control_plane.admit_agent(cx, admission_request).await? {
                    AgentAdmissionResult::Admitted { session_id, .. } => {
                        admitted_agents.push(session_id);
                    }
                    AgentAdmissionResult::Rejected { .. } => {
                        // Expected for some agents due to resource limits
                    }
                }
            }

            // Phase 2: Pressure increase - simulate system load
            let medium_pressure = SystemPressure {
                cpu_pressure: 0.6,
                memory_pressure: 0.7,
                disk_pressure: 0.5,
                network_pressure: 0.4,
                validation_pressure: 0.3,
                overall_pressure: 0.58,
                measured_at: SystemTime::now(),
            };

            control_plane.update_pressure(cx, medium_pressure).await?;

            // Phase 3: High priority agent admission during pressure
            let high_priority_request = AgentAdmissionRequest {
                agent_id: "critical_agent_e2e-critical".to_string(),
                resource_requirements: ResourceRequirements {
                    cpu_cores: 0.5,
                    memory_bytes: 256 * 1024 * 1024, // 256MB
                    disk_bytes: 1024 * 1024 * 1024,  // 1GB
                    network_bandwidth: 50_000,       // 50KB/s
                    estimated_duration: Some(Duration::from_secs(600)),
                },
                required_capabilities: vec![],
                priority: AdmissionPriority::Critical,
                requested_at: SystemTime::now(),
                admission_timeout: Some(Duration::from_secs(300)),
                auth_token: Some(agent_auth_token("critical_agent_e2e-critical")),
                agent_credentials: None,
            };

            let critical_result = control_plane.admit_agent(cx, high_priority_request).await?;

            // Critical priority should often succeed even under pressure
            match critical_result {
                AgentAdmissionResult::Admitted { session_id, .. } => {
                    admitted_agents.push(session_id);
                }
                AgentAdmissionResult::Rejected { reason, .. } => {
                    // Acceptable if system is truly overloaded
                    println!("Critical agent rejected: {:?}", reason);
                }
            }

            // Phase 4: Verify final state
            let final_metrics = control_plane.metrics(cx).await?;
            assert!(
                final_metrics.total_agents_admitted > 0,
                "Some agents should have been admitted"
            );
            assert!(
                admitted_agents.len() > 0,
                "Should have at least one successful admission"
            );

            // Phase 5: Graceful shutdown
            control_plane.shutdown(cx).await?;

            Ok::<(), asupersync::Error>(())
        })?;

        Ok(())
    }
}
