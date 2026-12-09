//! Explicit-key Redis Cluster routing over bounded, reusable node pools.
//!
//! Routing and hash tags follow the [Redis Cluster specification][spec].
//! Topology discovery uses [`CLUSTER SLOTS`][slots], including its null/empty
//! endpoint convention. Replicas are not used for reads.
//!
//! [spec]: https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/
//! [slots]: https://redis.io/docs/latest/commands/cluster-slots/

use super::{
    Cx, DiscardOnDropGuard, PoolConfig, RedisClient, RedisConfig, RedisError, RespValue,
    parse_cluster_slots_response, redis_checkpoint, redis_io,
};
use crate::sync::{Pool as _, PoolError};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

const SLOT_COUNT: usize = 16_384;
const MAX_HOST_BYTES: usize = 253;

fn protocol(message: &str) -> RedisError {
    RedisError::Protocol(message.to_string())
}

/// Compute a Redis Cluster hash slot, honoring Redis's first-pair hash-tag rule.
///
/// The first `{` and the first following `}` are the only candidate pair.
/// Thus `a{}{b}` hashes the entire key, while `a{{b}}` hashes `{b`.
/// Keys are arbitrary bytes; UTF-8 is not required.
#[must_use]
pub fn redis_cluster_slot(key: &[u8]) -> u16 {
    let hashed = key
        .iter()
        .position(|byte| *byte == b'{')
        .and_then(|start| {
            let tail = &key[start + 1..];
            tail.iter()
                .position(|byte| *byte == b'}')
                .filter(|end| *end != 0)
                .map(|end| &tail[..end])
        })
        .unwrap_or(key);
    // CRC16/XMODEM: polynomial 0x1021, initial value zero, no reflection.
    let mut crc = 0_u16;
    for byte in hashed {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 == 0 {
                crc << 1
            } else {
                (crc << 1) ^ 0x1021
            };
        }
    }
    crc & 0x3fff
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    fn new(host: &str, port: u16) -> Result<Self, RedisError> {
        if host.is_empty() || host.len() > MAX_HOST_BYTES || port == 0 {
            return Err(protocol(
                "Redis Cluster requires a bounded TCP host and nonzero port",
            ));
        }
        let bracketed = host.starts_with('[') && host.ends_with(']');
        let unbracketed = if bracketed {
            &host[1..host.len() - 1]
        } else {
            host
        };
        if bracketed && unbracketed.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(protocol(
                "Redis Cluster brackets require a valid IPv6 address",
            ));
        }
        let host = if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
            ip.to_string()
        } else {
            // Never let an announced address become a Unix socket path, a
            // URL with credentials, a zone-qualified address, or an injected
            // host:port. DNS names are normalized before allowlist lookup.
            if !unbracketed.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
            }) {
                return Err(protocol("Redis Cluster announced an invalid TCP endpoint"));
            }
            let name = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
            if name.is_empty() || name.split('.').any(str::is_empty) {
                return Err(protocol("Redis Cluster announced an invalid DNS endpoint"));
            }
            // Some OS resolvers accept legacy numeric IPv4 spellings (octal,
            // hexadecimal, or shortened components) that Rust's strict IP
            // parser rejects. Do not let them bypass exact endpoint identity.
            let numeric_name = name.to_ascii_lowercase();
            if numeric_name.split('.').all(|part| {
                part.bytes().all(|byte| byte.is_ascii_digit())
                    || part.strip_prefix("0x").is_some_and(|hex| {
                        !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            }) {
                return Err(protocol(
                    "Redis Cluster requires canonical numeric IP addresses",
                ));
            }
            name.to_ascii_lowercase()
        };
        Ok(Self { host, port })
    }

    fn redirected(address: &str, source: &Self) -> Result<Self, RedisError> {
        let (host, port) = address
            .rsplit_once(':')
            .ok_or_else(|| protocol("Redis Cluster redirect has no TCP port"))?;
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(protocol("Redis Cluster redirect has an invalid TCP port"));
        }
        let port = port
            .parse::<u16>()
            .map_err(|_| protocol("Redis Cluster redirect has an invalid TCP port"))?;
        // Redis permits an empty endpoint: reconnect to the replying host at
        // the advertised port, not to the original seed's host.
        Self::new(
            if host.is_empty() { &source.host } else { host },
            port,
        )
    }
}

/// Bounds and peer authorization for [`RedisCluster`].
///
/// Defaults are 64 cached endpoints (including the seed), four connections
/// per endpoint, and at most five redirects per command. The cache retains
/// endpoints for the client's lifetime: refreshing slots cannot evict a pool
/// still referenced by an in-flight call and create an unaccounted replacement.
/// Recreate the client if endpoint churn reaches the configured node limit.
/// The connection limit is `max_nodes * pool_config.max_size`; it does not
/// bound how many application futures may wait to acquire those connections.
#[derive(Clone, Debug)]
pub struct RedisClusterOptions {
    max_nodes: usize,
    max_redirects: u8,
    pool_config: PoolConfig,
    allowed_nodes: HashSet<Endpoint>,
}

impl Default for RedisClusterOptions {
    fn default() -> Self {
        Self {
            max_nodes: 64,
            max_redirects: 5,
            pool_config: PoolConfig::with_max_size(4),
            allowed_nodes: HashSet::new(),
        }
    }
}

impl RedisClusterOptions {
    /// Construct the default bounds and an empty credential-forwarding allowlist.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the lifetime endpoint limit, including the seed (1 through 16384).
    /// Invalid limits are rejected before connecting.
    #[must_use]
    pub fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    /// Set the redirect limit (0 through 32). Zero disables redirect retries.
    /// Only a definite server `MOVED` or `ASK` response is retried.
    #[must_use]
    pub fn with_max_redirects(mut self, max_redirects: u8) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Set each node's pool capacity, acquisition timeout, and idle/lifetime
    /// limits. Pools are lazy; this does not start background maintenance or
    /// automatically run pool warmup.
    #[must_use]
    pub fn with_pool_config(mut self, pool_config: PoolConfig) -> Self {
        self.pool_config = pool_config;
        self
    }

    /// Authorize this exact TLS peer, including any configured Redis or mTLS
    /// credentials. The caller-configured seed is already authorized.
    ///
    /// A valid public-CA certificate alone does not authorize a server to
    /// receive the seed's credentials. Every other TLS target must appear
    /// here, whether learned from topology or from a redirect. Requiring this
    /// even without a Redis password also protects client-certificate identity.
    /// Plaintext credential forwarding to other nodes remains refused.
    /// Unauthenticated plaintext discovery requires no allowlist.
    pub fn allow_node(mut self, host: &str, port: u16) -> Result<Self, RedisError> {
        let endpoint = Endpoint::new(host, port)?;
        if self.allowed_nodes.len() == SLOT_COUNT && !self.allowed_nodes.contains(&endpoint) {
            return Err(protocol("Redis Cluster peer allowlist exceeds its limit"));
        }
        self.allowed_nodes.insert(endpoint);
        Ok(self)
    }

    fn validate(&self) -> Result<(), RedisError> {
        if !(1..=SLOT_COUNT).contains(&self.max_nodes)
            || self.max_redirects > 32
            || self.pool_config.max_size == 0
            || self.pool_config.min_size > self.pool_config.max_size
            || self.pool_config.warmup_connections > self.pool_config.max_size
            || self
                .max_nodes
                .checked_mul(self.pool_config.max_size)
                .is_none()
        {
            return Err(protocol(
                "Redis Cluster has invalid node, redirect, or pool limits",
            ));
        }
        Ok(())
    }
}

struct ClusterState {
    // Every published map covers all 16384 slots. Endpoint strings are
    // interned: a fragmented map cannot duplicate a hostname per slot.
    slots: Vec<Arc<Endpoint>>,
    nodes: HashMap<Arc<Endpoint>, Arc<RedisClient>>,
}

struct Topology {
    slots: Vec<Arc<Endpoint>>,
    endpoints: HashSet<Endpoint>,
}

/// A Redis Cluster client with explicit routing keys and reusable node pools.
///
/// Connect discovers a complete primary-node slot map. Every command declares
/// all its keys, which are checked against the command's supported key layout
/// and must share a hash slot. This supports ordinary string, hash, list, set,
/// sorted-set, bitmap, and nonblocking stream operations, plus fixed-layout
/// same-slot multi-key commands; see [`Self::cmd_for_keys_bytes`].
///
/// Session, transaction, Pub/Sub, blocking, administrative, scripting, and
/// unknown/module commands are refused locally. Use a dedicated [`RedisClient`]
/// session or Pub/Sub API for those workflows; this type does not expose its
/// pooled connections. Requests are never split across nodes.
///
/// Only a completed `MOVED`/`ASK` refusal is retried. An I/O error, timeout,
/// cancellation, or abandoned command future discards the connection and
/// propagates the error; the server may already have executed the command.
/// A caller can therefore decide how to handle an uncertain write outcome.
/// Both the passed context and the task's context retain the Redis module's
/// cancellation semantics. There are no background tasks or automatic refreshes.
///
/// # Example
///
/// ```ignore
/// use asupersync::messaging::redis::RedisCluster;
///
/// let cluster = RedisCluster::connect(&cx, "redis://127.0.0.1:7000").await?;
/// cluster.cmd_for_key(&cx, "{user:42}:name", &["SET", "{user:42}:name", "Ada"])
///     .await?;
/// let values = cluster.cmd_for_keys(
///     &cx,
///     &["{user:42}:name", "{user:42}:email"],
///     &["MGET", "{user:42}:name", "{user:42}:email"],
/// ).await?;
/// ```
pub struct RedisCluster {
    config: RedisConfig,
    seed: Endpoint,
    options: RedisClusterOptions,
    state: parking_lot::Mutex<ClusterState>,
}

impl fmt::Debug for RedisCluster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock();
        f.debug_struct("RedisCluster")
            .field("seed", &self.seed)
            .field("cached_nodes", &state.nodes.len())
            .field("mapped_slots", &state.slots.len())
            .field("max_nodes", &self.options.max_nodes)
            .finish_non_exhaustive()
    }
}

impl RedisCluster {
    /// Connect to a seed and discover all primary slot owners using default
    /// bounds. TLS or authenticated multi-node clusters need explicit peer
    /// authorization through [`Self::connect_with_options`].
    pub async fn connect(cx: &Cx, url: &str) -> Result<Self, RedisError> {
        Self::connect_with_config(cx, RedisConfig::from_url(url)?).await
    }

    /// Connect using explicit transport/RESP configuration and default bounds.
    pub async fn connect_with_config(cx: &Cx, config: RedisConfig) -> Result<Self, RedisError> {
        Self::connect_with_options(cx, config, RedisClusterOptions::default()).await
    }

    /// Connect with bounded pools and explicit credential-bearing peers.
    ///
    /// Only TCP endpoints and database zero are accepted. TLS and credentials
    /// are inherited from `config`, including its custom trust configuration.
    /// A complete, disjoint slot map is required before this returns; a
    /// malformed, incomplete, unauthorized, or oversized topology is refused.
    pub async fn connect_with_options(
        cx: &Cx,
        mut config: RedisConfig,
        options: RedisClusterOptions,
    ) -> Result<Self, RedisError> {
        redis_checkpoint(cx)?;
        options.validate()?;
        if config.database != 0 {
            return Err(protocol("Redis Cluster supports only database zero"));
        }
        let seed = Endpoint::new(&config.host, config.port)?;
        config.host.clone_from(&seed.host);
        let client = Arc::new(RedisClient::from_config(
            config.clone(),
            options.pool_config.clone(),
        ));
        let cluster = Self {
            config,
            seed: seed.clone(),
            options,
            state: parking_lot::Mutex::new(ClusterState {
                slots: Vec::new(),
                nodes: HashMap::from([(Arc::new(seed), client)]),
            }),
        };
        cluster.refresh_slots(cx).await?;
        Ok(cluster)
    }

    /// Refresh the complete slot map, trying the seed first and then known
    /// nodes if a transport or pool acquisition fails. Caller cancellation
    /// and invalid topology stop immediately. The old map and node cache stay
    /// unchanged unless the entire replacement passes validation.
    ///
    /// Concurrent `MOVED` responses may make this snapshot stale immediately;
    /// commands still follow bounded redirects. Refresh is explicit and does
    /// not retry an application command with an uncertain outcome.
    pub async fn refresh_slots(&self, cx: &Cx) -> Result<(), RedisError> {
        redis_checkpoint(cx)?;
        let mut candidates: Vec<_> = self
            .state
            .lock()
            .nodes
            .iter()
            .map(|(endpoint, client)| (Arc::clone(endpoint), Arc::clone(client)))
            .collect();
        candidates.sort_by(|(a, _), (b, _)| {
            (a.as_ref() != &self.seed)
                .cmp(&(b.as_ref() != &self.seed))
                .then_with(|| a.cmp(b))
        });
        let mut last_error = None;
        for (endpoint, client) in candidates {
            match execute_on(&client, cx, &[b"CLUSTER", b"SLOTS"], false).await {
                Ok(response) => {
                    let topology = self.parse_topology(&response, &endpoint)?;
                    return self.publish_topology(topology);
                }
                Err(error @ (RedisError::Io(_) | RedisError::PoolExhausted)) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or_else(|| protocol("Redis Cluster has no topology source")))
    }

    /// Number of cached endpoints, including inactive nodes retained to keep
    /// the lifetime pool bound sound under concurrent calls.
    #[must_use]
    pub fn cached_node_count(&self) -> usize {
        self.state.lock().nodes.len()
    }

    /// Snapshot the current primary endpoint for a slot. Slots outside
    /// `0..16384` return `None`.
    #[must_use]
    pub fn slot_owner(&self, slot: u16) -> Option<(String, u16)> {
        self.state
            .lock()
            .slots
            .get(usize::from(slot))
            .map(|endpoint| (endpoint.host.clone(), endpoint.port))
    }

    /// Execute a supported one-key command, checking its declared routing key.
    pub async fn cmd_for_key(
        &self,
        cx: &Cx,
        key: &str,
        args: &[&str],
    ) -> Result<RespValue, RedisError> {
        let bytes: Vec<_> = args.iter().map(|arg| arg.as_bytes()).collect();
        self.cmd_for_key_bytes(cx, key.as_bytes(), &bytes).await
    }

    /// Binary-safe counterpart to [`Self::cmd_for_key`].
    pub async fn cmd_for_key_bytes(
        &self,
        cx: &Cx,
        key: &[u8],
        args: &[&[u8]],
    ) -> Result<RespValue, RedisError> {
        self.cmd_for_keys_bytes(cx, &[key], args).await
    }

    /// Execute a supported same-slot command, declaring every key in command
    /// order. No command is split or partially submitted on a cross-slot error.
    pub async fn cmd_for_keys(
        &self,
        cx: &Cx,
        keys: &[&str],
        args: &[&str],
    ) -> Result<RespValue, RedisError> {
        let keys: Vec<_> = keys.iter().map(|key| key.as_bytes()).collect();
        let args: Vec<_> = args.iter().map(|arg| arg.as_bytes()).collect();
        self.cmd_for_keys_bytes(cx, &keys, &args).await
    }

    /// Binary-safe same-slot command execution with checked key positions.
    ///
    /// The single-key families include GET/SET and string arithmetic/ranges,
    /// hash commands, nonblocking list commands, set membership, sorted-set
    /// commands, bitmap commands, GEOADD/GEODIST/GEOHASH/GEOPOS/GEOSEARCH,
    /// nonblocking stream operations, expiry, TYPE, DUMP, and RESTORE.
    /// Multi-key support is deliberately finite: DEL, UNLINK, EXISTS, TOUCH,
    /// MGET, MSET, MSETNX, SDIFF/SINTER/SUNION and their STORE forms, PFCOUNT,
    /// PFMERGE, RENAME, RENAMENX, SMOVE, RPOPLPUSH, and LMOVE. Declare all keys,
    /// including each destination, exactly where the command lists them.
    ///
    /// Commands with scripts, blocking modes, optional/indirect keys (such as
    /// SORT or GEORADIUS), unknown modules, or connection-scoped state are
    /// refused before acquiring a connection. Passing one routing key cannot
    /// hide additional keys from the same-slot check.
    pub async fn cmd_for_keys_bytes(
        &self,
        cx: &Cx,
        keys: &[&[u8]],
        args: &[&[u8]],
    ) -> Result<RespValue, RedisError> {
        redis_checkpoint(cx)?;
        let slot = validate_command_keys(keys, args)?;
        let (mut endpoint, mut client) = {
            let state = self.state.lock();
            let endpoint = state
                .slots
                .get(usize::from(slot))
                .ok_or_else(|| protocol("Redis Cluster slot map is not initialized"))?;
            let client = state
                .nodes
                .get(endpoint.as_ref())
                .ok_or_else(|| protocol("Redis Cluster slot owner has no pool"))?;
            (endpoint.as_ref().clone(), Arc::clone(client))
        };
        let mut asking = false;
        for redirects in 0..=self.options.max_redirects {
            let response = execute_on(&client, cx, args, asking).await;
            let Err(RedisError::Redis(message)) = &response else {
                return response;
            };
            let Some(redirect) = parse_cluster_redirect(message, slot, &endpoint)? else {
                return response;
            };
            if redirects == self.options.max_redirects {
                return Err(protocol("Redis Cluster command exceeded its redirect limit"));
            }
            self.validate_peer(&redirect.endpoint)?;
            client = self.redirect_pool(&redirect, slot)?;
            endpoint = redirect.endpoint;
            asking = redirect.asking;
        }
        unreachable!("the final redirect iteration returns an error")
    }

    fn validate_peer(&self, endpoint: &Endpoint) -> Result<(), RedisError> {
        if endpoint != &self.seed {
            if !self.config.use_tls
                && (self.config.username.is_some() || self.config.password.is_some())
            {
                return Err(protocol(
                    "Redis Cluster refuses plaintext credential forwarding to other nodes",
                ));
            }
            if self.config.use_tls && !self.options.allowed_nodes.contains(endpoint) {
                return Err(protocol(
                    "Redis Cluster TLS peer is not authorized; use allow_node",
                ));
            }
        }
        Ok(())
    }

    fn make_client(&self, endpoint: &Endpoint) -> Arc<RedisClient> {
        let mut config = self.config.clone();
        config.host.clone_from(&endpoint.host);
        config.port = endpoint.port;
        Arc::new(RedisClient::from_config(
            config,
            self.options.pool_config.clone(),
        ))
    }

    fn redirect_pool(
        &self,
        redirect: &ClusterRedirect,
        slot: u16,
    ) -> Result<Arc<RedisClient>, RedisError> {
        let mut state = self.state.lock();
        let (endpoint, client) =
            if let Some((endpoint, client)) = state.nodes.get_key_value(&redirect.endpoint) {
                (Arc::clone(endpoint), Arc::clone(client))
            } else {
                if state.nodes.len() == self.options.max_nodes {
                    return Err(protocol("Redis Cluster lifetime node limit reached"));
                }
                let client = self.make_client(&redirect.endpoint);
                let endpoint = Arc::new(redirect.endpoint.clone());
                state.nodes.insert(Arc::clone(&endpoint), Arc::clone(&client));
                (endpoint, client)
            };
        if !redirect.asking {
            state.slots[usize::from(slot)] = endpoint;
        }
        Ok(client)
    }

    fn parse_topology(
        &self,
        response: &RespValue,
        source: &Endpoint,
    ) -> Result<Topology, RedisError> {
        let RespValue::Array(Some(ranges)) = response else {
            return Err(protocol("Redis Cluster topology must be an array"));
        };
        if ranges.is_empty() || ranges.len() > SLOT_COUNT {
            return Err(protocol("Redis Cluster topology has an invalid range count"));
        }
        let ranges = parse_cluster_slots_response(response)?;
        let mut slots = vec![None; SLOT_COUNT];
        let mut interned: HashMap<Endpoint, Arc<Endpoint>> = HashMap::new();
        for range in ranges {
            let endpoint = Endpoint::new(
                range.master.endpoint.as_deref().unwrap_or(&source.host),
                range.master.port,
            )?;
            self.validate_peer(&endpoint)?;
            let endpoint = if let Some(known) = interned.get(&endpoint) {
                Arc::clone(known)
            } else {
                if interned.len() == self.options.max_nodes {
                    return Err(protocol("Redis Cluster topology exceeds its node limit"));
                }
                let interned_endpoint = Arc::new(endpoint.clone());
                interned.insert(endpoint, Arc::clone(&interned_endpoint));
                interned_endpoint
            };
            for slot in &mut slots[usize::from(range.start)..=usize::from(range.end)] {
                if slot.is_some() {
                    return Err(protocol(
                        "Redis Cluster topology contains overlapping slot ranges",
                    ));
                }
                *slot = Some(Arc::clone(&endpoint));
            }
        }
        let slots = slots
            .into_iter()
            .map(|slot| {
                slot.ok_or_else(|| protocol("Redis Cluster topology does not cover every slot"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Topology {
            slots,
            endpoints: interned.into_keys().collect(),
        })
    }

    fn publish_topology(&self, topology: Topology) -> Result<(), RedisError> {
        let mut state = self.state.lock();
        let additions = topology
            .endpoints
            .iter()
            .filter(|endpoint| !state.nodes.contains_key(*endpoint))
            .count();
        if additions > self.options.max_nodes.saturating_sub(state.nodes.len()) {
            return Err(protocol(
                "Redis Cluster topology exceeds its lifetime node limit",
            ));
        }
        // No cache mutation or pool construction occurs until every range,
        // endpoint, authorization, and aggregate limit has been checked.
        for endpoint in topology.endpoints {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                state.nodes.entry(Arc::new(endpoint))
            {
                let client = self.make_client(entry.key());
                entry.insert(client);
            }
        }
        state.slots = topology.slots;
        Ok(())
    }
}

async fn execute_on(
    client: &RedisClient,
    cx: &Cx,
    args: &[&[u8]],
    asking: bool,
) -> Result<RespValue, RedisError> {
    redis_checkpoint(cx)?;
    // Preserve typed factory failures: the legacy client's display-oriented
    // pool mapping turns a failed TCP dial into Protocol, which would prevent
    // topology discovery from trying another known node after seed failure.
    let pooled = redis_io(cx, async {
        client.pool.acquire(cx).await.map_err(|error| match error {
            PoolError::Cancelled => RedisError::Cancelled,
            PoolError::Closed | PoolError::Timeout => RedisError::PoolExhausted,
            PoolError::CreateFailed(error) => match error.downcast::<RedisError>() {
                Ok(error) => *error,
                Err(error) => {
                    RedisError::Protocol(format!("Redis Cluster pool creation failed: {error}"))
                }
            },
        })
    })
    .await?;
    let mut connection = DiscardOnDropGuard::new(pooled);
    connection.ensure_initialized(cx).await?;
    if asking {
        let acknowledgement = connection.exec_no_init(cx, &[b"ASKING"]).await?;
        if !acknowledgement.is_ok() {
            return Err(protocol("Redis Cluster ASKING did not return OK"));
        }
    }
    // The guard spans initialization, ASKING, and exactly one command reply.
    // A dropped future in any phase cannot return a dirty lease to the pool.
    let result = connection.exec_no_init(cx, args).await;
    if result.is_ok()
        || matches!(
            &result,
            Err(RedisError::Redis(_) | RedisError::NoAuth | RedisError::WrongPassword)
        )
    {
        connection.return_to_pool();
    }
    result
}

struct ClusterRedirect {
    endpoint: Endpoint,
    asking: bool,
}

fn parse_cluster_redirect(
    message: &str,
    expected_slot: u16,
    source: &Endpoint,
) -> Result<Option<ClusterRedirect>, RedisError> {
    let mut fields = message.split_ascii_whitespace();
    let asking = match fields.next() {
        Some("MOVED") => false,
        Some("ASK") => true,
        _ => return Ok(None),
    };
    let slot = fields
        .next()
        .filter(|field| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|field| field.parse::<u16>().ok());
    let address = fields.next();
    if slot != Some(expected_slot)
        || usize::from(expected_slot) >= SLOT_COUNT
        || fields.next().is_some()
    {
        return Err(protocol(
            "Redis Cluster redirect has a wrong slot or malformed fields",
        ));
    }
    let endpoint = Endpoint::redirected(
        address.ok_or_else(|| protocol("Redis Cluster redirect has no endpoint"))?,
        source,
    )?;
    Ok(Some(ClusterRedirect { endpoint, asking }))
}

fn validate_command_keys(keys: &[&[u8]], args: &[&[u8]]) -> Result<u16, RedisError> {
    let Some(command) = args
        .first()
        .filter(|name| !name.is_empty() && name.len() <= 32)
    else {
        return Err(protocol("Redis Cluster requires a supported command name"));
    };
    let command = command.to_ascii_uppercase();
    let layout = match command.as_slice() {
        b"GET" | b"SET" | b"SETNX" | b"SETEX" | b"PSETEX" | b"GETSET"
        | b"GETDEL" | b"GETEX" | b"APPEND" | b"STRLEN" | b"INCR" | b"INCRBY"
        | b"INCRBYFLOAT" | b"DECR" | b"DECRBY" | b"GETRANGE" | b"SETRANGE"
        | b"EXPIRE" | b"PEXPIRE" | b"EXPIREAT" | b"PEXPIREAT" | b"TTL" | b"PTTL"
        | b"EXPIRETIME" | b"PEXPIRETIME" | b"PERSIST" | b"TYPE" | b"DUMP" | b"RESTORE"
        | b"HGET" | b"HSET" | b"HSETNX" | b"HMGET" | b"HMSET" | b"HGETALL"
        | b"HKEYS" | b"HVALS" | b"HLEN" | b"HDEL" | b"HEXISTS" | b"HINCRBY"
        | b"HINCRBYFLOAT" | b"HRANDFIELD" | b"HSTRLEN" | b"HSCAN"
        | b"SADD" | b"SREM" | b"SMEMBERS" | b"SCARD" | b"SISMEMBER" | b"SMISMEMBER"
        | b"SRANDMEMBER" | b"SPOP" | b"SSCAN" | b"LPUSH" | b"LPUSHX" | b"RPUSH"
        | b"RPUSHX" | b"LPOP" | b"RPOP" | b"LLEN" | b"LRANGE" | b"LTRIM" | b"LINDEX"
        | b"LSET" | b"LREM" | b"LINSERT" | b"LPOS" | b"ZADD" | b"ZREM" | b"ZCARD"
        | b"ZSCORE" | b"ZMSCORE" | b"ZRANK" | b"ZREVRANK" | b"ZRANGE" | b"ZREVRANGE"
        | b"ZRANGEBYSCORE" | b"ZREVRANGEBYSCORE" | b"ZRANGEBYLEX" | b"ZREVRANGEBYLEX"
        | b"ZCOUNT" | b"ZLEXCOUNT" | b"ZINCRBY" | b"ZREMRANGEBYRANK"
        | b"ZREMRANGEBYSCORE" | b"ZREMRANGEBYLEX" | b"ZPOPMIN" | b"ZPOPMAX" | b"ZSCAN"
        | b"PFADD" | b"GEOADD" | b"GEODIST" | b"GEOHASH" | b"GEOPOS" | b"GEOSEARCH"
        | b"XADD" | b"XLEN" | b"XRANGE" | b"XREVRANGE" | b"XDEL" | b"XTRIM"
        | b"XACK" | b"XCLAIM" | b"XAUTOCLAIM" | b"XPENDING" | b"XSETID"
        | b"BITCOUNT" | b"BITPOS" | b"GETBIT" | b"SETBIT" | b"BITFIELD" | b"BITFIELD_RO" => KeyLayout::First,
        b"DEL" | b"UNLINK" | b"EXISTS" | b"TOUCH" | b"MGET" | b"SDIFF" | b"SINTER"
        | b"SUNION" | b"SDIFFSTORE" | b"SINTERSTORE" | b"SUNIONSTORE" | b"PFCOUNT"
        | b"PFMERGE" => KeyLayout::All,
        b"MSET" | b"MSETNX" => KeyLayout::Pairs,
        b"RENAME" | b"RENAMENX" | b"SMOVE" | b"RPOPLPUSH" | b"LMOVE" => KeyLayout::FirstTwo,
        _ => return Err(protocol("Redis Cluster refuses this command: unsupported key layout, blocking, or connection-scoped operation")),
    };
    let positions_match = match layout {
        KeyLayout::First => args.len() >= 2 && keys == &args[1..2],
        KeyLayout::All => args.len() >= 2 && keys == &args[1..],
        KeyLayout::Pairs => {
            args.len() >= 3
                && args.len() % 2 == 1
                && keys.iter().copied().eq(args[1..].iter().step_by(2).copied())
        }
        KeyLayout::FirstTwo => args.len() >= 3 && keys == &args[1..3],
    };
    if !positions_match {
        return Err(protocol(
            "Redis Cluster declared keys do not match every command key",
        ));
    }
    let slot = redis_cluster_slot(keys[0]);
    if keys.iter().any(|key| redis_cluster_slot(key) != slot) {
        return Err(protocol("Redis Cluster command keys must share one hash slot"));
    }
    Ok(slot)
}

enum KeyLayout {
    First,
    All,
    Pairs,
    FirstTwo,
}

#[cfg(test)]
#[path = "cluster_tests.rs"]
mod tests;
