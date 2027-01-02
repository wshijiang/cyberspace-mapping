//! Distributed large-address sharding planner, capacity tier classification,
//! and lazy shard refill worker.
//!
//! Keeps single-process masscan per scanner while parallelizing large CIDR / port
//! spaces across multiple scanners, merging results under one logical `scan_task`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use deadpool_postgres::{GenericClient, Pool};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::system_maintenance::SystemMaintenanceState;

pub const NAMESPACE: &str = "scan_sharding";
const REFILL_LOCK: i64 = 0x4e4d_5348_4152_4453;
const MAX_CIDRS_PER_PACKED_SHARD: usize = 256;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShardingConfig {
    pub enabled: bool,
    pub target_packets_per_shard: u64,
    pub min_packets_to_shard: u64,
    pub eager_max_shards: u32,
    pub lazy_pending_low_watermark: u32,
    pub lazy_pending_high_watermark: u32,
    pub ipv4_min_prefix: u8,
    pub ipv4_max_prefix: u8,
    pub max_shard_duration_seconds: u64,
    pub high_tier_min_pps: f64,
    pub standard_tier_min_pps: f64,
    pub rebalance_enabled: bool,
    pub rebalance_low_pps_ratio: f64,
    pub rebalance_min_pps_floor: f64,
    pub rebalance_strikes: u32,
    pub throttle_cooldown_seconds: u64,
}

impl Default for ShardingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            target_packets_per_shard: 30_000_000,
            min_packets_to_shard: 30_000_000,
            eager_max_shards: 512,
            lazy_pending_low_watermark: 32,
            lazy_pending_high_watermark: 128,
            ipv4_min_prefix: 16,
            ipv4_max_prefix: 24,
            max_shard_duration_seconds: 1_200,
            high_tier_min_pps: 80_000.0,
            standard_tier_min_pps: 15_000.0,
            rebalance_enabled: true,
            rebalance_low_pps_ratio: 0.20,
            rebalance_min_pps_floor: 2_000.0,
            rebalance_strikes: 3,
            throttle_cooldown_seconds: 600,
        }
    }
}

impl ShardingConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(100_000..=5_000_000_000).contains(&self.target_packets_per_shard) {
            return Err("单分片目标包量必须为 100000～5000000000".into());
        }
        if !(100_000..=50_000_000_000).contains(&self.min_packets_to_shard) {
            return Err("触发分片的最小包量必须为 100000～50000000000".into());
        }
        if !(2..=2048).contains(&self.eager_max_shards) {
            return Err("直接展开最大分片数必须为 2～2048".into());
        }
        if self.lazy_pending_low_watermark == 0
            || self.lazy_pending_high_watermark < self.lazy_pending_low_watermark
            || self.lazy_pending_high_watermark > 1024
        {
            return Err("惰性展开水位必须满足 1 <= low <= high <= 1024".into());
        }
        if self.ipv4_min_prefix < 8
            || self.ipv4_max_prefix > 32
            || self.ipv4_min_prefix > self.ipv4_max_prefix
        {
            return Err("IPv4 分片前缀范围必须满足 8 <= min <= max <= 32".into());
        }
        if !(60..=86_400).contains(&self.max_shard_duration_seconds) {
            return Err("单分片最大预计耗时必须为 60～86400 秒".into());
        }
        if !self.high_tier_min_pps.is_finite()
            || !self.standard_tier_min_pps.is_finite()
            || self.standard_tier_min_pps <= 0.0
            || self.high_tier_min_pps < self.standard_tier_min_pps
        {
            return Err("节点能力分级速率阈值无效".into());
        }
        if !self.rebalance_low_pps_ratio.is_finite()
            || !(0.05..=0.80).contains(&self.rebalance_low_pps_ratio)
        {
            return Err("降载触发速率比例必须为 0.05～0.80".into());
        }
        if !self.rebalance_min_pps_floor.is_finite()
            || !(100.0..=1_000_000.0).contains(&self.rebalance_min_pps_floor)
        {
            return Err("降载最低速率基线必须为 100～1000000 pps".into());
        }
        if !(1..=20).contains(&self.rebalance_strikes) {
            return Err("连续低速触发次数必须为 1～20".into());
        }
        if !(60..=86_400).contains(&self.throttle_cooldown_seconds) {
            return Err("限速降载冷却时间必须为 60～86400 秒".into());
        }
        Ok(())
    }

    pub fn classify_tier(&self, measured_pps: f64) -> &'static str {
        if measured_pps >= self.high_tier_min_pps {
            "high"
        } else if measured_pps >= self.standard_tier_min_pps {
            "standard"
        } else {
            "low"
        }
    }
}

pub async fn load_config<C: GenericClient + Sync>(
    client: &C,
) -> Result<ShardingConfig, Box<dyn std::error::Error + Send + Sync>> {
    let row = client
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await?;
    decode_config_row(row)
}

pub async fn load_config_tx(
    tx: &tokio_postgres::Transaction<'_>,
) -> Result<ShardingConfig, Box<dyn std::error::Error + Send + Sync>> {
    let row = tx
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await?;
    decode_config_row(row)
}

fn decode_config_row(
    row: Option<tokio_postgres::Row>,
) -> Result<ShardingConfig, Box<dyn std::error::Error + Send + Sync>> {
    let cfg = row
        .map(|row| serde_json::from_value::<ShardingConfig>(row.get("document")))
        .transpose()?
        .unwrap_or_default();
    cfg.validate().map_err(std::io::Error::other)?;
    Ok(cfg)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardChunk {
    pub index: i32,
    pub targets: Vec<String>,
    pub ports: Option<String>,
    pub estimated_packets: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LazyShardEntryKind {
    Uniform { block: String, count: u64 },
    Packed { targets: Vec<String> },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LazyShardEntry {
    pub cumulative_end: u64,
    #[serde(flatten)]
    pub kind: LazyShardEntryKind,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LazyShardPlan {
    #[serde(default)]
    pub blocks: Vec<String>,
    #[serde(default)]
    pub entries: Vec<LazyShardEntry>,
    pub target_prefix: u8,
    pub port_chunks: Vec<String>,
    pub port_counts: Vec<u64>,
    pub total_shards: i32,
    pub next_shard_index: i32,
    pub estimated_packets: i64,
}

#[derive(Clone, Debug)]
pub enum ShardPlanOutcome {
    Single {
        estimated_packets: i64,
    },
    Eager {
        shards: Vec<ShardChunk>,
        estimated_packets: i64,
    },
    Lazy {
        plan: LazyShardPlan,
        initial_shards: Vec<ShardChunk>,
        estimated_packets: i64,
    },
}

/// Deterministic, non-zero 64-bit seed derived from `(task_id, shard_index)`
/// stored as signed `i64` in PostgreSQL and reinterpreted bit-for-bit as `u64` on scanners.
pub fn deterministic_seed(task_id: &str, shard_index: i32) -> i64 {
    let digest =
        openssl::sha::sha256(format!("nm-masscan-seed:{task_id}:{shard_index}").as_bytes());
    let raw = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let non_zero = if raw == 0 { 1 } else { raw };
    non_zero as i64
}

pub fn profile_supports_sharding(profile: &str) -> bool {
    matches!(
        profile,
        "legacy" | "port_only" | "service_inventory" | "vulnerability_scan" | "full_scan"
    )
}

/// Normalize, deduplicate overlapping networks, and plan shards for an IP task.
pub fn plan_shards(
    raw_targets: &[IpNet],
    port_expr: &str,
    cfg: &ShardingConfig,
) -> ShardPlanOutcome {
    let roots = unique_roots(raw_targets);
    let port_ranges = normalized_port_ranges(port_expr);
    let total_ports: u64 = port_ranges
        .iter()
        .map(|(a, b)| u64::from(*b) - u64::from(*a) + 1)
        .sum();
    if roots.is_empty() || total_ports == 0 {
        return ShardPlanOutcome::Single {
            estimated_packets: 0,
        };
    }

    let total_ips: u128 = roots
        .iter()
        .fold(0u128, |acc, net| acc.saturating_add(network_size(*net)));
    let total_packets_u128 = total_ips.saturating_mul(u128::from(total_ports));
    let total_packets = i64::try_from(total_packets_u128).unwrap_or(i64::MAX);

    if !cfg.enabled || total_packets_u128 <= u128::from(cfg.min_packets_to_shard) {
        return ShardPlanOutcome::Single {
            estimated_packets: total_packets,
        };
    }

    let is_ipv4 = matches!(roots[0], IpNet::V4(_));
    let (min_prefix, max_prefix, bits): (u8, u8, u8) = if is_ipv4 {
        (cfg.ipv4_min_prefix, cfg.ipv4_max_prefix, 32)
    } else {
        (112, 128, 128)
    };

    let target_addrs = (cfg.target_packets_per_shard / total_ports).max(1);
    let host_bits = floor_log2_u64(target_addrs).min(u32::from(bits)) as u8;
    let target_prefix = bits.saturating_sub(host_bits).clamp(min_prefix, max_prefix);

    // If even a single `target_prefix` subnet exceeds 2x the target packet budget
    // (e.g., `/32` or `/24` with all 65535 ports and a small packet budget), also split ports.
    let single_subnet_ips = 1u128
        .checked_shl(u32::from(bits.saturating_sub(target_prefix)))
        .unwrap_or(u128::MAX);
    let max_ports_per_chunk =
        ((u128::from(cfg.target_packets_per_shard) / single_subnet_ips.max(1)).max(1)) as u64;
    let (port_chunks, port_counts) = if total_ports > max_ports_per_chunk.saturating_mul(2)
        && single_subnet_ips.saturating_mul(u128::from(total_ports))
            > u128::from(cfg.target_packets_per_shard).saturating_mul(2)
    {
        split_port_ranges(&port_ranges, max_ports_per_chunk.max(1))
    } else {
        (vec![String::new()], vec![total_ports])
    };
    let port_chunk_count = port_chunks.len() as u128;

    // Analytically count address-level shards without materializing huge vectors.
    let mut address_shards: u128 = 0;
    for net in &roots {
        address_shards = address_shards.saturating_add(subnet_count(*net, target_prefix));
    }
    let raw_total_shards = address_shards.saturating_mul(port_chunk_count);

    if raw_total_shards <= 1 {
        return ShardPlanOutcome::Single {
            estimated_packets: total_packets,
        };
    }

    if raw_total_shards <= u128::from(cfg.eager_max_shards) {
        let shards = build_eager_shards(
            &roots,
            target_prefix,
            &port_chunks,
            &port_counts,
            cfg.target_packets_per_shard,
        );
        if shards.len() <= 1 {
            return ShardPlanOutcome::Single {
                estimated_packets: total_packets,
            };
        }
        return ShardPlanOutcome::Eager {
            shards,
            estimated_packets: total_packets,
        };
    }

    // Lazy mode: bin-pack adjacent small CIDRs and store cumulative index entries
    // so incremental expansion runs in O(log M) per shard without tiny shards.
    let max_port_count = port_counts.iter().copied().max().unwrap_or(1);
    let entries = build_lazy_entries(
        &roots,
        target_prefix,
        max_port_count,
        cfg.target_packets_per_shard,
    );
    let packed_addr_shards = u128::from(entries.last().map_or(0, |e| e.cumulative_end));
    let packed_total_shards = packed_addr_shards.saturating_mul(port_chunk_count);
    if packed_total_shards <= 1 {
        return ShardPlanOutcome::Single {
            estimated_packets: total_packets,
        };
    }
    if packed_total_shards <= u128::from(cfg.eager_max_shards) {
        let shards = build_eager_shards(
            &roots,
            target_prefix,
            &port_chunks,
            &port_counts,
            cfg.target_packets_per_shard,
        );
        if shards.len() <= 1 {
            return ShardPlanOutcome::Single {
                estimated_packets: total_packets,
            };
        }
        return ShardPlanOutcome::Eager {
            shards,
            estimated_packets: total_packets,
        };
    }
    let total_shards_i32 = i32::try_from(packed_total_shards).unwrap_or(i32::MAX);
    let mut plan = LazyShardPlan {
        blocks: Vec::new(),
        entries,
        target_prefix,
        port_chunks,
        port_counts,
        total_shards: total_shards_i32,
        next_shard_index: 0,
        estimated_packets: total_packets,
    };
    let initial_count = cfg
        .lazy_pending_high_watermark
        .min(total_shards_i32.max(0) as u32);
    let initial_shards = plan.expand_next(initial_count as usize);
    ShardPlanOutcome::Lazy {
        plan,
        initial_shards,
        estimated_packets: total_packets,
    }
}

fn build_lazy_entries(
    roots: &[IpNet],
    target_prefix: u8,
    max_port_count: u64,
    target_packets: u64,
) -> Vec<LazyShardEntry> {
    let mut entries = Vec::new();
    let mut cumulative: u64 = 0;
    let mut packed_targets: Vec<String> = Vec::new();
    let mut packed_packets: u128 = 0;

    let flush_packed = |entries: &mut Vec<LazyShardEntry>,
                        cumulative: &mut u64,
                        packed_targets: &mut Vec<String>,
                        packed_packets: &mut u128| {
        if !packed_targets.is_empty() {
            *cumulative = cumulative.saturating_add(1);
            entries.push(LazyShardEntry {
                cumulative_end: *cumulative,
                kind: LazyShardEntryKind::Packed {
                    targets: std::mem::take(packed_targets),
                },
            });
            *packed_packets = 0;
        }
    };

    for net in roots {
        if net.prefix_len() < target_prefix {
            flush_packed(
                &mut entries,
                &mut cumulative,
                &mut packed_targets,
                &mut packed_packets,
            );
            let count = u64::try_from(subnet_count(*net, target_prefix)).unwrap_or(u64::MAX);
            cumulative = cumulative.saturating_add(count);
            entries.push(LazyShardEntry {
                cumulative_end: cumulative,
                kind: LazyShardEntryKind::Uniform {
                    block: net.to_string(),
                    count,
                },
            });
        } else {
            let net_packets = network_size(*net).saturating_mul(u128::from(max_port_count));
            let would_overflow = !packed_targets.is_empty()
                && (packed_targets.len() >= MAX_CIDRS_PER_PACKED_SHARD
                    || packed_packets.saturating_add(net_packets) > u128::from(target_packets));
            if would_overflow {
                flush_packed(
                    &mut entries,
                    &mut cumulative,
                    &mut packed_targets,
                    &mut packed_packets,
                );
            }
            packed_targets.push(net.to_string());
            packed_packets = packed_packets.saturating_add(net_packets);
        }
    }
    flush_packed(
        &mut entries,
        &mut cumulative,
        &mut packed_targets,
        &mut packed_packets,
    );
    entries
}

impl LazyShardPlan {
    fn ensure_entries(&mut self) {
        if !self.entries.is_empty() || self.blocks.is_empty() {
            return;
        }
        let mut cumulative: u64 = 0;
        for block in &self.blocks {
            if let Ok(net) = block.parse::<IpNet>() {
                let count =
                    u64::try_from(subnet_count(net, self.target_prefix)).unwrap_or(u64::MAX);
                cumulative = cumulative.saturating_add(count);
                self.entries.push(LazyShardEntry {
                    cumulative_end: cumulative,
                    kind: LazyShardEntryKind::Uniform {
                        block: block.clone(),
                        count,
                    },
                });
            }
        }
    }

    pub fn expand_next(&mut self, count: usize) -> Vec<ShardChunk> {
        self.ensure_entries();
        if self.entries.is_empty() || self.port_chunks.is_empty() {
            return Vec::new();
        }
        let port_chunk_count = self.port_chunks.len() as u64;

        let mut out = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            if self.next_shard_index >= self.total_shards {
                break;
            }
            let shard_idx = self.next_shard_index;
            let addr_idx = (shard_idx as u64) / port_chunk_count;
            let port_idx = ((shard_idx as u64) % port_chunk_count) as usize;
            let entry_pos = self
                .entries
                .partition_point(|entry| entry.cumulative_end <= addr_idx);
            let Some(entry) = self.entries.get(entry_pos) else {
                self.total_shards = shard_idx;
                break;
            };
            let prev_end = if entry_pos == 0 {
                0
            } else {
                self.entries[entry_pos - 1].cumulative_end
            };
            let offset = addr_idx.saturating_sub(prev_end);
            let (targets, total_ips): (Vec<String>, u128) = match &entry.kind {
                LazyShardEntryKind::Uniform { block, .. } => {
                    let Some(root) = block.parse::<IpNet>().ok() else {
                        self.total_shards = shard_idx;
                        break;
                    };
                    let Some(net) = offset_subnet(root, self.target_prefix, u128::from(offset))
                    else {
                        self.total_shards = shard_idx;
                        break;
                    };
                    (vec![net.to_string()], network_size(net))
                }
                LazyShardEntryKind::Packed { targets } => {
                    let ips = targets.iter().fold(0u128, |acc, t| {
                        t.parse::<IpNet>()
                            .map_or(acc, |net| acc.saturating_add(network_size(net)))
                    });
                    (targets.clone(), ips)
                }
            };
            let port_override = (!self.port_chunks[port_idx].is_empty())
                .then(|| self.port_chunks[port_idx].clone());
            let packets =
                i64::try_from(total_ips.saturating_mul(u128::from(self.port_counts[port_idx])))
                    .unwrap_or(i64::MAX);
            out.push(ShardChunk {
                index: shard_idx,
                targets,
                ports: port_override,
                estimated_packets: packets,
            });
            self.next_shard_index = shard_idx.saturating_add(1);
        }
        out
    }
}

/// Build eager shards, packing adjacent small networks together up to the packet budget
/// so fragmented CIDR lists do not create tiny inefficient shards.
fn build_eager_shards(
    roots: &[IpNet],
    target_prefix: u8,
    port_chunks: &[String],
    port_counts: &[u64],
    target_packets: u64,
) -> Vec<ShardChunk> {
    let mut subnets = Vec::new();
    for net in roots {
        if net.prefix_len() >= target_prefix {
            subnets.push(*net);
        } else {
            let count = subnet_count(*net, target_prefix);
            for i in 0..count {
                if let Some(sub) = offset_subnet(*net, target_prefix, i) {
                    subnets.push(sub);
                }
            }
        }
    }

    let mut shards = Vec::new();
    let mut next_index = 0i32;

    for (port_expr, &port_count) in port_chunks.iter().zip(port_counts.iter()) {
        let port_override = (!port_expr.is_empty()).then(|| port_expr.clone());
        let mut current_targets: Vec<String> = Vec::new();
        let mut current_packets: u128 = 0;

        for net in &subnets {
            let net_packets = network_size(*net).saturating_mul(u128::from(port_count));
            let would_overflow = !current_targets.is_empty()
                && (current_targets.len() >= MAX_CIDRS_PER_PACKED_SHARD
                    || current_packets.saturating_add(net_packets) > u128::from(target_packets));
            if would_overflow {
                shards.push(ShardChunk {
                    index: next_index,
                    targets: std::mem::take(&mut current_targets),
                    ports: port_override.clone(),
                    estimated_packets: i64::try_from(current_packets).unwrap_or(i64::MAX),
                });
                next_index += 1;
                current_packets = 0;
            }
            current_targets.push(net.to_string());
            current_packets = current_packets.saturating_add(net_packets);
        }
        if !current_targets.is_empty() {
            shards.push(ShardChunk {
                index: next_index,
                targets: current_targets,
                ports: port_override,
                estimated_packets: i64::try_from(current_packets).unwrap_or(i64::MAX),
            });
            next_index += 1;
        }
    }
    shards
}

/// Background worker that incrementally expands `sharding_mode = 'lazy'` tasks
/// whenever their pending shard count drops below `lazy_pending_low_watermark`.
pub async fn run_refill_worker(
    pool: Pool,
    maintenance: actix_web::web::Data<SystemMaintenanceState>,
) {
    loop {
        if !maintenance.snapshot().await.blocks_new_work()
            && let Err(error) = refill_lazy_tasks(&pool).await
        {
            tracing::warn!(event = "ShardRefillWorkerError", %error);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

pub async fn refill_lazy_tasks(
    pool: &Pool,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    tx.batch_execute("SET LOCAL lock_timeout='1000ms'; SET LOCAL statement_timeout='5000ms'")
        .await?;
    if !tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock($1) AS acquired",
            &[&REFILL_LOCK],
        )
        .await?
        .get::<_, bool>("acquired")
    {
        return Ok(0);
    }
    let cfg = load_config(&tx).await?;
    let rows = tx
        .query(
            "SELECT t.id, t.task_id, t.shard_plan, \
             (SELECT COUNT(*)::BIGINT FROM scan_task_execution e \
              WHERE e.task_id = t.id AND e.execution_kind = 'shard' AND e.execution_status = 'pending') AS pending_shards \
             FROM scan_task t \
             WHERE t.sharding_mode = 'lazy' AND t.task_status IN ('pending', 'running') \
               AND NOT t.cancel_requested AND t.shard_plan IS NOT NULL \
             ORDER BY t.task_level DESC, t.id \
             FOR UPDATE OF t SKIP LOCKED LIMIT 16",
            &[],
        )
        .await?;

    let mut total_inserted = 0usize;
    for row in rows {
        let pending: i64 = row.get("pending_shards");
        if pending >= i64::from(cfg.lazy_pending_low_watermark) {
            continue;
        }
        let task_db_id: i32 = row.get("id");
        let public_task_id: String = row.get("task_id");
        let plan_value: serde_json::Value = row.get("shard_plan");
        let Ok(mut plan) = serde_json::from_value::<LazyShardPlan>(plan_value) else {
            continue;
        };
        if plan.next_shard_index >= plan.total_shards {
            continue;
        }
        let to_expand = (i64::from(cfg.lazy_pending_high_watermark) - pending).max(0) as usize;
        let chunks = plan.expand_next(to_expand);
        if chunks.is_empty() {
            continue;
        }
        for chunk in &chunks {
            let execution_id = Uuid::now_v7().to_string();
            let seed = deterministic_seed(&public_task_id, chunk.index);
            tx.execute(
                "INSERT INTO scan_task_execution \
                 (execution_id, task_id, execution_kind, shard_index, shard_targets, shard_ports, estimated_packets, masscan_seed) \
                 VALUES ($1, $2, 'shard', $3, ARRAY(SELECT inet(unnest($4::text[]))), $5, $6, $7)",
                &[
                    &execution_id,
                    &task_db_id,
                    &chunk.index,
                    &chunk.targets,
                    &chunk.ports,
                    &chunk.estimated_packets,
                    &seed,
                ],
            )
            .await?;
            total_inserted += 1;
        }
        tx.execute(
            "UPDATE scan_task SET shard_plan = $2, shard_total = $3 WHERE id = $1",
            &[
                &task_db_id,
                &serde_json::to_value(&plan)?,
                &plan.total_shards,
            ],
        )
        .await?;
        super::dispatch::refresh_task_aggregate(&tx, task_db_id).await?;
    }
    tx.commit().await?;
    Ok(total_inserted)
}

fn unique_roots(nets: &[IpNet]) -> Vec<IpNet> {
    let mut normalized: Vec<IpNet> = nets.iter().map(|n| n.trunc()).collect();
    normalized.sort_by_key(|n| (n.network(), n.prefix_len()));
    let mut unique: Vec<IpNet> = Vec::with_capacity(normalized.len());
    for net in normalized {
        if unique.last().is_none_or(|prev| !prev.contains(&net)) {
            unique.push(net);
        }
    }
    unique
}

fn network_size(net: IpNet) -> u128 {
    let host_bits = match net {
        IpNet::V4(v4) => u32::from(32 - v4.prefix_len()),
        IpNet::V6(v6) => u32::from(128 - v6.prefix_len()),
    };
    if host_bits >= 128 {
        u128::MAX
    } else {
        1u128 << host_bits
    }
}

fn subnet_count(net: IpNet, target_prefix: u8) -> u128 {
    let diff = target_prefix.saturating_sub(net.prefix_len());
    if diff >= 128 {
        u128::MAX
    } else {
        1u128 << u32::from(diff)
    }
}

fn offset_subnet(net: IpNet, target_prefix: u8, offset_index: u128) -> Option<IpNet> {
    let prefix = target_prefix.max(net.prefix_len());
    let bits = if net.addr().is_ipv4() { 32 } else { 128 };
    let shift = u32::from(bits - prefix);
    let delta = offset_index.checked_shl(shift)?;
    let addr = match net.network() {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4).checked_add(delta as u32)?)),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6).checked_add(delta)?)),
    };
    IpNet::new(addr, prefix).ok()
}

fn floor_log2_u64(v: u64) -> u32 {
    if v <= 1 { 0 } else { 63 - v.leading_zeros() }
}

fn normalized_port_ranges(expr: &str) -> Vec<(u16, u16)> {
    let mut ranges: Vec<(u16, u16)> = expr
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if let Some((a, b)) = part.split_once('-') {
                let a = a.trim().parse::<u16>().ok()?;
                let b = b.trim().parse::<u16>().ok()?;
                (a > 0 && a <= b).then_some((a, b))
            } else {
                let p = part.parse::<u16>().ok()?;
                (p > 0).then_some((p, p))
            }
        })
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = merged.last_mut()
            && a <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(b);
        } else {
            merged.push((a, b));
        }
    }
    merged
}

fn split_port_ranges(ranges: &[(u16, u16)], max_per_chunk: u64) -> (Vec<String>, Vec<u64>) {
    let mut chunks = Vec::new();
    let mut counts = Vec::new();
    let mut current: Vec<(u16, u16)> = Vec::new();
    let mut current_count = 0u64;

    for &(start, end) in ranges {
        let mut cursor = start;
        while cursor <= end {
            let remaining_budget = max_per_chunk.saturating_sub(current_count);
            if remaining_budget == 0 {
                chunks.push(format_port_ranges(&current));
                counts.push(current_count);
                current.clear();
                current_count = 0;
                continue;
            }
            let avail = u64::from(end) - u64::from(cursor) + 1;
            let take = avail.min(remaining_budget);
            let seg_end = (u64::from(cursor) + take - 1) as u16;
            current.push((cursor, seg_end));
            current_count += take;
            if seg_end == u16::MAX {
                break;
            }
            cursor = seg_end + 1;
        }
    }
    if !current.is_empty() {
        chunks.push(format_port_ranges(&current));
        counts.push(current_count);
    }
    (chunks, counts)
}

fn format_port_ranges(ranges: &[(u16, u16)]) -> String {
    ranges
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_task_remains_single_unsharded_execution() {
        let cfg = ShardingConfig::default();
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        let outcome = plan_shards(&[net], "80,443", &cfg);
        assert!(matches!(
            outcome,
            ShardPlanOutcome::Single {
                estimated_packets: 512
            }
        ));
    }

    #[test]
    fn large_cidr_splits_into_exact_disjoint_covering_shards() {
        let cfg = ShardingConfig {
            target_packets_per_shard: 2_000_000,
            min_packets_to_shard: 1_000_000,
            eager_max_shards: 512,
            ipv4_min_prefix: 16,
            ipv4_max_prefix: 24,
            ..Default::default()
        };
        // 10.0.0.0/16 (65536 IPs) * 1000 ports = 65,536,000 packets.
        // Budget 2,000,000 packets / 1000 ports = 2000 IPs -> largest power-of-2 <= 2000 is 1024 (/22) -> 64 shards.
        let root: IpNet = "10.0.0.0/16".parse().unwrap();
        let ShardPlanOutcome::Eager {
            shards,
            estimated_packets,
        } = plan_shards(&[root], "1-1000", &cfg)
        else {
            panic!("expected eager sharding");
        };
        assert_eq!(estimated_packets, 65_536_000);
        assert_eq!(shards.len(), 64);

        let mut covered_ips = 0u128;
        let mut parsed: Vec<IpNet> = Vec::new();
        for (i, shard) in shards.iter().enumerate() {
            assert_eq!(shard.index, i as i32);
            assert_eq!(shard.ports, None);
            assert_eq!(shard.targets.len(), 1);
            let sub: IpNet = shard.targets[0].parse().unwrap();
            assert!(root.contains(&sub));
            covered_ips += network_size(sub);
            parsed.push(sub);
        }
        assert_eq!(covered_ips, 65_536);
        for pair in parsed.windows(2) {
            assert!(!pair[0].contains(&pair[1]) && !pair[1].contains(&pair[0]));
        }
    }

    #[test]
    fn huge_range_uses_lazy_sharding_and_expands_identically() {
        let cfg = ShardingConfig {
            target_packets_per_shard: 30_000_000,
            min_packets_to_shard: 30_000_000,
            eager_max_shards: 16,
            lazy_pending_high_watermark: 10,
            ipv4_min_prefix: 16,
            ipv4_max_prefix: 24,
            ..Default::default()
        };
        // 10.0.0.0/10 (4,194,304 IPs) * 1000 ports = 4.19B packets.
        // Budget 30,000,000 / 1000 = 30,000 IPs -> largest power-of-2 <= 30,000 is 16,384 (/18) -> 256 shards -> Lazy.
        let root: IpNet = "10.0.0.0/10".parse().unwrap();
        let ShardPlanOutcome::Lazy {
            mut plan,
            initial_shards,
            ..
        } = plan_shards(&[root], "1-1000", &cfg)
        else {
            panic!("expected lazy sharding");
        };
        assert_eq!(plan.total_shards, 256);
        assert_eq!(initial_shards.len(), 10);
        let mut all = initial_shards;
        while plan.next_shard_index < plan.total_shards {
            let more = plan.expand_next(32);
            assert!(!more.is_empty());
            all.extend(more);
        }
        assert_eq!(all.len(), 256);
        let total_ips: u128 = all
            .iter()
            .map(|s| network_size(s.targets[0].parse().unwrap()))
            .sum();
        assert_eq!(total_ips, network_size(root));
    }

    #[test]
    fn fragmented_small_cidrs_pack_into_bounded_shards() {
        let cfg = ShardingConfig {
            target_packets_per_shard: 1_000_000,
            min_packets_to_shard: 500_000,
            eager_max_shards: 512,
            ..Default::default()
        };
        let nets: Vec<IpNet> = (0..16)
            .map(|i| format!("198.18.{i}.0/24").parse().unwrap())
            .collect();
        // 16 * 256 * 1000 = 4,096,000 packets -> 3 * 256k = 768k per shard (<= 1M) -> 6 shards
        let ShardPlanOutcome::Eager { shards, .. } = plan_shards(&nets, "1-1000", &cfg) else {
            panic!("expected eager sharding");
        };
        assert!(shards.len() < nets.len());
        let total_cidrs: usize = shards.iter().map(|s| s.targets.len()).sum();
        assert_eq!(total_cidrs, 16);
    }

    #[test]
    fn port_fallback_splits_ports_without_gaps_or_overlaps() {
        let cfg = ShardingConfig {
            target_packets_per_shard: 500_000,
            min_packets_to_shard: 500_000,
            eager_max_shards: 512,
            ipv4_min_prefix: 16,
            ipv4_max_prefix: 24,
            ..Default::default()
        };
        // /24 (256 IPs) * 65535 ports = 16.77M packets -> max_ports_per_chunk = 1953 -> splits ports!
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        let ShardPlanOutcome::Eager { shards, .. } = plan_shards(&[net], "1-65535", &cfg) else {
            panic!("expected eager port-split sharding");
        };
        assert!(shards.len() > 1);
        let mut covered = std::collections::BTreeSet::new();
        for shard in &shards {
            let ports = shard.ports.as_deref().expect("port override");
            for p in crate::scan_control::creation::expand_port_set(ports).unwrap() {
                assert!(covered.insert(p), "duplicate port {p}");
            }
        }
        assert_eq!(covered.len(), 65535);
    }

    #[test]
    fn lazy_plan_bin_packs_fragmented_small_cidrs_with_indexed_lookup() {
        let cfg = ShardingConfig {
            target_packets_per_shard: 1_000_000,
            min_packets_to_shard: 500_000,
            eager_max_shards: 4,
            lazy_pending_high_watermark: 3,
            ipv4_min_prefix: 16,
            ipv4_max_prefix: 24,
            ..Default::default()
        };
        // 30 x /24 (256 IPs * 1000 ports = 256k packets each) -> 3 per packed shard -> 10 shards (> eager_max_shards=4 -> Lazy)
        let nets: Vec<IpNet> = (0..30)
            .map(|i| format!("198.18.{i}.0/24").parse().unwrap())
            .collect();
        let ShardPlanOutcome::Lazy {
            mut plan,
            initial_shards,
            ..
        } = plan_shards(&nets, "1-1000", &cfg)
        else {
            panic!("expected lazy packed sharding");
        };
        assert_eq!(plan.total_shards, 10);
        assert_eq!(initial_shards.len(), 3);
        let mut all = initial_shards;
        while plan.next_shard_index < plan.total_shards {
            let more = plan.expand_next(4);
            assert!(!more.is_empty());
            all.extend(more);
        }
        assert_eq!(all.len(), 10);
        let total_cidrs: usize = all.iter().map(|s| s.targets.len()).sum();
        assert_eq!(total_cidrs, 30);
    }
}
