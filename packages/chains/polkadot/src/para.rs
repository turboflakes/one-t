// The MIT License (MIT)
// Copyright © 2021 Aukbit Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use crate::polkadot::fetch_block_info;
use log::{info, warn};
use onet_asset_hub_polkadot as asset_hub;
use onet_bulletin_polkadot as bulletin;
use onet_chains::SupportedParasRuntime;
use onet_core::core::ChainClient;
use onet_core::error::OnetError;
use onet_people_polkadot as people;
use onet_records::{
    collators::{BlockEvent, CollatorKind, SlotIndex},
    BlockNumber, EraIndex, Records,
};
use subxt::{
    config::{
        substrate::{Digest, DigestItem},
        RpcConfigFor,
    },
    rpcs::LegacyRpcMethods,
    utils::{AccountId32, H256},
    OnlineClientAtBlock, PolkadotConfig,
};

/// Maximum number of para blocks followed back from the head in one go
const MAX_BLOCKS_WALK: u64 = 3600;

type ParaRpc = LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>;

fn short(account: &AccountId32) -> String {
    account.to_string().chars().take(8).collect()
}

fn describe(collators: &[(AccountId32, CollatorKind)]) -> String {
    collators
        .iter()
        .enumerate()
        .map(|(i, (a, k))| format!("{i}:{}:{:?}", short(a), k))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Author of a parachain block, the collator that owns its aura slot.
/// Note: the header only has the slot, the account is read from the collators of the session.
pub async fn fetch_block_author(
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    parent_hash: H256,
    slot: SlotIndex,
) -> Result<Option<AccountId32>, OnetError> {
    if !is_supported(runtime) {
        return Ok(None);
    }
    // Note: the collators are read at the parent block, as the new ones of a session only apply
    // from the block after the one where the session changes
    let at = chain.client.at_block(parent_hash).await?;
    let collators = fetch_collators(runtime, &at).await?;
    Ok((!collators.is_empty()).then(|| collators[(slot % collators.len() as u64) as usize].0))
}

/// Accounts of the collators of the current session of a parachain and the permissionless
/// candidates, selected or not, with their deposits.
#[allow(clippy::type_complexity)]
pub async fn fetch_current_collators(
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
) -> Result<(Vec<AccountId32>, Vec<(AccountId32, u128)>), OnetError> {
    let at = chain.client.at_current_block().await?;
    let collators = fetch_collators(runtime, &at)
        .await?
        .into_iter()
        .map(|(account, _)| account)
        .collect();
    let candidates = match runtime {
        SupportedParasRuntime::AssetHubPolkadot => asset_hub::fetch_candidate_deposits(&at).await?,
        SupportedParasRuntime::PeoplePolkadot => people::fetch_candidate_deposits(&at).await?,
        SupportedParasRuntime::BulletinPolkadot => bulletin::fetch_candidate_deposits(&at).await?,
        _ => return Err(unsupported(runtime)),
    };
    Ok((collators, candidates))
}

/// Follow every parachain block from the last processed one up to the given head.
/// Blocks are processed oldest first.
#[allow(clippy::too_many_arguments)]
pub async fn process_para_block(
    chain: &ChainClient,
    ah: &ChainClient,
    runtime: SupportedParasRuntime,
    head_number: BlockNumber,
    head_hash: H256,
    head_parent_hash: H256,
    head_relay_parent: Option<u32>,
    records: &mut Records,
) -> Result<(), OnetError> {
    if !is_supported(runtime) {
        return Err(OnetError::from(format!(
            "Block tracking not supported for {runtime}"
        )));
    }
    let para_id = runtime.para_id();
    let mut blocks = vec![(head_number, head_hash)];
    if let Some(last) = records.para_slots(para_id).and_then(|t| t.last_block()) {
        if head_number <= last {
            return Ok(());
        }
        if head_number - last > MAX_BLOCKS_WALK {
            warn!(
                "{runtime}: head {head_number} is too far from last block {last}, restarting tracking"
            );
            records.para_slots_mut(para_id).break_continuity();
        } else {
            let mut number = head_number;
            let mut parent_hash = head_parent_hash;
            while number - 1 > last {
                number -= 1;
                blocks.push((number, parent_hash));
                parent_hash = fetch_block_info(&chain.rpc, parent_hash).await?.1;
            }
        }
    }
    blocks.reverse();

    for (number, hash) in blocks {
        // Note: only the relay parent of the head block is known
        let relay_parent = (number == head_number)
            .then_some(head_relay_parent)
            .flatten();
        process_block(chain, ah, runtime, number, hash, relay_parent, records).await?;
    }
    Ok(())
}

async fn process_block(
    chain: &ChainClient,
    ah: &ChainClient,
    runtime: SupportedParasRuntime,
    number: BlockNumber,
    hash: H256,
    relay_parent: Option<u32>,
    records: &mut Records,
) -> Result<(), OnetError> {
    let para_id = runtime.para_id();
    let at = chain.client.at_block(hash).await?;

    if !records
        .para_slots(para_id)
        .is_some_and(|t| t.is_initialized())
    {
        initialize_tracker(&at, ah, runtime, number, records).await?;
    }

    // Right after a rotation print both candidates so the assumed owner can be confirmed
    let slot = fetch_aura_slot(&chain.rpc, hash).await?;
    if let (Some(previous), Some(slot)) = (
        records.para_slots_mut(para_id).take_previous_collators(),
        slot,
    ) {
        let owner = |set: &[(AccountId32, CollatorKind)]| {
            if set.is_empty() {
                "-".to_string()
            } else {
                let i = (slot % set.len() as u64) as usize;
                format!("{i}:{}", short(&set[i].0))
            }
        };
        info!(
            "{runtime}: block {number} slot {slot} first after rotation, owner with previous set {} | with current set {}",
            owner(&previous),
            owner(
                records
                    .para_slots(para_id)
                    .map(|t| t.collators())
                    .unwrap_or_default()
            )
        );
    }

    let block_events = fetch_block_events(runtime, &at).await?;
    let new_session = block_events.iter().rev().find_map(|event| match event {
        BlockEvent::Session { index } => Some(*index),
        _ => None,
    });
    records.add_block_events(para_id, block_events);

    // The session index changes in the block of the event, the collators only apply from the next block
    if let Some(session_index) = new_session {
        records.para_slots_mut(para_id).set_session(session_index);
        let era = fetch_era(ah, runtime, &at).await?;
        records.set_para_session_era(para_id, session_index, era);
        // era points per block are set by governance, so refresh them at every new session
        let points = fetch_points_per_block(ah, runtime).await?;
        if points != records.para_slots_mut(para_id).points_per_block() {
            info!("{runtime}: era points per collated block changed to {points}");
            records.para_slots_mut(para_id).set_points_per_block(points);
        }
    }
    match slot {
        Some(slot) => {
            // Note: the relay parent is only used to find the slots cut short, so a failure is not fatal
            let relay_parent = match relay_parent {
                Some(parent) => Some(parent),
                None => fetch_relay_parent_number(runtime, &at)
                    .await
                    .map_err(|e| {
                        warn!("{runtime}: relay parent of block {number} not fetched: {e:?}")
                    })
                    .ok(),
            };
            records.track_para_block(para_id, number, slot, relay_parent)
        }
        None => warn!("{runtime}: no aura slot found in block {number}"),
    }
    if let Some(session_index) = new_session {
        let collators = fetch_collators(runtime, &at).await?;
        info!(
            "{runtime}: block {number} NewSession {session_index} slot {:?} collators [{}]",
            slot,
            describe(&collators)
        );
        records.para_slots_mut(para_id).set_collators(collators);
    }
    Ok(())
}

async fn initialize_tracker(
    at: &OnlineClientAtBlock<PolkadotConfig>,
    ah: &ChainClient,
    runtime: SupportedParasRuntime,
    number: BlockNumber,
    records: &mut Records,
) -> Result<(), OnetError> {
    let para_id = runtime.para_id();
    let slot_duration = fetch_aura_slot_duration(runtime, at)?;
    // slot_duration / relay chain slot duration (6s) * velocity (milli units)
    let blocks_per_slot = slot_duration / 6000 * runtime.block_processing_velocity() / 1000;

    let session = fetch_session_current_index(runtime, at).await?;
    let collators = fetch_collators(runtime, at).await?;
    let points_per_block = fetch_points_per_block(ah, runtime).await?;

    info!(
        "{runtime}: tracker initialized at block {number} session {session} slot_duration {slot_duration}ms blocks_per_slot {blocks_per_slot} points_per_block {points_per_block} collators [{}]",
        describe(&collators)
    );
    let tracker = records.para_slots_mut(para_id);
    tracker.set_blocks_per_slot(blocks_per_slot);
    tracker.set_points_per_block(points_per_block);
    tracker.set_session(session);
    tracker.set_collators(collators);
    // Note: kept if it was resumed from the cache
    let era = fetch_era(ah, runtime, at).await?;
    records.set_para_session_era(para_id, session, era);
    Ok(())
}

/// Era points a validator earns for each block collated on the parachain.
/// Note: points are set on asset hub (staking), for every parachain source.
async fn fetch_points_per_block(
    ah: &ChainClient,
    runtime: SupportedParasRuntime,
) -> Result<u32, OnetError> {
    let at = ah.client.at_current_block().await?;
    asset_hub::fetch_collation_points_per_block(&at, runtime.para_id()).await
}

/// Runtimes with the collators pallets wired
fn is_supported(runtime: SupportedParasRuntime) -> bool {
    matches!(
        runtime,
        SupportedParasRuntime::AssetHubPolkadot
            | SupportedParasRuntime::PeoplePolkadot
            | SupportedParasRuntime::BulletinPolkadot
    )
}

fn unsupported(runtime: SupportedParasRuntime) -> OnetError {
    OnetError::from(format!("Block tracking not supported for {runtime}"))
}

/// Era of the parachain sessions, the active era of staking on asset hub.
/// Note: asset hub is read at the block of the session and the other parachains at the asset hub head.
async fn fetch_era(
    ah: &ChainClient,
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<EraIndex, OnetError> {
    if matches!(runtime, SupportedParasRuntime::AssetHubPolkadot) {
        return Ok(asset_hub::fetch_active_era_info(at).await?.index);
    }
    let at_ah = ah.client.at_current_block().await?;
    Ok(asset_hub::fetch_active_era_info(&at_ah).await?.index)
}

fn fetch_aura_slot_duration(
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u64, OnetError> {
    match runtime {
        SupportedParasRuntime::AssetHubPolkadot => asset_hub::fetch_aura_slot_duration(at),
        SupportedParasRuntime::PeoplePolkadot => people::fetch_aura_slot_duration(at),
        SupportedParasRuntime::BulletinPolkadot => bulletin::fetch_aura_slot_duration(at),
        _ => Err(unsupported(runtime)),
    }
}

async fn fetch_session_current_index(
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u32, OnetError> {
    match runtime {
        SupportedParasRuntime::AssetHubPolkadot => asset_hub::fetch_session_current_index(at).await,
        SupportedParasRuntime::PeoplePolkadot => people::fetch_session_current_index(at).await,
        SupportedParasRuntime::BulletinPolkadot => bulletin::fetch_session_current_index(at).await,
        _ => Err(unsupported(runtime)),
    }
}

/// Read the events of a block that are followed.
async fn fetch_block_events(
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<BlockEvent>, OnetError> {
    let mut block_events = Vec::new();
    for event in at.events().fetch().await?.iter() {
        let Ok(event) = event else { continue };
        match runtime {
            SupportedParasRuntime::AssetHubPolkadot => {
                if let Some(index) = asset_hub::decode_session_events(&event)? {
                    block_events.push(BlockEvent::Session { index });
                }
                for (account, deposit) in asset_hub::decode_candidacy_events(&event)? {
                    block_events.push(BlockEvent::Candidacy { account, deposit });
                }
                if let Some(stash) = asset_hub::decode_staking_events(&event)? {
                    block_events.push(BlockEvent::Staking { stash });
                }
            }
            SupportedParasRuntime::PeoplePolkadot => {
                if let Some(index) = people::decode_session_events(&event)? {
                    block_events.push(BlockEvent::Session { index });
                }
                for (account, deposit) in people::decode_candidacy_events(&event)? {
                    block_events.push(BlockEvent::Candidacy { account, deposit });
                }
            }
            SupportedParasRuntime::BulletinPolkadot => {
                if let Some(index) = bulletin::decode_session_events(&event)? {
                    block_events.push(BlockEvent::Session { index });
                }
                for (account, deposit) in bulletin::decode_candidacy_events(&event)? {
                    block_events.push(BlockEvent::Candidacy { account, deposit });
                }
            }
            _ => return Err(unsupported(runtime)),
        }
    }
    Ok(block_events)
}

/// Collators ordered as the aura authorities (session validators).
async fn fetch_collators(
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<(AccountId32, CollatorKind)>, OnetError> {
    let (validators, invulnerables, candidates, drawn) = match runtime {
        SupportedParasRuntime::AssetHubPolkadot => (
            asset_hub::fetch_session_validators(at).await?,
            asset_hub::fetch_invulnerables(at).await?,
            asset_hub::fetch_candidates(at).await?,
            asset_hub::fetch_drawn_collators(at).await?,
        ),
        SupportedParasRuntime::PeoplePolkadot => (
            people::fetch_session_validators(at).await?,
            people::fetch_invulnerables(at).await?,
            people::fetch_candidates(at).await?,
            people::fetch_drawn_collators(at).await?,
        ),
        SupportedParasRuntime::BulletinPolkadot => (
            bulletin::fetch_session_validators(at).await?,
            bulletin::fetch_invulnerables(at).await?,
            bulletin::fetch_candidates(at).await?,
            bulletin::fetch_drawn_collators(at).await?,
        ),
        _ => return Err(unsupported(runtime)),
    };

    Ok(validators
        .into_iter()
        .map(|a| {
            let kind = if invulnerables.contains(&a) {
                CollatorKind::Invulnerable
            } else if drawn.contains(&a) {
                CollatorKind::Validator
            } else if candidates.contains(&a) {
                CollatorKind::Permissionless
            } else {
                warn!("Session validator {a} is not an invulnerable, candidate or drawn collator");
                CollatorKind::Unknown
            };
            (a, kind)
        })
        .collect())
}

/// Number of the relay chain block a parachain block was built on.
async fn fetch_relay_parent_number(
    runtime: SupportedParasRuntime,
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u32, OnetError> {
    let number = match runtime {
        SupportedParasRuntime::AssetHubPolkadot => {
            asset_hub::fetch_relay_parent_block_number(at).await?
        }
        SupportedParasRuntime::PeoplePolkadot => {
            people::fetch_relay_parent_block_number(at).await?
        }
        SupportedParasRuntime::BulletinPolkadot => {
            bulletin::fetch_relay_parent_block_number(at).await?
        }
        _ => return Err(unsupported(runtime)),
    };
    Ok(number as u32)
}

/// Aura slot from the pre-runtime digest of a block header.
pub fn aura_slot(digest: &Digest) -> Option<SlotIndex> {
    digest.logs.iter().find_map(|log| match log {
        DigestItem::PreRuntime([b'a', b'u', b'r', b'a'], data) => data
            .get(..8)
            .and_then(|bytes| std::convert::TryInto::try_into(bytes).ok())
            .map(u64::from_le_bytes),
        _ => None,
    })
}

/// Fetch the aura slot of a block.
async fn fetch_aura_slot(rpc: &ParaRpc, hash: H256) -> Result<Option<SlotIndex>, OnetError> {
    Ok(rpc
        .chain_get_header(Some(hash))
        .await?
        .and_then(|header| aura_slot(&header.digest)))
}
