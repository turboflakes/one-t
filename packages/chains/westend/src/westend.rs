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
//
use async_recursion::async_recursion;
use log::{debug, error, info, warn};
use onet_api::responses::{AuthorityKey, AuthorityKeyCache};
use onet_asset_hub_westend::{
    asset_hub_runtime,
    asset_hub_runtime::{
        runtime_types::{
            bounded_collections::bounded_vec::BoundedVec, pallet_nomination_pools::PoolState,
            pallet_staking_async::pallet::pallet::BoundedExposurePage,
            sp_arithmetic::per_things::Perbill,
        },
        staking::events::SessionRotated,
    },
    fetch_active_stake,
};

use onet_asset_hub_westend::{
    fetch_account_info, fetch_active_era_info, fetch_bonded_controller_account, fetch_bonded_pools,
    fetch_era_reward_points, fetch_eras_total_stake, fetch_eras_validator_reward,
    fetch_first_session_from_active_era, fetch_last_pool_id, fetch_ledger_from_controller,
    fetch_nominators, fetch_own_stake_via_stash, fetch_pool_metadata,
    fetch_relay_parent_block_number, fetch_total_issuance, AssetHubCall, NominationPoolsCall,
};
use onet_cache::{
    cache_best_block, cache_block_author, cache_board_limits_at_session, cache_collator_profile,
    cache_collator_records, cache_finalized_block, cache_network_stats_at_session,
    cache_nomination_pool, cache_nomination_pool_nominees, cache_nomination_pool_stats,
    cache_para_id, cache_records, cache_records_at_new_session, cache_validator_profile,
    cache_validator_profile_only, cache_waiting_validator, rehydrate_collator_records,
};
use onet_cache::{
    error::CacheError,
    types::{CacheKey, ChainKey, Verbosity},
};
use onet_config::{CONFIG, EPOCH_FILENAME};
use onet_core::{
    core::{
        get_account_id_from_storage_key, get_latest_block_number_processed, get_signer_from_seed,
        get_subscribers, get_subscribers_by_epoch, write_latest_block_number_processed,
        ChainClient,
    },
    error::OnetError,
    Onet,
};
use onet_discovery::try_fetch_discovery_data;
use onet_dn::try_fetch_stashes_from_remote_url;
use onet_matrix::FileInfo;
use onet_mcda::scores::base_decimals;
use onet_people_westend::{bytes_to_str, get_display_name, get_identity};
use onet_pools::{
    nomination_pool_account, Account, AccountType, ActiveNominee, Pool, PoolNominees, PoolStats,
    Roles,
};

use onet_records::{
    collators::CollatorSummary,
    collators::{BlockEvent, Candidacy, CollatorProfileRecord},
    AuthorityIndex, AuthorityRecord, BlockNumber, DiscoveryRecord, EpochIndex, EpochKey, EraIndex,
    NetworkSessionStats, ParaId, ParaRecord, ParaStats, Points, Records, Subscribers, Subset,
    SubsetStats, ValidatorProfileRecord,
};
use onet_report::{
    group_by_points, position, Callout, Metadata as ReportMetadata, Network, RawData, RawDataGroup,
    RawDataPara, RawDataParachains, RawDataRank, Report, ReportType, Validator, Validators,
};
use redis::aio::MultiplexedConnection as Connection;

use codec::Decode;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::{TryFrom, TryInto},
    fs,
    iter::FromIterator,
    result::Result,
    str::FromStr,
    sync::atomic::{AtomicBool, Ordering},
    thread, time,
    time::Instant,
};

use subxt::{
    config::{
        substrate::{Digest, DigestItem},
        RpcConfigFor,
    },
    rpcs::LegacyRpcMethods,
    tx::TransactionStatus as TxStatus,
    utils::{AccountId32, H256},
    OnlineClient, OnlineClientAtBlock, PolkadotConfig,
};
use subxt_signer::sr25519::Keypair;

#[subxt::subxt(
    runtime_metadata_path = "artifacts/metadata/westend_metadata.scale",
    derive_for_all_types = "PartialEq, Clone, codec::Decode, codec::Encode"
)]
pub mod relay_runtime {}

use crate::custom_types::PreDigest;
use crate::para::{aura_slot, fetch_block_author, fetch_current_collators, process_para_block};
use onet_chains::SupportedParasRuntime;

use relay_runtime::{
    // grandpa::events::NewAuthorities,
    // historical::events::RootStored,
    // historical::events::RootsPruned,
    // para_inclusion::storage::types::v1::V1 as CoreInfo,
    para_inclusion::events::CandidateIncluded,
    para_inherent::calls::Enter,
    para_inherent::storage::on_chain_votes::Output as OnChainVotes,
    para_scheduler::storage::session_start_block::Output as SessionStartBlock,
    para_scheduler::storage::validator_groups::Output as ValidatorGroups,
    paras_shared::storage::active_validator_indices::Output as ActiveValidatorIndices,
    runtime_types::{
        // frame_system::AccountInfo,
        // frame_system::LastRuntimeUpgradeInfo,
        // pallet_balances::types::AccountData,
        polkadot_parachain_primitives::primitives::Id,
        polkadot_primitives::v9::AvailabilityBitfield,
        polkadot_primitives::v9::CoreIndex,
        polkadot_primitives::v9::DisputeStatement,
        polkadot_primitives::v9::ValidatorIndex,
        polkadot_primitives::v9::ValidityAttestation,
        // polkadot_runtime_parachains::scheduler::common::Assignment,
        // polkadot_runtime_parachains::scheduler::pallet::CoreOccupied,
        sp_authority_discovery::app::Public,
        // sp_consensus_babe::digests::PreDigest,
    },
    session::events::new_session::SessionIndex,
    session::events::NewSession,
    // session::storage::types::queued_keys::QueuedKeys,
    // session::storage::types::validators::Validators as ValidatorSet,
    // staking_ah_client::events::CouldNotMergeAndDropped,
    // staking_ah_client::events::SetTooSmallAndDropped,
    // staking_ah_client::events::ValidatorSetReceived,
    system::events::ExtrinsicFailed,
};

pub type RcCall = relay_runtime::runtime_types::westend_runtime::RuntimeCall;

pub async fn init_start_block_number(onet: &Onet) -> Result<BlockNumber, OnetError> {
    let config = CONFIG.clone();
    let rc_rpc = onet.relay_rpc().clone();

    // Initialize from the last block processed
    let latest_block_number = get_latest_block_number_processed()?;

    if config.start_from_cached_block_enabled {
        return Ok(latest_block_number);
    }

    // Initialize from the first block of the session of last block processed
    let rc_api = onet.relay_client().clone();
    let latest_block_hash = try_fetch_relay_chain_block_hash(&rc_rpc, latest_block_number).await?;
    // Fetch ParaSession start block for the latest block processed
    let mut start_block_number = fetch_session_start_block(&rc_api, latest_block_hash).await?;
    // Note: We want to start sync in the first block of a session.
    // For that we get the first block of a ParaSession and remove 1 block,
    // since ParaSession starts always at the the second block of a new session
    start_block_number -= 1;
    // Load into memory the minimum initial eras defined (default=0)
    start_block_number -= config.minimum_initial_eras * 6 * config.blocks_per_session;

    Ok(start_block_number.into())
}

pub async fn init_and_subscribe_on_chain_events(onet: &Onet) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let rc_api = onet.relay_client().clone();
    let rc_rpc = onet.relay_rpc().clone();
    let ah_api = onet.asset_hub_client();

    let stashes: Vec<String> = config.pools_featured_nominees;
    info!(
        "{} featured nominees loaded from 'config.pools_featured_nominees'",
        stashes.len()
    );

    let start_block_number = init_start_block_number(onet).await?;

    // get block hash from the start block
    let rc_block_hash = try_fetch_relay_chain_block_hash(&rc_rpc, start_block_number).await?;

    let ah_block_hash =
        fetch_asset_hub_block_hash_from_relay_chain(onet, start_block_number, rc_block_hash)
            .await?;

    info!(
        "Start from RC Block #{} {:?}",
        start_block_number, rc_block_hash
    );
    info!("Start from AH Block Hash {:?}", ah_block_hash);

    let at = ah_api.at_block(ah_block_hash).await?;

    // Fetch active era index
    let active_era_info = fetch_active_era_info(&at).await?;
    let era_index = active_era_info.index;

    // Cache Nomination pools
    // try_run_cache_pools_era(era_index, false).await?;

    // Fetch session index
    let session_index =
        super::storage::fetch_session_index(&rc_api.at_block(rc_block_hash).await?).await?;

    // Cache current epoch
    let epoch_filename = format!("{}{}", config.data_path, EPOCH_FILENAME);
    fs::write(&epoch_filename, session_index.to_string())?;

    // Matrix users subscribers
    let mut subscribers = Subscribers::with_era_and_epoch(era_index, session_index);
    // Initialized subscribers
    if let Ok(subs) = get_subscribers() {
        for (account, user_id, param) in subs.iter() {
            subscribers.subscribe(*account, user_id.to_string(), param.clone());
        }
    }

    // Records
    let mut records =
        Records::with_era_epoch_and_block(era_index, session_index, start_block_number);
    info!("Start records: {:?}", records);

    // Initialize subscribers records
    initialize_records(
        &rc_api,
        ah_api,
        &mut records,
        start_block_number,
        rc_block_hash,
        ah_block_hash,
    )
    .await?;

    // Initialize cache
    if config.cache_writer_enabled {
        let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

        let first_session_index = fetch_first_session_from_active_era(&at).await?;
        cache_records_at_new_session(&mut cache, &records, first_session_index).await?;
        cache_records(&mut cache, &records).await?;

        // Note: the parachain ids are followed from the configuration, so they are cached once
        for runtime in [
            SupportedParasRuntime::AssetHubWestend,
            SupportedParasRuntime::PeopleWestend,
            SupportedParasRuntime::BulletinWestend,
        ] {
            cache_para_id(&mut cache, para_chain_key(runtime), runtime.para_id()).await?;
        }
    }

    // Initialize p2p discovery
    try_run_cache_discovery_records(&records, rc_block_hash).await?;

    // Start indexing from the start_block_number
    let mut latest_block_number_processed: Option<u64> = Some(start_block_number);
    let mut is_loading = true;

    // AH, People and Bulletin Subscribe head
    try_run_subscribe_best_para(SupportedParasRuntime::AssetHubWestend).await?;
    try_run_subscribe_best_para(SupportedParasRuntime::PeopleWestend).await?;
    try_run_subscribe_best_para(SupportedParasRuntime::BulletinWestend).await?;

    // RC Subscribe head
    // NOTE: the reason why we subscribe head and not finalized_head,
    // is just because head is in sync more frequently.
    // finalized_head can always be queried so as soon as it changes we process th repective block_hash
    let mut blocks_sub = rc_api.stream_best_blocks().await?;
    while let Some(Ok(best_block)) = blocks_sub.next().await {
        info!("RC Block #{:?} best received", best_block.number());
        // Note: the authority index of the author is in the header already received
        let author = match authority_index(&best_block.header().digest) {
            Some(index) => {
                fetch_relay_block_author(onet, best_block.number(), best_block.hash(), index).await
            }
            None => None,
        };
        // update records best_block number
        process_best_block(
            onet,
            &mut records,
            ChainKey::RC,
            best_block.number(),
            author,
        )
        .await?;

        // fetch latest finalized block
        let finalized_block_hash = onet.rpc().chain_get_finalized_head().await?;
        if let Some(block) = onet
            .rpc()
            .chain_get_header(Some(finalized_block_hash))
            .await?
        {
            info!("RC Block #{:?} finalized fetched", block.number);
            // process older blocks that have not been processed first
            while let Some(processed_block_number) = latest_block_number_processed {
                if block.number == processed_block_number {
                    latest_block_number_processed = None;
                    is_loading = false;
                } else {
                    // process the next block
                    let block_number = processed_block_number + 1;

                    // if finalized_head process block otherwise fetch block_hash and process the pending block
                    if block.number == block_number {
                        process_finalized_block(
                            onet,
                            &mut subscribers,
                            &mut records,
                            block_number,
                            finalized_block_hash,
                            is_loading,
                        )
                        .await?;
                    } else {
                        // fetch block_hash if not the finalized head
                        let block_hash =
                            try_fetch_relay_chain_block_hash(&rc_rpc, block_number).await?;

                        process_finalized_block(
                            onet,
                            &mut subscribers,
                            &mut records,
                            block_number,
                            block_hash,
                            is_loading,
                        )
                        .await?;
                    };

                    //
                    latest_block_number_processed = Some(block_number);
                }
            }
            // Cache latest block_number processed
            write_latest_block_number_processed(block.number)?;
        }
        latest_block_number_processed = Some(get_latest_block_number_processed()?);
    }

    Err(OnetError::SubscriptionFinished)
}

pub async fn process_best_block(
    onet: &Onet,
    records: &mut Records,
    chain_key: ChainKey,
    block_number: BlockNumber,
    author: Option<String>,
) -> Result<(), OnetError> {
    // update best block number
    match chain_key {
        ChainKey::RC => records.set_relay_chain_best_block_number(block_number),
        ChainKey::AH => records.set_asset_hub_best_block_number(block_number),
        // Note: the best block of people and bulletin is not tracked in records
        ChainKey::PEOPLE | ChainKey::BULLETIN => {}
    };

    // if api enabled cache best block
    let config = CONFIG.clone();
    if !config.cache_writer_enabled {
        return Ok(());
    }
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    cache_best_block(&mut cache, chain_key, block_number, author).await?;

    Ok(())
}

pub async fn process_finalized_block(
    onet: &Onet,
    subscribers: &mut Subscribers,
    records: &mut Records,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    is_loading: bool,
) -> Result<(), OnetError> {
    let start = Instant::now();
    debug!("RC Block #{} to be processed now", rc_block_number);

    let BlockProcessingContext {
        relay,
        asset_hub,
        people,
        bulletin,
    } = setup_processing_context(onet, rc_block_number).await?;

    try_cache_relay_block_author(onet, rc_block_number, rc_block_hash).await;

    // Process RC events
    // Note: metadata is now resolved automatically per spec_version by subxt's
    // `at_block` client, so no manual metadata swap is needed here anymore.
    process_relay_chain_events(
        onet,
        &relay,
        &asset_hub,
        &people,
        &bulletin,
        records,
        subscribers,
        rc_block_number,
        rc_block_hash,
        is_loading,
    )
    .await?;

    // Update records
    // Note: these records should be updated after the switch of session
    track_records(
        &relay.client,
        &relay.rpc,
        records,
        rc_block_number,
        rc_block_hash,
    )
    .await?;

    let config = CONFIG.clone();
    if config.cache_writer_enabled {
        let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
        // Cache records at every block
        cache_records(&mut cache, records).await?;
    }

    // Log block processed duration time
    info!(
        "RC Block #{} processed ({:?})",
        rc_block_number,
        start.elapsed()
    );

    Ok(())
}

/// Set while the AH best block task is running, so restarts of the main subscription
/// don't spawn duplicates of it.
static AH_BEST_BLOCK_TASK_RUNNING: AtomicBool = AtomicBool::new(false);
static PEOPLE_BEST_BLOCK_TASK_RUNNING: AtomicBool = AtomicBool::new(false);
static BULLETIN_BEST_BLOCK_TASK_RUNNING: AtomicBool = AtomicBool::new(false);

pub async fn try_run_subscribe_best_para(runtime: SupportedParasRuntime) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if !config.cache_writer_enabled {
        return Ok(());
    }

    let is_running = match runtime {
        SupportedParasRuntime::PeopleWestend => &PEOPLE_BEST_BLOCK_TASK_RUNNING,
        SupportedParasRuntime::BulletinWestend => &BULLETIN_BEST_BLOCK_TASK_RUNNING,
        _ => &AH_BEST_BLOCK_TASK_RUNNING,
    };
    if is_running.swap(true, Ordering::SeqCst) {
        return Ok(());
    }

    async_std::task::spawn(async move {
        loop {
            if let Err(e) = subscribe_best_para(runtime).await {
                error!("subscribe_best_para {} error: {:?}", runtime, e);
            }
            async_std::task::sleep(std::time::Duration::from_secs(config.error_interval)).await;
        }
    });

    Ok(())
}

pub async fn subscribe_best_para(runtime: SupportedParasRuntime) -> Result<(), OnetError> {
    let onet = Onet::shared().await;
    let chain_key = para_chain_key(runtime);
    let chain = match runtime {
        SupportedParasRuntime::PeopleWestend => onet.people(),
        SupportedParasRuntime::BulletinWestend => onet
            .bulletin()
            .ok_or_else(|| OnetError::from("Bulletin chain is not available"))?,
        _ => onet.asset_hub(),
    };
    let api = chain.client.clone();
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let mut blocks_sub = api.stream_best_blocks().await?;
    while let Some(Ok(best_block)) = blocks_sub.next().await {
        info!(
            "{} Block #{:?} best received",
            chain_key.to_string().to_uppercase(),
            best_block.number()
        );
        // Note: the parent hash and the slot are in the header already received
        let header = best_block.header();
        let author = match aura_slot(&header.digest) {
            Some(slot) => {
                try_fetch_para_block_author(
                    chain,
                    runtime,
                    best_block.number(),
                    header.parent_hash,
                    slot,
                )
                .await
            }
            None => None,
        };
        cache_best_block(&mut cache, chain_key.clone(), best_block.number(), author).await?;
    }
    Err(OnetError::SubscriptionFinished)
}

/// Address of the author of a relay chain block, given its authority index.
/// Note: the author is additional information, so a failure is only logged.
async fn fetch_relay_block_author(
    onet: &Onet,
    number: BlockNumber,
    hash: H256,
    index: AuthorityIndex,
) -> Option<String> {
    if !CONFIG.cache_writer_enabled {
        return None;
    }
    let result: Result<Option<String>, OnetError> = async {
        let at = onet.client().at_block(hash).await?;
        let authorities = super::storage::fetch_authorities(&at).await?;
        Ok(authorities.get(index as usize).map(|a| a.to_string()))
    }
    .await;
    result.unwrap_or_else(|e| {
        warn!("Author of RC block {number} not fetched: {e:?}");
        None
    })
}

/// Cache the author of a relay chain finalized block.
/// Note: the relay chain finalized block is cached along with the session stats, not here.
async fn try_cache_relay_block_author(onet: &Onet, number: BlockNumber, hash: H256) {
    if !CONFIG.cache_writer_enabled {
        return;
    }
    let result: Result<(), OnetError> = async {
        let Some(index) = get_authority_index(onet.rpc(), Some(hash)).await? else {
            return Ok(());
        };
        if let Some(author) = fetch_relay_block_author(onet, number, hash, index).await {
            let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
            cache_block_author(&mut cache, ChainKey::RC, number, author).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        warn!("Author of RC block {number} not cached: {e:?}");
    }
}

/// Address of the author of a parachain block, given its parent and aura slot.
/// Note: the author is additional information, so a failure is only logged.
async fn try_fetch_para_block_author(
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    number: BlockNumber,
    parent_hash: H256,
    slot: u64,
) -> Option<String> {
    match fetch_block_author(chain, runtime, parent_hash, slot).await {
        Ok(author) => author.map(|a| a.to_string()),
        Err(e) => {
            warn!("{runtime}: author of block {number} not fetched: {e:?}");
            None
        }
    }
}

/// Address of the author of a parachain block for which the header is not yet fetched.
async fn fetch_para_block_author(
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    number: BlockNumber,
    hash: H256,
) -> Option<String> {
    if !CONFIG.cache_writer_enabled {
        return None;
    }
    match chain.rpc.chain_get_header(Some(hash)).await {
        Ok(Some(header)) => {
            let slot = aura_slot(&header.digest)?;
            try_fetch_para_block_author(chain, runtime, number, header.parent_hash, slot).await
        }
        Ok(None) => None,
        Err(e) => {
            warn!("{runtime}: header of block {number} not fetched: {e:?}");
            None
        }
    }
}

struct BlockProcessingContext {
    relay: ChainClient,
    asset_hub: ChainClient,
    people: ChainClient,
    bulletin: ChainClient,
}

async fn setup_processing_context(
    onet: &Onet,
    _block_number: BlockNumber,
) -> Result<BlockProcessingContext, OnetError> {
    Ok(BlockProcessingContext {
        relay: onet.relay().clone(),
        asset_hub: onet.asset_hub().clone(),
        people: onet.people().clone(),
        bulletin: onet
            .bulletin()
            .ok_or_else(|| OnetError::from("Bulletin chain is not available"))?
            .clone(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn process_relay_chain_events(
    onet: &Onet,
    relay: &ChainClient,
    asset_hub: &ChainClient,
    people: &ChainClient,
    bulletin: &ChainClient,
    records: &mut Records,
    subscribers: &mut Subscribers,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    is_loading: bool,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let events = relay
        .client
        .at_block(rc_block_hash)
        .await?
        .events()
        .fetch()
        .await?;

    for event in events.iter() {
        let event = match event {
            Ok(e) => e,
            Err(err) => {
                warn!(
                    "Failed to decode event for RC block {} skipping: {:?}",
                    rc_block_number, err
                );
                continue;
            }
        };
        if let Some(ev) = event.decode_fields_as::<CandidateIncluded>().transpose()? {
            if ev.0.descriptor.para_id == Id(config.asset_hub_para_id) {
                let ah_block_hash = ev.0.descriptor.para_head;
                process_asset_hub_events(
                    onet,
                    relay,
                    asset_hub,
                    rc_block_number,
                    rc_block_hash,
                    ah_block_hash,
                    subscribers,
                    records,
                    is_loading,
                )
                .await?;
            } else if ev.0.descriptor.para_id == Id(config.people_para_id) {
                track_people_block(onet, people, ev.0.descriptor.para_head, records).await;
            } else if ev.0.descriptor.para_id == Id(config.bulletin_para_id) {
                track_bulletin_block(onet, bulletin, ev.0.descriptor.para_head, records).await;
            }
        } else if let Some(ev) = event.decode_fields_as::<NewSession>().transpose()? {
            info!("RC Event {:?}", ev);

            if !is_loading {
                // Cache p2p discovery
                try_run_cache_discovery_records(records, rc_block_hash).await?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_asset_hub_events(
    onet: &Onet,
    relay: &ChainClient,
    asset_hub: &ChainClient,
    _rc_block_number: BlockNumber,
    _rc_block_hash: H256,
    ah_block_hash: H256,
    subscribers: &mut Subscribers,
    records: &mut Records,
    is_loading: bool,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let (ah_block_number, ah_parent_block_hash) =
        try_fetch_block_info(&asset_hub.rpc, ah_block_hash).await?;

    let at_ah = asset_hub.client.at_block(ah_block_hash).await?;

    // Fetch the RC Parent block
    // Note: it is also the relay parent of the AH block tracked, so it is read only once
    let rc_parent_number = fetch_relay_parent_block_number(&at_ah).await;

    // Track paras at every block.
    track_para_block(
        onet,
        asset_hub,
        SupportedParasRuntime::AssetHubWestend,
        ah_block_number,
        ah_block_hash,
        ah_parent_block_hash,
        rc_parent_number.as_ref().ok().map(|n| *n as u32),
        records,
    )
    .await;
    let rc_parent_number = rc_parent_number?;

    let events = at_ah.events().fetch().await?;

    for event in events.iter() {
        let event = match event {
            Ok(e) => e,
            Err(err) => {
                warn!(
                    "Failed to decode event for AH block {} skipping: {:?}",
                    ah_block_number, err
                );
                continue;
            }
        };
        if let Some(ev) = event.decode_fields_as::<SessionRotated>().transpose()? {
            info!("AH event {:?}", ev);
            let rc_parent_block_hash =
                fetch_relay_chain_block_hash(&relay.rpc, rc_parent_number).await?;
            let previous_epoch_era_index = process_session_rotated(
                &relay.client,
                &asset_hub.client,
                ev.starting_session,
                ev.active_era,
                subscribers,
                records,
                rc_parent_number,
                rc_parent_block_hash,
                ah_block_number,
                ah_block_hash,
            )
            .await?;

            // Init cache session records every new session
            try_run_init_cache_records_at_new_session(onet, records, ah_block_hash).await?;

            // Cache session stats records every new session with data collected
            // at last block of the session (Grandparent RC block number)
            let rc_grandparent_block_hash =
                fetch_relay_chain_block_hash(&relay.rpc, rc_parent_number - 1).await?;

            let rc_parent_block_hash =
                try_fetch_relay_chain_block_hash(&relay.rpc, rc_parent_number).await?;

            try_run_cache_session_stats_records(
                ev.starting_session - 1,
                rc_parent_number,
                rc_parent_block_hash,
                rc_grandparent_block_hash,
                ah_block_hash,
                ah_parent_block_hash,
                is_loading,
            )
            .await?;

            // Cache nomination pools every new session
            try_run_cache_nomination_pools(ev.starting_session, ah_block_number, ah_block_hash)
                .await?;

            // Run matrix reports every new session
            try_run_matrix_reports(records, subscribers, previous_epoch_era_index, is_loading)
                .await?;
        } else if let Some(ev) = event
            .decode_fields_as::<asset_hub_runtime::staking::events::EraPaid>()
            .transpose()?
        {
            info!("AH Event {:?}", ev);
            // Note: Network public report is based on the previous era index and parent hash
            try_run_network_report(ev.era_index, records, is_loading).await?;
        }
    }

    records.set_asset_hub_block_number(ah_block_number, rc_parent_number);
    // Cache pool stats every 10 minutes
    try_run_cache_nomination_pools_stats(records.current_epoch(), ah_block_number, ah_block_hash)
        .await?;
    // Cache finalized block
    if config.cache_writer_enabled {
        let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
        let author = fetch_para_block_author(
            onet.asset_hub(),
            SupportedParasRuntime::AssetHubWestend,
            ah_block_number,
            ah_block_hash,
        )
        .await;
        cache_finalized_block(&mut cache, ChainKey::AH, ah_block_number, author).await?;
    }

    Ok(())
}

/// Track a people chain block at the given hash.
/// Note: a failure here must not stop the processing of the remaining events.
async fn track_people_block(
    onet: &Onet,
    people: &ChainClient,
    block_hash: H256,
    records: &mut Records,
) {
    track_included_para_block(
        onet,
        people,
        SupportedParasRuntime::PeopleWestend,
        block_hash,
        records,
    )
    .await;
}

async fn track_bulletin_block(
    onet: &Onet,
    bulletin: &ChainClient,
    block_hash: H256,
    records: &mut Records,
) {
    track_included_para_block(
        onet,
        bulletin,
        SupportedParasRuntime::BulletinWestend,
        block_hash,
        records,
    )
    .await;
}

/// Track the parachain block included by the relay chain and cache it as the parachain finalized block.
async fn track_included_para_block(
    onet: &Onet,
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    block_hash: H256,
    records: &mut Records,
) {
    match try_fetch_block_info(&chain.rpc, block_hash).await {
        Ok((block_number, parent_hash)) => {
            track_para_block(
                onet,
                chain,
                runtime,
                block_number,
                block_hash,
                parent_hash,
                None,
                records,
            )
            .await;
            if let Err(e) =
                cache_para_finalized_block(onet, chain, runtime, block_number, block_hash).await
            {
                error!(
                    "Failed to cache {} finalized block {}: {:?}",
                    runtime, block_number, e
                );
            }
        }
        Err(e) => {
            error!(
                "Failed to fetch {} block info {:?}: {:?}",
                runtime, block_hash, e
            );
            records.para_slots_mut(runtime.para_id()).break_continuity();
        }
    }
}

/// Chain key used to cache a parachain
fn para_chain_key(runtime: SupportedParasRuntime) -> ChainKey {
    match runtime {
        SupportedParasRuntime::PeopleWestend => ChainKey::PEOPLE,
        SupportedParasRuntime::BulletinWestend => ChainKey::BULLETIN,
        _ => ChainKey::AH,
    }
}

/// Track a parachain block and cache the collator records it changed.
/// Note: a failure here must not stop the processing of the remaining events.
#[allow(clippy::too_many_arguments)]
async fn track_para_block(
    onet: &Onet,
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    block_number: BlockNumber,
    block_hash: H256,
    parent_hash: H256,
    relay_parent: Option<u32>,
    records: &mut Records,
) {
    if let Err(e) = try_track_para_block(
        onet,
        chain,
        runtime,
        block_number,
        block_hash,
        parent_hash,
        relay_parent,
        records,
    )
    .await
    {
        error!(
            "Failed to track {} block {}: {:?}",
            runtime, block_number, e
        );
        records.para_slots_mut(runtime.para_id()).break_continuity();
    }
}

/// Update the profiles affected by the events of a parachain, up to the given block.
async fn cache_block_events(
    onet: &Onet,
    cache: &mut Connection,
    runtime: SupportedParasRuntime,
    block_hash: H256,
    block_events: Vec<BlockEvent>,
) -> Result<(), OnetError> {
    let mut stashes: BTreeSet<[u8; 32]> = BTreeSet::new();
    for event in block_events {
        match event {
            BlockEvent::Candidacy { account, deposit } => {
                let cached = redis::cmd("GET")
                    .arg(CacheKey::CollatorProfileByAccount(account))
                    .query_async::<Option<String>>(cache)
                    .await
                    .map_err(CacheError::RedisCMDError)?;
                let mut profile = match cached {
                    Some(data) => serde_json::from_str::<CollatorProfileRecord>(&data)?,
                    None if deposit.is_none() => continue,
                    None => {
                        let at_people = onet.people_client().at_current_block().await?;
                        CollatorProfileRecord {
                            stash: account.to_string(),
                            identity: get_identity(&at_people, &account, None).await?,
                            candidacy: Vec::new(),
                        }
                    }
                };
                profile.set_candidacy(runtime.para_id(), deposit);
                info!("{runtime}: candidacy deposit of {account} changed to {deposit:?}");
                cache_collator_profile(cache, account, &profile).await?;
            }
            // Note: the session is followed along with the blocks, there is nothing to cache
            BlockEvent::Session { .. } => {}
            BlockEvent::Staking { stash } => {
                stashes.insert(stash.0);
            }
        }
    }

    if stashes.is_empty() {
        return Ok(());
    }
    let at = onet.asset_hub_client().at_block(block_hash).await?;
    for key in stashes {
        let stash = AccountId32(key);
        // Note: only validators have a profile, nominators are skipped
        let Some(data) = redis::cmd("GET")
            .arg(CacheKey::ValidatorProfileByAccount(stash))
            .query_async::<Option<String>>(cache)
            .await
            .map_err(CacheError::RedisCMDError)?
        else {
            continue;
        };
        let mut profile: ValidatorProfileRecord = serde_json::from_str(&data)?;
        let own_stake = fetch_active_stake(&at, &stash).await?;
        if own_stake != profile.own_stake {
            info!("{runtime}: own stake of {stash} changed to {own_stake}");
            profile.own_stake = own_stake;
            cache_validator_profile_only(cache, &CONFIG, &profile, &stash).await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn try_track_para_block(
    onet: &Onet,
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    block_number: BlockNumber,
    block_hash: H256,
    parent_hash: H256,
    relay_parent: Option<u32>,
    records: &mut Records,
) -> Result<(), OnetError> {
    let para_id = runtime.para_id();
    let chain_key = para_chain_key(runtime);
    // Note: the cache is only needed to resume after a restart and to serve the api
    let mut cache = if CONFIG.cache_writer_enabled {
        Some(onet.cache.get().await.map_err(CacheError::RedisPoolError)?)
    } else {
        None
    };
    // Resume from the cache after a restart
    if let (Some(cache), true) = (cache.as_mut(), records.para_slots(para_id).is_none()) {
        rehydrate_collator_records(cache, chain_key.clone(), para_id, records).await?;
    }
    process_para_block(
        chain,
        onet.asset_hub(),
        runtime,
        block_number,
        block_hash,
        parent_hash,
        relay_parent,
        records,
    )
    .await?;
    // Note: the block events are taken even without cache, so they do not pile up in memory
    let block_events = records.take_block_events(para_id);
    if let Some(cache) = cache.as_mut() {
        if let Err(e) = cache_block_events(onet, cache, runtime, block_hash, block_events).await {
            error!("{runtime}: events of block {block_number} not cached: {e:?}");
        }
        cache_collator_records(cache, chain_key, para_id, records).await?;
    }
    Ok(())
}

/// Cache the parachain finalized block, the block included by the relay chain
async fn cache_para_finalized_block(
    onet: &Onet,
    chain: &ChainClient,
    runtime: SupportedParasRuntime,
    block_number: BlockNumber,
    block_hash: H256,
) -> Result<(), OnetError> {
    if !CONFIG.cache_writer_enabled {
        return Ok(());
    }
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let author = fetch_para_block_author(chain, runtime, block_number, block_hash).await;
    cache_finalized_block(&mut cache, para_chain_key(runtime), block_number, author).await?;
    Ok(())
}

/// Process session rotated at AH SessionRotated event
#[allow(clippy::too_many_arguments)]
pub async fn process_session_rotated(
    rc_api: &OnlineClient<PolkadotConfig>,
    ah_api: &OnlineClient<PolkadotConfig>,
    starting_session: EpochIndex,
    active_era: EraIndex,
    subscribers: &mut Subscribers,
    records: &mut Records,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<EraIndex, OnetError> {
    let config = CONFIG.clone();

    // keep previous era in context
    let previous_era_index = records.current_era();

    // Update records current Era and Epoch
    records.start_new_epoch(active_era, starting_session);

    // Update records current block number
    records.set_relay_chain_block_number(rc_block_number);
    records.set_asset_hub_block_number(ah_block_number, rc_block_number);

    // Initialize records for new epoch
    initialize_records(
        rc_api,
        ah_api,
        records,
        rc_block_number,
        rc_block_hash,
        ah_block_hash,
    )
    .await?;

    // Update subscribers current Era and Epoch
    subscribers.start_new_epoch(active_era, starting_session);

    if let Ok(subs) = get_subscribers() {
        for (account, user_id, param) in subs.iter() {
            subscribers.subscribe(*account, user_id.to_string(), param.clone());
        }
    }

    // Remove older keys, default is maximum_history_eras + 1
    records.remove(EpochKey(
        records.current_epoch() - ((config.maximum_history_eras + 1) * 6),
    ));
    subscribers.remove(EpochKey(
        records.current_epoch() - ((config.maximum_history_eras + 1) * 6),
    ));

    // Cache current epoch
    let epoch_filename = format!("{}{}", config.data_path, EPOCH_FILENAME);
    fs::write(&epoch_filename, starting_session.to_string())?;

    Ok(previous_era_index)
}

/// Run process_matrix_reports after rotate_session
pub async fn try_run_matrix_reports(
    records: &mut Records,
    subscribers: &mut Subscribers,
    previous_epoch_era_index: EraIndex,
    is_loading: bool,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();

    // Try to run matrix reports
    if config.matrix_disabled || is_loading {
        return Ok(());
    }
    let current_era_index = records.current_era();
    // Send reports from previous session (verify if era_index is the same or previous)
    let era_index: u32 = if current_era_index != previous_epoch_era_index {
        previous_epoch_era_index
    } else {
        current_era_index
    };

    let records_cloned = records.clone();
    let subscribers_cloned = subscribers.clone();
    async_std::task::spawn(async move {
        let epoch_index = records_cloned.current_epoch() - 1;
        if let Err(e) =
            run_val_perf_report(era_index, epoch_index, &records_cloned, &subscribers_cloned).await
        {
            error!(
                "run_val_perf_report error: {:?} ({}//{})",
                e, era_index, epoch_index
            );
        }
        if let Err(e) = run_groups_report(era_index, epoch_index, &records_cloned).await {
            error!(
                "run_groups_report error: {:?} ({}//{})",
                e, era_index, epoch_index
            );
        }
        if let Err(e) = run_parachains_report(era_index, epoch_index, &records_cloned).await {
            error!(
                "run_parachains_report error: {:?} ({}//{})",
                e, era_index, epoch_index
            );
        }
    });

    Ok(())
}

pub async fn try_run_cache_discovery_records(
    records: &Records,
    block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if !config.discovery_enabled {
        return Ok(());
    }

    let records_cloned = records.clone();
    async_std::task::spawn(async move {
        if let Err(e) = try_fetch_discovery_data(&records_cloned, block_hash).await {
            error!("try_fetch_discovery_data error: {:?}", e);
        }
    });

    Ok(())
}

pub async fn initialize_records(
    rc_api: &OnlineClient<PolkadotConfig>,
    ah_api: &OnlineClient<PolkadotConfig>,
    records: &mut Records,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let start = Instant::now();
    let at_rc = rc_api.at_block(rc_block_hash).await?;
    let at_ah = ah_api.at_block(ah_block_hash).await?;

    // Fetch active validators
    let authorities = super::storage::fetch_authorities(&at_rc).await?;

    // Fetch queued keys
    let queued_keys = super::storage::fetch_queued_keys(&at_rc).await?;

    // Fetch para validator groups
    let validator_groups = super::storage::fetch_validator_groups(&at_rc).await?;

    // Fetch para validator indices
    let active_validator_indices = super::storage::fetch_validator_indices(&at_rc).await?;

    // Fetch era reward points
    let era_reward_points = fetch_era_reward_points(&at_ah, records.current_era()).await?;

    // Update records groups with respective authorities
    for (group_idx, group) in validator_groups.iter().enumerate() {
        let auths: Vec<AuthorityIndex> = group
            .iter()
            .map(|ValidatorIndex(i)| {
                let ValidatorIndex(auth_idx) = active_validator_indices.get(*i as usize).unwrap();
                *auth_idx
            })
            .collect();

        records.insert_group(group_idx.try_into().unwrap(), auths);
    }

    // Find groupIdx and peers for each authority
    for (auth_idx, stash) in authorities.iter().enumerate() {
        let auth_idx: AuthorityIndex = auth_idx.try_into().unwrap();

        // Verify if is a para_validator
        if let Some(auth_para_idx) = active_validator_indices
            .iter()
            .position(|i| *i == ValidatorIndex(auth_idx))
        {
            for (group_idx, group) in validator_groups.iter().enumerate() {
                // group = [ValidatorIndex(115), ValidatorIndex(116), ValidatorIndex(117), ValidatorIndex(118), ValidatorIndex(119)]
                if group.contains(&ValidatorIndex(auth_para_idx.try_into().unwrap())) {
                    // Identify peers and collect respective points

                    for ValidatorIndex(para_idx) in group {
                        if let Some(ValidatorIndex(auth_idx)) =
                            active_validator_indices.get(*para_idx as usize)
                        {
                            if let Some(address) = authorities.get(*auth_idx as usize) {
                                // Fetch peer points

                                let points = era_reward_points
                                    .as_ref()
                                    .and_then(|erp| {
                                        erp.individual
                                            .0
                                            .iter()
                                            .find(|(s, _)| s == address)
                                            .map(|(_, points)| *points)
                                    })
                                    .unwrap_or(0);

                                // Define AuthorityRecord
                                let authority_record =
                                    AuthorityRecord::with_index_address_and_points(
                                        *auth_idx, *address, points,
                                    );

                                // Find authority indexes for peers
                                let peers: Vec<AuthorityIndex> = group
                                    .iter()
                                    .filter(|ValidatorIndex(i)| i != para_idx)
                                    .map(|ValidatorIndex(i)| {
                                        let ValidatorIndex(peer_auth_idx) =
                                            active_validator_indices.get(*i as usize).unwrap();
                                        *peer_auth_idx
                                    })
                                    .collect();

                                // Define ParaRecord
                                let para_record = ParaRecord::with_index_group_and_peers(
                                    *para_idx,
                                    group_idx.try_into().unwrap(),
                                    peers,
                                );

                                // Insert a record for each validator in group
                                records.insert(
                                    address,
                                    *auth_idx,
                                    authority_record,
                                    Some(para_record),
                                );

                                // Find authority discovery key
                                if let Some((_, keys)) =
                                    queued_keys.iter().find(|(addr, _)| addr == address)
                                {
                                    let Public(authority_discovery_key) = keys.authority_discovery;
                                    let discovery_record =
                                        DiscoveryRecord::with_authority_discovery_key(
                                            authority_discovery_key,
                                        );

                                    records.set_discovery_record(*auth_idx, discovery_record);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Fetch stash points
            let points = era_reward_points
                .as_ref()
                .and_then(|erp| {
                    erp.individual
                        .0
                        .iter()
                        .find(|(s, _)| s == stash)
                        .map(|(_, points)| *points)
                })
                .unwrap_or(0);

            let authority_record =
                AuthorityRecord::with_index_address_and_points(auth_idx, *stash, points);

            records.insert(stash, auth_idx, authority_record, None);

            // Find authority discovery key
            if let Some((_, keys)) = queued_keys.iter().find(|(addr, _)| addr == stash) {
                let Public(authority_discovery_key) = keys.authority_discovery;
                let discovery_record =
                    DiscoveryRecord::with_authority_discovery_key(authority_discovery_key);

                records.set_discovery_record(auth_idx, discovery_record);
            }
        }
    }
    // debug!("records {:?}", records);

    // Log records initialization duration time
    info!(
        "RC records initialized at #{} ({:?})",
        rc_block_number,
        start.elapsed()
    );

    Ok(())
}

/// Fetch validator points and track points collected per authority
async fn fetch_and_track_authority_points(
    at: &OnlineClientAtBlock<PolkadotConfig>,
    records: &mut Records,
    block_authority_index: AuthorityIndex,
    session_index: SessionIndex,
) -> Result<(), OnetError> {
    let validator_points_addr = relay_runtime::storage()
        .staking_ah_client()
        .validator_points();
    let mut iter = at.storage().iter(validator_points_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        let stash = get_account_id_from_storage_key(storage_resp.key_bytes().to_vec());
        let mut latest_points_collected: u32 = 0;
        if let Some(authority_record) =
            records.get_mut_authority_record_with_address(&stash, Some(EpochKey(session_index)))
        {
            if authority_record.address().is_some() {
                // Update authority current points and get the difference
                latest_points_collected =
                    authority_record.update_current_points(storage_resp.value().decode()?);
            }

            if let Some(authority_idx) = authority_record.authority_index() {
                // Get para_record for the same session
                if let Some(para_record) =
                    records.get_mut_para_record(authority_idx, Some(session_index))
                {
                    para_record.update_points(
                        latest_points_collected,
                        block_authority_index == authority_idx,
                    );
                }
            }
        }
    }

    Ok(())
}

/// Track authority votes per authority
fn track_authority_votes(
    records: &mut Records,
    backing_votes: &OnChainVotes,
    validator_groups: &ValidatorGroups,
    active_validator_indices: &ActiveValidatorIndices,
) -> Result<(), OnetError> {
    // ***********************************************************************
    // Track explicit/implicit/missed votes new approach since runtime 1000000
    // ***********************************************************************
    //
    // Iterate over each validator_groups and find if one of the members show up at backing.group_authorities
    // If yes, iterate again and increase implicit/explicit vote or increase missed vote if member is not present in backing.group_authorities
    // TODO: Edge case of all members missing from backing.group_authorities

    for (group_idx, group) in validator_groups.iter().enumerate() {
        // NOTE: authorities_present vec will contain the authorities present in a group where someone is missing
        let mut authorities_present = Vec::new();
        let mut para_id_flagged: Option<ParaId> = None;

        'outer: for ValidatorIndex(group_para_val_idx) in group {
            for (candidate_receipt, group_authorities) in
                backing_votes.backing_validators_per_candidate.iter()
            {
                // destructure para_id
                let Id(para_id) = candidate_receipt.descriptor.para_id;

                if let Some((_, vote)) = group_authorities
                    .iter()
                    .find(|(ValidatorIndex(para_idx), _)| *para_idx == *group_para_val_idx)
                {
                    // get authority index from active_validator_indices
                    if let Some(ValidatorIndex(auth_idx)) =
                        active_validator_indices.get(*group_para_val_idx as usize)
                    {
                        // NOTE: in case there are less backing authorities than the original group len it means that someone is missing.
                        // keep track of the ones present so that the ones missing could be identified later
                        if group_authorities.len() < group.len() {
                            authorities_present.push(*auth_idx);
                            para_id_flagged = Some(para_id);
                        }

                        // get para_record for the same on chain votes session
                        if let Some(para_record) =
                            records.get_mut_para_record(*auth_idx, Some(backing_votes.session))
                        {
                            match vote {
                                ValidityAttestation::Explicit(_) => {
                                    para_record.inc_explicit_votes(para_id);
                                }
                                ValidityAttestation::Implicit(_) => {
                                    para_record.inc_implicit_votes(para_id);
                                }
                            }
                        }
                    }
                    // assign current para_id to the group
                    records.update_para_id_by_group(
                        para_id,
                        u32::try_from(group_idx).unwrap(),
                        Some(backing_votes.session),
                    );
                    continue 'outer;
                }
            }
        }
        if !authorities_present.is_empty() {
            if let Some(para_id_flagged) = para_id_flagged {
                records.inc_missing_vote_for_the_missing_authorities(
                    authorities_present,
                    para_id_flagged,
                    u32::try_from(group_idx).unwrap(),
                    Some(backing_votes.session),
                );
            }
        }
    }
    Ok(())
}

/// Track initiated disputes per authority
fn track_disputes(
    records: &mut Records,
    backing_votes: &OnChainVotes,
    active_validator_indices: &ActiveValidatorIndices,
    block_number: BlockNumber,
) -> Result<(), OnetError> {
    for dispute_statement_set in backing_votes.disputes.iter() {
        for (statement, ValidatorIndex(para_idx), _) in dispute_statement_set.statements.iter() {
            match statement {
                DisputeStatement::Invalid(_) => {
                    if let Some(ValidatorIndex(auth_idx)) =
                        active_validator_indices.get(*para_idx as usize)
                    {
                        // Log stash address for the initiated dispute
                        if let Some(authority_record) =
                            records.get_mut_authority_record(*auth_idx, Some(backing_votes.session))
                        {
                            if let Some(stash) = authority_record.address() {
                                warn!(
                                    "Dispute initiated for stash: {} ({}) {:?}",
                                    stash, auth_idx, statement
                                );
                            }
                        }
                        // Get para_record for the same on chain votes session
                        if let Some(para_record) =
                            records.get_mut_para_record(*auth_idx, Some(backing_votes.session))
                        {
                            para_record.push_dispute(block_number, format!("{:?}", statement));
                        }
                    } else {
                        warn!("Dispute initiated at block {block_number} but authority record for para_idx: {para_idx} not found!");
                    }
                }
                _ => continue,
            }
        }
    }

    Ok(())
}

/// Fetch and track the core assigned to a para_id from para_inclusion.v1 storage
async fn fetch_and_track_core_assignments(
    at: &OnlineClientAtBlock<PolkadotConfig>,
    records: &mut Records,
    backing_votes: &OnChainVotes,
) -> Result<(), OnetError> {
    let paras_inclusion_addr = relay_runtime::storage().para_inclusion().v1();
    let mut iter = at.storage().iter(paras_inclusion_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        for candidate_pending_availability in storage_resp.value().decode()? {
            let CoreIndex(core_index) = candidate_pending_availability.core;
            let Id(para_id) = candidate_pending_availability.descriptor.para_id;

            records.update_core_by_para_id(para_id, core_index, Some(backing_votes.session));
        }
    }
    Ok(())
}

/// Fetch block extrinsics and track data availability per authority
async fn fetch_and_track_availability(
    at: &OnlineClientAtBlock<PolkadotConfig>,
    records: &mut Records,
    backing_votes: &OnChainVotes,
    active_validator_indices: &ActiveValidatorIndices,
    block_number: BlockNumber,
) -> Result<(), OnetError> {
    // NOTE: authorities_present vec will contain the authorities present in para_inherent.data.bitfields and it's useful
    // to increase unavailability to the authorities not present
    let mut authorities_present = Vec::new();
    let extrinsics = at.extrinsics().fetch().await?;
    for res in extrinsics.find::<Enter>() {
        let extrinsic = res?;
        for availability_bitfield in extrinsic.data.bitfields.iter() {
            // Note: availability_bitfield.validator_index is the index of the validator in the paras_shared.active_validator_indices
            let ValidatorIndex(para_idx) = &availability_bitfield.validator_index;

            if let Some(ValidatorIndex(auth_idx)) = active_validator_indices.get(*para_idx as usize)
            {
                // Get para_record for the same on chain votes session
                if let Some(para_record) =
                    records.get_mut_para_record(*auth_idx, Some(backing_votes.session))
                {
                    let AvailabilityBitfield(decoded_bits) = &availability_bitfield.payload;
                    if decoded_bits.as_bits().iter().any(|x| x) {
                        para_record.inc_availability();
                    } else {
                        para_record.push_unavailable_at(block_number);
                    }
                }
                // Keep track of the authorities that show up in para_inherent.data.bitfields
                authorities_present.push(*auth_idx);
            }
        }
    }
    // Also increase unavailability to the authorities that do not show up in para_inherent.data.bitfields
    if active_validator_indices.len() != authorities_present.len() {
        for ValidatorIndex(auth_idx) in active_validator_indices.iter() {
            if !authorities_present.contains(auth_idx) {
                if let Some(para_record) =
                    records.get_mut_para_record(*auth_idx, Some(backing_votes.session))
                {
                    para_record.push_unavailable_at(block_number);
                }
            }
        }
    }
    Ok(())
}

pub async fn track_records(
    rc_api: &OnlineClient<PolkadotConfig>,
    rc_rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    records: &mut Records,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
) -> Result<(), OnetError> {
    // Update records current block number
    records.set_relay_chain_block_number(rc_block_number);

    // Extract authority from the block header
    let block_authority_index = get_authority_index(rc_rpc, Some(rc_block_hash))
        .await?
        .ok_or_else(|| OnetError::from("Authority index not found"))?;

    let at_rc = rc_api.at_block(rc_block_hash).await?;

    // Fetch session index
    let session_index = super::storage::fetch_session_index(&at_rc).await?;

    // Track block authored
    if let Some(authority_record) =
        records.get_mut_authority_record(block_authority_index, Some(session_index))
    {
        authority_record.push_authored_block(rc_block_number);
    }

    // Fetch para validator groups
    let validator_groups = super::storage::fetch_validator_groups(&at_rc).await?;

    // Fetch para validator indices
    let active_validator_indices = super::storage::fetch_validator_indices(&at_rc).await?;

    // Fetch on chain votes
    let backing_votes = super::storage::fetch_on_chain_votes(&at_rc).await?;

    // Fetch and Track authority points
    fetch_and_track_authority_points(&at_rc, records, block_authority_index, session_index).await?;

    // Track authority votes
    track_authority_votes(
        records,
        &backing_votes,
        &validator_groups,
        &active_validator_indices,
    )?;

    // Track disputes
    track_disputes(
        records,
        &backing_votes,
        &active_validator_indices,
        rc_block_number,
    )?;

    // Fetch and Track core assignments
    fetch_and_track_core_assignments(&at_rc, records, &backing_votes).await?;

    // Fetch and Track availability
    fetch_and_track_availability(
        &at_rc,
        records,
        &backing_votes,
        &active_validator_indices,
        rc_block_number,
    )
    .await?;

    debug!("records {:?}", records);

    Ok(())
}

pub async fn run_val_perf_report(
    era_index: EraIndex,
    epoch_index: EpochIndex,
    records: &Records,
    subscribers: &Subscribers,
) -> Result<(), OnetError> {
    let onet = Onet::shared().await;
    let api = onet.client().clone();
    let at_people = onet.people_client().at_current_block().await?;

    let network = Network::load(onet.rpc()).await?;
    // Set era/session details
    let start_block = records
        .start_block(Some(EpochKey(epoch_index)))
        .unwrap_or(&0);
    let end_block = records.end_block(Some(EpochKey(epoch_index))).unwrap_or(&0);
    let metadata = ReportMetadata {
        active_era_index: era_index,
        current_session_index: epoch_index,
        blocks_interval: Some((*start_block, *end_block)),
        ..Default::default()
    };

    // Fetch parachains list
    // TODO: get parachains names
    let mut parachains: Vec<ParaId> = Vec::new();
    let parachains_addr = relay_runtime::storage().paras().parachains();
    if let Some(paras) = api
        .at_current_block()
        .await?
        .storage()
        .try_fetch(parachains_addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
    {
        for Id(para_id) in paras {
            parachains.push(para_id);
        }
    }

    // Populate map to get group authority ranks
    let mut group_authorities_by_points_map: BTreeMap<u32, Points> = BTreeMap::new();
    // Populate vec to get all para authority ranks
    let mut para_authorities_by_points = Vec::<(AuthorityIndex, Points)>::new();

    if let Some(authorities) = records.get_authorities(Some(EpochKey(epoch_index))) {
        for authority_idx in authorities.iter() {
            if let Some(para_record) =
                records.get_para_record(*authority_idx, Some(EpochKey(epoch_index)))
            {
                if let Some(group_idx) = para_record.group() {
                    if let Some(authority_record) =
                        records.get_authority_record(*authority_idx, Some(EpochKey(epoch_index)))
                    {
                        let ga = group_authorities_by_points_map
                            .entry(group_idx)
                            .or_insert(authority_record.points());
                        *ga += authority_record.points();
                        // push into para_authorities_by_points
                        para_authorities_by_points.push((
                            authority_record.authority_index().unwrap(),
                            authority_record.points(),
                        ));
                    }
                }
            }
        }
    }

    // Convert map to vec
    let group_authorities_by_points = Vec::from_iter(group_authorities_by_points_map);

    // Prepare data for each validator subscriber
    if let Some(subs) = subscribers.get(Some(EpochKey(epoch_index))) {
        for (stash, user_id, param) in subs.iter() {
            let mut validator = Validator::new(*stash);
            validator.name = get_display_name(&at_people, stash).await?;
            let mut data = RawDataPara {
                network: network.clone(),
                meta: metadata.clone(),
                report_type: ReportType::Validator(param.clone()),
                is_first_record: records.is_first_epoch(epoch_index),
                parachains: parachains.clone(),
                validator,
                authority_record: None,
                para_record: None,
                peers: Vec::new(),
                para_validator_rank: None,
                group_rank: None,
            };

            if let Some(authority_record) =
                records.get_authority_record_with_address(stash, Some(EpochKey(epoch_index)))
            {
                data.authority_record = Some(authority_record.clone());

                if let Some(para_record) =
                    records.get_para_record_with_address(stash, Some(EpochKey(epoch_index)))
                {
                    data.para_record = Some(para_record.clone());

                    // Get para validator rank position
                    data.para_validator_rank = Some((
                        position(
                            authority_record.authority_index().unwrap(),
                            group_by_points(para_authorities_by_points.clone()),
                        )
                        .unwrap_or_default(),
                        para_authorities_by_points.len(),
                    ));

                    // Get group_rank position
                    data.group_rank = Some((
                        position(
                            para_record.group().unwrap(),
                            group_by_points(group_authorities_by_points.clone()),
                        )
                        .unwrap_or_default(),
                        group_authorities_by_points.len(),
                    ));

                    // Collect peers information
                    for peer_authority_index in para_record.peers().iter() {
                        if let Some(peer_authority_record) = records.get_authority_record(
                            *peer_authority_index,
                            Some(EpochKey(epoch_index)),
                        ) {
                            if let Some(peer_stash) = peer_authority_record.address() {
                                let peer_name = get_display_name(&at_people, peer_stash).await?;

                                if let Some(peer_para_record) = records.get_para_record(
                                    *peer_authority_index,
                                    Some(EpochKey(epoch_index)),
                                ) {
                                    data.peers.push((
                                        peer_name,
                                        peer_authority_record.clone(),
                                        peer_para_record.clone(),
                                    ))
                                }
                            }
                        }
                    }

                    // Send report only if para records available
                    let report = Report::from(data);

                    onet.matrix()
                        .send_private_message(
                            user_id,
                            &report.message(),
                            Some(&report.formatted_message()),
                        )
                        .await?;
                    // NOTE: To not overflow matrix with messages just send maximum 2 per second
                    thread::sleep(time::Duration::from_millis(500));
                }
            }
        }
    }

    Ok(())
}

pub async fn run_groups_report(
    era_index: EraIndex,
    epoch_index: EpochIndex,
    records: &Records,
) -> Result<(), OnetError> {
    let onet = Onet::shared().await;
    let _client = onet.client();
    let at_people = onet.people_client().at_current_block().await?;

    let network = Network::load(onet.rpc()).await?;

    // Set era/session details
    let start_block = records
        .start_block(Some(EpochKey(epoch_index)))
        .unwrap_or(&0);
    let end_block = records.end_block(Some(EpochKey(epoch_index))).unwrap_or(&0);
    let metadata = ReportMetadata {
        active_era_index: era_index,
        current_session_index: epoch_index,
        blocks_interval: Some((*start_block, *end_block)),
        ..Default::default()
    };

    // Populate some maps to get ranks
    let mut group_authorities_map: BTreeMap<u32, Vec<(AuthorityRecord, ParaRecord, String)>> =
        BTreeMap::new();

    if let Some(authorities) = records.get_authorities(Some(EpochKey(epoch_index))) {
        for authority_idx in authorities.iter() {
            if let Some(para_record) =
                records.get_para_record(*authority_idx, Some(EpochKey(epoch_index)))
            {
                if let Some(group_idx) = para_record.group() {
                    if let Some(authority_record) =
                        records.get_authority_record(*authority_idx, Some(EpochKey(epoch_index)))
                    {
                        if let Some(stash) = authority_record.address() {
                            // get validator name
                            let name = get_display_name(&at_people, stash).await?;

                            //
                            let auths = group_authorities_map.entry(group_idx).or_default();
                            auths.push((authority_record.clone(), para_record.clone(), name));
                            auths.sort_by_key(|(a, _, _)| std::cmp::Reverse(a.points()));
                            // auths.sort_by(|(a, _, _), (b, _, _)| {
                            //     b.para_points().cmp(&a.para_points())
                            // });
                        }
                    }
                }
            }
        }
    }

    // Convert map to vec and sort group by points
    let mut group_authorities_sorted = Vec::from_iter(group_authorities_map);
    group_authorities_sorted.sort_by(|(_, a), (_, b)| {
        b.iter()
            .map(|x| x.0.para_points())
            .sum::<Points>()
            .cmp(&a.iter().map(|x| x.0.para_points()).sum::<Points>())
    });

    let data = RawDataGroup {
        network: network.clone(),
        meta: metadata.clone(),
        report_type: ReportType::Groups,
        is_first_record: records.is_first_epoch(epoch_index),
        groups: group_authorities_sorted.clone(),
    };

    let report = Report::from(data);

    if let Ok(subs) = get_subscribers_by_epoch(ReportType::Groups, Some(epoch_index)) {
        for user_id in subs.iter() {
            onet.matrix()
                .send_private_message(
                    user_id,
                    &report.message(),
                    Some(&report.formatted_message()),
                )
                .await?;
            // NOTE: To not overflow matrix with messages just send maximum 2 per second
            thread::sleep(time::Duration::from_millis(500));
        }
    }

    Ok(())
}

pub async fn run_parachains_report(
    era_index: EraIndex,
    epoch_index: EpochIndex,
    records: &Records,
) -> Result<(), OnetError> {
    let onet = Onet::shared().await;

    let network = Network::load(onet.rpc()).await?;

    // Set era/session details
    let start_block = records
        .start_block(Some(EpochKey(epoch_index)))
        .unwrap_or(&0);
    let end_block = records.end_block(Some(EpochKey(epoch_index))).unwrap_or(&0);
    let metadata = ReportMetadata {
        active_era_index: era_index,
        current_session_index: epoch_index,
        blocks_interval: Some((*start_block, *end_block)),
        ..Default::default()
    };

    // Populate some maps to get ranks
    let mut parachains_map: BTreeMap<ParaId, ParaStats> = BTreeMap::new();

    if let Some(authorities) = records.get_authorities(Some(EpochKey(epoch_index))) {
        for authority_idx in authorities.iter() {
            if let Some(para_record) =
                records.get_para_record(*authority_idx, Some(EpochKey(epoch_index)))
            {
                for (para_id, stats) in para_record.para_stats().iter() {
                    let s = parachains_map.entry(*para_id).or_default();
                    s.implicit_votes += stats.implicit_votes();
                    s.explicit_votes += stats.explicit_votes();
                    s.missed_votes += stats.missed_votes();
                    s.core_assignments += stats.core_assignments();
                    s.authored_blocks += stats.authored_blocks();
                    s.points += stats.points();
                }
            }
        }
    }

    // Convert map to vec and sort group by points
    let mut parachains_sorted = Vec::from_iter(parachains_map);
    parachains_sorted.sort_by_key(|(_, a)| std::cmp::Reverse(a.para_points()));

    let data = RawDataParachains {
        network: network.clone(),
        meta: metadata.clone(),
        report_type: ReportType::Parachains,
        is_first_record: records.is_first_epoch(epoch_index),
        parachains: parachains_sorted.clone(),
    };

    // Send report only if para records available
    let report = Report::from(data);

    if let Ok(subs) = get_subscribers_by_epoch(ReportType::Parachains, Some(epoch_index)) {
        for user_id in subs.iter() {
            onet.matrix()
                .send_private_message(
                    user_id,
                    &report.message(),
                    Some(&report.formatted_message()),
                )
                .await?;
            // NOTE: To not overflow matrix with messages just send maximum 2 per second
            thread::sleep(time::Duration::from_millis(500));
        }
    }

    Ok(())
}

pub async fn try_run_network_report(
    era_index: EraIndex,
    records: &Records,
    is_loading: bool,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if config.matrix_disabled || config.matrix_network_report_disabled || is_loading {
        return Ok(());
    }
    if records.total_full_epochs() == 0 {
        warn!("No full sessions yet to run the network report.");
        return Ok(());
    }
    let records_cloned = records.clone();
    async_std::task::spawn(async move {
        if let Err(e) = run_network_report(era_index, &records_cloned).await {
            error!("try_run_network_report error: {:?}", e);
        }
    });

    Ok(())
}

pub async fn run_network_report(
    active_era_index: EraIndex,
    records: &Records,
) -> Result<(), OnetError> {
    let onet = Onet::shared().await;
    let config = CONFIG.clone();
    let rc_api = onet.relay_client().clone();
    let rc_rpc = onet.relay_rpc().clone();
    let ah_api = onet.asset_hub_client();

    let network = Network::load(onet.rpc()).await?;

    // Note: the network report is triggered when a session is rotated, or previous era paid;
    // At this points records must have been already actualized with the new session authorities,
    // and we want the report to be based on the previous eras, so we get the previous session index
    // stored in the records and the last block hash of the previous session
    let current_session_index = records.current_epoch() - 1;

    // Get the last block number of the previous session from records
    let Some(rc_block_number) = records.end_block(Some(EpochKey(current_session_index))) else {
        return Err(OnetError::from(format!(
            "Last block number not available for session {current_session_index}"
        )));
    };

    let rc_block_hash = try_fetch_relay_chain_block_hash(&rc_rpc, *rc_block_number).await?;

    let ah_block_hash =
        fetch_asset_hub_block_hash_from_relay_chain(&onet, *rc_block_number, rc_block_hash).await?;
    let at = ah_api.at_block(ah_block_hash).await?;

    // Fetch active era total stake
    let active_era_total_stake = fetch_eras_total_stake(&at, active_era_index).await?;

    // Set era/session details
    let metadata = ReportMetadata {
        active_era_index,
        current_session_index,
        active_era_total_stake,
        ..Default::default()
    };

    let mut validators: Validators = Vec::new();

    // Load TVP stashes
    let tvp_stashes: Vec<AccountId32> = if onet.runtime().is_dn_supported() {
        try_fetch_stashes_from_remote_url(false, None).await?
    } else {
        Vec::new()
    };

    // Fetch authorities
    let authorities =
        super::storage::fetch_authorities(&rc_api.at_block(rc_block_hash).await?).await?;

    // Fetch all validators
    let validators_addr = asset_hub_runtime::storage().staking().validators();
    let at_people = onet.people_client().at_current_block().await?;
    let mut iter = at.storage().iter(validators_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        let stash = get_account_id_from_storage_key(storage_resp.key_bytes().to_vec());
        let prefs = storage_resp.value().decode()?;
        let mut v = Validator::new(stash);
        if prefs.commission != Perbill(1000000000) {
            if !tvp_stashes.contains(&stash) {
                v.subset = Subset::NONTVP;
            } else {
                v.subset = Subset::TVP;
            }
        } else {
            v.subset = Subset::C100;
        }
        // Commisssion
        let Perbill(commission) = prefs.commission;
        v.commission = commission as f64 / 1_000_000_000.0_f64;
        // Check if validator is in active set
        v.is_active = authorities.contains(&stash);

        // Fetch own stake
        v.own_stake = fetch_own_stake_via_stash(&at, &stash).await?;

        // Get performance data from all eras available
        if let Some(((active_epochs, authored_blocks, mut pattern), para_data)) =
            records.get_data_from_all_full_epochs(&stash)
        {
            v.active_epochs = active_epochs;
            v.authored_blocks = authored_blocks;
            v.pattern.append(&mut pattern);
            if let Some((
                para_epochs,
                para_points,
                explicit_votes,
                implicit_votes,
                missed_votes,
                core_assignments,
                bitfields_availability,
                bitfields_unavailability,
            )) = para_data
            {
                // Note: If Para data exists than get node identity to be visible in the report
                v.name = get_display_name(&at_people, &stash).await?;
                //
                v.para_epochs = para_epochs;
                v.explicit_votes = explicit_votes;
                v.implicit_votes = implicit_votes;
                v.missed_votes = missed_votes;
                v.core_assignments = core_assignments;
                if explicit_votes + implicit_votes + missed_votes > 0 {
                    let mvr = missed_votes as f64
                        / (explicit_votes + implicit_votes + missed_votes) as f64;
                    v.missed_ratio = Some(mvr);
                }
                if bitfields_availability + bitfields_unavailability > 0 {
                    let bar = bitfields_availability as f64
                        / (bitfields_availability + bitfields_unavailability) as f64;
                    v.bitfields_availability_ratio = Some(bar);
                }
                if para_epochs >= 1 {
                    v.avg_para_points = para_points / para_epochs;
                }
            }
        }

        //
        validators.push(v);
    }

    // Collect era points for maximum_history_eras
    let start_era_index = active_era_index - config.maximum_history_eras;
    for era_index in start_era_index..active_era_index {
        // Fetch Era reward points
        let era_reward_points = fetch_era_reward_points(&at, era_index).await?;
        if let Some(erp) = era_reward_points {
            for (stash, points) in erp.individual.0.iter() {
                validators
                    .iter_mut()
                    .filter(|v| v.stash == *stash)
                    .for_each(|v| {
                        v.maximum_history_total_eras += 1;
                        v.maximum_history_total_points += points;
                    });
            }
        }
    }

    // Calculate a score based on the formula
    // SCORE_1 = (1-MVR)*0.50 + BAR*0.25 + ((AVG_PV_POINTS - MIN_AVG_POINTS)/(MAX_AVG_PV_POINTS-MIN_AVG_PV_POINTS))*0.18 + (PV_SESSIONS/TOTAL_SESSIONS)*0.07
    // SCORE_2 = SCORE*0.25 + (1-COMMISSION)*0.75

    // Normalize avg_para_points
    let avg_para_points: Vec<u32> = validators
        .iter()
        .filter(|v| v.para_epochs >= 1 && v.missed_ratio.is_some())
        .map(|v| v.avg_para_points)
        .collect();
    let max = avg_para_points.iter().max().unwrap_or(&0);
    let min = avg_para_points.iter().min().unwrap_or(&0);

    // Log maximum and minimum as it's useful to debug the repart score if nedeed
    info!(
        "Avg. para_points max: {} min: {} for the last {} sessions.",
        max,
        min,
        records.total_full_epochs()
    );

    validators
        .iter_mut()
        .filter(|v| v.para_epochs >= 1 && v.missed_ratio.is_some())
        .for_each(|v| {
            let score = if max - min > 0 {
                (1.0_f64 - v.missed_ratio.unwrap_or_default()) * 0.50_f64
                    + v.bitfields_availability_ratio.unwrap_or_default() * 0.25_f64
                    + ((v.avg_para_points as f64 - *min as f64) / (*max as f64 - *min as f64))
                        * 0.18_f64
                    + (v.para_epochs as f64 / records.total_full_epochs() as f64) * 0.07_f64
            } else {
                0.0_f64
            };
            v.score = score;
            v.commission_score = score * 0.25 + (1.0 - v.commission) * 0.75;
        });

    debug!("validators {:?}", validators);

    // Count TVP validators
    let tvp_validators_total = validators
        .iter()
        .filter(|v| v.subset == Subset::TVP && v.para_epochs >= 1 && v.missed_ratio.is_some())
        .count();

    if tvp_validators_total > 0 {
        // Network report data
        let data = RawData {
            network: network.clone(),
            meta: metadata.clone(),
            validators: validators.clone(),
            records_total_full_epochs: records.total_full_epochs(),
        };

        let report = Report::from(data.clone());
        onet.matrix()
            .send_public_message(&report.message(), Some(&report.formatted_message()))
            .await?;

        // Trigger callout message to public rooms at the rate defined in config
        let r = current_session_index as f64 % config.matrix_callout_epoch_rate as f64;
        if r == 0.0_f64 {
            let callout = Report::callout(data);
            onet.matrix()
                .send_callout_message(&callout.message(), Some(&callout.formatted_message()))
                .await?;
        }

        // ---- Validators Performance Ranking Report data ----

        // Set era/session details
        let start_epoch = current_session_index - records.total_full_epochs();
        if let Some(start_era) = records.get_era_index(Some(start_epoch)) {
            let start_block = records
                .start_block(Some(EpochKey(start_epoch)))
                .unwrap_or(&0);

            let end_epoch = current_session_index - 1;
            if let Some(end_era) = records.get_era_index(Some(end_epoch)) {
                let end_block = records
                    .end_block(Some(EpochKey(current_session_index - 1)))
                    .unwrap_or(&0);
                let metadata = ReportMetadata {
                    interval: Some(((*start_era, start_epoch), (*end_era, end_epoch))),
                    blocks_interval: Some((*start_block, *end_block)),
                    ..Default::default()
                };

                let data = RawDataRank {
                    network: network.clone(),
                    meta: metadata.clone(),
                    report_type: ReportType::Insights,
                    validators: validators.clone(),
                    records_total_full_epochs: records.total_full_epochs(),
                };

                let report = Report::from(data);

                // Save file
                let filename = format!(
                    "onet_{}_{}{}_{}{}.txt.gz",
                    config.chain_name.to_lowercase(),
                    start_era,
                    start_epoch,
                    end_era,
                    end_epoch
                );
                report.save(&filename)?;

                // Get upload file and send message DM
                let path_filename = format!("{}{}", config.data_path, filename);
                let file_size = fs::metadata(&path_filename)?.len();

                if let Some(url) = onet.matrix().upload_file(&path_filename)? {
                    if let Ok(subs) = get_subscribers_by_epoch(ReportType::Insights, None) {
                        for user_id in subs.iter() {
                            onet.matrix()
                                .send_private_file(
                                    user_id,
                                    &filename,
                                    &url,
                                    Some(FileInfo::with_size(file_size)),
                                )
                                .await?;
                            // NOTE: To not overflow matrix with messages just send maximum 2 per second
                            thread::sleep(time::Duration::from_millis(500));
                        }
                    }
                }
            }
        }

        // Trigger nomination at the rate defined in config
        if config.pools_enabled
            && (current_session_index as f64 % config.pools_nominate_rate as f64)
                == config.epoch_rate_threshold as f64
        {
            if records.total_full_epochs() >= config.pools_minimum_sessions {
                match try_run_nomination(&onet, records, validators).await {
                    Ok(message) => {
                        onet.matrix()
                            .send_public_message(&message, Some(&message))
                            .await?;
                    }
                    Err(e) => error!("{}", e),
                }
            } else {
                warn!(
                        "Only {} full sessions recorded, at least {} are needed to trigger a nomination.",
                        records.total_full_epochs(),
                        config.pools_minimum_sessions
                    );
            }
        }
    } else {
        let message = format!(
            "💤 Skipping Network Report for {} // {} due to the status of the TVP validators not being successfully obtained.",
                network.name,
                metadata.active_era_index,
        );
        onet.matrix()
            .send_public_message(&message, Some(&message))
            .await?;
    }

    Ok(())
}

fn define_first_pool_call(
    validators: &mut Vec<&Validator>,
    maximum_nominations: Option<u32>,
) -> Result<AssetHubCall, OnetError> {
    let config = CONFIG.clone();
    let pool_id = config.pool_id_1;
    if pool_id == 0 {
        return Err(OnetError::PoolError(format!(
            "Nomination Pool ID {} not defined.",
            pool_id
        )));
    }

    if !validators.is_empty() {
        // Sort validators by score for Pool 1
        validators.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());

        // Limit maximum nomination candidates to be included in the call
        let max: usize = if let Some(max) = maximum_nominations {
            if validators.len() as u32 > max {
                usize::try_from(max).unwrap()
            } else {
                validators.len()
            }
        } else {
            if validators.len() as u32 > config.pools_maximum_nominations {
                usize::try_from(config.pools_maximum_nominations).unwrap()
            } else {
                validators.len()
            }
        };

        validators.truncate(max);

        let nominees = validators
            .iter()
            .map(|v| v.stash)
            .collect::<Vec<AccountId32>>();

        // Load featured stashes
        let stashes: Vec<String> = config.pools_featured_nominees;
        info!(
            "{} featured nominees loaded from 'config.pools_featured_nominees'",
            stashes.len()
        );

        let mut accounts: Vec<AccountId32> = stashes
            .iter()
            .map(|s| AccountId32::from_str(s).unwrap())
            .collect();

        accounts.extend(nominees);
        accounts.truncate(max);

        // Define call
        let call = AssetHubCall::NominationPools(NominationPoolsCall::nominate {
            pool_id,
            validators: accounts,
        });
        return Ok(call);
    }
    Err(OnetError::PoolError(format!(
        "Call for nomination pool {} could not be defined since there are No validators to select",
        pool_id
    )))
}

fn define_second_pool_call(
    validators: &mut Vec<&Validator>,
    maximum_nominations: Option<u32>,
) -> Result<AssetHubCall, OnetError> {
    let config = CONFIG.clone();
    let pool_id = config.pool_id_2;
    if pool_id == 0 {
        return Err(OnetError::PoolError(format!(
            "Nomination Pool ID {} not defined.",
            pool_id
        )));
    }

    if !validators.is_empty() {
        // Sort validators by score for Pool 1
        validators.sort_by(|a, b| b.commission_score.partial_cmp(&a.commission_score).unwrap());

        // Limit maximum nomination candidates to be included in the call
        let max: usize = if let Some(max) = maximum_nominations {
            if validators.len() as u32 > max {
                usize::try_from(max).unwrap()
            } else {
                validators.len()
            }
        } else {
            if validators.len() as u32 > config.pools_maximum_nominations {
                usize::try_from(config.pools_maximum_nominations).unwrap()
            } else {
                validators.len()
            }
        };

        validators.truncate(max);

        let accounts = validators
            .iter()
            .map(|v| v.stash)
            .collect::<Vec<AccountId32>>();

        // Define call
        let call = AssetHubCall::NominationPools(NominationPoolsCall::nominate {
            pool_id,
            validators: accounts,
        });
        return Ok(call);
    }
    Err(OnetError::PoolError(format!(
        "Call for nomination pool {} could not be defined since there are No validators to select",
        pool_id
    )))
}

// DEPRECATED: Being left here for now as comments for future reference/use

// * APR is the annualized average of all stashes from the last X eras.
// pub async fn _calculate_apr_from_stashes(
//     onet: &Onet,
//     stashes: Vec<AccountId32>,
//     block_hash: H256,
// ) -> Result<f64, OnetError> {
//     let start = Instant::now();
//     let api = onet.client().clone();
//     let config = CONFIG.clone();

//     // Fetch active era index
//     let active_era_addr = relay_runtime::storage().staking().active_era();
//     let active_era_index = match api.storage().at(block_hash).fetch(&active_era_addr).await? {
//         Some(info) => info.index,
//         None => return Err("Active era not defined".into()),
//     };

//     let mut total_eras: u128 = 0;
//     let mut total_points: u128 = 0;
//     let mut total_reward: u128 = 0;
//     let mut nominees_total_eras: u128 = 0;
//     let mut nominees_total_points: u128 = 0;
//     let mut nominees_total_stake: u128 = 0;
//     let mut nominees_total_commission: u128 = 0;

//     // Collect stash commission
//     for stash in stashes.iter() {
//         let validator_addr = relay_runtime::storage().staking().validators(stash);
//         if let Some(validator) = api.storage().at(block_hash).fetch(&validator_addr).await? {
//             let Perbill(commission) = validator.commission;
//             nominees_total_commission += commission as u128;
//         }
//     }

//     // Collect chain data for maximum_history_eras
//     // let start_era_index = active_era_index - config.maximum_history_eras;
//     let start_era_index = active_era_index - 84;
//     for era_index in start_era_index..active_era_index {
//         // Fetch Era reward points
//         let era_reward_points_addr = relay_runtime::storage()
//             .staking()
//             .eras_reward_points(&era_index);
//         if let Some(era_reward_points) = api
//             .storage()
//             .at(block_hash)
//             .fetch(&era_reward_points_addr)
//             .await?
//         {
//             for (stash, points) in era_reward_points.individual.iter() {
//                 if stashes.contains(stash) {
//                     nominees_total_eras += 1;
//                     nominees_total_points += *points as u128;

//                     // Fetch Era stakers
//                     let eras_stakers_addr = relay_runtime::storage()
//                         .staking()
//                         .eras_stakers(&era_index, stash);
//                     if let Some(eras_stakers) = api
//                         .storage()
//                         .at(block_hash)
//                         .fetch(&eras_stakers_addr)
//                         .await?
//                     {
//                         nominees_total_stake += eras_stakers.total;
//                     }
//                 }
//             }
//             total_points += era_reward_points.total as u128;
//             total_eras += 1;

//             // Fetch Era validator reward
//             let eras_validator_reward_addr = relay_runtime::storage()
//                 .staking()
//                 .eras_validator_reward(&era_index);
//             if let Some(eras_validator_reward) = api
//                 .storage()
//                 .at(block_hash)
//                 .fetch(&eras_validator_reward_addr)
//                 .await?
//             {
//                 total_reward += eras_validator_reward;
//             }
//         }
//     }

//     debug!(
//         "nominees_total_eras: {} nominees_total_points: {} nominees_total_stake: {}",
//         nominees_total_eras, nominees_total_points, nominees_total_stake
//     );
//     debug!(
//         "total_eras: {} total_points: {} total_reward: {}",
//         total_eras, total_points, total_reward
//     );

//     if nominees_total_eras > 0 {
//         let avg_points_per_nominee_per_era = nominees_total_points / nominees_total_eras;
//         debug!(
//             "avg_points_per_nominee_per_era: {}",
//             avg_points_per_nominee_per_era
//         );
//         let avg_stake_per_nominee_per_era = nominees_total_stake / nominees_total_eras;
//         debug!(
//             "avg_stake_per_nominee_per_era: {}",
//             avg_stake_per_nominee_per_era
//         );
//         let avg_reward_per_era = total_reward / total_eras;
//         debug!("avg_reward_per_era: {}", avg_reward_per_era);
//         let avg_points_per_era = total_points / total_eras;
//         debug!("avg_points_per_era: {}", avg_points_per_era);

//         let avg_reward_per_nominee_per_era =
//             (avg_points_per_nominee_per_era * avg_reward_per_era) / avg_points_per_era;
//         debug!(
//             "avg_reward_per_nominee_per_era: {}",
//             avg_reward_per_nominee_per_era
//         );

//         let avg_commission_per_nominee = nominees_total_commission / stashes.len() as u128;
//         debug!("avg_commission_per_nominee: {}", avg_commission_per_nominee);

//         let commission = avg_commission_per_nominee as f64 / 1_000_000_000.0_f64;
//         let apr: f64 = (avg_reward_per_nominee_per_era as f64 * (1.0 - commission))
//             * (1.0 / avg_stake_per_nominee_per_era as f64)
//             * config.eras_per_day as f64
//             * 365.0;
//         debug!("APR: {} calculated ({:?})", apr, start.elapsed());
//         Ok(apr)
//     } else {
//         Ok(0.0_f64)
//     }
// }

// ***************************************
// NOMINATION POOLS ON ASSET HUB
//  ***************************************
pub async fn try_run_cache_nomination_pools(
    epoch_index: EpochIndex,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if config.cache_writer_enabled && config.pools_enabled {
        async_std::task::spawn(async move {
            if let Err(e) =
                cache_nomination_pools(epoch_index, ah_block_number, ah_block_hash).await
            {
                error!("cache_nomination_pools error: {:?}", e);
            }
        });

        async_std::task::spawn(async move {
            if let Err(e) =
                cache_nomination_pools_stats(epoch_index, ah_block_number, ah_block_hash).await
            {
                error!("cache_nomination_pools_stats error: {:?}", e);
            }
        });

        // NOTE: network_report is issued every era we could use the same config to cache nomination pools APR
        // but since the APR is based on the current nominees and these can be changed within the session
        // we calculate the APR every new session for now
        async_std::task::spawn(async move {
            if let Err(e) =
                cache_nomination_pools_nominees(epoch_index, ah_block_number, ah_block_hash).await
            {
                error!("cache_nomination_pools_nominees error: {:?}", e);
            }
        });
    }
    Ok(())
}

pub async fn try_run_cache_nomination_pools_stats(
    epoch_index: EpochIndex,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if !config.cache_writer_enabled || !config.pools_enabled {
        return Ok(());
    }

    // Collect nomination stats every `pools_stats_cache_block_interval` AH blocks.
    // Note: cache_nomination_pools_stats can take over a minute to run against a large
    // pool set, so too short an interval here causes overlapping in-flight runs, each
    // opening fresh RPC connections.
    if ah_block_number.is_multiple_of(config.pools_stats_cache_block_interval) {
        async_std::task::spawn(async move {
            if let Err(e) =
                cache_nomination_pools_stats(epoch_index, ah_block_number, ah_block_hash).await
            {
                error!("cache_nomination_pools_stats error: {:?}", e);
            }
        });
    }
    Ok(())
}

pub async fn cache_nomination_pools(
    epoch_index: EpochIndex,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let start = Instant::now();
    let onet = Onet::shared().await;
    let ah_api = onet.asset_hub_client();
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let at_people = onet.people_client().at_current_block().await?;
    let at = ah_api.at_block(ah_block_hash).await?;

    let last_pool_id = fetch_last_pool_id(&at).await?;

    let mut some_pool = Some(1);
    while let Some(pool_id) = some_pool {
        if pool_id > last_pool_id {
            some_pool = None;
        } else {
            // Verify if pool is valid
            match fetch_bonded_pools(&at, pool_id).await {
                Ok(bonded) => {
                    let metadata = fetch_pool_metadata(&at, pool_id).await?;
                    let BoundedVec(metadata) = metadata;
                    let metadata = bytes_to_str(metadata);
                    let mut pool = Pool::with_id_and_metadata(pool_id, metadata.clone());

                    let state = match bonded.state {
                        PoolState::Blocked => onet_pools::PoolState::Blocked,
                        PoolState::Destroying => onet_pools::PoolState::Destroying,
                        _ => onet_pools::PoolState::Open,
                    };
                    pool.state = state;

                    // assign roles
                    let mut depositor = Account::with_address(bonded.roles.depositor);
                    depositor.identity =
                        get_identity(&at_people, &bonded.roles.depositor, None).await?;
                    let root = if let Some(root) = bonded.roles.root {
                        let mut root_acc = Account::with_address(root);
                        root_acc.identity = get_identity(&at_people, &root, None).await?;
                        Some(root_acc)
                    } else {
                        None
                    };
                    let nominator = if let Some(acc) = bonded.roles.nominator {
                        let mut nominator = Account::with_address(acc);
                        nominator.identity = get_identity(&at_people, &acc, None).await?;
                        Some(nominator)
                    } else {
                        None
                    };
                    let state_toggler = if let Some(acc) = bonded.roles.bouncer {
                        let mut state_toggler = Account::with_address(acc);
                        state_toggler.identity = get_identity(&at_people, &acc, None).await?;
                        Some(state_toggler)
                    } else {
                        None
                    };

                    pool.roles = Some(Roles::with(depositor, root, nominator, state_toggler));
                    pool.block_number = ah_block_number;

                    cache_nomination_pool(&mut cache, &config, &pool, pool_id, epoch_index).await?;
                }
                Err(e) => debug!("{:?} {}", {}, e),
            }

            some_pool = Some(pool_id + 1);
        }
    }

    // Log cache processed duration time
    info!(
        "AH Pools status cached #{} ({:?})",
        ah_block_number,
        start.elapsed()
    );

    Ok(())
}

pub async fn cache_nomination_pools_stats(
    epoch_index: EpochIndex,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let start = Instant::now();
    let onet = Onet::shared().await;
    let ah_api = onet.asset_hub_client();
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let at = ah_api.at_block(ah_block_hash).await?;

    let last_pool_id = fetch_last_pool_id(&at).await?;

    let mut some_pool = Some(1);
    while let Some(pool_id) = some_pool {
        if pool_id > last_pool_id {
            some_pool = None;
        } else {
            // Verify if pool is valid
            match fetch_bonded_pools(&at, pool_id).await {
                Ok(bonded) => {
                    let mut pool_stats = PoolStats::new();
                    pool_stats.block_number = ah_block_number;

                    pool_stats.points = bonded.points;
                    pool_stats.member_counter = bonded.member_counter;

                    // fetch pool stash account staked amount from staking pallet
                    let stash_account = nomination_pool_account(AccountType::Bonded, pool_id);

                    let staking_ledger = fetch_ledger_from_controller(&at, &stash_account).await?;
                    pool_stats.staked = staking_ledger.active;
                    pool_stats.unbonding = staking_ledger.total - staking_ledger.active;

                    // fetch pool reward account free amount
                    let stash_account = nomination_pool_account(AccountType::Reward, pool_id);
                    let account_info = fetch_account_info(&at, stash_account).await?;
                    pool_stats.reward = account_info.data.free;

                    cache_nomination_pool_stats(
                        &mut cache,
                        &config,
                        &pool_stats,
                        pool_id,
                        epoch_index,
                    )
                    .await?;
                }
                Err(e) => debug!("{:?} {}", {}, e),
            }

            some_pool = Some(pool_id + 1);
        }
    }
    // Log cache processed duration time
    info!(
        "AH Pools stats cached #{} ({:?})",
        ah_block_number,
        start.elapsed()
    );

    Ok(())
}

pub async fn cache_nomination_pools_nominees(
    epoch_index: EpochIndex,
    ah_block_number: BlockNumber,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    let start = Instant::now();
    let onet = Onet::shared().await;
    let ah_api = onet.asset_hub_client();
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let at = ah_api.at_block(ah_block_hash).await?;

    // fetch last pool id
    let last_pool_id = fetch_last_pool_id(&at).await?;

    let active_era_info = fetch_active_era_info(&at).await?;
    let era_index = active_era_info.index;

    let mut some_pool = Some(1);
    while let Some(pool_id) = some_pool {
        if pool_id > last_pool_id {
            some_pool = None;
        } else {
            // Verify if pool is valid
            match fetch_bonded_pools(&at, pool_id).await {
                Ok(_) => {
                    let mut pool_nominees = PoolNominees::new();
                    pool_nominees.block_number = ah_block_number;
                    let pool_stash_account = nomination_pool_account(AccountType::Bonded, pool_id);

                    // fetch pool nominees
                    let Ok(nominations) = fetch_nominators(&at, pool_stash_account).await else {
                        debug!(
                            "Failed to fetch pool nominees for pool ID: {} with stash account: {}",
                            pool_id, pool_stash_account
                        );
                        cache_nomination_pool_nominees(
                            &mut cache,
                            &config,
                            &pool_nominees,
                            pool_id,
                            epoch_index,
                        )
                        .await?;

                        some_pool = Some(pool_id + 1);
                        continue;
                    };

                    // deconstruct targets
                    let BoundedVec(stashes) = nominations.targets;

                    // DEPRECATE calculate APR
                    // pool_nominees.apr =
                    //     calculate_apr_from_stashes(&onet, stashes.clone(), block_hash).await?;

                    pool_nominees.nominees = stashes.clone();

                    let mut active = Vec::<ActiveNominee>::new();
                    // check active nominees
                    for stash in stashes {
                        // Identify which active validators have pool stake assigned
                        let eras_stakers_paged_addr =
                            asset_hub_runtime::storage().staking().eras_stakers_paged();
                        let mut iter = at
                            .storage()
                            .iter(eras_stakers_paged_addr, (era_index, stash))
                            .await?;

                        while let Some(Ok(storage_kv)) = iter.next().await {
                            let BoundedExposurePage(exposure) = storage_kv.value().decode()?;
                            if let Some(individual) =
                                exposure.others.iter().find(|x| x.who == pool_stash_account)
                            {
                                active.push(ActiveNominee::with(stash, individual.value));
                            }
                        }
                    }
                    pool_nominees.active = active;

                    cache_nomination_pool_nominees(
                        &mut cache,
                        &config,
                        &pool_nominees,
                        pool_id,
                        epoch_index,
                    )
                    .await?;
                }
                Err(e) => debug!("{:?} {}", {}, e),
            }
            some_pool = Some(pool_id + 1);
        }
    }
    // Log cache processed duration time
    info!(
        "AH Pools nominees cached #{} ({:?})",
        ah_block_number,
        start.elapsed()
    );

    Ok(())
}

async fn try_run_nomination(
    onet: &Onet,
    records: &Records,
    validators: Validators,
) -> Result<String, OnetError> {
    let config = CONFIG.clone();
    let api = onet.client().clone();

    // Load nominator seed account
    let seed = fs::read_to_string(config.pools_nominator_seed_path)
        .expect("Something went wrong reading the pool nominator seed file");
    let signer: Keypair = get_signer_from_seed(&seed, None);

    // create a batch call to nominate both pools
    let mut calls: Vec<AssetHubCall> = vec![];

    // Define minimum para epochs to be considered in the nomination:
    // NOTE: this should be exactly the same as the minimum used in ranking
    // min_para_epochs = 1 if total_full_epochs < 12;
    // min_para_epochs = 2 if total_full_epochs < 24;
    // min_para_epochs = 3 if total_full_epochs < 36;
    // min_para_epochs = 4 if total_full_epochs < 48;
    // min_para_epochs = 5 if total_full_epochs = 48;
    let min_para_epochs = (records.total_full_epochs() / 12) + 1;

    let tvp_validators = validators
        .iter()
        .filter(|v| {
            v.subset == Subset::TVP && v.para_epochs >= min_para_epochs && v.missed_ratio.is_some()
        })
        .collect::<Vec<&Validator>>();

    // ** Define calls to be included in the batch **

    // Pool 1 should include top TVP validators in the last X sessions
    // Note: maximum validators are 24 in Kusama / 16 Polkadot
    let call = define_first_pool_call(&mut tvp_validators.clone(), None)?;
    calls.push(call);

    if config.pools_second_pool_enabled {
        // Pool 2 should include top TVP validators with the lowest commission in the last X sessions
        // Note: maximum validators are 12 in Kusama / 8 Polkadot
        let call = define_second_pool_call(
            &mut tvp_validators.clone(),
            Some(config.pools_maximum_nominations / 2),
        )?;
        calls.push(call);
    }

    if !calls.is_empty() {
        // Submit batch call with nominations
        let tx = asset_hub_runtime::tx().utility().batch(calls).unvalidated();

        let mut tx_progress = api
            .tx()
            .await?
            .sign_and_submit_then_watch_default(&tx, &signer)
            .await?;

        while let Some(status) = tx_progress.next().await {
            match status? {
                TxStatus::InFinalizedBlock(in_block) => {
                    // Get block number
                    let block_number = if let Some(header) = onet
                        .rpc()
                        .chain_get_header(Some(in_block.block_hash()))
                        .await?
                    {
                        header.number
                    } else {
                        0
                    };

                    // Fetch events from block
                    let tx_events = in_block.fetch_events().await?;

                    //
                    let failed_event = tx_events.find_first::<ExtrinsicFailed>().transpose()?;

                    if let Some(ev) = failed_event {
                        return Err(OnetError::PoolError(format!(
                                "Nomination for <i>Pool Is {}</i> and <i>{}</i> failed at block #{} with event: {:?}",
                                config.pool_id_1, config.pool_id_2, block_number, ev
                            )));
                    } else {
                        let explorer_url = format!(
                            "https://{}.subscan.io/extrinsic/{:?}",
                            config.chain_name.to_lowercase(),
                            tx_events.extrinsic_hash()
                        );
                        let mut message: String =
                            format!("🗳️ Nomination for <i>Pool Id {}</i> ", config.pool_id_1,);
                        if config.pools_second_pool_enabled {
                            message.push_str(&format!("and <i>Pool Id {}</i> ", config.pool_id_2,));
                        }
                        message.push_str(&format!(
                            "finalized at block #{} (<a href=\"{}\">{}</a>)",
                            block_number,
                            explorer_url,
                            tx_events.extrinsic_hash()
                        ));
                        return Ok(message);
                    }
                }
                other => {
                    warn!("TxStatus: {other:?}");
                }
            }
        }
    }
    Err(OnetError::PoolError(
        format!("Nomination for pools ({}, {}) failed since there are No calls for the batch call nomination.", config.pool_id_1,
        config.pool_id_2,),
    ))
}

async fn get_authority_index(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    block_hash: Option<H256>,
) -> Result<Option<AuthorityIndex>, OnetError> {
    Ok(rpc
        .chain_get_header(block_hash)
        .await?
        .and_then(|header| authority_index(&header.digest)))
}

/// Authority index of the author from the pre-runtime digest of a relay chain block header.
fn authority_index(digest: &Digest) -> Option<AuthorityIndex> {
    digest.logs.iter().find_map(|log| match log {
        DigestItem::PreRuntime(_, data) => {
            PreDigest::decode(&mut &data[..]).ok().map(|pre| match pre {
                PreDigest::Primary(e) => e.authority_index,
                PreDigest::SecondaryPlain(e) => e.authority_index,
                PreDigest::SecondaryVRF(e) => e.authority_index,
            })
        }
        _ => None,
    })
}

/// Cache records at the start of each session
pub async fn try_run_init_cache_records_at_new_session(
    onet: &Onet,
    records: &mut Records,
    ah_block_hash: H256,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if !config.cache_writer_enabled {
        return Ok(());
    }

    let ah_api = onet.asset_hub_client();

    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;
    let at = ah_api.at_block(ah_block_hash).await?;
    let first_session_index = fetch_first_session_from_active_era(&at).await?;

    cache_records_at_new_session(&mut cache, records, first_session_index).await?;

    Ok(())
}

/// Cache session stats records every new session
/// The block hash given should be from the parent block where the
/// `NewSession` event is present.
pub async fn try_run_cache_session_stats_records(
    session_index: EpochIndex,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    rc_parent_block_hash: H256,
    ah_block_hash: H256,
    ah_parent_block_hash: H256,
    is_loading: bool,
) -> Result<(), OnetError> {
    let config = CONFIG.clone();
    if !config.cache_writer_enabled {
        return Ok(());
    }

    async_std::task::spawn(async move {
        if let Err(e) = cache_session_stats_records(
            session_index,
            rc_block_number,
            rc_block_hash,
            rc_parent_block_hash,
            ah_block_hash,
            ah_parent_block_hash,
            is_loading,
        )
        .await
        {
            error!("try_run_cache_session_stats_records error: {:?}", e);
        }
    });

    Ok(())
}

/// Cache the profile, with the identity from the people chain, of the collators of the current
/// session of every parachain and of the permissionless candidates, selected or not.
async fn cache_collator_profiles(
    onet: &Onet,
    cache: &mut Connection,
    at_people: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<(), OnetError> {
    let mut accounts: BTreeMap<[u8; 32], Vec<Candidacy>> = BTreeMap::new();
    for (chain, runtime) in [
        (
            Some(onet.asset_hub()),
            SupportedParasRuntime::AssetHubWestend,
        ),
        (Some(onet.people()), SupportedParasRuntime::PeopleWestend),
        (onet.bulletin(), SupportedParasRuntime::BulletinWestend),
    ] {
        let Some(chain) = chain else { continue };
        match fetch_current_collators(chain, runtime).await {
            Ok((collators, candidates)) => {
                for account in collators {
                    accounts.entry(account.0).or_default();
                }
                for (account, deposit) in candidates {
                    accounts.entry(account.0).or_default().push(Candidacy {
                        pid: runtime.para_id(),
                        deposit,
                    });
                }
            }
            Err(e) => warn!("{runtime}: collators not fetched: {e:?}"),
        }
    }

    // Note: the same account usually collates on more than one parachain, so it has a single profile
    for (key, candidacy) in accounts {
        let account = AccountId32(key);
        let profile = CollatorProfileRecord {
            stash: account.to_string(),
            identity: get_identity(at_people, &account, None).await?,
            candidacy,
        };
        cache_collator_profile(cache, account, &profile).await?;
    }
    Ok(())
}

/// ---
/// cache all validators profile and snapshot session stats at the last block of the session
pub async fn cache_session_stats_records(
    epoch_index: EpochIndex,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
    rc_parent_block_hash: H256,
    ah_block_hash: H256,
    ah_parent_block_hash: H256,
    is_loading: bool,
) -> Result<(), OnetError> {
    let start = Instant::now();
    let config = CONFIG.clone();
    let onet = Onet::shared().await;
    let rc_api = onet.client().clone();
    let ah_api = onet.asset_hub_client();
    let mut cache = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

    // Load network details
    let network = Network::load(onet.rpc()).await?;

    // initialize network stats (cached syncing status)
    let mut nss = NetworkSessionStats::new(epoch_index, rc_block_number);

    // Initialize validators vec
    let mut validators: Vec<ValidatorProfileRecord> = Vec::new();

    // Collect Nominators data (** heavy duty task **)
    let nominators_map = collect_nominators_data(ah_api, ah_block_hash).await?;

    // Load TVP stashes
    let tvp_stashes: Vec<AccountId32> = if onet.runtime().is_dn_supported() {
        try_fetch_stashes_from_remote_url(is_loading, None).await?
    } else {
        Vec::new()
    };

    // Fetch active validators
    let authorities =
        super::storage::fetch_authorities(&rc_api.at_block(rc_block_hash).await?).await?;

    // Fetch all validators
    let validators_addr = asset_hub_runtime::storage().staking().validators();
    let at_ah = ah_api.at_block(ah_block_hash).await?;
    let at_people = onet.people_client().at_current_block().await?;
    let mut iter = at_ah.storage().iter(validators_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        // validator stash address
        let stash = get_account_id_from_storage_key(storage_resp.key_bytes().to_vec());
        let prefs = storage_resp.value().decode()?;
        // create a new validator instance
        let mut profile = ValidatorProfileRecord::new(stash);
        // validator controller address
        let Ok(controller) = fetch_bonded_controller_account(&at_ah, &stash).await else {
            warn!("Failed to fetch bonded_controller for stash {:?}", stash);
            continue;
        };
        profile.controller = Some(controller);
        // get own stake
        profile.own_stake = fetch_own_stake_via_stash(&at_ah, &controller).await?;

        // deconstruct commisssion
        let Perbill(commission) = prefs.commission;
        profile.commission = commission;

        // verify subset (1_000_000_000 = 100% commission)
        profile.subset = if commission != 1_000_000_000 {
            if !tvp_stashes.contains(&stash) {
                Subset::NONTVP
            } else {
                Subset::TVP
            }
        } else {
            Subset::C100
        };

        // calculate session mvr and avg it with previous value
        profile.mvr =
            try_calculate_avg_mvr_by_session_and_stash_from_cache(&onet, epoch_index, stash)
                .await?;
        // keep track of when mvr was updated
        if profile.mvr.is_some() {
            profile.mvr_session = Some(epoch_index);
        }

        // calculate session mcr (collation) and avg it with previous value
        (profile.mcr, profile.mcr_session) =
            try_calculate_avg_mcr_by_session_and_stash_from_cache(&onet, epoch_index, stash)
                .await?;

        // check if block nominations
        profile.is_blocked = prefs.blocked;

        // get identity
        profile.identity = get_identity(&at_people, &stash, None).await?;

        // set nominators data
        if let Some(nominators) = nominators_map.get(&stash) {
            // TODO: Perhaps keep nominator stashes in a different struct
            // let nominators_stashes = nominators
            //     .iter()
            //     .map(|(x, _, _)| x.to_string())
            //     .collect::<Vec<String>>()
            //     .join(",");

            profile.nominators_stake = nominators.iter().map(|(_, x, _)| x).sum();
            profile.nominators_raw_stake = nominators.iter().map(|(_, x, y)| x / y).sum();
            profile.nominators_counter = nominators.len().try_into().unwrap();
        }

        // check if is in active set
        profile.is_active = authorities.contains(&stash);

        // if not in active set cache as waiting validator
        if !profile.is_active {
            cache_waiting_validator(&mut cache, &config, &stash, epoch_index).await?;
        }

        cache_validator_profile(&mut cache, &config, &profile, &network, &stash, epoch_index)
            .await?;

        validators.push(profile);
    }

    // cache the profile of every collator
    // Note: it must not stop the caching of the validators and session stats
    if let Err(e) = cache_collator_profiles(&onet, &mut cache, &at_people).await {
        error!("cache_collator_profiles error: {:?}", e);
    }

    // track chilled nodes by checking if a session authority is no longer part of the validator list
    for stash in authorities.iter() {
        if validators
            .iter()
            .find(|&p| p.stash.as_ref().unwrap() == stash)
            .is_none()
        {
            // mark validator has chilled
            let profile: ValidatorProfileRecord = if let Ok(serialized_data) = redis::cmd("GET")
                .arg(CacheKey::ValidatorProfileByAccount(*stash))
                .query_async::<String>(&mut cache as &mut Connection)
                .await
            {
                let mut profile: ValidatorProfileRecord =
                    serde_json::from_str(&serialized_data).unwrap_or_default();
                profile.is_chilled = true;
                profile
            } else {
                let mut profile = ValidatorProfileRecord::new(*stash);
                profile.identity = get_identity(&at_people, stash, None).await?;
                profile.is_chilled = true;
                profile
            };
            cache_validator_profile_only(&mut cache, &config, &profile, stash).await?;
            //
            validators.push(profile);
        }
    }

    nss.total_vals_chilled = validators
        .iter_mut()
        .filter(|v| v.is_chilled)
        .count()
        .try_into()
        .unwrap();

    // Fetch Era reward points
    // Note: era_reward_points are asynchronously sent RC->AH at the beginning of each session
    // We want to know which points were collected up to the last block of the session, so we need to gather the active era
    // from the parent AH block
    let at_ah_parent = ah_api.at_block(ah_parent_block_hash).await?;
    let active_era_info = fetch_active_era_info(&at_ah_parent).await?;
    let era_index = active_era_info.index;

    let storage_addr = relay_runtime::storage()
        .staking_ah_client()
        .validator_points();
    let at_rc_parent = rc_api.at_block(rc_parent_block_hash).await?;
    let mut iter = at_rc_parent.storage().iter(storage_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        let stash = get_account_id_from_storage_key(storage_resp.key_bytes().to_vec());
        let points = storage_resp.value().decode()?;
        validators
            .iter_mut()
            .filter(|v| v.stash.is_some())
            .filter(|v| *(v.stash.as_ref().unwrap()) == stash)
            .for_each(|v| {
                v.points = points;
            });
    }

    // Sum all validator points aggregated during the session
    nss.total_reward_points = validators.iter().map(|v| v.points).sum();

    // NOTE: DEPRECATED era_reward_points in favor of validator points retrieved
    // from asset_hub_staking_client.validator_points
    //
    // let era_reward_points = fetch_era_reward_points(&ah_api, ah_block_hash, era_index).await?;
    // nss.total_reward_points = era_reward_points.total;
    // for (stash, points) in era_reward_points.individual {
    //     validators
    //         .iter_mut()
    //         .filter(|v| v.stash.is_some())
    //         .filter(|v| *(v.stash.as_ref().unwrap()) == *stash)
    //         .for_each(|v| {
    //             (*v).points = *points;
    //         });
    // }
    //

    // build stats
    //
    // general session stats
    //
    // total issuance
    let total_issuance = fetch_total_issuance(&at_ah).await?;
    nss.total_issuance = total_issuance;

    // total staked
    let total_staked = fetch_eras_total_stake(&at_ah, era_index).await?;
    nss.total_staked = total_staked;

    // total rewarded from previous era
    let last_rewarded = fetch_eras_validator_reward(&at_ah, era_index - 1).await?;
    nss.last_rewarded = last_rewarded;

    let subsets = vec![Subset::C100, Subset::NONTVP, Subset::TVP];
    for subset in subsets {
        let mut ss = SubsetStats::new(subset.clone());

        // all validators
        ss.vals_total = validators
            .iter()
            .filter(|v| v.subset == subset)
            .count()
            .try_into()
            .unwrap();

        // check to skip subset stats if no validators
        if ss.vals_total == 0 {
            continue;
        }

        // active validators
        ss.vals_active = validators
            .iter()
            .filter(|v| v.is_active && v.subset == subset)
            .count()
            .try_into()
            .unwrap();

        // own stake
        let own_stakes: Vec<u128> = validators
            .iter()
            .filter(|v| v.subset == subset)
            .map(|v| v.own_stake)
            .collect();

        ss.vals_own_stake_total = own_stakes.iter().sum::<u128>();
        ss.vals_own_stake_avg = own_stakes.iter().sum::<u128>() / own_stakes.len() as u128;
        ss.vals_own_stake_min = *own_stakes.iter().min().unwrap_or(&0);
        ss.vals_own_stake_max = *own_stakes.iter().max().unwrap_or(&0);

        // oversubscribed
        ss.vals_oversubscribed = validators
            .iter()
            .filter(|v| v.is_oversubscribed && v.subset == subset)
            .count()
            .try_into()
            .unwrap();

        // points
        let points: Vec<u32> = validators
            .iter()
            .filter(|v| v.subset == subset)
            .map(|v| v.points)
            .collect();

        ss.vals_points_total = points.iter().sum::<u32>();
        ss.vals_points_avg = points.iter().sum::<u32>() / points.len() as u32;
        ss.vals_points_min = *points.iter().min().unwrap_or(&0);
        ss.vals_points_max = *points.iter().max().unwrap_or(&0);

        // TODO: flagged (grade F) and exceptional A+ validators

        nss.subsets.push(ss);
    }

    cache_network_stats_at_session(&mut cache, &config, &nss, epoch_index).await?;

    cache_board_limits_at_session(&mut cache, &config, rc_block_number, era_index, epoch_index)
        .await?;

    // Log sesssion cache processed duration time
    info!(
        "AH Session #{} stats cached ({:?})",
        epoch_index,
        start.elapsed()
    );

    Ok(())
}

async fn collect_nominators_data(
    api: &OnlineClient<PolkadotConfig>,
    ah_block_hash: H256,
) -> Result<BTreeMap<AccountId32, Vec<(AccountId32, u128, u128)>>, OnetError> {
    let start = Instant::now();

    // BTreeMap<AccountId32, Vec<(AccountId32, u128, u32)>> = validator_stash : [(nominator_stash, nominator_total_stake, number_of_nominations)]
    let mut nominators_map: BTreeMap<AccountId32, Vec<(AccountId32, u128, u128)>> = BTreeMap::new();

    let mut counter = 0;
    let storage_addr = asset_hub_runtime::storage().staking().nominators();
    let at = api.at_block(ah_block_hash).await?;
    let mut iter = at.storage().iter(storage_addr, ()).await?;
    while let Some(Ok(storage_resp)) = iter.next().await {
        let nominator_stash = get_account_id_from_storage_key(storage_resp.key_bytes().to_vec());
        let controller = fetch_bonded_controller_account(&at, &nominator_stash).await?;

        let staking_ledger = fetch_ledger_from_controller(&at, &controller).await?;
        let nominator_stake = staking_ledger.total;

        let BoundedVec(targets) = storage_resp.value().decode()?.targets;
        for target in targets.iter() {
            let n = nominators_map.entry(*target).or_insert(vec![]);
            n.push((
                nominator_stash,
                nominator_stake,
                targets.len().try_into().unwrap(),
            ));
        }

        counter += 1;
    }
    info!(
        "AH Total Nominators {} collected ({:?})",
        counter,
        start.elapsed()
    );
    Ok(nominators_map)
}

pub async fn try_calculate_avg_mvr_by_session_and_stash_from_cache(
    onet: &Onet,
    session_index: EpochIndex,
    stash: AccountId32,
) -> Result<Option<u64>, OnetError> {
    let mut conn = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

    if let Ok(value) = redis::cmd("GET")
        .arg(CacheKey::ValidatorProfileByAccount(stash))
        .query_async::<redis::Value>(&mut conn as &mut Connection)
        .await
    {
        match value {
            redis::Value::BulkString(data) => {
                let serialized_data = String::from_utf8(data).expect("Data should be valid utf8");
                let v: ValidatorProfileRecord = serde_json::from_str(&serialized_data)
                    .expect("Serialized data should be a valid profile record");
                match v.mvr {
                    Some(previous_mvr) => {
                        if let Some(latest_mvr) =
                            calculate_mvr_by_session_and_stash(onet, session_index, stash).await?
                        {
                            return Ok(Some((previous_mvr + latest_mvr) / 2));
                        }
                        return Ok(Some(previous_mvr));
                    }
                    None => {
                        return calculate_mvr_by_session_and_stash(onet, session_index, stash).await
                    }
                }
            }
            _ => return Ok(None),
        }
    };

    calculate_mvr_by_session_and_stash(onet, session_index, stash).await
}

pub async fn calculate_mvr_by_session_and_stash(
    onet: &Onet,
    session_index: EpochIndex,
    stash: AccountId32,
) -> Result<Option<u64>, OnetError> {
    let mut conn = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

    if let Ok(authority_key_data) = redis::cmd("HGETALL")
        .arg(CacheKey::AuthorityKeyByAccountAndSession(
            stash,
            session_index,
        ))
        .query_async::<AuthorityKeyCache>(&mut conn as &mut Connection)
        .await
    {
        if !authority_key_data.is_empty() {
            let auth_key: AuthorityKey = authority_key_data.clone().into();
            if let Ok(serialized) = redis::cmd("HGET")
                .arg(CacheKey::AuthorityRecordVerbose(
                    auth_key.to_string(),
                    Verbosity::Summary,
                ))
                .arg("para_summary".to_string())
                .query_async::<String>(&mut conn as &mut Connection)
                .await
            {
                let para_summary: ParaStats = serde_json::from_str(&serialized).unwrap_or_default();

                let denominator = para_summary.explicit_votes
                    + para_summary.implicit_votes
                    + para_summary.missed_votes;

                if denominator > 0 {
                    return Ok(Some(
                        (base_decimals() * para_summary.missed_votes as u64) / denominator as u64,
                    ));
                };
            }
        }
    }

    Ok(None)
}

/// Average the missed collation ratio (mcr) of the session with the previous one kept in the
/// validator profile. Returns the mcr and the session from where it was last updated.
pub async fn try_calculate_avg_mcr_by_session_and_stash_from_cache(
    onet: &Onet,
    session_index: EpochIndex,
    stash: AccountId32,
) -> Result<(Option<u64>, Option<EpochIndex>), OnetError> {
    let mut conn = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

    let previous: Option<ValidatorProfileRecord> = redis::cmd("GET")
        .arg(CacheKey::ValidatorProfileByAccount(stash))
        .query_async::<Option<String>>(&mut conn as &mut Connection)
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok());
    let (previous_mcr, previous_session) =
        previous.map(|p| (p.mcr, p.mcr_session)).unwrap_or_default();

    match calculate_mcr_by_session_and_stash(onet, session_index, stash).await? {
        Some(latest) => Ok((
            Some(previous_mcr.map_or(latest, |previous| (previous + latest) / 2)),
            Some(session_index),
        )),
        None => Ok((previous_mcr, previous_session)),
    }
}

/// Missed collation ratio (scaled by `base_decimals`) of a validator in a session, taken from
/// the collation summary (all parachains) of the validator authority record.
pub async fn calculate_mcr_by_session_and_stash(
    onet: &Onet,
    session_index: EpochIndex,
    stash: AccountId32,
) -> Result<Option<u64>, OnetError> {
    let mut conn = onet.cache.get().await.map_err(CacheError::RedisPoolError)?;

    let authority_key_data = redis::cmd("HGETALL")
        .arg(CacheKey::AuthorityKeyByAccountAndSession(
            stash,
            session_index,
        ))
        .query_async::<AuthorityKeyCache>(&mut conn as &mut Connection)
        .await
        .unwrap_or_default();
    if authority_key_data.is_empty() {
        return Ok(None);
    }
    let auth_key: AuthorityKey = authority_key_data.into();
    let summary = redis::cmd("HGET")
        .arg(CacheKey::AuthorityRecordVerbose(
            auth_key.to_string(),
            Verbosity::Summary,
        ))
        .arg("collation_summary")
        .query_async::<Option<String>>(&mut conn as &mut Connection)
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<CollatorSummary>(&s).ok())
        .unwrap_or_default();

    Ok(summary
        .mcr()
        .map(|mcr| (mcr * base_decimals() as f64).round() as u64))
}

/// Helper fetch functions
///
/// Fetch session start block at the specified block hash
async fn fetch_session_start_block(
    api: &OnlineClient<PolkadotConfig>,
    hash: H256,
) -> Result<SessionStartBlock, OnetError> {
    let addr = relay_runtime::storage()
        .para_scheduler()
        .session_start_block();

    api.at_block(hash)
        .await?
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .ok_or_else(|| {
            OnetError::from(format!(
                "Session start block not defined at block hash {hash}"
            ))
        })
}

/// Fetch asset hub included block_hash at the specified relay chain block hash
async fn fetch_asset_hub_included_block_hash(
    api: &OnlineClient<PolkadotConfig>,
    hash: H256,
) -> Result<Option<H256>, OnetError> {
    let config = CONFIG.clone();

    // Fetch events
    let events = api.at_block(hash).await?.events().fetch().await?;
    for event in events.iter() {
        let event = event?;
        if let Some(ev) = event.decode_fields_as::<CandidateIncluded>().transpose()? {
            if ev.0.descriptor.para_id == Id(config.asset_hub_para_id) {
                return Ok(Some(ev.0.descriptor.para_head));
            }
        }
    }
    Ok(None)
}

/// Fetch AH block hash from a specified block number
async fn fetch_asset_hub_block_hash(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    block_number: BlockNumber,
) -> Result<H256, OnetError> {
    rpc.chain_get_block_hash(Some(block_number.into()))
        .await?
        .ok_or_else(|| {
            OnetError::from(format!(
                "AH block hash not available at block number {block_number}"
            ))
        })
}

/// Try to fetch asset hub block hash from a specified block number, wait if not available
/// Note: Cap retries up to 100 times ~= 10minutes
async fn try_fetch_asset_hub_block_hash(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    block_number: BlockNumber,
) -> Result<H256, OnetError> {
    let config = CONFIG.clone();
    let mut retries = config.maximum_fetch_retries;
    while retries > 0 {
        match fetch_asset_hub_block_hash(rpc, block_number).await {
            Ok(hash) => {
                return Ok(hash);
            }
            Err(err) => {
                if retries == 1 {
                    // Last retry, return the error
                    return Err(OnetError::from(format!(
                        "{err} after {} retries",
                        config.maximum_fetch_retries
                    )));
                }
                warn!(
                    "{err} -> Waiting 6 seconds and retrying ({} retries left)",
                    retries - 1
                );
                async_std::task::sleep(std::time::Duration::from_secs(6)).await;
                retries -= 1;
            }
        };
    }
    Err(OnetError::from(format!(
        "Asset hub block hash not available at block number {block_number} after 100 retries"
    )))
}

/// Fetch block header info (number and parent hash) at the specified block hash
pub(crate) async fn fetch_block_info(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    hash: H256,
) -> Result<(BlockNumber, H256), OnetError> {
    rpc.chain_get_header(Some(hash))
        .await?
        .map(|header| (header.number, header.parent_hash))
        .ok_or_else(|| {
            OnetError::from(format!("Block number not available at block hash {hash:?}"))
        })
}

/// Try to fetch block info from a specified block hash, wait if not available
/// Note: Cap retries up to 100 times ~= 10minutes
async fn try_fetch_block_info(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    hash: H256,
) -> Result<(BlockNumber, H256), OnetError> {
    let config = CONFIG.clone();
    let mut retries = config.maximum_fetch_retries;
    while retries > 0 {
        match fetch_block_info(rpc, hash).await {
            Ok(info) => {
                return Ok(info);
            }
            Err(err) => {
                if retries == 1 {
                    // Last retry, return the error
                    return Err(OnetError::from(format!(
                        "{err} after {} retries",
                        config.maximum_fetch_retries
                    )));
                }
                warn!(
                    "{err} -> Waiting 6 seconds and retrying ({} retries left)",
                    retries - 1
                );
                async_std::task::sleep(std::time::Duration::from_secs(6)).await;
                retries -= 1;
            }
        };
    }
    Err(OnetError::from(format!(
        "Block info not available at block hash {hash} after {} retries",
        config.maximum_fetch_retries
    )))
}

/// Fetch relay chain block hash from a specified block number
async fn fetch_relay_chain_block_hash(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    block_number: BlockNumber,
) -> Result<H256, OnetError> {
    rpc.chain_get_block_hash(Some(block_number.into()))
        .await?
        .ok_or_else(|| {
            OnetError::from(format!(
                "RC block hash not available at block number {block_number}"
            ))
        })
}

/// Try to fetch relay chain block hash from a specified block number, wait if not available
/// Note: Cap retries up to 100 times ~= 10minutes
pub(crate) async fn try_fetch_relay_chain_block_hash(
    rpc: &LegacyRpcMethods<RpcConfigFor<PolkadotConfig>>,
    block_number: BlockNumber,
) -> Result<H256, OnetError> {
    let config = CONFIG.clone();
    let mut retries = config.maximum_fetch_retries;
    while retries > 0 {
        match fetch_relay_chain_block_hash(rpc, block_number).await {
            Ok(hash) => {
                return Ok(hash);
            }
            Err(err) => {
                if retries == 1 {
                    // Last retry, return the error
                    return Err(OnetError::from(format!(
                        "{err} after {} retries",
                        config.maximum_fetch_retries
                    )));
                }
                warn!(
                    "{err} -> Waiting 6 seconds and retrying ({} retries left)",
                    retries - 1
                );
                async_std::task::sleep(std::time::Duration::from_secs(6)).await;
                retries -= 1;
            }
        };
    }
    Err(OnetError::from(format!(
        "Relay block hash not available at block number {block_number} after 100 retries"
    )))
}

/// Fetch the included asset hub block hash from a specified relay chain block number
#[allow(clippy::double_must_use)]
#[async_recursion]
pub(crate) async fn fetch_asset_hub_block_hash_from_relay_chain(
    onet: &Onet,
    rc_block_number: BlockNumber,
    rc_block_hash: H256,
) -> Result<H256, OnetError> {
    let rc_api = onet.relay_client().clone();

    // 1. Fetch the included asset hub block hash from the specified relay chain block number
    if let Some(hash) = fetch_asset_hub_included_block_hash(&rc_api, rc_block_hash).await? {
        let ah_api = onet.asset_hub_client();
        let ah_rpc = onet.asset_hub_rpc().clone();
        // 2. Verify if the RC parent_block_number included in AH block is equal to the rc_block_number being queried
        // If not fetch the next AH block and try again
        let mut ah_next_block_hash = hash;
        let mut ah_block_number_opt: Option<u64> = None;
        loop {
            let at_ah = ah_api.at_block(ah_next_block_hash).await?;
            let parent_block_number = fetch_relay_parent_block_number(&at_ah).await?;
            if parent_block_number >= rc_block_number {
                return Ok(ah_next_block_hash);
            }
            // Fetch AH block_number from current hash, add 1 and fetch to get the next AH hash
            ah_block_number_opt = if let Some(n) = ah_block_number_opt {
                Some(n + 1)
            } else {
                let (n, _) = try_fetch_block_info(&ah_rpc, ah_next_block_hash).await?;
                Some(n + 1)
            };
            let ah_block_number = ah_block_number_opt.unwrap();
            ah_next_block_hash = try_fetch_asset_hub_block_hash(&ah_rpc, ah_block_number).await?;
        }
    }
    let rc_rpc = onet.relay_rpc().clone();
    let rc_next_block_number = rc_block_number + 1;
    let rc_next_block_hash =
        try_fetch_relay_chain_block_hash(&rc_rpc, rc_next_block_number).await?;

    fetch_asset_hub_block_hash_from_relay_chain(onet, rc_next_block_number, rc_next_block_hash)
        .await
}
