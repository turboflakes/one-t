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

use crate::error::ApiError;
use crate::{
    handlers::params::Avg,
    helpers::respond_json,
    responses::{
        CollatorByStashResult, CollatorGradeResult, CollatorResult, CollatorsResult,
        ValidatorResult,
    },
};
use actix_web::web::{Data, Json, Path, Query};
use log::warn;
use onet_cache::{
    error::CacheError,
    provider::{get_conn, RedisPool},
    types::{CacheKey, ChainKey, Index},
};
use onet_config::CONFIG;
use onet_records::{
    collation_grade,
    collators::{
        CollatorKind, CollatorProfileRecord, CollatorRecord, CollatorSessionStats, CollatorSummary,
        LiveSlot,
    },
    weighted_mcr, BlockNumber, EpochIndex, Grade, ParaId,
};
use redis::aio::MultiplexedConnection as Connection;
use serde::Deserialize;
use std::{collections::BTreeMap, ops::Range, str::FromStr};
use subxt::utils::AccountId32;

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Params {
    // parachain of the collators, `ah` (asset hub), `pp` (people) or `bu` (bulletin), default `ah`
    #[serde(default = "default_chain")]
    chain_key: ChainKey,
    // parachain session, default current. A relay chain session with `relay`
    #[serde(default = "default_index")]
    session: Index,
    // relay indicates whether the collators should be retrieved by relay chain session, the one of the
    // validators, instead of by parachain session, default false
    // Note: `slot` is ignored
    #[serde(default)]
    relay: bool,
    // stats indicates whether the session stats should be retrieved or not, default false
    // Note: `show_stats` is deprecated, use `stats`
    #[serde(default, alias = "show_stats")]
    stats: bool,
    // block_numbers indicates whether the produced block numbers (ab) of each collator should be retrieved or not, default false
    // Note: `show_block_numbers` is deprecated, use `block_numbers`
    #[serde(default, alias = "show_block_numbers")]
    block_numbers: bool,
    // missed_slots indicates whether the missed slots (msl) of each collator should be retrieved or not, default false
    // Note: `show_missed_slots` is deprecated, use `missed_slots`
    #[serde(default, alias = "show_missed_slots")]
    missed_slots: bool,
    // slot indicates whether the slot the parachain is in right now should be retrieved or not, default false
    // Note: only available for the current session
    #[serde(default)]
    slot: bool,
    // kind of the collators to retrieve: `i` invulnerable, `p` permissionless, `v` validator or `u` unknown,
    // default all. Note: `kind_counter` always counts all collators
    #[serde(default)]
    kind: Option<CollatorKind>,
    // kind_counter indicates whether the number of collators by kind should be retrieved or not, default false
    #[serde(default)]
    kind_counter: bool,
    // kind_counter_only is the same as `kind_counter` but the collators (`data`) are not retrieved, default false
    #[serde(default)]
    kind_counter_only: bool,
    // address of a collator, to retrieve only its own entry in each session
    // Note: `stats`, `slot`, `kind` and `kind_counter` are ignored
    #[serde(default)]
    address: Option<String>,
    // number of sessions to be retrieved before `session`, which is not included, as in `/sessions`.
    // If not set, only `session` is retrieved. Sessions where the collator was not found are not included.
    // Note: with `address` it can not be higher than `ONET_MAXIMUM_NUMBER_LAST_SESSIONS`, without it
    // the collators of all the sessions are retrieved, each entry with its own session, and it can not
    // be higher than `ONET_MAXIMUM_NUMBER_RANGE_SESSIONS`. `stats`, `slot` and `kind_counter` are ignored
    #[serde(default)]
    number_last_sessions: Option<u32>,
    // first session to be retrieved, included, as an alternative to `number_last_sessions`
    // If not set, the sessions retrieved are the ones up to `to` that `ONET_MAXIMUM_NUMBER_RANGE_SESSIONS` allows
    #[serde(default)]
    from: Option<EpochIndex>,
    // last session to be retrieved, included, default `session`, which is the current one if not set
    // Note: it can not be used with `number_last_sessions`
    #[serde(default)]
    to: Option<EpochIndex>,
    // profile indicates whether the profile (identity and candidacy) of each collator should be retrieved or not, default false
    #[serde(default)]
    profile: bool,
}

fn default_chain() -> ChainKey {
    ChainKey::AH
}

fn default_index() -> Index {
    Index::Current
}

/// Get the collators of a parachain session
pub async fn get_collators(
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<CollatorsResult>, ApiError> {
    if params.chain_key == ChainKey::RC {
        let msg =
            "Parameter chain_key must be equal to one of the options: [ah, pp, bu]".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }

    let mut conn = get_conn(&cache).await?;
    let by_range = params.from.is_some() || params.to.is_some();
    if by_range && params.number_last_sessions.is_some() {
        let msg = "Parameters from and to can not be used with number_last_sessions".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let ranged = by_range || params.number_last_sessions.is_some();
    let mut result = if params.address.is_some() || ranged {
        let sessions = requested_sessions(&mut conn as &mut Connection, &params).await?;
        match &params.address {
            Some(address) => {
                get_collator_history(&mut conn as &mut Connection, &params, address, sessions)
                    .await?
            }
            None => {
                get_collators_of_sessions(&mut conn as &mut Connection, &params, sessions).await?
            }
        }
    } else {
        get_requested_result(&mut conn as &mut Connection, &params).await?
    };

    // Note: `kind` and `kind_counter` do not apply to the history of a collator
    if params.address.is_none() {
        if !ranged && (params.kind_counter || params.kind_counter_only) {
            result.set_kind_counter(params.kind_counter_only);
        }
        if let Some(kind) = params.kind {
            result.retain_kind(kind);
        }
    }
    // Note: after the kind filter, so only the profiles being returned are read
    if params.profile {
        attach_profiles(&mut conn as &mut Connection, &mut result).await?;
    }

    respond_json(result)
}

/// Collators of the session requested, a parachain one unless `relay` is set
async fn get_requested_result(
    conn: &mut Connection,
    params: &Params,
) -> Result<CollatorsResult, ApiError> {
    if params.relay {
        return get_relay_session_collators_result(
            conn,
            &params.chain_key,
            &params.session,
            params.stats,
            params.block_numbers,
            params.missed_slots,
        )
        .await;
    }
    get_collators_result(
        conn,
        &params.chain_key,
        &params.session,
        params.stats,
        params.block_numbers,
        params.missed_slots,
        params.slot,
    )
    .await
}

/// Current relay chain session, the one of the validators
async fn get_current_relay_session(conn: &mut Connection) -> Result<Option<EpochIndex>, ApiError> {
    Ok(redis::cmd("GET")
        .arg(CacheKey::SessionByIndex(Index::Current))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?)
}

/// Session index from the parameter, the current one if it is not a number
fn session_index(session: &Index, current: Option<EpochIndex>) -> EpochIndex {
    match session {
        Index::Num(index) => *index as EpochIndex,
        Index::Str(index) if index != "current" => index.parse::<EpochIndex>().unwrap_or_default(),
        _ => current.unwrap_or_default(),
    }
}

/// Sessions of the history of a collator: from `from` up to `to`, both included, if any is set, the
/// ones before `current` if a number is set, only `current` if not
fn history_sessions(
    current: EpochIndex,
    number: Option<u32>,
    from: Option<EpochIndex>,
    to: Option<EpochIndex>,
    maximum: u32,
) -> Range<EpochIndex> {
    if from.is_some() || to.is_some() {
        let to = to.unwrap_or(current);
        let from = from.unwrap_or_else(|| to.saturating_sub(maximum.saturating_sub(1)));
        return from..to.saturating_add(1).max(from);
    }
    match number {
        Some(number) => current.saturating_sub(number)..current,
        None => current..current + 1,
    }
}

/// Sessions requested: from `from` up to `to`, or the last ones before `session`, or only `session`.
/// Note: relay chain sessions with `relay`. The number of sessions is capped, by
/// `ONET_MAXIMUM_NUMBER_LAST_SESSIONS` in the history of a collator and by
/// `ONET_MAXIMUM_NUMBER_RANGE_SESSIONS` otherwise.
async fn requested_sessions(
    conn: &mut Connection,
    params: &Params,
) -> Result<Range<EpochIndex>, ApiError> {
    let by_range = params.from.is_some() || params.to.is_some();
    let maximum = if params.address.is_some() && !by_range {
        CONFIG.maximum_number_last_sessions
    } else {
        CONFIG.maximum_number_range_sessions
    };
    if params
        .number_last_sessions
        .is_some_and(|n| n == 0 || n > maximum)
    {
        let msg = format!(
            "The value of parameter 'number_last_sessions' must be between 1 and {maximum}."
        );
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    if params
        .from
        .zip(params.to)
        .is_some_and(|(from, to)| from > to)
    {
        let msg = "The value of parameter 'from' can not be higher than 'to'.".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }

    let current: Option<EpochIndex> = if params.relay {
        get_current_relay_session(conn).await?
    } else {
        redis::cmd("GET")
            .arg(CacheKey::CollatorCurrentSession(params.chain_key.clone()))
            .query_async(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
    };
    let current = session_index(&params.session, current);
    let sessions = history_sessions(
        current,
        params.number_last_sessions,
        params.from,
        params.to,
        maximum,
    );
    if sessions.len() as u32 > maximum {
        let msg = format!("The sessions between 'from' and 'to' can not be more than {maximum}.");
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    Ok(sessions)
}

/// Collators of a parachain over sessions, oldest first and by address, each entry with its own session.
/// Note: the sessions are relay chain ones with `relay`
async fn get_collators_of_sessions(
    conn: &mut Connection,
    params: &Params,
    sessions: Range<EpochIndex>,
) -> Result<CollatorsResult, ApiError> {
    let mut data: Vec<CollatorResult> = Vec::new();
    for session in sessions {
        let keys = if params.relay {
            CacheKey::CollatorKeysByEpoch(params.chain_key.clone(), session)
        } else {
            CacheKey::CollatorKeysBySession(params.chain_key.clone(), session)
        };
        let mut collators: Vec<CollatorResult> = read_collator_records(conn, keys)
            .await?
            .iter()
            .map(|r| CollatorResult::from_record(r, params.block_numbers, params.missed_slots))
            .collect();
        collators.sort_by(|a, b| a.address.cmp(&b.address));
        for collator in collators.iter_mut() {
            collator.session = Some(session);
        }
        data.append(&mut collators);
    }
    let mut result = CollatorsResult {
        chain_key: params.chain_key.to_string(),
        para_id: get_para_id(conn, &params.chain_key).await?,
        data: Some(data),
        ..Default::default()
    };
    attach_last_produced(conn, &params.chain_key, &mut result).await?;
    Ok(result)
}

/// Entries of a collator over sessions, oldest first.
/// Note: the sessions where the collator was not found are not included.
async fn get_collator_history(
    conn: &mut Connection,
    params: &Params,
    address: &str,
    sessions: Range<EpochIndex>,
) -> Result<CollatorsResult, ApiError> {
    let account = AccountId32::from_str(address)
        .map_err(|e| ApiError::BadRequest(format!("Invalid address: {address:?} error: {e:?}")))?;

    // Note: the last block authored is not bound to the session
    let lab: Option<BlockNumber> = redis::cmd("HGET")
        .arg(CacheKey::LastAuthoredBlock(params.chain_key.clone()))
        .arg(account.to_string())
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let mut data: Vec<CollatorResult> = Vec::new();
    for session in sessions {
        let key = if params.relay {
            CacheKey::CollatorEpochRecord(params.chain_key.clone(), session, account)
        } else {
            CacheKey::CollatorRecord(params.chain_key.clone(), session, account)
        };
        let serialized: Option<String> = redis::cmd("HGET")
            .arg(key)
            .arg("record")
            .query_async(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?;
        if let Some(serialized) = serialized {
            let record: CollatorRecord = serde_json::from_str(&serialized)?;
            let mut collator =
                CollatorResult::from_record(&record, params.block_numbers, params.missed_slots);
            collator.session = Some(session);
            collator.lab = lab;
            data.push(collator);
        }
    }

    Ok(CollatorsResult {
        chain_key: params.chain_key.to_string(),
        para_id: get_para_id(conn, &params.chain_key).await?,
        data: Some(data),
        ..Default::default()
    })
}

/// Get a collator of a parachain session by stash
pub async fn get_collator_by_stash(
    stash: Path<String>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<CollatorByStashResult>, ApiError> {
    if params.chain_key == ChainKey::RC {
        let msg =
            "Parameter chain_key must be equal to one of the options: [ah, pp, bu]".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let stash = stash.into_inner();
    let account = AccountId32::from_str(&stash)
        .map_err(|e| ApiError::BadRequest(format!("Invalid account: {stash:?} error: {e:?}")))?;

    let mut conn = get_conn(&cache).await?;
    let result = get_requested_result(&mut conn as &mut Connection, &params).await?;

    let mut found = find_collator(result, &account, &stash)?;
    if params.profile {
        found.collator.profile =
            get_collator_profile(&mut conn as &mut Connection, &account).await?;
    }
    respond_json(found)
}

/// Profile of a collator, none if it is not cached.
async fn get_collator_profile(
    conn: &mut Connection,
    account: &AccountId32,
) -> Result<Option<CollatorProfileRecord>, ApiError> {
    let serialized: Option<String> = redis::cmd("GET")
        .arg(CacheKey::CollatorProfileByAccount(*account))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;
    Ok(serialized.and_then(|s| serde_json::from_str(&s).ok()))
}

/// Set the profile on the collators of the result, the same profile is read once by collator.
async fn attach_profiles(
    conn: &mut Connection,
    result: &mut CollatorsResult,
) -> Result<(), ApiError> {
    let mut profiles: BTreeMap<String, Option<CollatorProfileRecord>> = BTreeMap::new();
    for collator in result.data.iter_mut().flatten() {
        if !profiles.contains_key(&collator.address) {
            let profile = match AccountId32::from_str(&collator.address) {
                Ok(account) => get_collator_profile(conn, &account).await?,
                Err(_) => None,
            };
            profiles.insert(collator.address.clone(), profile);
        }
        collator.profile = profiles[&collator.address].clone();
    }
    Ok(())
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct GradeParams {
    // parachain of the collator, `ah` (asset hub), `pp` (people) or `bu` (bulletin), default `ah`
    #[serde(default = "default_chain")]
    chain_key: ChainKey,
    // parachain session where the grade ends, not included, default current
    #[serde(default = "default_index")]
    session: Index,
    // number of sessions graded, default 6
    #[serde(default = "default_number_last_sessions")]
    number_last_sessions: u32,
    #[serde(default)]
    avg: Avg,
}

fn default_number_last_sessions() -> u32 {
    6
}

/// Get the grade of a collator of a parachain over its last sessions
pub async fn get_collator_grade_by_stash(
    stash: Path<String>,
    params: Query<GradeParams>,
    cache: Data<RedisPool>,
) -> Result<Json<CollatorGradeResult>, ApiError> {
    if params.chain_key == ChainKey::RC {
        let msg =
            "Parameter chain_key must be equal to one of the options: [ah, pp, bu]".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let number = params.number_last_sessions;
    if number == 0 || number > CONFIG.maximum_number_last_sessions {
        let msg = format!(
            "The value of parameter 'number_last_sessions' must be between 1 and {}.",
            CONFIG.maximum_number_last_sessions
        );
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let stash = stash.into_inner();
    let account = AccountId32::from_str(&stash)
        .map_err(|e| ApiError::BadRequest(format!("Invalid account: {stash:?} error: {e:?}")))?;

    let mut conn = get_conn(&cache).await?;
    let conn = &mut conn as &mut Connection;

    let end: EpochIndex = match &params.session {
        Index::Num(index) => *index as EpochIndex,
        Index::Str(index) if index != "current" => index.parse::<EpochIndex>().unwrap_or_default(),
        _ => redis::cmd("GET")
            .arg(CacheKey::CollatorCurrentSession(params.chain_key.clone()))
            .query_async::<Option<EpochIndex>>(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
            .unwrap_or_default(),
    };

    // Note: as in the validators grade, the session where it ends is not included
    let sessions: Vec<EpochIndex> = (end.saturating_sub(number)..end).collect();
    let mut summaries: Vec<CollatorSummary> = Vec::new();
    for session in sessions.iter() {
        let serialized: Option<String> = redis::cmd("HGET")
            .arg(CacheKey::CollatorRecord(
                params.chain_key.clone(),
                *session,
                account,
            ))
            .arg("record")
            .query_async(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?;
        let summary = match serialized {
            Some(s) => serde_json::from_str::<CollatorRecord>(&s)?.summary(),
            None => CollatorSummary::default(),
        };
        summaries.push(summary);
    }

    let para_id = get_para_id(conn, &params.chain_key).await?;
    respond_json(CollatorGradeResult {
        address: stash,
        chain_key: params.chain_key.to_string(),
        para_id,
        avg: params.avg.to_string(),
        from_session: sessions.first().copied(),
        to_session: sessions.last().copied(),
        ..grade_collator(&summaries, params.avg)
    })
}

/// Grade of the collation of the sessions, one summary by session, oldest first.
/// Note: only the fields calculated from the summaries are set.
fn grade_collator(summaries: &[CollatorSummary], avg: Avg) -> CollatorGradeResult {
    let len = summaries.len() as u32;
    let mcr = weighted_mcr(
        summaries
            .iter()
            .enumerate()
            .map(|(i, s)| (avg.weight_at(i, summaries.len()), s.eb, s.pb)),
    );
    let mut total = CollatorSummary::default();
    let mut collated = 0_u32;
    for summary in summaries.iter().filter(|s| !s.is_empty()) {
        total.add(summary);
        collated += 1;
    }
    CollatorGradeResult {
        grade: mcr.map(collation_grade).unwrap_or(Grade::NA).to_string(),
        slots_inclusion: if len > 0 {
            collated as f64 / len as f64
        } else {
            0.0
        },
        produced_blocks_total: total.pb,
        missed_blocks_total: total.eb.saturating_sub(total.pb),
        ..Default::default()
    }
}

/// Get the profile of a collator by stash
pub async fn get_collator_profile_by_stash(
    stash: Path<String>,
    cache: Data<RedisPool>,
) -> Result<Json<CollatorProfileRecord>, ApiError> {
    let stash = stash.into_inner();
    let account = AccountId32::from_str(&stash)
        .map_err(|e| ApiError::BadRequest(format!("Invalid account: {stash:?} error: {e:?}")))?;

    let mut conn = get_conn(&cache).await?;
    let serialized: String = redis::cmd("GET")
        .arg(CacheKey::CollatorProfileByAccount(account))
        .query_async::<Option<String>>(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?
        .ok_or_else(|| {
            let msg = format!("Profile for collator address {account} was not found.");
            warn!("{}", msg);
            ApiError::NotFound(msg)
        })?;

    respond_json(serde_json::from_str(&serialized)?)
}

/// Pick a collator from the collators of a parachain session, not found if it is not one of them.
pub fn find_collator(
    result: CollatorsResult,
    account: &AccountId32,
    stash: &str,
) -> Result<CollatorByStashResult, ApiError> {
    let CollatorsResult {
        chain_key,
        para_id,
        session,
        slot,
        data,
        ..
    } = result;
    let session = session.unwrap_or_default();
    let collator = data
        .unwrap_or_default()
        .into_iter()
        .find(|c| AccountId32::from_str(&c.address).is_ok_and(|a| a == *account))
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "Collator {stash} not found in {} session {}",
                chain_key, session
            ))
        })?;
    // Note: the slot the parachain is in only makes sense here if it belongs to the collator
    let slot = slot.filter(|s| {
        s.owner
            .as_ref()
            .is_some_and(|o| AccountId32::from_str(o).is_ok_and(|a| a == *account))
    });
    Ok(CollatorByStashResult {
        chain_key,
        para_id,
        session,
        slot,
        collator,
    })
}

/// Get the collators of a parachain session, the current one if `session` is current
#[allow(clippy::too_many_arguments)]
pub async fn get_collators_result(
    conn: &mut Connection,
    chain_key: &ChainKey,
    session: &Index,
    show_stats: bool,
    show_block_numbers: bool,
    show_missed_slots: bool,
    show_slot: bool,
) -> Result<CollatorsResult, ApiError> {
    let current_session: Option<EpochIndex> = redis::cmd("GET")
        .arg(CacheKey::CollatorCurrentSession(chain_key.clone()))
        .query_async::<Option<EpochIndex>>(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let session_index = session_index(session, current_session);

    let data = get_collator_records(conn, chain_key, session_index).await?;

    let para_id = get_para_id(conn, chain_key).await?;

    // Note: session stats are only retrieved when requested
    let stats: CollatorSessionStats = if show_stats {
        redis::cmd("GET")
            .arg(CacheKey::CollatorStatsBySession(
                chain_key.clone(),
                session_index,
            ))
            .query_async::<Option<String>>(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    } else {
        CollatorSessionStats::default()
    };

    let mut result = CollatorsResult::new(
        chain_key.to_string(),
        para_id,
        session_index,
        stats,
        data,
        show_block_numbers,
        show_missed_slots,
    );

    attach_last_produced(conn, chain_key, &mut result).await?;

    // Note: the slot the parachain is in only makes sense for its current session
    if show_slot && current_session == Some(session_index) {
        result.slot = redis::cmd("GET")
            .arg(CacheKey::CollatorLiveSlot(chain_key.clone()))
            .query_async::<Option<String>>(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
            .and_then(|s| serde_json::from_str(&s).ok());
    }

    Ok(result)
}

/// Set the last block produced by each collator.
/// Note: it is not bound to the session
async fn attach_last_produced(
    conn: &mut Connection,
    chain_key: &ChainKey,
    result: &mut CollatorsResult,
) -> Result<(), ApiError> {
    let last_produced: BTreeMap<String, BlockNumber> = redis::cmd("HGETALL")
        .arg(CacheKey::LastAuthoredBlock(chain_key.clone()))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;
    for collator in result.data.iter_mut().flatten() {
        collator.lab = last_produced.get(&collator.address).copied();
    }
    Ok(())
}

/// Get the collators of a parachain in a relay chain session, the one of the validators.
/// Note: the slot is not set, and `session` is the relay chain one
pub async fn get_relay_session_collators_result(
    conn: &mut Connection,
    chain_key: &ChainKey,
    session: &Index,
    show_stats: bool,
    show_block_numbers: bool,
    show_missed_slots: bool,
) -> Result<CollatorsResult, ApiError> {
    let current_session = get_current_relay_session(conn).await?;
    let session = session_index(session, current_session);

    let data = read_collator_records(
        conn,
        CacheKey::CollatorKeysByEpoch(chain_key.clone(), session),
    )
    .await?;

    let para_id = get_para_id(conn, chain_key).await?;

    // Note: the stats of a relay chain session are cached by parachain
    let stats: CollatorSessionStats = if show_stats {
        redis::cmd("HGET")
            .arg(CacheKey::CollatorStatsByEpoch(session))
            .arg(para_id.to_string())
            .query_async::<Option<String>>(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    } else {
        CollatorSessionStats::default()
    };

    let mut result = CollatorsResult::new(
        chain_key.to_string(),
        para_id,
        session,
        stats,
        data,
        show_block_numbers,
        show_missed_slots,
    );
    attach_last_produced(conn, chain_key, &mut result).await?;
    Ok(result)
}

/// Records of the collators of a parachain session.
pub async fn get_collator_records(
    conn: &mut Connection,
    chain_key: &ChainKey,
    session: EpochIndex,
) -> Result<Vec<CollatorRecord>, ApiError> {
    read_collator_records(
        conn,
        CacheKey::CollatorKeysBySession(chain_key.clone(), session),
    )
    .await
}

/// Records of the collators listed in a set of record keys.
async fn read_collator_records(
    conn: &mut Connection,
    keys: CacheKey,
) -> Result<Vec<CollatorRecord>, ApiError> {
    let record_keys: Vec<String> = redis::cmd("SMEMBERS")
        .arg(keys)
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let mut data: Vec<CollatorRecord> = Vec::new();
    for key in record_keys {
        let serialized: Option<String> = redis::cmd("HGET")
            .arg(&key)
            .arg("record")
            .query_async(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?;
        match serialized.map(|s| serde_json::from_str::<CollatorRecord>(&s)) {
            Some(Ok(record)) => data.push(record),
            Some(Err(e)) => warn!("Collator record {key} could not be read: {e}"),
            None => {}
        }
    }
    Ok(data)
}

/// Parachain id of a chain as followed by the indexer, the configured one if it is not cached yet.
pub async fn get_para_id(conn: &mut Connection, chain_key: &ChainKey) -> Result<ParaId, ApiError> {
    let cached = redis::cmd("GET")
        .arg(CacheKey::ParaId(chain_key.clone()))
        .query_async::<Option<ParaId>>(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;
    let config = CONFIG.clone();
    Ok(cached.unwrap_or(chain_key.para_id(&config).unwrap_or(0)))
}

/// Slot a parachain is in right now.
pub async fn get_live_slot(
    conn: &mut Connection,
    chain_key: &ChainKey,
) -> Result<Option<LiveSlot>, ApiError> {
    Ok(redis::cmd("GET")
        .arg(CacheKey::CollatorLiveSlot(chain_key.clone()))
        .query_async::<Option<String>>(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?
        .and_then(|s| serde_json::from_str::<LiveSlot>(&s).ok()))
}

/// Slot each parachain is in right now, by parachain id.
/// Note: the slot a parachain is in changes with every block, so it is not cached with the stats
pub async fn get_live_slots(conn: &mut Connection) -> Result<BTreeMap<ParaId, LiveSlot>, ApiError> {
    let mut live: BTreeMap<ParaId, LiveSlot> = BTreeMap::new();
    for chain_key in [ChainKey::AH, ChainKey::PEOPLE, ChainKey::BULLETIN] {
        let slot = redis::cmd("GET")
            .arg(CacheKey::CollatorLiveSlot(chain_key.clone()))
            .query_async::<Option<String>>(&mut *conn)
            .await
            .map_err(CacheError::RedisCMDError)?
            .and_then(|s| serde_json::from_str::<LiveSlot>(&s).ok());
        if let Some(slot) = slot {
            live.insert(get_para_id(conn, &chain_key).await?, slot);
        }
    }
    Ok(live)
}

/// Set the slot and the blocks produced so far on the validators that are collating right now.
pub async fn attach_collation_live(
    conn: &mut Connection,
    validators: &mut [ValidatorResult],
) -> Result<(), ApiError> {
    if validators.iter().all(|v| v.collation.is_empty()) {
        return Ok(());
    }
    let live = get_live_slots(conn).await?;
    for validator in validators.iter_mut() {
        for entry in validator.collation.iter_mut() {
            if let Some(slot) = live.get(&entry.para_id) {
                entry.set_live(slot);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn collator_grade_favours_the_newest_sessions() {
        let session = |eb, pb| CollatorSummary {
            os: 1,
            eb,
            pb,
            ..Default::default()
        };
        let weighted = |summaries: &[CollatorSummary]| grade_collator(summaries, Avg::Weighted);
        let missed_long_ago = weighted(&[session(12, 6), session(12, 12)]);
        let missed_now = weighted(&[session(12, 12), session(12, 6)]);
        // H = 2/4, the oldest of two sessions weights 0.25: mcr 0.1 and 0.4
        assert_eq!(missed_long_ago.grade, "B");
        assert_eq!(missed_now.grade, "D+");
        assert_eq!(missed_now.missed_blocks_total, 6);
        assert_eq!(missed_now.slots_inclusion, 1.0);
        // no slots owned
        assert_eq!(weighted(&[CollatorSummary::default()]).grade, "-");
    }

    #[test]
    fn collator_grade_does_not_favour_any_session_if_the_average_is_plain() {
        let session = |eb, pb| CollatorSummary {
            os: 1,
            eb,
            pb,
            ..Default::default()
        };
        let missed_long_ago = grade_collator(&[session(12, 6), session(12, 12)], Avg::Plain);
        let missed_now = grade_collator(&[session(12, 12), session(12, 6)], Avg::Plain);
        // mcr 0.25 whichever the session where the blocks were missed
        assert_eq!(missed_long_ago.grade, "C+");
        assert_eq!(missed_now.grade, "C+");
        assert_eq!(missed_now.missed_blocks_total, 6);
    }

    use super::*;

    #[test]
    fn session_index_is_the_current_one_unless_it_is_a_number() {
        assert_eq!(session_index(&Index::Current, Some(9)), 9);
        assert_eq!(session_index(&Index::Current, None), 0);
        assert_eq!(session_index(&Index::Num(5), Some(9)), 5);
        assert_eq!(session_index(&Index::Str("7".into()), Some(9)), 7);
        assert_eq!(session_index(&Index::Str("current".into()), Some(9)), 9);
    }

    #[test]
    fn history_sessions_do_not_include_the_current_one_when_a_number_is_set() {
        assert_eq!(history_sessions(9, Some(6), None, None, 12), 3..9);
        assert_eq!(history_sessions(2, Some(6), None, None, 12), 0..2);
        assert_eq!(history_sessions(9, None, None, None, 12), 9..10);
    }

    #[test]
    fn history_sessions_between_from_and_to_include_both() {
        assert_eq!(history_sessions(9, None, Some(3), Some(5), 12), 3..6);
        assert_eq!(history_sessions(9, None, Some(4), Some(4), 12), 4..5);
        // `to` is the current session if not set
        assert_eq!(history_sessions(9, None, Some(7), None, 12), 7..10);
        // `from` is the oldest session the maximum allows
        assert_eq!(history_sessions(9, None, None, Some(20), 12), 9..21);
        assert_eq!(history_sessions(9, None, None, None, 12), 9..10);
        assert_eq!(history_sessions(9, None, None, Some(3), 12), 0..4);
    }

    #[test]
    fn find_collator_keeps_the_slot_only_if_it_belongs_to_the_collator() {
        let a = AccountId32([1; 32]);
        let b = AccountId32([2; 32]);
        let result = |owner: &AccountId32| {
            let mut result = CollatorsResult::new(
                "ah".into(),
                1000,
                7,
                Default::default(),
                vec![
                    CollatorRecord::new(a.to_string(), CollatorKind::Validator),
                    CollatorRecord::new(b.to_string(), CollatorKind::Validator),
                ],
                false,
                false,
            );
            result.slot = Some(LiveSlot {
                slot: 5,
                owner: Some(owner.to_string()),
                ..Default::default()
            });
            result
        };
        let found = find_collator(result(&a), &a, &a.to_string()).unwrap();
        assert_eq!(found.slot.map(|s| s.slot), Some(5));
        let found = find_collator(result(&b), &a, &a.to_string()).unwrap();
        assert!(found.slot.is_none());
        assert_eq!(found.collator.address, a.to_string());
    }
}
