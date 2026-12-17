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
use crate::handlers::collators::attach_collation_live;
use crate::handlers::params::Avg;
use crate::handlers::predictions::{attach_validators_predictions, get_validator_predictions};
use crate::{
    helpers::respond_json,
    responses::{
        AuthorityKey, AuthorityKeyCache, CacheMap, CohortValidatorsChangedResult,
        CohortValidatorsGradesResult, CohortsResult, CollationByParaResult,
        EraValidatorsGradesResult, ErasResult, RankingStats, ValidatorGradeResult,
        ValidatorProfilePredsResult, ValidatorProfileResult, ValidatorResult, ValidatorsResult,
    },
};
use actix_web::{
    web::{Data, Json, Path, Query},
    HttpRequest,
};
use log::{debug, warn};
use onet_cache::{
    error::CacheError,
    provider::{get_conn, RedisPool},
    types::{CacheKey, ChainKey, Index, Verbosity},
};
use onet_config::CONFIG;
use onet_dn::dn::try_fetch_stashes_from_remote_url;
use onet_pools::{PoolId, PoolNominees};
use onet_records::{
    collation_grade,
    collators::{CollationIndex, CollatorSummary},
    grade, weighted_average, weighted_mcr, BitfieldsRecord, BlockNumber, CollationScore,
    DiscoveryRecord, EpochIndex, Grade, ParaId, PointsShares, Subset, ValidatorProfileRecord,
};
use redis::aio::MultiplexedConnection as Connection;
use serde::{de::Deserializer, Deserialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::TryInto,
    iter::FromIterator,
    str::FromStr,
};
use subxt::utils::AccountId32;

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Role {
    Authority = 1,
    ParaAuthority = 2,
    Waiting = 3,
    Other = 4,
    NotDefined = 5,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authority => write!(f, "authority"),
            Self::ParaAuthority => write!(f, "para_authority"),
            Self::Waiting => write!(f, "waiting"),
            Self::Other => write!(f, "other"),
            Self::NotDefined => write!(f, "not_defined"),
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Ranking {
    Performance = 1,
    Pools = 2,
    NotDefined = 3,
}

impl std::fmt::Display for Ranking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Performance => write!(f, "performance"),
            Self::Pools => write!(f, "pools"),
            Self::NotDefined => write!(f, "not_defined"),
        }
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Report {
    Validator = 1,
    ValGroups = 2,
    Parachains = 3,
    Other = 4,
    NotDefined = 5,
}

type Sessions = Vec<EpochIndex>;

/// Counters of a validator over the sessions of the performance score.
/// Note: the sums are weighted, the newest sessions weight more, see `session_weight`.
#[derive(Debug, Clone, Default)]
struct ValidatorScoreAggregator {
    subset: Subset,
    // para sessions and votes in them
    para_epochs: u32,
    votes: u32,
    // sum of the weights of the para sessions
    weights: f64,
    // weighted sums of the para sessions
    mvr: f64,
    bur: f64,
    para_points: f64,
    score: u32,
}

impl ValidatorScoreAggregator {
    /// Only validators that voted as para validators are scored
    fn is_scored(&self) -> bool {
        self.para_epochs >= 1 && self.votes > 0
    }

    fn mvr(&self) -> f64 {
        self.mvr / self.weights
    }

    // bitfields availability ratio
    fn bar(&self) -> f64 {
        1.0 - self.bur / self.weights
    }

    fn avg_para_points(&self) -> f64 {
        self.para_points / self.weights
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Params {
    #[serde(default = "default_role")]
    role: Role,
    #[serde(default = "default_report")]
    report: Report,
    #[serde(default = "default_index")]
    session: Index,
    // stats indicates whether parachain details should be retrieved or not, default false
    // Note: `show_stats` is deprecated, use `stats`
    #[serde(default, alias = "show_stats")]
    stats: bool,
    // summary indicates whether parachain summary should be retrieved or not, default false
    // Note: `show_summary` is deprecated, use `summary`
    #[serde(default, alias = "show_summary")]
    summary: bool,
    // discovery indicates whether p2p data should be retrieved or not, default false
    // Note: `show_discovery` is deprecated, use `discovery`
    #[serde(default, alias = "show_discovery")]
    discovery: bool,
    // profile indicates whether validator identity should be retrieved or not, default false
    // Note: `show_profile` is deprecated, use `profile`
    #[serde(default, alias = "show_profile")]
    profile: bool,
    // collation_stats indicates whether the collation stats by parachain of each validator should be retrieved or not, default false
    // Note: they are part of the session stats, so `stats` retrieves them too
    #[serde(default)]
    collation_stats: bool,
    // preds indicates whether predictions should be attached to the validator or not, default false
    // Note: `show_preds` is deprecated, use `preds`
    #[serde(default, alias = "show_preds")]
    preds: bool,
    // show_sessions indicates whether the range of sessions graded (from_session, to_session) should be retrieved or not in cohort and era grades, default false
    #[serde(default)]
    show_sessions: bool,
    // nominees_only indicates validators that are present on nomination pools as nominees, dafault false
    #[serde(default)]
    nominees_only: bool,
    // collators_only indicates validators drawn as collators of a parachain in the requested sessions, default false
    #[serde(default)]
    collators_only: bool,
    // fetch_peers indicates whether peers should be also retrieved and included in the response, default false
    #[serde(default)]
    fetch_peers: bool,
    // avg is how the sessions are averaged in the grades: `plain` (default), all the sessions weight the same,
    // or `weighted`, the newest sessions weight more
    // Note: available in /validators/{stash}/grades, /eras/{era}/grades and /cohorts/{cohort}/grades
    #[serde(default)]
    avg: Avg,
    // collation indicates whether the collation grade by chain should be retrieved or not in the grades, default false
    // Note: only the chains where the validator collated are retrieved
    #[serde(default)]
    collation: bool,
    // address must be in combination with number_last_sessions
    #[serde(default)]
    address: String,
    #[serde(default = "default_number_last_sessions")]
    number_last_sessions: u32,
    // NOTE_DEPRECATED: _sessions_ param will be deprecated in favour of _from_ and _to_
    #[serde(default = "default_sessions")]
    #[serde(deserialize_with = "parse_sessions")]
    sessions: Sessions,
    #[serde(default)]
    #[serde(deserialize_with = "parse_session")]
    pub from: EpochIndex,
    #[serde(default)]
    #[serde(deserialize_with = "parse_session")]
    pub to: EpochIndex,
    // size indicates the number of validators requested, default 0
    #[serde(default)]
    size: u32,
    // ranking indicates which ranking should be pulled, default not_defined
    #[serde(default = "default_ranking")]
    ranking: Ranking,
    // ranking indicates which ranking should be pulled, default not_defined
    #[serde(default = "default_subset")]
    #[serde(deserialize_with = "deserialize_subset_from_any_case")]
    subset: Subset,
}
fn default_role() -> Role {
    Role::NotDefined
}

fn default_ranking() -> Ranking {
    Ranking::NotDefined
}

fn default_subset() -> Subset {
    Subset::NotDefined
}

fn default_report() -> Report {
    Report::NotDefined
}

fn default_index() -> Index {
    Index::Current
}

fn default_sessions() -> Sessions {
    vec![]
}

fn default_number_last_sessions() -> u32 {
    6
}

fn parse_session<'de, D>(d: D) -> Result<EpochIndex, D::Error>
where
    D: Deserializer<'de>,
{
    Deserialize::deserialize(d).map(|x: Option<_>| {
        x.unwrap_or("".to_string())
            .parse::<EpochIndex>()
            .unwrap_or_default()
    })
}

fn parse_sessions<'de, D>(d: D) -> Result<Sessions, D::Error>
where
    D: Deserializer<'de>,
{
    Deserialize::deserialize(d).map(|x: Option<_>| {
        let sessions_as_csv = x.unwrap_or("".to_string());
        let sessions: Sessions = sessions_as_csv
            .split(",")
            .map(|x| x.parse::<EpochIndex>().unwrap_or_default())
            .collect();
        sessions
    })
}

fn deserialize_subset_from_any_case<'de, D>(deserializer: D) -> Result<Subset, D::Error>
where
    D: Deserializer<'de>,
{
    let s: String = Deserialize::deserialize(deserializer)?;
    match s.to_lowercase().as_str() {
        "tvp" | "dn" => Ok(Subset::TVP),
        "nontvp" | "nondn" => Ok(Subset::NONTVP),
        "c100" | "100%" => Ok(Subset::C100),
        &_ => Ok(Subset::NotDefined),
    }
}

/// Whether the validator of the authority key is part of the draw of collators of a parachain
async fn is_collator(key: &str, conn: &mut Connection) -> Result<bool, ApiError> {
    let collation = redis::cmd("HGET")
        .arg(key)
        .arg("collation")
        .query_async::<Option<String>>(conn)
        .await
        .map_err(CacheError::RedisCMDError)?
        .and_then(|s| serde_json::from_str::<Vec<CollationIndex>>(&s).ok())
        .unwrap_or_default();
    Ok(!collation.is_empty())
}

/// Get active validators
#[allow(clippy::too_many_arguments)]
async fn get_session_authorities(
    index: EpochIndex,
    role: Role,
    show_stats: bool,
    show_collation_stats: bool,
    show_summary: bool,
    show_discovery: bool,
    show_profile: bool,
    collators_only: bool,
    cache: Data<RedisPool>,
) -> Result<ValidatorsResult, ApiError> {
    let mut conn = get_conn(&cache).await?;

    let authority_keys: Vec<String> = match role {
        Role::Authority => redis::cmd("SMEMBERS")
            .arg(CacheKey::AuthorityKeysBySession(index))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
        Role::ParaAuthority => redis::cmd("SMEMBERS")
            .arg(CacheKey::AuthorityKeysBySessionParaOnly(index))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
        _ => {
            let msg = format!(
                "Parameter role={} must be equal to one of the options: [authority, para_authority]",
                role
            );
            warn!("{}", msg);
            return Err(ApiError::BadRequest(msg));
        }
    };

    let mut data: Vec<ValidatorResult> = Vec::new();
    for key in authority_keys.iter() {
        if collators_only && !is_collator(key, &mut conn).await? {
            continue;
        }
        let mut auth: CacheMap = redis::cmd("HGETALL")
            .arg(key)
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?;

        if show_stats {
            let stats: CacheMap = redis::cmd("HGETALL")
                .arg(CacheKey::AuthorityRecordVerbose(
                    key.to_string(),
                    Verbosity::Stats,
                ))
                .query_async(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;
            auth.extend(stats);
        } else if show_collation_stats {
            extend_collation_stats(&mut conn, key, &mut auth).await?;
        }

        if show_summary {
            let summary: CacheMap = redis::cmd("HGETALL")
                .arg(CacheKey::AuthorityRecordVerbose(
                    key.to_string(),
                    Verbosity::Summary,
                ))
                .query_async(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;
            auth.extend(summary);
        }

        if show_discovery {
            let config = CONFIG.clone();
            let attempts = config.discovery_epoch_rate * config.discovery_history_attempts;
            let discovery =
                get_discovery_data(key, &mut conn, attempts.try_into().unwrap(), None).await?;
            if !discovery.is_empty() {
                auth.extend(discovery);
            }
        }

        if show_profile {
            let address: String = redis::cmd("HGET")
                .arg(key.to_string())
                .arg(String::from("address"))
                .query_async(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;

            let acc = AccountId32::from_str(&address).map_err(|e| {
                ApiError::BadRequest(format!("Invalid account: {:?} error: {e:?}", address))
            })?;

            // NOTE: the profile may not be cached (yet), in which case it is simply omitted
            let profile: Option<String> = redis::cmd("GET")
                .arg(CacheKey::ValidatorProfileByAccount(acc))
                .query_async(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;

            if let Some(profile) = profile {
                auth.insert(String::from("profile"), profile);
            } else {
                debug!("Profile not found in cache for: {}", address);
            }
        }

        data.push(auth.into());
    }

    Ok(ValidatorsResult::with_session(index, data))
}

/// Recursively fetches discovery data from cache
///
/// # Arguments
/// * `original_key` - The original authority key to look up
/// * `conn` - Redis connection
/// * `attempts` - Number of session attempts to try
/// * `current_key` - Current key being checked
///
/// # Returns
/// * `Result<BTreeMap<String, String>, ApiError>` - Discovery data or empty map if not found
pub async fn get_discovery_data(
    original_key: &str,
    conn: &mut Connection,
    attempts: usize,
    current_key: Option<AuthorityKey>,
) -> Result<BTreeMap<String, String>, ApiError> {
    // Use the provided key or parse the original on first call
    let current_key = match current_key {
        Some(key) => key,
        None => AuthorityKey::from(original_key.to_string()),
    };

    // Try to get discovery data for the current key
    let discovery = get_discovery_from_cache(&current_key.to_string(), conn).await?;

    // Get the serialized discovery data
    let serialized = discovery
        .get("discovery")
        .unwrap_or(&"{}".to_string())
        .to_string();
    let dr: DiscoveryRecord = serde_json::from_str(&serialized).unwrap_or_default();

    // If we found a version available in discovery data, return it
    if dr.is_version_available() {
        return Ok(discovery);
    }

    // If we've reached the maximum attempts, just log and return an empty map
    if attempts == 0 {
        // Fetch the stash from original key
        let key = AuthorityKey::from(original_key.to_string());
        match get_address_from_authority_key(&key, conn).await {
            Ok(stash) => {
                debug!(
                    "Discovery data not found for stash: {} key: {}",
                    stash, original_key
                );
            }
            Err(_) => {
                warn!("Failed to fetch stash for key: {}", original_key);
            }
        }

        return Ok(BTreeMap::new());
    }

    // Fetch the stash from authority key
    match get_address_from_authority_key(&current_key, conn).await {
        Ok(stash) => {
            // Try previous session
            let next_key =
                get_authority_key_from_stash_and_epoch(&stash, current_key.epoch_index - 1, conn)
                    .await?;

            // Recursive call with the new key and one less attempt
            return Box::pin(get_discovery_data(
                original_key,
                conn,
                attempts - 1,
                Some(next_key),
            ))
            .await;
        }
        Err(_) => {
            warn!(
                "Failed to fetch stash for key: {} and break the loop",
                current_key
            );
            Ok(BTreeMap::new())
        }
    }
}

async fn get_discovery_from_cache(
    key: &str,
    conn: &mut Connection,
) -> Result<CacheMap, CacheError> {
    let key = CacheKey::AuthorityRecordVerbose(key.to_string(), Verbosity::Discovery);
    let discovery: CacheMap = redis::cmd("HGETALL")
        .arg(key)
        .query_async(conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    Ok(discovery)
}

async fn get_address_from_authority_key(
    key: &AuthorityKey,
    conn: &mut Connection,
) -> Result<AccountId32, ApiError> {
    let address: String = redis::cmd("HGET")
        .arg(key.to_string())
        .arg("address")
        .query_async(conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let acc = AccountId32::from_str(&address)
        .map_err(|e| ApiError::InternalServerError(format!("{:?}", e)))?;

    Ok(acc)
}

async fn get_authority_key_from_stash_and_epoch(
    account_id: &AccountId32,
    epoch_index: EpochIndex,
    conn: &mut Connection,
) -> Result<AuthorityKey, CacheError> {
    let key = CacheKey::AuthorityKeyByAccountAndSession(*account_id, epoch_index);

    let data: AuthorityKeyCache = redis::cmd("HGETALL")
        .arg(key.clone())
        .query_async(conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    Ok(data.into())
}

/// Get validator by AuthorityKey
#[allow(clippy::too_many_arguments)]
async fn get_validator_by_authority_key(
    auth_key: AuthorityKey,
    show_stats: bool,
    show_collation_stats: bool,
    show_summary: bool,
    show_discovery: bool,
    show_profile: bool,
    hide_address: bool,
    cache: Data<RedisPool>,
) -> Result<ValidatorResult, ApiError> {
    let mut conn = get_conn(&cache).await?;

    let mut data: CacheMap = redis::cmd("HGETALL")
        .arg(auth_key.to_string())
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    if show_stats {
        let stats: CacheMap = redis::cmd("HGETALL")
            .arg(CacheKey::AuthorityRecordVerbose(
                auth_key.to_string(),
                Verbosity::Stats,
            ))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?;
        data.extend(stats);
    } else if show_collation_stats {
        extend_collation_stats(&mut conn, &auth_key.to_string(), &mut data).await?;
    }

    if show_summary {
        let summary: CacheMap = redis::cmd("HGETALL")
            .arg(CacheKey::AuthorityRecordVerbose(
                auth_key.to_string(),
                Verbosity::Summary,
            ))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?;
        data.extend(summary);
    }

    if show_discovery {
        let config = CONFIG.clone();
        let attempts = config.discovery_epoch_rate * config.discovery_history_attempts;
        let discovery = get_discovery_data(
            &auth_key.to_string(),
            &mut conn,
            attempts.try_into().unwrap(),
            None,
        )
        .await?;

        if !discovery.is_empty() {
            data.extend(discovery);
        }
    }

    if show_profile {
        if let Some(stash) = data.get("address") {
            if let Ok(stash) = AccountId32::from_str(stash) {
                // NOTE: Fetching validator profile from Redis cache handling Nil cases
                if let Ok(redis::Value::BulkString(raw_data)) = redis::cmd("GET")
                    .arg(CacheKey::ValidatorProfileByAccount(stash))
                    .query_async::<redis::Value>(&mut conn as &mut Connection)
                    .await
                {
                    let profile: String =
                        String::from_utf8(raw_data).expect("Data should be valid utf8");
                    data.insert(String::from("profile"), profile);
                } else {
                    debug!("Failed to fetch profile for: {}", stash);
                }
            }
        }
    }

    data.insert(String::from("session"), auth_key.epoch_index.to_string());

    // Hide address if requested
    if hide_address {
        data.remove("address");
    }

    Ok(data.into())
}

/// Add only the collation stats by parachain of an authority, which are part of its stats.
async fn extend_collation_stats(
    conn: &mut Connection,
    authority_key: &str,
    data: &mut CacheMap,
) -> Result<(), ApiError> {
    let stats_key = CacheKey::AuthorityRecordVerbose(authority_key.to_string(), Verbosity::Stats);
    let collation_stats: Option<String> = redis::cmd("HGET")
        .arg(stats_key)
        .arg("collation_stats")
        .query_async(conn)
        .await
        .map_err(CacheError::RedisCMDError)?;
    if let Some(collation_stats) = collation_stats {
        data.insert(String::from("collation_stats"), collation_stats);
    }
    Ok(())
}

/// Get validator by stash addresss and index
#[allow(clippy::too_many_arguments)]
async fn get_validator_by_stash_and_index(
    stash: AccountId32,
    session_index: EpochIndex,
    show_stats: bool,
    show_collation_stats: bool,
    show_summary: bool,
    show_discovery: bool,
    hide_address: bool,
    cache: Data<RedisPool>,
) -> Result<(ValidatorResult, AuthorityKey), ApiError> {
    let mut conn = get_conn(&cache).await?;

    let authority_key_data: AuthorityKeyCache = redis::cmd("HGETALL")
        .arg(CacheKey::AuthorityKeyByAccountAndSession(
            stash,
            session_index,
        ))
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    if authority_key_data.is_empty() {
        let msg = format!(
            "At session {} the validator address {} was not found.",
            session_index, stash
        );
        debug!("{}", msg);
        if hide_address {
            return Ok((
                ValidatorResult {
                    session: session_index,
                    ..Default::default()
                },
                authority_key_data.into(),
            ));
        }
        return Ok((
            ValidatorResult {
                address: stash.to_string(),
                session: session_index,
                ..Default::default()
            },
            authority_key_data.into(),
        ));
    }

    // let authority_key: AuthorityKey = authority_key_data.into();
    let data = get_validator_by_authority_key(
        authority_key_data.clone().into(),
        show_stats,
        show_collation_stats,
        show_summary,
        show_discovery,
        false,
        hide_address,
        cache,
    )
    .await?;
    Ok((data, authority_key_data.into()))
}

/// Get a validators filtered by query params
pub async fn get_validators(
    req: HttpRequest,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorsResult>, ApiError> {
    let show_preds = params.preds;
    let mut result = get_validators_by_params(req, params, cache.clone()).await?;
    let mut conn = get_conn(&cache).await?;
    // Note: attached here so cached queries, like the ranking, do not keep the slot
    attach_collation_live(&mut conn as &mut Connection, &mut result.data).await?;
    attach_last_authored_block(&mut conn as &mut Connection, &mut result.data).await?;
    if show_preds {
        attach_validators_predictions(&mut conn as &mut Connection, &mut result.data).await?;
    }
    Ok(result)
}

async fn get_validators_by_params(
    req: HttpRequest,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorsResult>, ApiError> {
    let config = CONFIG.clone();
    let mut conn = get_conn(&cache).await?;

    let requested_session_index: EpochIndex = match &params.session {
        Index::Str(index) => {
            if *index == "current" {
                redis::cmd("GET")
                    .arg(CacheKey::SessionByIndex(Index::Current))
                    .query_async(&mut conn as &mut Connection)
                    .await
                    .map_err(CacheError::RedisCMDError)?
            } else {
                index.parse::<EpochIndex>().unwrap_or_default()
            }
        }
        _ => redis::cmd("GET")
            .arg(CacheKey::SessionByIndex(Index::Current))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
    };

    // ******************
    //
    // waiting validators by address and requested session
    //
    if params.role == Role::Waiting {
        let res: ValidatorsResult =
            get_waiting_validators_by_session(requested_session_index, params.profile, cache)
                .await?;

        return respond_json(res);
    }

    // set a uple session range from params or default
    let (start_session, end_session) = if params.from != 0 && params.from < params.to {
        (params.from, params.to)
    } else if params.number_last_sessions != 0 {
        (
            requested_session_index - params.number_last_sessions,
            requested_session_index - 1,
        )
    } else {
        (requested_session_index, requested_session_index)
    };

    // ******************
    //
    // validators by address and last sessions
    //
    if !params.address.is_empty() && params.number_last_sessions != 0 {
        let stash = AccountId32::from_str(&params.address).map_err(|e| {
            ApiError::BadRequest(format!(
                "Invalid account: {:?} error: {e:?}",
                params.address
            ))
        })?;
        let mut data: Vec<ValidatorResult> = Vec::new();

        let mut i = Some(start_session);
        while let Some(session_index) = i {
            if session_index > end_session {
                i = None;
            } else {
                let (validator_data, mut authority_key) = get_validator_by_stash_and_index(
                    stash,
                    session_index,
                    params.stats,
                    params.collation_stats,
                    params.summary,
                    params.discovery,
                    false,
                    cache.clone(),
                )
                .await?;

                data.push(validator_data.clone());

                if params.fetch_peers && validator_data.is_para {
                    if let Some(peers_array) = validator_data.para.get("peers") {
                        match peers_array {
                            Value::Array(peers) => {
                                for peer in peers {
                                    if let Some(index) = peer.as_u64() {
                                        // set peer_authority_index into authority_key so that peer data
                                        // could be retrieved from cache from the exactly same session
                                        authority_key.authority_index = index as u32;
                                        let peer_data = get_validator_by_authority_key(
                                            authority_key.clone(),
                                            params.stats,
                                            params.collation_stats,
                                            params.summary,
                                            params.discovery,
                                            params.profile,
                                            false,
                                            cache.clone(),
                                        )
                                        .await?;

                                        data.push(peer_data);
                                    }
                                }
                            }
                            _ => {
                                warn!(
                                    "Invalid peers Type for stash {} in session {}",
                                    stash, session_index
                                );
                            }
                        };
                    }
                }

                i = Some(session_index + 1);
            }
        }

        return respond_json(ValidatorsResult::with_data(data));
    }

    // ******************
    //
    // authorities by session
    //
    if params.from != 0 && params.from < params.to && params.role == Role::Authority {
        let mut data: Vec<ValidatorResult> = Vec::new();
        let mut i = Some(start_session);
        while let Some(session_index) = i {
            if session_index > end_session {
                i = None;
            } else {
                let authority_keys: Vec<String> = redis::cmd("SMEMBERS")
                    .arg(CacheKey::AuthorityKeysBySession(session_index))
                    .query_async(&mut conn as &mut Connection)
                    .await
                    .map_err(CacheError::RedisCMDError)?;

                for key in authority_keys.iter() {
                    if params.collators_only && !is_collator(key, &mut conn).await? {
                        continue;
                    }
                    let val = get_validator_by_authority_key(
                        (*key).clone().into(),
                        params.stats,
                        params.collation_stats,
                        params.summary,
                        params.discovery,
                        params.profile,
                        false,
                        cache.clone(),
                    )
                    .await?;
                    data.push(val);
                }
                i = Some(session_index + 1);
            }
        }

        return respond_json(ValidatorsResult::with_data(data));
    }

    // ******************
    //
    // validators by performance ranking, see `rank_by_performance`
    //
    if params.from != 0 && params.from < params.to && params.ranking == Ranking::Performance {
        // Check if query is already cached
        // Note: an entry that can not be read, e.g. cached by another version, is calculated again
        let cached = redis::cmd("GET")
            .arg(CacheKey::QueryValidators(req.query_string().to_string()))
            .query_async::<String>(&mut conn as &mut Connection)
            .await
            .ok()
            .and_then(|serialized_data| parse_cached_validators(&serialized_data));
        if let Some(data) = cached {
            return respond_json(ValidatorsResult::with_data(data).with_avg(params.avg));
        } else {
            // sessions requested, oldest first
            let mut sessions: Vec<SessionValidators> = Vec::new();
            let mut i = Some(start_session);
            while let Some(session_index) = i {
                if session_index > end_session {
                    i = None;
                } else {
                    let authority_keys: Vec<String> = redis::cmd("SMEMBERS")
                        .arg(CacheKey::AuthorityKeysBySessionParaOnly(session_index))
                        .query_async(&mut conn as &mut Connection)
                        .await
                        .map_err(CacheError::RedisCMDError)?;

                    let mut session = SessionValidators::new();
                    for key in authority_keys.iter() {
                        let val = get_validator_by_authority_key(
                            (*key).clone().into(),
                            params.stats,
                            false,
                            true,
                            false,
                            true,
                            false,
                            cache.clone(),
                        )
                        .await?;
                        let session_collation = get_session_collation(
                            &mut conn,
                            &(*key).clone().into(),
                            &val.collation_summary,
                        )
                        .await?;
                        session.push((val, session_collation));
                    }
                    sessions.push(session);
                    i = Some(session_index + 1);
                }
            }

            let data = rank_by_performance(
                sessions,
                &points_shares(),
                params.avg,
                config.minimum_collation_expected_blocks,
                &params.subset,
                params.collators_only,
                params.size.try_into().unwrap_or_default(),
            );

            // Serialize data and cache for one session
            // 1 hour kusama, 4 hours polkadot
            let serialized = serde_json::to_string(&data)?;
            redis::cmd("SET")
                .arg(CacheKey::QueryValidators(req.query_string().to_string()))
                .arg(serialized.to_string())
                .arg("ex")
                .arg(config.blocks_per_session * 6)
                .query_async::<String>(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;

            return respond_json(ValidatorsResult::with_data(data).with_avg(params.avg));
        }
    }

    // ******************
    //
    // validators in pools (nominees)
    //
    if params.nominees_only || params.ranking == Ranking::Pools {
        let mut data: Vec<ValidatorResult> = Vec::new();
        let mut nominees: BTreeMap<AccountId32, u32> = BTreeMap::new();
        if let Ok(session_pool_ids) = redis::cmd("ZRANGE")
            .arg(CacheKey::NominationPoolIdsBySession(
                requested_session_index,
            ))
            .arg(0) // min
            .arg(-1) // max
            .query_async::<Vec<PoolId>>(&mut conn as &mut Connection)
            .await
        {
            if !session_pool_ids.is_empty() {
                for id in session_pool_ids.iter() {
                    // pull pool nominees and build a unique set of stashes
                    if let Ok(serialized_data) = redis::cmd("GET")
                        .arg(CacheKey::NominationPoolNomineesByPoolAndSession(
                            *id,
                            requested_session_index,
                        ))
                        .query_async::<String>(&mut conn as &mut Connection)
                        .await
                    {
                        let pool_nominees: PoolNominees =
                            serde_json::from_str(&serialized_data).unwrap_or_default();
                        for stash in pool_nominees.nominees {
                            nominees.entry(stash).and_modify(|s| *s += 1).or_insert(1);
                        }
                    }
                }
            }

            // Convert map to vec to be easily sortable and truncated
            let mut nominees_vec = Vec::from_iter(nominees);
            // Pool ranking is just based on how many times a validator is picked by pool operators has nominee
            if params.ranking == Ranking::Pools {
                nominees_vec.sort_by(|(_, a), (_, b)| b.cmp(a));
            }
            // Truncate nominees
            if params.size > 0 {
                nominees_vec.truncate(params.size.try_into().unwrap());
            }
            //
            // Pull profiles
            //
            for (stash, counter) in nominees_vec {
                if let Ok(authority_key_data) = redis::cmd("HGETALL")
                    .arg(CacheKey::AuthorityKeyByAccountAndSession(
                        stash,
                        requested_session_index,
                    ))
                    .query_async::<AuthorityKeyCache>(&mut conn as &mut Connection)
                    .await
                {
                    if authority_key_data.is_empty() {
                        // pull only profile
                        if let Ok(serialized_data) = redis::cmd("GET")
                            .arg(CacheKey::ValidatorProfileByAccount(stash))
                            .query_async::<String>(&mut conn as &mut Connection)
                            .await
                        {
                            let mut v = ValidatorResult::with_address(stash.to_string());
                            v.session = requested_session_index;
                            v.profile = serde_json::from_str(&serialized_data).unwrap_or_default();
                            v.pool_counter = counter;
                            data.push(v);
                        }
                    } else {
                        let authority_key: AuthorityKey = authority_key_data.into();

                        if let Ok(mut v) = get_validator_by_authority_key(
                            authority_key,
                            params.stats,
                            params.collation_stats,
                            params.summary,
                            params.discovery,
                            params.profile,
                            false,
                            cache.clone(),
                        )
                        .await
                        {
                            v.pool_counter = counter;
                            data.push(v);
                        }
                    }
                }
            }
        }

        return respond_json(ValidatorsResult::with_data(data));
    }

    // ******************
    //
    // (default) validators in current session
    //
    let res: ValidatorsResult = get_session_authorities(
        requested_session_index,
        params.role.clone(),
        params.stats,
        params.collation_stats,
        params.summary,
        params.discovery,
        params.profile,
        params.collators_only,
        cache,
    )
    .await?;

    respond_json(res)
}

/// Validators of a session, with their collation by parachain
type SessionValidators = Vec<(ValidatorResult, SessionCollation)>;

/// Score the validators of the sessions, given oldest first, and return them ranked by performance.
///
/// ```text
/// SCORE_1 = (1-MVR) * 0.50
///         + BAR * 0.25
///         + (AVG_PV_POINTS - MIN_AVG_PV_POINTS) / (MAX_AVG_PV_POINTS - MIN_AVG_PV_POINTS) * 0.18
///         + PV_SESSIONS / TOTAL_SESSIONS * 0.07
/// ```
///
/// As in the grades, the newest sessions weight more: `WEIGHT = 0.5 ^ (AGE / H)`, where `AGE` is the
/// number of sessions back from the newest one and `H` a quarter of the sessions given. `MVR`, `BAR`
/// and `AVG_PV_POINTS` are the weighted averages of the para sessions, and
/// `PV_SESSIONS / TOTAL_SESSIONS` is the ratio of the weights.
///
/// Validators that also collated, with at least `minimum_collation_blocks` expected blocks over the
/// sessions, get part of the score from their collation, weighted by the points shares:
///
/// ```text
/// SCORE_2 = SCORE_1 * (1-W) + (1-MCR) * W
/// ```
///
/// where `MCR` is the missed collation ratio of each parachain, weighted missed blocks over weighted
/// expected blocks, averaged by the shares of the parachains, and `W` is the weighted average over
/// the sessions of the share of the parachains collated, see `PointsShares::collation_weight`.
/// Validators without collation keep `SCORE_1`.
///
/// Only validators with at least `TOTAL_SESSIONS / 12 + 1` para sessions are returned, filtered by
/// `subset` if defined. `collators_only` keeps only the validators drawn as collators of a parachain.
/// `size` 0 returns all of them.
fn rank_by_performance(
    sessions: Vec<SessionValidators>,
    shares: &PointsShares,
    avg: Avg,
    minimum_collation_blocks: u32,
    subset: &Subset,
    collators_only: bool,
    size: usize,
) -> Vec<ValidatorResult> {
    let mut aggregator: BTreeMap<String, ValidatorScoreAggregator> = BTreeMap::new();
    let mut validators: BTreeMap<String, ValidatorResult> = BTreeMap::new();
    // collation of each validator over the sessions
    let mut collation: BTreeMap<String, CollationAggregator> = BTreeMap::new();
    // validators drawn as collators in any of the sessions
    let mut collators: BTreeSet<String> = BTreeSet::new();
    let number_sessions = sessions.len();
    let total_epochs = number_sessions as u32;
    let mut total_weights = 0.0_f64;

    for (i, session) in sessions.into_iter().enumerate() {
        let weight = avg.weight_at(i, number_sessions);
        total_weights += weight;
        for (val, session_collation) in session {
            add_session_to_score(&mut aggregator, weight, &val);
            if val.is_collator {
                collators.insert(val.address.clone());
            }
            collation.entry(val.address.clone()).or_default().add(
                weight,
                &val.collation_summary,
                &session_collation,
                shares,
            );
            validators.insert(val.address.clone(), val);
        }
    }

    // Convert map to vec to be easily sortable and truncated
    let mut aggregator_vec = Vec::from_iter(aggregator);

    // Normalize avg_para_points
    let avg_para_points: Vec<f64> = aggregator_vec
        .iter()
        .filter(|(_, a)| a.is_scored())
        .map(|(_, a)| a.avg_para_points())
        .collect();
    let max = avg_para_points.iter().copied().fold(0.0_f64, f64::max);
    let min = avg_para_points.iter().copied().fold(max, f64::min);

    // Calculate scores & mutate validator result
    aggregator_vec
        .iter_mut()
        .filter(|(_, a)| a.is_scored())
        .for_each(|(stash, a)| {
            let mvr = a.mvr();
            let avg_para_points = a.avg_para_points();
            // collation is only taken into account with enough expected blocks
            let collation_score = collation
                .get(stash)
                .and_then(|c| c.score(shares, minimum_collation_blocks));
            let mcr = collation_score.map(|c| c.mcr);
            a.score = if max - min > 0.0 {
                performance_score(
                    (1.0_f64 - mvr) * 0.50_f64
                        + a.bar() * 0.25_f64
                        + (avg_para_points - min) / (max - min) * 0.18_f64
                        + a.weights / total_weights * 0.07_f64,
                    collation_score,
                )
            } else {
                0
            };
            // Add ranking stats to the validator result
            validators.entry(stash.clone()).and_modify(|v| {
                v.ranking = RankingStats::with(
                    a.score,
                    mvr,
                    avg_para_points.round() as u32,
                    a.para_epochs,
                    mcr,
                );
            });
        });

    // Filter by subset and min para epochs
    // min_para_epochs = 1 if total_full_epochs < 12;
    // min_para_epochs = 2 if total_full_epochs < 24;
    // min_para_epochs = 3 if total_full_epochs < 36;
    // min_para_epochs = 4 if total_full_epochs < 48;
    // min_para_epochs = 5 if total_full_epochs = 48;
    let min_para_epochs = (total_epochs / 12) + 1;
    aggregator_vec.retain(|(address, a)| {
        (a.subset == *subset || *subset == Subset::NotDefined)
            && a.para_epochs >= min_para_epochs
            && (!collators_only || collators.contains(address.as_str()))
    });

    // Sort ranking validators by score
    aggregator_vec.sort_by_key(|(_, a)| std::cmp::Reverse(a.score));

    // Truncate aggregator
    if size > 0 {
        aggregator_vec.truncate(size);
    }

    aggregator_vec
        .into_iter()
        .filter_map(|(stash, _)| validators.remove(&stash))
        .collect()
}

/// Add a session of a validator to the counters of the performance score
fn add_session_to_score(
    aggregator: &mut BTreeMap<String, ValidatorScoreAggregator>,
    weight: f64,
    val: &ValidatorResult,
) {
    let entry = aggregator.entry(val.address.clone()).or_default();
    entry.subset = val.profile.subset.clone();
    entry.para_epochs += 1;
    entry.weights += weight;
    entry.para_points += weight * f64::from(val.auth.para_points());

    // ratios of the session, as in the grades
    let missed = val.para_summary.missed_votes();
    let votes = val.para_summary.explicit_votes() + val.para_summary.implicit_votes() + missed;
    if votes > 0 {
        entry.votes += votes;
        entry.mvr += weight * f64::from(missed) / f64::from(votes);
    }
    if let Some(bitfields) = val.para.get("bitfields") {
        let ba = bitfields.get("ba").and_then(Value::as_u64).unwrap_or(0);
        let bu = bitfields.get("bu").and_then(Value::as_u64).unwrap_or(0);
        if ba + bu > 0 {
            entry.bur += weight * bu as f64 / (ba + bu) as f64;
        }
    }
}

/// Set the last block ever authored by each validator on the relay chain.
pub async fn attach_last_authored_block(
    conn: &mut Connection,
    validators: &mut [ValidatorResult],
) -> Result<(), ApiError> {
    let addresses: Vec<String> = validators
        .iter()
        .filter(|v| !v.address.is_empty())
        .map(|v| v.address.clone())
        .collect();
    if addresses.is_empty() {
        return Ok(());
    }
    let last: Vec<Option<BlockNumber>> = redis::cmd("HMGET")
        .arg(CacheKey::LastAuthoredBlock(ChainKey::RC))
        .arg(&addresses)
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;
    let last: BTreeMap<&String, BlockNumber> = addresses
        .iter()
        .zip(last)
        .filter_map(|(address, block)| block.map(|b| (address, b)))
        .collect();
    for validator in validators.iter_mut() {
        validator
            .auth
            .set_last_authored_block(last.get(&validator.address).copied());
    }
    Ok(())
}

/// Get a validator by stash
pub async fn get_validator_by_stash(
    stash: Path<String>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let stash = AccountId32::from_str(&stash.to_string()).map_err(|e| {
        ApiError::BadRequest(format!(
            "Invalid account: {:?} error: {e:?}",
            &*stash.to_string()
        ))
    })?;

    let session_index: EpochIndex = match &params.session {
        Index::Str(index) => {
            if *index == "current" {
                redis::cmd("GET")
                    .arg(CacheKey::SessionByIndex(Index::Current))
                    .query_async(&mut conn as &mut Connection)
                    .await
                    .map_err(CacheError::RedisCMDError)?
            } else {
                index.parse::<EpochIndex>().unwrap_or_default()
            }
        }
        _ => redis::cmd("GET")
            .arg(CacheKey::SessionByIndex(Index::Current))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
    };

    let (mut data, _) = get_validator_by_stash_and_index(
        stash,
        session_index,
        params.stats,
        params.collation_stats,
        params.summary,
        params.discovery,
        false,
        cache,
    )
    .await?;

    attach_collation_live(
        &mut conn as &mut Connection,
        std::slice::from_mut(&mut data),
    )
    .await?;
    attach_last_authored_block(
        &mut conn as &mut Connection,
        std::slice::from_mut(&mut data),
    )
    .await?;

    if params.preds {
        data.preds = get_validator_predictions(&mut conn as &mut Connection, stash).await?;
    }

    respond_json(data)
}

pub async fn get_peer_by_authority(
    path: Path<(String, u32)>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let (stash, peer_authority_index) = path.into_inner();

    let stash = AccountId32::from_str(&stash.to_string()).map_err(|e| {
        ApiError::BadRequest(format!(
            "Invalid account: {:?} error: {e:?}",
            &*stash.to_string()
        ))
    })?;

    let session_index: EpochIndex = match &params.session {
        Index::Str(index) => {
            if *index == "current" {
                redis::cmd("GET")
                    .arg(CacheKey::SessionByIndex(Index::Current))
                    .query_async(&mut conn as &mut Connection)
                    .await
                    .map_err(CacheError::RedisCMDError)?
            } else {
                index.parse::<EpochIndex>().unwrap_or_default()
            }
        }
        _ => redis::cmd("GET")
            .arg(CacheKey::SessionByIndex(Index::Current))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
    };

    let authority_key_data: AuthorityKeyCache = redis::cmd("HGETALL")
        .arg(CacheKey::AuthorityKeyByAccountAndSession(
            stash,
            session_index,
        ))
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    if authority_key_data.is_empty() {
        let msg = format!(
            "At session {} the validator address {} was not found.",
            session_index, stash
        );
        warn!("{}", msg);
        return Err(ApiError::NotFound(msg));
    }

    let mut authority_key: AuthorityKey = authority_key_data.into();
    // set peer_authority_index into authority_key so that peer data
    // could be retrieved from cache from the exactly same session
    authority_key.authority_index = peer_authority_index;

    let data = get_validator_by_authority_key(
        authority_key,
        params.stats,
        params.collation_stats,
        params.summary,
        params.discovery,
        params.profile,
        false,
        cache,
    )
    .await?;

    respond_json(data)
}

/// Get a validator profile by stash
pub async fn get_validator_profile_by_stash(
    stash: Path<String>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorProfilePredsResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let stash = AccountId32::from_str(&stash.to_string()).map_err(|e| {
        ApiError::BadRequest(format!(
            "Invalid account: {:?} error: {e:?}",
            &*stash.to_string()
        ))
    })?;

    let serialized_data: String = redis::cmd("GET")
        .arg(CacheKey::ValidatorProfileByAccount(stash))
        .query_async::<Option<String>>(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?
        .ok_or_else(|| {
            let msg = format!("Profile for validator address {} was not found.", stash);
            warn!("{}", msg);
            ApiError::NotFound(msg)
        })?;

    respond_json(ValidatorProfilePredsResult {
        profile: ValidatorProfileResult::from(serialized_data),
        preds: get_validator_predictions(&mut conn as &mut Connection, stash).await?,
    })
}

/// Validators of a cached query, none if the cached value can not be read (e.g. it was cached by
/// another version) so the query is calculated again instead of failing.
fn parse_cached_validators(serialized_data: &str) -> Option<Vec<ValidatorResult>> {
    match serde_json::from_str(serialized_data) {
        Ok(data) => Some(data),
        Err(e) => {
            warn!("Cached query validators ignored: {e:?}");
            None
        }
    }
}

/// Performance score scaled to an integer. Validators that also collated get the weight of their
/// collation from the produced blocks ratio (1 - mcr), the remainder is the score without collation.
fn performance_score(base: f64, collation: Option<CollationScore>) -> u32 {
    let score = match collation {
        Some(c) => base * (1.0 - c.weight) + (1.0 - c.mcr) * c.weight,
        None => base,
    };
    (score * 1000000.0_f64) as u32
}

/// Collation of a validator aggregated over the sessions of the performance score.
/// Note: as in the grades, the newest sessions weight more.
#[derive(Default)]
struct CollationAggregator {
    // expected blocks, not weighted
    expected_blocks: u32,
    // weight, expected and produced blocks of each session, by parachain
    by_para: BTreeMap<ParaId, Vec<(f64, u32, u32)>>,
    // weighted sum of the collation weights of the sessions and sum of the weights
    collation_weights: f64,
    weights: f64,
}

impl CollationAggregator {
    fn add(
        &mut self,
        weight: f64,
        summary: &CollatorSummary,
        session_collation: &SessionCollation,
        shares: &PointsShares,
    ) {
        self.expected_blocks += summary.eb;
        for (para_id, c) in session_collation {
            self.by_para
                .entry(*para_id)
                .or_default()
                .push((weight, c.eb, c.pb));
        }
        let collated = session_collation
            .iter()
            .filter(|(_, c)| c.eb > 0)
            .map(|(id, _)| *id);
        self.collation_weights += weight * shares.collation_weight(collated);
        self.weights += weight;
    }

    /// Collation as part of the score, none without enough expected blocks
    fn score(&self, shares: &PointsShares, minimum_blocks: u32) -> Option<CollationScore> {
        if self.expected_blocks < minimum_blocks {
            return None;
        }
        let mcr = mcr_by_shares(
            self.by_para.iter().filter_map(|(id, sessions)| {
                weighted_mcr(sessions.iter().copied()).map(|mcr| (*id, mcr))
            }),
            shares,
        )?;
        Some(CollationScore {
            mcr,
            weight: self.collation_weights / self.weights,
        })
    }
}

/// Average of the mcr of the parachains by their shares, none if none of them has a share
fn mcr_by_shares(
    mcrs: impl IntoIterator<Item = (ParaId, f64)>,
    shares: &PointsShares,
) -> Option<f64> {
    weighted_average(
        mcrs.into_iter()
            .map(|(para_id, mcr)| (f64::from(shares.para(para_id)), mcr)),
    )
}

/// Collation by parachain of a validator in a session.
/// Note: it is only read if the validator collated, as given by its summary.
async fn get_session_collation(
    conn: &mut Connection,
    authority_key: &AuthorityKey,
    summary: &CollatorSummary,
) -> Result<SessionCollation, ApiError> {
    if summary.is_empty() {
        return Ok(SessionCollation::default());
    }
    let stats_key = CacheKey::AuthorityRecordVerbose(authority_key.to_string(), Verbosity::Stats);
    Ok(redis::cmd("HGET")
        .arg(stats_key)
        .arg("collation_stats")
        .query_async::<Option<String>>(conn)
        .await
        .map_err(CacheError::RedisCMDError)?
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or_default())
}

/// Collation of a validator over the sessions
struct CollationGrade {
    // sessions in which the validator owned slots over the requested sessions
    slots_inclusion: f64,
    produced_blocks: u32,
    missed_blocks: u32,
    score: Option<CollationScore>,
}

/// Collation grade of each chain the validator collated on, `collation_data` has one entry by session, oldest first.
/// Note: only the parachains with a configured id are retrieved
fn collation_by_chain(
    collation_data: &[SessionCollation],
    avg: Avg,
    number_last_sessions: u32,
) -> Vec<CollationByParaResult> {
    let config = CONFIG.clone();
    [ChainKey::AH, ChainKey::PEOPLE, ChainKey::BULLETIN]
        .iter()
        .filter_map(|chain_key| {
            let para_id = chain_key.para_id(&config)?;
            let summaries: Vec<(usize, &CollatorSummary)> = collation_data
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.get(&para_id).map(|c| (i, c)))
                .filter(|(_, c)| !c.is_empty())
                .collect();
            if summaries.is_empty() {
                return None;
            }
            let mut total = CollatorSummary::default();
            for (_, c) in summaries.iter() {
                total.add(c);
            }
            let mcr = weighted_mcr(
                summaries
                    .iter()
                    .map(|(i, c)| (avg.weight_at(*i, collation_data.len()), c.eb, c.pb)),
            );
            Some(CollationByParaResult {
                para_id,
                grade: mcr.map(collation_grade).unwrap_or(Grade::NA).to_string(),
                slots_inclusion: if number_last_sessions > 0 {
                    summaries.len() as f64 / number_last_sessions as f64
                } else {
                    0.0
                },
                produced_blocks_total: total.pb,
                missed_blocks_total: total.eb.saturating_sub(total.pb),
            })
        })
        .collect()
}

/// Shares of the points by chain, as configured
pub(crate) fn points_shares() -> PointsShares {
    PointsShares {
        relay: CONFIG.relay_points_share,
        paras: BTreeMap::from([
            (CONFIG.asset_hub_para_id, CONFIG.asset_hub_points_share),
            (CONFIG.people_para_id, CONFIG.people_points_share),
            (CONFIG.bulletin_para_id, CONFIG.bulletin_points_share),
        ]),
    }
}

/// Collation of a validator in a session, by parachain
type SessionCollation = BTreeMap<ParaId, CollatorSummary>;

/// Sum the collation of the sessions and calculate its score over them.
/// Note: `validator_data` and `collation_data` have one entry by session, oldest first. The totals are not weighted,
/// but in the score the newest sessions weight more, see `session_weight`:
/// - mcr: the weighted mcr of each parachain, averaged by the points share of the parachains
/// - weight: average of the collation weight of the sessions in which the validator had duties
fn calculate_collation(
    validator_data: &[ValidatorResult],
    collation_data: &[SessionCollation],
    shares: &PointsShares,
    avg: Avg,
    number_last_sessions: u32,
) -> CollationGrade {
    let mut total = CollatorSummary::default();
    let mut sessions = 0_u32;
    for validator in validator_data
        .iter()
        .filter(|v| !v.collation_summary.is_empty())
    {
        total.add(&validator.collation_summary);
        sessions += 1;
    }

    // mcr of each parachain
    let para_ids: BTreeSet<ParaId> = collation_data
        .iter()
        .flat_map(|s| s.keys().copied())
        .collect();
    let mcr = mcr_by_shares(
        para_ids.into_iter().filter_map(|para_id| {
            weighted_mcr(collation_data.iter().enumerate().filter_map(|(i, s)| {
                s.get(&para_id)
                    .map(|c| (avg.weight_at(i, collation_data.len()), c.eb, c.pb))
            }))
            .map(|mcr| (para_id, mcr))
        }),
        shares,
    );

    // collation weight, sessions without any duty are not taken into account
    let weight = weighted_average(
        validator_data
            .iter()
            .zip(collation_data)
            .enumerate()
            .filter(|(_, (v, s))| v.is_para || s.values().any(|c| c.eb > 0))
            .map(|(i, (_, s))| {
                let collated = s.iter().filter(|(_, c)| c.eb > 0).map(|(id, _)| *id);
                (
                    avg.weight_at(i, validator_data.len()),
                    shares.collation_weight(collated),
                )
            }),
    )
    .unwrap_or_default();

    let score = mcr.map(|mcr| CollationScore { mcr, weight });

    CollationGrade {
        slots_inclusion: if number_last_sessions > 0 {
            sessions as f64 / number_last_sessions as f64
        } else {
            0.0
        },
        produced_blocks: total.pb,
        missed_blocks: total.eb.saturating_sub(total.pb),
        score,
    }
}

async fn calculate_validator_grade_by_stash(
    stash: String,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<ValidatorGradeResult, ApiError> {
    let config = CONFIG.clone();
    let mut conn = get_conn(&cache).await?;
    let stash = AccountId32::from_str(&stash.to_string()).map_err(|e| {
        ApiError::BadRequest(format!(
            "Invalid account: {:?} error: {e:?}",
            &*stash.to_string()
        ))
    })?;

    // get current session
    let requested_session_index: EpochIndex = match &params.session {
        Index::Str(index) => {
            if *index == "current" {
                redis::cmd("GET")
                    .arg(CacheKey::SessionByIndex(Index::Current))
                    .query_async(&mut conn as &mut Connection)
                    .await
                    .map_err(CacheError::RedisCMDError)?
            } else {
                index.parse::<EpochIndex>().unwrap_or_default()
            }
        }
        Index::Num(index) => *index as u32,
        _ => redis::cmd("GET")
            .arg(CacheKey::SessionByIndex(Index::Current))
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?,
    };

    let mut validator_data: Vec<ValidatorResult> = Vec::new();
    // collation by parachain of each session in `validator_data`
    let mut collation_data: Vec<SessionCollation> = Vec::new();

    if params.number_last_sessions > 0
        && params.number_last_sessions <= config.maximum_number_last_sessions
    {
        let mut last = Some(requested_session_index - params.number_last_sessions);

        while let Some(session_index) = last {
            if session_index >= requested_session_index {
                last = None;
            } else {
                let (session_data, authority_key) = get_validator_by_stash_and_index(
                    stash,
                    session_index,
                    false,
                    false,
                    true,
                    false,
                    true,
                    cache.clone(),
                )
                .await?;

                let collation = get_session_collation(
                    &mut conn,
                    &authority_key,
                    &session_data.collation_summary,
                )
                .await?;
                collation_data.push(collation);
                validator_data.push(session_data);

                last = Some(session_index + 1);
            }
        }
    } else {
        let msg = format!(
            "The value of parameter 'number_last_sessions' must be between 1 and {}.",
            config.maximum_number_last_sessions
        );
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }

    // calculate auth_epochs and para_epochs
    let auth_epochs = validator_data.iter().filter(|v| v.is_auth).count();
    let para_epochs = validator_data.iter().filter(|v| v.is_para).count();

    // collation of the sessions, if the validator collated
    let collation = calculate_collation(
        &validator_data,
        &collation_data,
        &points_shares(),
        params.avg,
        params.number_last_sessions,
    );

    let by_chain = if params.collation {
        collation_by_chain(&collation_data, params.avg, params.number_last_sessions)
    } else {
        Vec::new()
    };

    if para_epochs == 0 {
        // Note: a validator that is not a para authority can still be a collator,
        // in that case the grade only reflects the collation
        let grade = collation
            .score
            .map(|c| collation_grade(c.mcr))
            .unwrap_or(Grade::NA)
            .to_string();
        if params.summary {
            return Ok(ValidatorGradeResult {
                address: stash.to_string(),
                grade: grade.clone(),
                authority_inclusion: auth_epochs as f64 / params.number_last_sessions as f64,
                para_authority_inclusion: para_epochs as f64 / params.number_last_sessions as f64,
                collation_slots_inclusion: collation.slots_inclusion,
                collation_produced_blocks_total: collation.produced_blocks,
                collation_missed_blocks_total: collation.missed_blocks,
                collation: by_chain,
                sessions_data: validator_data,
                ..Default::default()
            });
        }
        return Ok(ValidatorGradeResult {
            address: stash.to_string(),
            grade,
            authority_inclusion: auth_epochs as f64 / params.number_last_sessions as f64,
            para_authority_inclusion: para_epochs as f64 / params.number_last_sessions as f64,
            collation_slots_inclusion: collation.slots_inclusion,
            collation_produced_blocks_total: collation.produced_blocks,
            collation_missed_blocks_total: collation.missed_blocks,
            collation: by_chain,
            from_session: Some(requested_session_index - params.number_last_sessions),
            to_session: Some(requested_session_index - 1),
            ..Default::default()
        });
    }

    // calculate mvr if para_epochs > 0, the newest sessions weight more
    let para_sessions = || {
        validator_data
            .iter()
            .enumerate()
            .filter(|(_, v)| v.is_para)
            .map(|(i, v)| (params.avg.weight_at(i, validator_data.len()), v))
    };

    let mvr = weighted_average(para_sessions().map(|(weight, v)| {
        let partial = v.para_summary.explicit_votes
            + v.para_summary.implicit_votes
            + v.para_summary.missed_votes;
        let ratio = if partial > 0 {
            v.para_summary.missed_votes as f64 / partial as f64
        } else {
            0.0_f64
        };
        (weight, ratio)
    }))
    .unwrap_or_default();

    // calculate bur if para_epochs > 0
    // Note: a para session without bitfields counts as fully available
    let bur = weighted_average(para_sessions().map(|(weight, v)| {
        let ratio = v
            .para
            .get("bitfields")
            .and_then(|value| serde_json::from_value::<BitfieldsRecord>(value.clone()).ok())
            .map(|bitfields| {
                let partial = bitfields.availability() + bitfields.unavailability();
                if partial > 0 {
                    bitfields.unavailability() as f64 / partial as f64
                } else {
                    0.0_f64
                }
            })
            .unwrap_or_default();
        (weight, ratio)
    }))
    .unwrap_or_default();

    if params.summary {
        return Ok(ValidatorGradeResult {
            address: stash.to_string(),
            grade: grade(mvr, bur, collation.score).to_string(),
            authority_inclusion: auth_epochs as f64 / params.number_last_sessions as f64,
            para_authority_inclusion: para_epochs as f64 / params.number_last_sessions as f64,
            explicit_votes_total: validator_data
                .iter()
                .filter(|v| v.is_para)
                .map(|v| v.para_summary.explicit_votes)
                .sum(),
            implicit_votes_total: validator_data
                .iter()
                .filter(|v| v.is_para)
                .map(|v| v.para_summary.implicit_votes)
                .sum(),
            missed_votes_total: validator_data
                .iter()
                .filter(|v| v.is_para)
                .map(|v| v.para_summary.missed_votes)
                .sum(),
            bitfields_availability_total: validator_data
                .iter()
                .filter(|v| v.is_para)
                .filter_map(|v| v.para.get("bitfields"))
                .filter_map(|value| serde_json::from_value::<BitfieldsRecord>(value.clone()).ok())
                .map(|bitfields| bitfields.availability())
                .sum(),
            bitfields_unavailability_total: validator_data
                .iter()
                .filter(|v| v.is_para)
                .filter_map(|v| v.para.get("bitfields"))
                .filter_map(|value| serde_json::from_value::<BitfieldsRecord>(value.clone()).ok())
                .map(|bitfields| bitfields.unavailability())
                .sum(),
            collation_slots_inclusion: collation.slots_inclusion,
            collation_produced_blocks_total: collation.produced_blocks,
            collation_missed_blocks_total: collation.missed_blocks,
            collation: by_chain,
            sessions_data: validator_data,
            ..Default::default()
        });
    }

    Ok(ValidatorGradeResult {
        address: stash.to_string(),
        grade: grade(mvr, bur, collation.score).to_string(),
        authority_inclusion: auth_epochs as f64 / params.number_last_sessions as f64,
        para_authority_inclusion: para_epochs as f64 / params.number_last_sessions as f64,
        explicit_votes_total: validator_data
            .iter()
            .filter(|v| v.is_para)
            .map(|v| v.para_summary.explicit_votes)
            .sum(),
        implicit_votes_total: validator_data
            .iter()
            .filter(|v| v.is_para)
            .map(|v| v.para_summary.implicit_votes)
            .sum(),
        missed_votes_total: validator_data
            .iter()
            .filter(|v| v.is_para)
            .map(|v| v.para_summary.missed_votes)
            .sum(),
        bitfields_availability_total: validator_data
            .iter()
            .filter(|v| v.is_para)
            .filter_map(|v| v.para.get("bitfields"))
            .filter_map(|value| serde_json::from_value::<BitfieldsRecord>(value.clone()).ok())
            .map(|bitfields| bitfields.availability())
            .sum(),
        bitfields_unavailability_total: validator_data
            .iter()
            .filter(|v| v.is_para)
            .filter_map(|v| v.para.get("bitfields"))
            .filter_map(|value| serde_json::from_value::<BitfieldsRecord>(value.clone()).ok())
            .map(|bitfields| bitfields.unavailability())
            .sum(),
        collation_slots_inclusion: collation.slots_inclusion,
        collation_produced_blocks_total: collation.produced_blocks,
        collation_missed_blocks_total: collation.missed_blocks,
        collation: by_chain,
        from_session: Some(requested_session_index - params.number_last_sessions),
        to_session: Some(requested_session_index - 1),
        ..Default::default()
    })
}

/// Get a validator grade by stash
pub async fn get_validator_grade_by_stash(
    stash: Path<String>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<ValidatorGradeResult>, ApiError> {
    let avg = params.avg;
    let mut data = calculate_validator_grade_by_stash(stash.to_string(), params, cache).await?;
    data.avg = Some(avg.to_string());

    respond_json(data)
}

/// Get list o cohorts
/// NOTE: currently is fixed to one cohort
pub async fn get_cohorts() -> Result<Json<CohortsResult>, ApiError> {
    let cohorts = CohortsResult { data: vec![1_u32] };
    respond_json(cohorts)
}

/// Get all validators grades assigned to the specific cohort
pub async fn get_cohort_validators_grades(
    cohort: Path<String>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<CohortValidatorsGradesResult>, ApiError> {
    let cohort = cohort.into_inner();

    let stashes: Vec<AccountId32> =
        try_fetch_stashes_from_remote_url(false, Some(cohort.clone())).await?;

    use log::info;
    info!("Fetched {} stashes", stashes.len());

    let mut data: Vec<ValidatorGradeResult> = Vec::new();
    for stash in stashes.iter() {
        let mut tmp =
            calculate_validator_grade_by_stash(stash.to_string(), params.clone(), cache.clone())
                .await?;
        // Note: the range of sessions is not set by default
        if !params.show_sessions {
            tmp.from_session = None;
            tmp.to_session = None;
        }
        data.push(tmp);
    }

    respond_json(CohortValidatorsGradesResult {
        cohort,
        avg: params.avg.to_string(),
        data,
    })
}

/// Get list of available eras
/// TODO: Implement this function
pub async fn get_eras() -> Result<Json<ErasResult>, ApiError> {
    let eras = ErasResult { data: vec![] };
    respond_json(eras)
}

/// Get all validators grades assigned to the specific cohort
pub async fn get_era_validators_grades(
    era: Path<u32>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<EraValidatorsGradesResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let era_index = era.into_inner();

    let session_index: u32 = redis::cmd("HGET")
        .arg(CacheKey::EraByIndex(Index::Num(era_index.into())))
        .arg(String::from("synced_session"))
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    // Verify how many sessions are available for the specific era
    let era_session_index: u32 = redis::cmd("HGET")
        .arg(CacheKey::SessionByIndex(Index::Num(session_index.into())))
        .arg(String::from("era_session_index"))
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    // Fetch latest synced session authorities
    let authorities: Vec<String> = redis::cmd("SMEMBERS")
        .arg(CacheKey::AuthorityKeysBySession(session_index))
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let mut stashes: Vec<String> = Vec::new();
    for key in authorities.iter() {
        let stash: String = redis::cmd("HGET")
            .arg(key)
            .arg("address")
            .query_async(&mut conn as &mut Connection)
            .await
            .map_err(CacheError::RedisCMDError)?;
        stashes.push(stash);
    }

    // Update session params used to calculate validator grades with `fn calculate_validator_grade_by_stash`
    // NOTE: `session_index` is non inclusive so we need to add 1 to it
    let mut params = params.clone();
    params.session = Index::Num((session_index + 1).into());
    params.number_last_sessions = era_session_index;

    // Keep track of sessions from which we calculate validator grades
    let mut sessions: Vec<u32> = Vec::new();
    for i in 0..era_session_index {
        sessions.push(session_index - i);
    }

    // Calculate validator grades for each stash for the given era
    let mut data: Vec<ValidatorGradeResult> = Vec::new();
    for stash in stashes.iter() {
        let mut tmp =
            calculate_validator_grade_by_stash(stash.to_string(), params.clone(), cache.clone())
                .await?;
        // Note: the range of sessions is not set by default
        if !params.show_sessions {
            tmp.from_session = None;
            tmp.to_session = None;
        }
        data.push(tmp);
    }

    respond_json(EraValidatorsGradesResult {
        era: era_index,
        avg: params.avg.to_string(),
        sessions,
        data,
    })
}

pub async fn update_cohort_validators_by_session(
    path: Path<(String, EpochIndex)>,
    cache: Data<RedisPool>,
) -> Result<Json<CohortValidatorsChangedResult>, ApiError> {
    let config = CONFIG.clone();
    let mut conn = get_conn(&cache).await?;
    let (cohort, session_index) = path.into_inner();

    // load all session stashes
    let stashes = get_validator_stashes_by_session(session_index, cache.clone()).await?;
    let dn_stashes: Vec<AccountId32> =
        try_fetch_stashes_from_remote_url(false, Some(cohort.clone())).await?;

    let mut counter = 0;
    for stash in stashes {
        let stash = AccountId32::from_str(&stash.to_string()).map_err(|e| {
            ApiError::BadRequest(format!(
                "Invalid account: {:?} error: {e:?}",
                &*stash.to_string()
            ))
        })?;
        if let Ok(serialized) = redis::cmd("GET")
            .arg(CacheKey::ValidatorProfileByAccount(stash))
            .query_async::<String>(&mut conn as &mut Connection)
            .await
        {
            let mut v = ValidatorProfileRecord::from(serialized);

            if dn_stashes.contains(&stash) {
                v.subset = Subset::TVP
            } else if v.subset == Subset::TVP {
                v.subset = Subset::NONTVP;
            }

            let serialized = serde_json::to_string(&v)?;
            redis::pipe()
                .atomic()
                .cmd("SET")
                .arg(CacheKey::ValidatorProfileByAccount(stash))
                .arg(serialized)
                .cmd("EXPIRE")
                .arg(CacheKey::ValidatorProfileByAccount(stash))
                .arg(config.cache_writer_prunning)
                .query_async::<()>(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;

            counter += 1;
        }
    }

    respond_json(CohortValidatorsChangedResult {
        cohort,
        session: session_index,
        updated_counter: counter,
    })
}

/// Get waiting validators
async fn get_waiting_validators_by_session(
    index: EpochIndex,
    show_profile: bool,
    cache: Data<RedisPool>,
) -> Result<ValidatorsResult, ApiError> {
    let mut conn = get_conn(&cache).await?;

    let stashes = get_waiting_validator_stashes_by_session(index, cache.clone()).await?;

    let mut data: Vec<ValidatorResult> = Vec::new();
    for stash in stashes {
        let mut val = ValidatorResult::with_address(stash.clone());

        if show_profile {
            let acc = AccountId32::from_str(&stash).map_err(|e| {
                ApiError::BadRequest(format!("Invalid account: {:?} error: {e:?}", stash))
            })?;
            // NOTE: the profile may not be cached (yet), in which case it is simply omitted
            let profile: Option<String> = redis::cmd("GET")
                .arg(CacheKey::ValidatorProfileByAccount(acc))
                .query_async(&mut conn as &mut Connection)
                .await
                .map_err(CacheError::RedisCMDError)?;

            if let Some(profile) = profile {
                val.profile = ValidatorProfileResult::from(profile);
            } else {
                debug!("Profile not found in cache for: {}", stash);
            }
        }

        data.push(val);
    }

    Ok(ValidatorsResult::with_session(index, data))
}

pub async fn get_validator_stashes_by_session(
    index: EpochIndex,
    cache: Data<RedisPool>,
) -> Result<Vec<String>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let key = CacheKey::ValidatorAccountsBySession(index);
    let stashes: Vec<String> = redis::cmd("SMEMBERS")
        .arg(key.clone())
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    Ok(stashes)
}

async fn get_waiting_validator_stashes_by_session(
    session_index: EpochIndex,
    cache: Data<RedisPool>,
) -> Result<Vec<String>, ApiError> {
    let mut conn = get_conn(&cache).await?;
    let key = CacheKey::WaitingValidatorAccountsBySession(session_index);
    let stashes: Vec<String> = redis::cmd("SMEMBERS")
        .arg(key.clone())
        .query_async(&mut conn as &mut Connection)
        .await
        .map_err(CacheError::RedisCMDError)?;

    Ok(stashes)
}

#[cfg(test)]
mod grade_tests {
    use super::*;
    use onet_records::session_weight;

    #[test]
    fn cached_validators_that_can_not_be_read_are_ignored() {
        // readable
        let data = parse_cached_validators(r#"[{"address":"5abc"}]"#).unwrap();
        assert_eq!(data.len(), 1);
        assert!(parse_cached_validators("[]").unwrap().is_empty());
        // a field this version does not know, as cached by a newer version
        assert!(parse_cached_validators(r#"[{"address":"5abc","unknown_field":true}]"#).is_none());
        // not json at all
        assert!(parse_cached_validators("not json").is_none());
    }

    #[test]
    fn performance_score_counts_every_session_including_the_first() {
        let session = |explicit_votes, missed_votes, ba: u32| {
            let mut val = ValidatorResult {
                address: "a".to_string(),
                ..Default::default()
            };
            val.profile.subset = Subset::TVP;
            val.para_summary.explicit_votes = explicit_votes;
            val.para_summary.missed_votes = missed_votes;
            val.para.insert(
                "bitfields".to_string(),
                serde_json::json!({ "ba": ba, "bu": 1 }),
            );
            val
        };
        let mut aggregator = BTreeMap::new();

        add_session_to_score(&mut aggregator, 0.5, &session(8, 2, 3));
        let a: &ValidatorScoreAggregator = &aggregator["a"];
        assert_eq!(a.subset, Subset::TVP);
        assert_eq!((a.para_epochs, a.votes), (1, 10));
        assert!((a.mvr() - 0.2).abs() < 1e-9);
        assert!((a.bar() - 0.75).abs() < 1e-9);

        // the newest session has twice the weight and nothing missed
        add_session_to_score(&mut aggregator, 1.0, &session(10, 0, 3));
        let a = &aggregator["a"];
        assert_eq!((a.para_epochs, a.votes), (2, 20));
        assert!((a.mvr() - 0.5 * 0.2 / 1.5).abs() < 1e-9);
    }

    #[test]
    fn performance_ranking_favours_the_newest_sessions() {
        let shares = PointsShares {
            relay: 440,
            paras: BTreeMap::new(),
        };
        let validator = |address: &str, missed_votes| {
            let mut val = ValidatorResult {
                address: address.to_string(),
                ..Default::default()
            };
            val.para_summary.explicit_votes = 100 - missed_votes;
            val.para_summary.missed_votes = missed_votes;
            (val, SessionCollation::default())
        };
        // a third validator with other points, as the points of all validators can not be equal
        let other = || {
            let (mut val, collation) = validator("other", 100);
            val.para_summary.explicit_votes = 0;
            val.auth = serde_json::from_value(serde_json::json!({
                "aix": 0, "sp": 0, "ep": 1000, "ab": []
            }))
            .unwrap();
            (val, collation)
        };
        // both miss the same votes, `early` in the oldest session and `late` in the newest
        let sessions = vec![
            vec![validator("early", 20), validator("late", 0), other()],
            vec![validator("early", 0), validator("late", 0), other()],
            vec![validator("early", 0), validator("late", 20), other()],
        ];

        let ranked = rank_by_performance(
            sessions.clone(),
            &shares,
            Avg::Weighted,
            24,
            &Subset::NotDefined,
            false,
            0,
        );
        let order: Vec<&str> = ranked.iter().map(|v| v.address.as_str()).collect();
        let position = |address| order.iter().position(|a| *a == address).unwrap();
        assert!(position("early") < position("late"));

        let ranking = |address| &ranked[position(address)].ranking;
        // H = 3/4, the weights from the oldest to the newest session
        let weights = [
            session_weight(2, 3),
            session_weight(1, 3),
            session_weight(0, 3),
        ];
        let total: f64 = weights.iter().sum();
        assert!((ranking("early").mvr - 0.2 * weights[0] / total).abs() < 1e-9);
        assert!((ranking("late").mvr - 0.2 * weights[2] / total).abs() < 1e-9);
        assert_eq!(ranking("early").para_epochs, 3);

        // only the best one
        let ranked = rank_by_performance(
            sessions.clone(),
            &shares,
            Avg::Weighted,
            24,
            &Subset::NotDefined,
            false,
            1,
        );
        assert_eq!(ranked.len(), 1);

        // plain, the same missed votes score the same wherever they were
        let ranked = rank_by_performance(
            sessions,
            &shares,
            Avg::Plain,
            24,
            &Subset::NotDefined,
            false,
            0,
        );
        let ranking = |address: &str| {
            &ranked
                .iter()
                .find(|v| v.address == address)
                .unwrap()
                .ranking
        };
        assert!((ranking("early").mvr - 0.2 / 3.0).abs() < 1e-9);
        assert!((ranking("late").mvr - 0.2 / 3.0).abs() < 1e-9);
        assert_eq!(ranking("early").score, ranking("late").score);
    }

    #[test]
    fn performance_ranking_participation_favours_the_newest_sessions() {
        let shares = PointsShares::default();
        let validator = |address: &str, points: u32| {
            let mut val = ValidatorResult {
                address: address.to_string(),
                ..Default::default()
            };
            val.para_summary.explicit_votes = 100;
            val.auth = serde_json::from_value(serde_json::json!({
                "aix": 0, "sp": 0, "ep": points, "ab": []
            }))
            .unwrap();
            (val, SessionCollation::default())
        };
        // the same figures, `gone` was a para validator in the oldest session and `new` in the newest
        let sessions = vec![
            vec![validator("gone", 100), validator("other", 200)],
            vec![validator("new", 100), validator("other", 200)],
        ];

        let ranked = rank_by_performance(
            sessions,
            &shares,
            Avg::Weighted,
            24,
            &Subset::NotDefined,
            false,
            0,
        );
        let order: Vec<&str> = ranked.iter().map(|v| v.address.as_str()).collect();
        assert_eq!(order, ["other", "new", "gone"]);
    }

    #[test]
    fn performance_score_with_and_without_collation() {
        let collation = |mcr| Some(CollationScore { mcr, weight: 0.25 });
        // without collation the score is unchanged
        assert_eq!(performance_score(0.8, None), 800_000);
        // a perfect collation does not change a perfect score
        assert_eq!(performance_score(1.0, collation(0.0)), 1_000_000);
        // the weight of the collation comes from the produced blocks ratio
        assert_eq!(performance_score(0.8, collation(0.0)), 850_000);
        assert_eq!(performance_score(0.8, collation(1.0)), 600_000);
        assert_eq!(performance_score(1.0, collation(0.2)), 950_000);
    }

    #[test]
    fn performance_collation_is_weighted_by_the_points_shares() {
        let shares = PointsShares {
            relay: 440,
            paras: BTreeMap::from([(1000, 220), (1004, 220)]),
        };
        let summary = |eb, pb| CollatorSummary {
            os: 1,
            eb,
            pb,
            ..Default::default()
        };
        let mut aggregator = CollationAggregator::default();
        // collated on both parachains in one session and only validated in the other
        aggregator.add(
            1.0,
            &summary(36, 30),
            &SessionCollation::from([(1000, summary(24, 24)), (1004, summary(12, 6))]),
            &shares,
        );
        aggregator.add(
            1.0,
            &CollatorSummary::default(),
            &SessionCollation::default(),
            &shares,
        );
        let score = aggregator.score(&shares, 24).unwrap();
        assert!((score.mcr - 0.25).abs() < 1e-9);
        assert!((score.weight - 0.25).abs() < 1e-9);

        // not enough blocks expected
        let mut aggregator = CollationAggregator::default();
        aggregator.add(
            1.0,
            &summary(12, 12),
            &SessionCollation::from([(1000, summary(12, 12))]),
            &shares,
        );
        assert_eq!(aggregator.score(&shares, 24), None);

        // the newest session weights more, in the mcr and in the collation weight
        let mut aggregator = CollationAggregator::default();
        let missed = SessionCollation::from([(1000, summary(24, 12))]);
        let full = SessionCollation::from([(1000, summary(24, 24))]);
        aggregator.add(0.5, &summary(24, 12), &missed, &shares);
        aggregator.add(1.0, &summary(24, 24), &full, &shares);
        let score = aggregator.score(&shares, 24).unwrap();
        assert!((score.mcr - 6.0 / 36.0).abs() < 1e-9);
        assert!((score.weight - 1.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn calculate_collation_sums_the_sessions() {
        let shares = PointsShares {
            relay: 440,
            paras: BTreeMap::from([(1000, 220), (1004, 220)]),
        };
        let summary = |eb, pb| CollatorSummary {
            os: 1,
            eb,
            pb,
            ..Default::default()
        };
        let session = |collation_summary, is_para| ValidatorResult {
            collation_summary,
            is_para,
            ..Default::default()
        };
        // collated on asset hub, then on people, then only validated
        let data = [
            session(summary(24, 24), true),
            session(summary(12, 6), true),
            session(CollatorSummary::default(), true),
        ];
        let by_para = [
            SessionCollation::from([(1000, summary(24, 24))]),
            SessionCollation::from([(1004, summary(12, 6))]),
            SessionCollation::default(),
        ];

        let g = calculate_collation(&data, &by_para, &shares, Avg::Weighted, 4);
        assert!((g.slots_inclusion - 0.5).abs() < 1e-9);
        assert_eq!((g.produced_blocks, g.missed_blocks), (30, 6));
        let score = g.score.unwrap();
        // asset hub missed nothing and people half, both with the same share
        assert!((score.mcr - 0.25).abs() < 1e-9);
        // each collating session weights a third, the newest session nothing, and it counts most
        let w = |age| session_weight(age, 3);
        let expected = (w(2) + w(1)) / 3.0 / (w(2) + w(1) + w(0));
        assert!((score.weight - expected).abs() < 1e-9);

        // sessions without any duty do not dilute the collation weight
        let g = calculate_collation(
            &[data[0].clone(), ValidatorResult::default()],
            &[by_para[0].clone(), SessionCollation::default()],
            &shares,
            Avg::Weighted,
            2,
        );
        assert!((g.score.unwrap().weight - 1.0 / 3.0).abs() < 1e-9);

        // any number of expected blocks is graded
        let g = calculate_collation(&data[1..2], &by_para[1..2], &shares, Avg::Weighted, 1);
        assert!((g.score.unwrap().mcr - 0.5).abs() < 1e-9);
        assert_eq!((g.produced_blocks, g.missed_blocks), (6, 6));

        // did not collate
        let g = calculate_collation(&data[2..], &by_para[2..], &shares, Avg::Weighted, 1);
        assert_eq!(g.score, None);
    }

    #[test]
    fn collation_by_chain_grades_each_chain_the_validator_collated() {
        let ah = ChainKey::AH.para_id(&CONFIG).unwrap();
        let summary = |eb, pb| CollatorSummary {
            os: 1,
            eb,
            pb,
            ..Default::default()
        };
        // asset hub in both sessions, missing half of the blocks in the oldest one, people never
        let data: Vec<SessionCollation> = vec![
            BTreeMap::from([(ah, summary(12, 6))]),
            BTreeMap::from([(ah, summary(12, 12))]),
        ];
        let plain = collation_by_chain(&data, Avg::Plain, 4);
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].para_id, ah);
        assert_eq!(plain[0].grade, "C+");
        assert_eq!(plain[0].slots_inclusion, 0.5);
        assert_eq!(plain[0].produced_blocks_total, 18);
        assert_eq!(plain[0].missed_blocks_total, 6);
        // the missed blocks of the oldest session cost less if the newest weigh more
        let weighted = collation_by_chain(&data, Avg::Weighted, 4);
        assert_eq!(weighted[0].grade, "B");
        // no collation at all
        assert!(collation_by_chain(&[SessionCollation::default()], Avg::Plain, 1).is_empty());
    }

    #[test]
    fn collation_is_a_param_of_the_grades() {
        use actix_web::web::Query;
        let collation = |query| Query::<Params>::from_query(query).unwrap().collation;
        assert!(!collation("number_last_sessions=6"));
        assert!(collation("number_last_sessions=6&collation=true"));
    }

    #[test]
    fn avg_is_a_param_of_the_validators_endpoints() {
        use actix_web::web::Query;
        let avg = |query| Query::<Params>::from_query(query).unwrap().avg;
        assert_eq!(avg("from=1&to=9&ranking=performance"), Avg::Plain);
        assert_eq!(avg("from=1&to=9&ranking=performance&avg=plain"), Avg::Plain);
        assert_eq!(
            avg("from=1&to=9&ranking=performance&avg=weighted"),
            Avg::Weighted
        );
        assert!(Query::<Params>::from_query("avg=other").is_err());
    }

    #[test]
    fn grade_over_an_era_weighs_the_newest_sessions_more() {
        // missed votes ratio of the six sessions of an era, oldest first, as a para validator
        // with all bitfields available and without collation
        let era_grade = |mvr: [f64; 6], weighted: bool| {
            let mvr = weighted_average(mvr.iter().enumerate().map(|(i, ratio)| {
                (
                    if weighted {
                        Avg::Weighted.weight_at(i, 6)
                    } else {
                        1.0
                    },
                    *ratio,
                )
            }))
            .unwrap();
            (mvr, grade(mvr, 0.0, None).to_string())
        };
        let bad_late = [0.0, 0.0, 0.0, 0.4, 0.4, 0.4];
        let bad_early = [0.4, 0.4, 0.4, 0.0, 0.0, 0.0];
        let bad_last = [0.0, 0.0, 0.0, 0.0, 0.0, 0.4];

        // the weights are 0.10, 0.16, 0.25, 0.40, 0.63 and 1, the newest is 39.5% of the total
        let weights: Vec<f64> = (0..6).map(|i| Avg::Weighted.weight_at(i, 6)).collect();
        assert!((weights[5] / weights.iter().sum::<f64>() - 0.395).abs() < 1e-3);

        // equally weighted, the same missed votes are graded the same wherever they were
        for (mvr, expected) in [(&bad_late, "B"), (&bad_early, "B"), (&bad_last, "B+")] {
            let (_, g) = era_grade(*mvr, false);
            assert_eq!(g, expected);
        }
        let (mvr, g) = era_grade(bad_late, false);
        assert!((mvr - 0.2).abs() < 1e-9);
        assert_eq!(g, "B");

        // the same with the sessions averaged plainly
        assert!((0..6).all(|i| Avg::Plain.weight_at(i, 6) == 1.0));
        assert_eq!(Avg::Plain.to_string(), "plain");
        assert_eq!(
            serde_json::from_str::<Avg>(r#""plain""#).unwrap(),
            Avg::Plain
        );
        assert_eq!(Avg::default(), Avg::Plain);

        // weighted, misses of the newest sessions cost more than the ones of the oldest
        let (mvr, g) = era_grade(bad_late, true);
        assert!((mvr - 0.32).abs() < 1e-3);
        assert_eq!(g, "C+");
        let (mvr, g) = era_grade(bad_early, true);
        assert!((mvr - 0.08).abs() < 1e-3);
        assert_eq!(g, "B+");
        let (mvr, g) = era_grade(bad_last, true);
        assert!((mvr - 0.158).abs() < 1e-3);
        assert_eq!(g, "B");
    }
}
