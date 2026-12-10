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

use crate::{
    error::ApiError,
    handlers::collators::{get_collator_records, get_live_slot},
    helpers::respond_json,
};
use actix_web::web::{Data, Json, Query};
use log::warn;
use onet_cache::{
    error::CacheError,
    provider::{get_conn, RedisPool},
    types::{CacheKey, ChainKey},
};
use onet_config::CONFIG;
use onet_records::{
    collators::{CollatorRecord, LiveSlot, SlotIndex},
    BlockNumber, EpochIndex, SS58,
};
use redis::aio::MultiplexedConnection as Connection;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use subxt::utils::AccountId32;

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Params {
    // parachain of the slots, `ah` (asset hub), `pp` (people) or `bu` (bulletin), default `ah`
    #[serde(default = "default_chain")]
    chain_key: ChainKey,
    // number of the last closed slots to be retrieved, default 100
    // Note: with `owner` it is the number of the last slots owned by the account.
    // It can not be higher than `ONET_MAXIMUM_NUMBER_LAST_SLOTS`, and the sessions looked back
    // are limited by `ONET_MAXIMUM_SLOTS_LOOKBACK_SESSIONS`, so fewer slots can be retrieved
    #[serde(default = "default_number_last_slots")]
    number_last_slots: u32,
    // only the slots owned by this account, default all
    #[serde(default)]
    owner: Option<String>,
    // only the slots from this slot index (`ix`), included, default all
    #[serde(default)]
    from: Option<SlotIndex>,
    // only the slots up to this slot index (`ix`), included, default all
    // Note: `from` and `to` filter the slots before `number_last_slots` is applied, and they do
    // not extend the sessions looked back
    #[serde(default)]
    to: Option<SlotIndex>,
}

fn default_chain() -> ChainKey {
    ChainKey::AH
}

fn default_number_last_slots() -> u32 {
    100
}

/// A closed slot of a parachain
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SlotResult {
    // slot index
    pub ix: SlotIndex,
    // parachain session of the slot
    pub session: EpochIndex,
    // position of the slot owner in the session collators
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cix: Option<u32>,
    // address of the slot owner
    pub owner: SS58,
    // block numbers authored in the slot, empty if the slot was missed
    pub ab: Vec<BlockNumber>,
    // era points earned in the slot
    pub pt: u32,
    // the slot was cut short by the relay chain, it has fewer blocks than usual
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_short: bool,
}

#[derive(Debug, Serialize, Default)]
pub struct SlotsResult {
    pub chain_key: String,
    pub slots: Vec<SlotResult>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct CurrentParams {
    // parachain of the slot, `ah` (asset hub), `pp` (people) or `bu` (bulletin), default `ah`
    #[serde(default = "default_chain")]
    chain_key: ChainKey,
}

#[derive(Debug, Serialize)]
pub struct CurrentSlotResult {
    pub chain_key: String,
    // parachain session, if known
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<EpochIndex>,
    pub slot: LiveSlot,
}

/// Get the slot a parachain is in right now
pub async fn get_current_slot(
    params: Query<CurrentParams>,
    cache: Data<RedisPool>,
) -> Result<Json<CurrentSlotResult>, ApiError> {
    if params.chain_key == ChainKey::RC {
        let msg =
            "Parameter chain_key must be equal to one of the options: [ah, pp, bu]".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let mut conn = get_conn(&cache).await?;
    let conn = &mut conn as &mut Connection;

    let slot = get_live_slot(conn, &params.chain_key)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!("Current slot of {} not found", params.chain_key))
        })?;
    let session: Option<EpochIndex> = redis::cmd("GET")
        .arg(CacheKey::CollatorCurrentSession(params.chain_key.clone()))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    respond_json(CurrentSlotResult {
        chain_key: params.chain_key.to_string(),
        session,
        slot,
    })
}

/// Get the last closed slots of a parachain, in ascending order
pub async fn get_slots(
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<SlotsResult>, ApiError> {
    if params.chain_key == ChainKey::RC {
        let msg =
            "Parameter chain_key must be equal to one of the options: [ah, pp, bu]".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let number = params.number_last_slots;
    if number == 0 || number > CONFIG.maximum_number_last_slots {
        let msg = format!(
            "The value of parameter 'number_last_slots' must be between 1 and {}.",
            CONFIG.maximum_number_last_slots
        );
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    let (from, to) = (params.from, params.to);
    if from.zip(to).is_some_and(|(from, to)| from > to) {
        let msg = "The value of parameter 'from' can not be higher than 'to'.".to_string();
        warn!("{}", msg);
        return Err(ApiError::BadRequest(msg));
    }
    // Note: the account is written back to the format of the slot owners
    let owner = params
        .owner
        .as_deref()
        .map(|owner| {
            AccountId32::from_str(owner)
                .map(|account| account.to_string())
                .map_err(|e| ApiError::BadRequest(format!("Invalid owner: {owner:?} error: {e:?}")))
        })
        .transpose()?;

    let mut conn = get_conn(&cache).await?;
    let conn = &mut conn as &mut Connection;

    let current: Option<EpochIndex> = redis::cmd("GET")
        .arg(CacheKey::CollatorCurrentSession(params.chain_key.clone()))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let mut slots: Vec<SlotResult> = Vec::new();
    let number = number as usize;
    if let Some(current) = current {
        // Note: sessions are read from the current one backwards until enough slots are found
        let mut session = current;
        while slots.len() < number && current - session < CONFIG.maximum_slots_lookback_sessions {
            let records = get_collator_records(conn, &params.chain_key, session).await?;
            let owned = owned_by(session_slots(session, &records), owner.as_deref());
            slots.extend(in_range(owned, from, to));
            if session == 0 {
                break;
            }
            session -= 1;
        }
    }
    let slots = last_slots(slots, number);

    respond_json(SlotsResult {
        chain_key: params.chain_key.to_string(),
        slots,
    })
}

/// Slots closed since the one where the block was authored, which is the first, up to the slot `until`
/// excluded, in ascending order.
pub async fn get_closed_slots_since_block(
    conn: &mut Connection,
    chain_key: &ChainKey,
    session: EpochIndex,
    block: BlockNumber,
    until: SlotIndex,
) -> Result<Vec<SlotResult>, ApiError> {
    let mut slots = Vec::new();
    for session in [Some(session), session.checked_sub(1)]
        .iter()
        .flatten()
        .copied()
    {
        let records = get_collator_records(conn, chain_key, session).await?;
        slots.extend(session_slots(session, &records));
    }
    Ok(slots_since_block(slots, block, until))
}

fn slots_since_block(
    mut slots: Vec<SlotResult>,
    block: BlockNumber,
    until: SlotIndex,
) -> Vec<SlotResult> {
    let Some(first) = slots.iter().find(|s| s.ab.contains(&block)).map(|s| s.ix) else {
        return Vec::new();
    };
    slots.retain(|s| s.ix >= first && s.ix < until);
    slots.sort_by_key(|s| s.ix);
    slots
}

/// Closed slots of the collators of a session, authored or missed.
pub fn session_slots(session: EpochIndex, records: &[CollatorRecord]) -> Vec<SlotResult> {
    let mut slots = Vec::new();
    for r in records {
        // Note: points per block are the same for all the blocks of a session
        let points_per_block = r
            .points()
            .checked_div(r.produced_blocks())
            .unwrap_or_default();
        let missed = r.missed_slots().iter().map(|ix| (*ix, Vec::new(), false));
        let authored = r.slots().iter().map(|s| (s.ix, s.ab.clone(), s.is_short));
        for (ix, ab, is_short) in authored.chain(missed) {
            slots.push(SlotResult {
                ix,
                session,
                cix: r.cix(),
                owner: r.address().clone(),
                pt: ab.len() as u32 * points_per_block,
                ab,
                is_short,
            });
        }
    }
    slots
}

/// Keep only the slots owned by the account, all if there is none.
fn owned_by(mut slots: Vec<SlotResult>, owner: Option<&str>) -> Vec<SlotResult> {
    if let Some(owner) = owner {
        slots.retain(|s| s.owner == owner);
    }
    slots
}

/// Keep only the slots between `from` and `to`, both included, an end that is not set is open.
fn in_range(
    mut slots: Vec<SlotResult>,
    from: Option<SlotIndex>,
    to: Option<SlotIndex>,
) -> Vec<SlotResult> {
    slots.retain(|s| from.is_none_or(|from| s.ix >= from) && to.is_none_or(|to| s.ix <= to));
    slots
}

/// Keep the last `number` slots, ordered by slot index.
fn last_slots(mut slots: Vec<SlotResult>, number: usize) -> Vec<SlotResult> {
    slots.sort_by_key(|s| s.ix);
    slots.drain(..slots.len().saturating_sub(number));
    slots
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(ix: SlotIndex, session: EpochIndex, cix: u32) -> SlotResult {
        SlotResult {
            ix,
            session,
            cix: Some(cix),
            owner: "5Grw".into(),
            ab: vec![1, 2],
            pt: 40,
            is_short: false,
        }
    }

    #[test]
    fn slots_are_kept_by_owner() {
        let mut other = slot(11, 1, 1);
        other.owner = "5Fhe".into();
        let slots = vec![slot(10, 1, 0), other, slot(12, 1, 0)];
        assert_eq!(owned_by(slots.clone(), None).len(), 3);
        let owned = owned_by(slots.clone(), Some("5Grw"));
        assert_eq!(owned.iter().map(|s| s.ix).collect::<Vec<_>>(), [10, 12]);
        assert!(owned_by(slots, Some("5Unknown")).is_empty());
    }

    #[test]
    fn slots_are_kept_in_range_with_both_ends_included() {
        let slots = vec![slot(10, 1, 0), slot(11, 1, 1), slot(12, 1, 2)];
        let ix = |from, to| {
            in_range(slots.clone(), from, to)
                .iter()
                .map(|s| s.ix)
                .collect::<Vec<_>>()
        };
        assert_eq!(ix(None, None), [10, 11, 12]);
        assert_eq!(ix(Some(11), None), [11, 12]);
        assert_eq!(ix(None, Some(11)), [10, 11]);
        assert_eq!(ix(Some(11), Some(11)), [11]);
        assert!(ix(Some(13), None).is_empty());
    }

    #[test]
    fn last_slots_are_the_highest_ones_in_ascending_order() {
        let slots = vec![
            slot(12, 2, 0),
            slot(10, 1, 1),
            slot(11, 1, 2),
            slot(13, 2, 1),
        ];
        let last = last_slots(slots, 3);
        assert_eq!(
            last.iter().map(|s| s.ix).collect::<Vec<_>>(),
            vec![11, 12, 13]
        );
        assert!(last_slots(vec![slot(1, 1, 0)], 5).len() == 1);
        assert!(last_slots(vec![slot(1, 1, 0)], 0).is_empty());
    }

    #[test]
    fn closed_slots_since_a_block_include_the_slots_missed() {
        let mut missed = slot(11, 1, 2);
        missed.ab = Vec::new();
        let mut had = slot(10, 1, 1);
        had.ab = vec![5, 6];
        let slots = vec![slot(12, 2, 0), missed, had, slot(8, 1, 0)];
        // the client had block 5, the slot it is in is 13
        let since = slots_since_block(slots.clone(), 5, 13);
        assert_eq!(since.iter().map(|s| s.ix).collect::<Vec<_>>(), [10, 11, 12]);
        // the slot it is in is not included, nor the slots before the one it had
        assert_eq!(slots_since_block(slots.clone(), 5, 12).len(), 2);
        // unknown block
        assert!(slots_since_block(slots, 99, 13).is_empty());
    }

    #[test]
    fn slot_json() {
        let json = serde_json::to_string(&SlotsResult {
            chain_key: "ah".into(),
            slots: vec![slot(74835140, 7580, 6)],
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"chain_key":"ah","slots":[{"ix":74835140,"session":7580,"cix":6,"owner":"5Grw","ab":[1,2],"pt":40}]}"#
        );
    }
}
