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
use onet_records::{
    collators::{CollatorRecord, LiveSlot, SlotIndex},
    BlockNumber, EpochIndex, SS58,
};
use redis::aio::MultiplexedConnection as Connection;
use serde::{Deserialize, Serialize};

/// Max number of sessions looked back to find the slots requested
const MAX_SESSIONS: EpochIndex = 6;

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Params {
    // parachain of the slots, `ah` (asset hub), `pp` (people) or `bu` (bulletin), default `ah`
    #[serde(default = "default_chain")]
    chain_key: ChainKey,
    // number of the last closed slots to be retrieved, default 100
    #[serde(default = "default_number_last_slots")]
    number_last_slots: u32,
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
    let mut conn = get_conn(&cache).await?;
    let conn = &mut conn as &mut Connection;

    let current: Option<EpochIndex> = redis::cmd("GET")
        .arg(CacheKey::CollatorCurrentSession(params.chain_key.clone()))
        .query_async(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?;

    let mut slots: Vec<SlotResult> = Vec::new();
    let number = params.number_last_slots as usize;
    if let Some(current) = current {
        // Note: sessions are read from the current one backwards until enough slots are found
        let mut session = current;
        while slots.len() < number && current - session < MAX_SESSIONS {
            let records = get_collator_records(conn, &params.chain_key, session).await?;
            slots.extend(session_slots(session, &records));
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

/// Closed slot of a session, or the one before, where the block was authored.
pub async fn get_closed_slot_of_block(
    conn: &mut Connection,
    chain_key: &ChainKey,
    session: EpochIndex,
    block: BlockNumber,
) -> Result<Option<SlotResult>, ApiError> {
    for session in [Some(session), session.checked_sub(1)]
        .iter()
        .flatten()
        .copied()
    {
        let records = get_collator_records(conn, chain_key, session).await?;
        if let Some(slot) = session_slots(session, &records)
            .into_iter()
            .find(|s| s.ab.contains(&block))
        {
            return Ok(Some(slot));
        }
    }
    Ok(None)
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
