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
use onet_core::error::OnetError;
use std::result::Result;
use subxt::utils::AccountId32;
use subxt::{events::Event, OnlineClientAtBlock, PolkadotConfig};

#[subxt::subxt(
    runtime_metadata_path = "artifacts/metadata/bulletin_westend_metadata.scale",
    derive_for_all_types = "PartialEq, Clone"
)]
pub mod bulletin_runtime {}

use bulletin_runtime::runtime_types::bounded_collections::bounded_vec::BoundedVec;

/// Fetch the RC parent block number from the persisted validation data in the block,
/// at an already resolved block.
pub async fn fetch_relay_parent_block_number(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u64, OnetError> {
    let extrinsics = at.extrinsics().fetch().await?;
    if let Some(res) = extrinsics
        .find::<bulletin_runtime::parachain_system::calls::SetValidationData>()
        .next()
    {
        let extrinsic = res?;
        return Ok(extrinsic.data.validation_data.relay_parent_number as u64);
    }

    Err(OnetError::RelayParentNumber(at.block_hash()))
}

/// Fetch the parachain session current index, at an already resolved block.
pub async fn fetch_session_current_index(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u32, OnetError> {
    let addr = bulletin_runtime::storage().session().current_index();

    at.storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .ok_or_else(|| {
            OnetError::from(format!(
                "Session current index not defined at block hash {:?}",
                at.block_hash()
            ))
        })
}

/// Fetch the session validators (ordered as the aura authorities), at an already resolved block.
pub async fn fetch_session_validators(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<AccountId32>, OnetError> {
    let addr = bulletin_runtime::storage().session().validators();

    Ok(at
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .unwrap_or_default())
}

/// Fetch the invulnerable collators, at an already resolved block.
pub async fn fetch_invulnerables(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<AccountId32>, OnetError> {
    let addr = bulletin_runtime::storage()
        .collator_selection()
        .invulnerables();

    Ok(at
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .map(|BoundedVec(v)| v)
        .unwrap_or_default())
}

/// Fetch the permissionless collator candidates, at an already resolved block.
pub async fn fetch_candidates(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<AccountId32>, OnetError> {
    let addr = bulletin_runtime::storage()
        .collator_selection()
        .candidate_list();

    Ok(at
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .map(|BoundedVec(v)| v.into_iter().map(|c| c.who).collect())
        .unwrap_or_default())
}

/// Decodes the session events. Currently only NewSession is supported,
/// and returns the session index from the event, if it is a new session.
pub fn decode_session_events(event: &Event<'_, PolkadotConfig>) -> Result<Option<u32>, OnetError> {
    Ok(event
        .decode_fields_as::<bulletin_runtime::session::events::NewSession>()
        .transpose()?
        .map(|ev| ev.session_index))
}

/// Decodes the candidacy events, if the event is a candidate added, bond updated, removed or replaced event.
/// Returns the accounts with their new deposit, which is none once the account is no longer a candidate.
pub fn decode_candidacy_events(
    event: &Event<'_, PolkadotConfig>,
) -> Result<Vec<(AccountId32, Option<u128>)>, OnetError> {
    if let Some(ev) = event
        .decode_fields_as::<bulletin_runtime::collator_selection::events::CandidateAdded>()
        .transpose()?
    {
        return Ok(vec![(ev.account_id, Some(ev.deposit))]);
    }
    if let Some(ev) = event
        .decode_fields_as::<bulletin_runtime::collator_selection::events::CandidateBondUpdated>()
        .transpose()?
    {
        return Ok(vec![(ev.account_id, Some(ev.deposit))]);
    }
    if let Some(ev) = event
        .decode_fields_as::<bulletin_runtime::collator_selection::events::CandidateRemoved>()
        .transpose()?
    {
        return Ok(vec![(ev.account_id, None)]);
    }
    if let Some(ev) = event
        .decode_fields_as::<bulletin_runtime::collator_selection::events::CandidateReplaced>()
        .transpose()?
    {
        return Ok(vec![(ev.old, None), (ev.new, Some(ev.deposit))]);
    }
    Ok(Vec::new())
}

/// Fetch the permissionless collator candidates and their deposits, at an already resolved block.
pub async fn fetch_candidate_deposits(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<(AccountId32, u128)>, OnetError> {
    let addr = bulletin_runtime::storage()
        .collator_selection()
        .candidate_list();

    Ok(at
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .map(|BoundedVec(v)| v.into_iter().map(|c| (c.who, c.deposit)).collect())
        .unwrap_or_default())
}

/// Fetch the validators drawn to collate, at an already resolved block.
pub async fn fetch_drawn_collators(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<Vec<AccountId32>, OnetError> {
    let addr = bulletin_runtime::storage()
        .validator_collators()
        .drawn_collators();

    Ok(at
        .storage()
        .try_fetch(addr, ())
        .await?
        .map(|v| v.decode())
        .transpose()?
        .map(|v| v.collators.0)
        .unwrap_or_default())
}

/// Fetch the aura slot duration in milliseconds, at an already resolved block.
pub fn fetch_aura_slot_duration(
    at: &OnlineClientAtBlock<PolkadotConfig>,
) -> Result<u64, OnetError> {
    at.constants()
        .entry(bulletin_runtime::constants().aura().slot_duration())
        .map_err(|e| OnetError::from(format!("Aura slot duration not available: {e:?}")))
}
