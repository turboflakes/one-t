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

pub mod cache;
pub mod collators;
pub mod error;
pub mod limits;
pub mod nomination_pools;
pub mod prediction;
pub mod provider;
pub mod types;

pub use cache::{
    cache_best_block, cache_block_author, cache_board_limits_at_session, cache_finalized_block,
    cache_latest_pushed_block, cache_latest_pushed_block_by_key, cache_latest_pushed_block_v2,
    cache_network_stats_at_session, cache_records, cache_records_at_new_session,
    cache_validator_profile, cache_validator_profile_only, cache_waiting_validator,
};

pub use collators::{
    cache_collator_profile, cache_collator_records, cache_para_id, rehydrate_collator_records,
};

pub use nomination_pools::{
    cache_nomination_pool, cache_nomination_pool_nominees, cache_nomination_pool_stats,
};

pub use prediction::{cache_nominators_prediction, cache_prediction};
