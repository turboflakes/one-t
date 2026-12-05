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
use crate::responses::CacheMap;
use crate::{
    helpers::respond_json,
    responses::{BlockResult, BlocksResult},
};
use actix_web::web::{Data, Json, Path, Query};
use log::warn;
use onet_cache::{
    error::CacheError,
    provider::{get_conn, RedisPool},
    types::{CacheKey, ChainKey, Index},
};
use onet_records::{BlockNumber, EpochIndex};
use redis::aio::MultiplexedConnection as Connection;
use serde::Deserialize;

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct Params {
    #[serde(default = "default_index")]
    session: Index,
    // stats indicates whether session stats should be retrieved or not, default false
    // - rc: network session stats of the block
    // - ah, pp: collation stats of the current parachain session of the chain
    // Note: `show_stats` is deprecated, use `stats`
    #[serde(default, alias = "show_stats")]
    stats: bool,
    // author indicates whether the author of the block should be retrieved or not, default false
    #[serde(default)]
    author: bool,
    #[serde(default)]
    chain_key: ChainKey,
}

fn default_index() -> Index {
    Index::Current
}

/// Collation stats of the current parachain session of a chain (ah, pp, bu), serialized.
/// Note: as of now, collation is not tracked per block.
pub(crate) async fn get_collation_stats_by_chain(
    conn: &mut Connection,
    chain_key: &ChainKey,
) -> Result<Option<String>, ApiError> {
    let Some(session) = redis::cmd("GET")
        .arg(CacheKey::CollatorCurrentSession(chain_key.clone()))
        .query_async::<Option<EpochIndex>>(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?
    else {
        return Ok(None);
    };
    Ok(redis::cmd("GET")
        .arg(CacheKey::CollatorStatsBySession(chain_key.clone(), session))
        .query_async::<Option<String>>(&mut *conn)
        .await
        .map_err(CacheError::RedisCMDError)?)
}

/// Get a blocks filtered by query params
pub async fn get_blocks(
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<BlocksResult>, ApiError> {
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

    if let Ok(session_blocks) = redis::cmd("ZRANGE")
        .arg(CacheKey::BlocksBySession(Index::Num(
            requested_session_index.into(),
        )))
        .arg(0) // min
        .arg(-1) // max
        .query_async::<Vec<BlockNumber>>(&mut conn as &mut Connection)
        .await
    {
        let mut data: Vec<BlockResult> = Vec::new();
        if !session_blocks.is_empty() {
            for block_number in session_blocks.iter() {
                let mut block_data = CacheMap::new();
                block_data.insert(String::from("block_number"), block_number.to_string());
                block_data.insert(String::from("is_finalized"), (true).to_string());
                if params.author {
                    add_block_author(&mut conn, &ChainKey::RC, *block_number, &mut block_data)
                        .await;
                }

                if params.stats {
                    if let Ok(stats) = redis::cmd("GET")
                        .arg(CacheKey::BlockByIndexStats(Index::Num(*block_number)))
                        .query_async::<String>(&mut conn as &mut Connection)
                        .await
                    {
                        block_data.insert(String::from("stats"), stats);
                    }
                }
                data.push(block_data.into());
            }
        }
        return respond_json(data.into());
    }
    let msg = format!(
        "Blocks not found for the session {}",
        requested_session_index
    );
    warn!("{}", msg);
    Err(ApiError::NotFound(msg))
}

/// Add the author of the block to its data, if known
pub async fn add_block_author(
    conn: &mut Connection,
    chain_key: &ChainKey,
    block_number: BlockNumber,
    data: &mut CacheMap,
) {
    match redis::cmd("GET")
        .arg(CacheKey::BlockAuthor(chain_key.clone(), block_number))
        .query_async::<Option<String>>(conn)
        .await
    {
        Ok(Some(author)) => {
            data.insert(String::from("author"), author);
        }
        Ok(None) => {}
        Err(e) => warn!("Author of {chain_key} block {block_number} not available: {e:?}"),
    }
}

/// Get finalized block
pub async fn get_finalized_block(
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<BlockResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;

    let chain_key: ChainKey = params.chain_key.clone();

    if let Ok(block_number) = redis::cmd("GET")
        .arg(CacheKey::FinalizedBlock(chain_key.clone()))
        .query_async::<BlockNumber>(&mut conn as &mut Connection)
        .await
    {
        let mut data = CacheMap::new();
        data.insert(String::from("chain_key"), chain_key.to_string());
        data.insert(String::from("block_number"), block_number.to_string());
        data.insert(String::from("is_finalized"), (true).to_string());
        if params.author {
            add_block_author(&mut conn, &chain_key, block_number, &mut data).await;
        }

        if params.stats {
            let stats = if chain_key == ChainKey::RC {
                redis::cmd("GET")
                    .arg(CacheKey::BlockByIndexStats(Index::Num(block_number)))
                    .query_async::<Option<String>>(&mut conn as &mut Connection)
                    .await
                    .unwrap_or_default()
            } else {
                get_collation_stats_by_chain(&mut conn, &chain_key).await?
            };
            if let Some(stats) = stats {
                data.insert(String::from("stats"), stats);
            }
        }

        return respond_json(data.into());
    }

    let msg = "Finalized block not found".to_string();
    warn!("{}", msg);
    Err(ApiError::NotFound(msg))
}

/// Get best block
pub async fn get_best_block(
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<BlockResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;

    let chain_key: ChainKey = params.chain_key.clone();

    if let Ok(block_number) = redis::cmd("GET")
        .arg(CacheKey::BestBlock(chain_key.clone()))
        .query_async::<BlockNumber>(&mut conn as &mut Connection)
        .await
    {
        let mut data = CacheMap::new();
        data.insert(String::from("chain_key"), chain_key.to_string());
        data.insert(String::from(r"block_number"), block_number.to_string());
        data.insert(String::from("is_finalized"), (false).to_string());
        if params.author {
            add_block_author(&mut conn, &chain_key, block_number, &mut data).await;
        }
        return respond_json(data.into());
    }

    let msg = "Best block not found".to_string();
    warn!("{}", msg);
    Err(ApiError::NotFound(msg))
}

/// Get block by block_number
pub async fn get_block_by_number(
    block_number: Path<BlockNumber>,
    params: Query<Params>,
    cache: Data<RedisPool>,
) -> Result<Json<BlockResult>, ApiError> {
    let mut conn = get_conn(&cache).await?;

    if let Ok(stats) = redis::cmd("GET")
        .arg(CacheKey::BlockByIndexStats(Index::Num(*block_number)))
        .query_async::<String>(&mut conn as &mut Connection)
        .await
    {
        let mut data = CacheMap::new();
        data.insert(String::from("block_number"), block_number.to_string());
        data.insert(String::from("is_finalized"), (true).to_string());
        if params.author {
            add_block_author(&mut conn, &ChainKey::RC, *block_number, &mut data).await;
        }
        data.insert(String::from("stats"), stats);
        return respond_json(data.into());
    }
    let msg = format!("Block #{} not found", block_number);
    warn!("{}", msg);
    Err(ApiError::NotFound(msg))
}
