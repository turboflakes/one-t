# ONE-T scores

## Performance Score

`performance_score = (1 - mvr) * 0.50 + bar * 0.25 + ((avg_pts - min_avg_pts) / (max_avg_pts - min_avg_pts)) * 0.18 + (pv_sessions / total_sessions) * 0.07`  

The newest sessions weight more: `weight = 0.5 ^ (age / h)`, where `age` is the number of sessions back from the newest one (0 is the newest) and `h` a quarter of the sessions given. `mvr`, `bar` and `avg_pts` are the weighted averages of the para sessions, and `pv_sessions / total_sessions` is the ratio of the weights.

### Performance Score with collation

Validators that also collated, with at least `ONET_MINIMUM_COLLATION_EXPECTED_BLOCKS` expected blocks over the sessions, get part of the score from their collation:

`performance_score_with_collation = performance_score * (1 - w) + (1 - mcr) * w`  

- `mcr` is the missed collation ratio of each parachain, weighted missed blocks over weighted expected blocks, averaged by the points share of the parachains.
- `w` is the weighted average, over the sessions, of the share of the parachains collated: `w = paras / (relay + paras)`, where `relay` is the points share of the relay chain and `paras` the sum of the points shares of the parachains collated in the session.

The points shares are in parts per 1000 and add up to 1000, and are available at `/api/v1/points_shares`. The defaults are 440 for the relay chain, 220 for Asset Hub, 220 for People and 120 for Bulletin, and they are set by `ONET_RELAY_POINTS_SHARE`, `ONET_ASSET_HUB_POINTS_SHARE`, `ONET_PEOPLE_POINTS_SHARE` and `ONET_BULLETIN_POINTS_SHARE`.

Validators without collation keep the `performance_score`. If the parachains collated have no points share, collation does not count.
