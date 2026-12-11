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

use crate::handlers::{
    blocks::{get_best_block, get_block_by_number, get_blocks, get_finalized_block},
    boards::handlers::{get_boards, get_criteria_limits},
    collators::{
        get_collator_by_stash, get_collator_grade_by_stash, get_collator_profile_by_stash,
        get_collators,
    },
    health::get_health,
    info::{get_info, get_points_shares},
    parachains::get_parachains,
    pool::{get_pool, get_pools},
    predictions::{
        get_prediction_by_target, get_prediction_nominator, get_prediction_nominators,
        get_prediction_validator, get_prediction_validator_nominators, get_prediction_validators,
        get_predictions,
    },
    sessions::{get_session_by_index, get_sessions},
    slots::{get_current_slot, get_slots},
    validators::{
        get_cohort_validators_grades, get_cohorts, get_era_validators_grades, get_eras,
        get_peer_by_authority, get_validator_by_stash, get_validator_grade_by_stash,
        get_validator_profile_by_stash, get_validators, update_cohort_validators_by_session,
    },
    ws::init,
};
use actix_web::web;

/// All routes are placed here
pub fn routes(cfg: &mut web::ServiceConfig) {
    cfg
        // Index
        .route("/", web::get().to(get_info))
        // Healthcheck
        .route("/health", web::get().to(get_health))
        // /api/v1 routes
        .service(
            web::scope("/api/v1")
                // API info
                .route("", web::get().to(get_info))
                // POINTS SHARES route
                .route("/points_shares", web::get().to(get_points_shares))
                // WEBSOCKET route
                .route("/ws", web::get().to(init))
                // SESSION routes
                .service(
                    web::scope("/sessions")
                        .route("/{index}", web::get().to(get_session_by_index))
                        .route("", web::get().to(get_sessions)),
                )
                // BLOCKS routes
                .service(
                    web::scope("/blocks")
                        .route("/finalized", web::get().to(get_finalized_block))
                        .route("/best", web::get().to(get_best_block))
                        .route("/{block_number}", web::get().to(get_block_by_number))
                        .route("", web::get().to(get_blocks)),
                )
                // VALIDATOR routes
                .service(
                    web::scope("/validators")
                        .route("/{stash}", web::get().to(get_validator_by_stash))
                        .route(
                            "/{stash}/profile",
                            web::get().to(get_validator_profile_by_stash),
                        )
                        .route(
                            "/{stash}/grade",
                            web::get().to(get_validator_grade_by_stash),
                        )
                        .route(
                            "/{stash}/peers/{peer}",
                            web::get().to(get_peer_by_authority),
                        )
                        .route("", web::get().to(get_validators)),
                )
                // COLLATORS routes
                .service(
                    web::scope("/collators")
                        .route("/{stash}", web::get().to(get_collator_by_stash))
                        .route("/{stash}/grade", web::get().to(get_collator_grade_by_stash))
                        .route(
                            "/{stash}/profile",
                            web::get().to(get_collator_profile_by_stash),
                        )
                        .route("", web::get().to(get_collators)),
                )
                // SLOTS routes
                .service(
                    web::scope("/slots")
                        .route("/current", web::get().to(get_current_slot))
                        .route("", web::get().to(get_slots)),
                )
                // COHORTS routes (endpoint specific for DN program)
                .service(
                    web::scope("/cohorts")
                        .route(
                            "/{cohort}/grades",
                            web::get().to(get_cohort_validators_grades),
                        )
                        .route(
                            "/{cohort}/session/{session}",
                            web::put().to(update_cohort_validators_by_session),
                        )
                        .route("", web::get().to(get_cohorts)),
                )
                // ERA routes
                .service(
                    web::scope("/eras")
                        .route("/{era}/grades", web::get().to(get_era_validators_grades))
                        .route("", web::get().to(get_eras)),
                )
                // PARACHAIN routes
                .service(web::scope("/parachains").route("", web::get().to(get_parachains)))
                // POOL routes
                .service(
                    web::scope("/pools")
                        .route("/{id}", web::get().to(get_pool))
                        // .route("/{id}/nomination", web::get().to(get_pool_nomination))
                        .route("", web::get().to(get_pools)),
                )
                // PREDICTION routes
                .service(
                    web::scope("/preds")
                        .route("/{target}", web::get().to(get_prediction_by_target))
                        .route(
                            "/{target}/validators",
                            web::get().to(get_prediction_validators),
                        )
                        .route(
                            "/{target}/validators/{stash}",
                            web::get().to(get_prediction_validator),
                        )
                        .route(
                            "/{target}/validators/{stash}/nominators",
                            web::get().to(get_prediction_validator_nominators),
                        )
                        .route(
                            "/{target}/nominators",
                            web::get().to(get_prediction_nominators),
                        )
                        .route(
                            "/{target}/nominators/{address}",
                            web::get().to(get_prediction_nominator),
                        )
                        .route("", web::get().to(get_predictions)),
                )
                // BOARD routes
                .service(
                    web::scope("/boards")
                        .route("/limits", web::get().to(get_criteria_limits))
                        // TODO .route("/{id}", web::get().to(get_board))
                        .route("", web::get().to(get_boards)),
                ),
        );
}
