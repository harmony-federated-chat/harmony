// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use harmony_server::{ApiError, ErrorCode, FieldError};
use tower::ServiceExt;

use axum::response::IntoResponse;

async fn render(error: ApiError) -> (StatusCode, String, serde_json::Value) {
    let response = error.into_response();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    (status, content_type, common::body_json(response).await)
}

#[tokio::test]
async fn renders_problem_json() {
    let (status, content_type, body) =
        render(ApiError::new(ErrorCode::NotFound).detail("no such thing")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(content_type, "application/problem+json");
    assert_eq!(body["status"], 404);
    assert_eq!(body["code"], "not_found");
    assert_eq!(body["title"], "Not Found");
    assert_eq!(body["detail"], "no such thing");
    assert_eq!(body["type"], "urn:harmony:error:not_found");
}

#[tokio::test]
async fn validation_errors_list_fields() {
    let error = ApiError::validation(vec![FieldError::new("name", "must not be empty")]);
    let (status, _, body) = render(error).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["code"], "validation_failed");
    assert_eq!(body["errors"][0]["field"], "name");
    assert_eq!(body["errors"][0]["message"], "must not be empty");
}

#[test]
fn every_code_has_a_distinct_snake_case_name_and_status() {
    let mut seen = std::collections::HashSet::new();
    for code in ErrorCode::ALL {
        assert!(seen.insert(code.as_str()), "{}", code.as_str());
        assert!(
            code.as_str()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_')
        );
        assert!(code.status().is_client_error() || code.status().is_server_error());
    }
}

#[tokio::test]
async fn sqlx_errors_map_without_leaking_internals() {
    let (status, _, _) = render(sqlx::Error::RowNotFound.into()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, _) = render(sqlx::Error::PoolTimedOut.into()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let leaky = sqlx::Error::Protocol("password=hunter2 in table secrets".into());
    let (status, _, body) = render(leaky.into()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let text = body.to_string();
    assert!(
        !text.contains("hunter2") && !text.contains("secrets"),
        "{text}"
    );
    assert_eq!(body["code"], "internal");
}

#[tokio::test]
async fn unknown_p2_routes_are_404_problem_json() {
    for path in [
        "/.p2/",
        "/.p2/nothing/v1/x",
        "/.p2/core/v1/nothing",
        "/.p2/core/nothing",
    ] {
        let response = common::api_only()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json",
            "{path}"
        );
        assert_eq!(common::body_json(response).await["code"], "not_found");
    }
}

#[tokio::test]
async fn wrong_method_on_a_p2_route_is_405_problem_json() {
    let response = common::api_only()
        .oneshot(
            Request::post("/.p2/core/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(response.headers().contains_key(header::ALLOW));
    assert_eq!(
        common::body_json(response).await["code"],
        "method_not_allowed"
    );
}
