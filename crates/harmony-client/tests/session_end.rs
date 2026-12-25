// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! When a session counts as ended for good, so that its keys may be deleted: only the home
//! server's own words count, twice and some time apart.

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::{Router, routing::get};
use harmony_client::login::{
    END_APART, EndCheck, EndVerdict, Hsat, LoginError, SessionAnswer, SessionsClient,
};

/// What the client makes of `status` with `body`.
async fn answer(status: u16, body: &'static str) -> SessionAnswer {
    let status = StatusCode::from_u16(status).unwrap();
    let app = Router::new().route(
        "/.p2/core/v1/sessions",
        get(move || async move {
            (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    client(&url).ask().await
}

fn client(url: &str) -> SessionsClient {
    let http = harmony_client::tls::http_client().unwrap();
    SessionsClient::new(http, url, Hsat::new("hsat")).unwrap()
}

#[tokio::test]
async fn only_the_servers_own_words_end_a_session() {
    use SessionAnswer::{Ended, GoesOn, Unknown};
    let over = r#"{"type":"urn:harmony:error:unauthorized","title":"Unauthorized","status":401,
        "code":"unauthorized","detail":"invalid session token"}"#;
    assert_eq!(answer(401, over).await, Ended);
    assert_eq!(answer(200, r#"{"sessions":[]}"#).await, GoesOn);
    for (status, body) in [
        // A proxy, or a server under maintenance.
        (401, "<html>401 Authorization Required</html>"),
        (401, "{}"),
        (403, "<html>Forbidden</html>"),
        (403, over),
        (503, over),
        // It may become active again.
        (
            401,
            r#"{"code":"unauthorized","detail":"this account is not active"}"#,
        ),
        // A captive portal.
        (200, "<html>Welcome</html>"),
    ] {
        assert_eq!(answer(status, body).await, Unknown, "{status} {body}");
    }
    assert_eq!(client("http://localhost:1").ask().await, Unknown);
}

#[test]
fn a_refused_renewal_says_that_the_certificate_was_invalidated() {
    let refused = |code: &str, detail: &str| LoginError::Server {
        status: 403,
        code: code.into(),
        detail: detail.into(),
    };
    assert!(refused("forbidden", "the ID-Cert of this session was invalidated").session_over());
    assert!(!refused("forbidden", "that is another session's certificate").session_over());
    assert!(!refused("", "").session_over());
}

#[test]
fn a_session_ends_for_good_after_two_answers_some_time_apart() {
    use SessionAnswer::{Ended, GoesOn, Unknown};
    let apart = u64::try_from(END_APART.as_millis()).unwrap();
    let mut check = EndCheck::default();
    assert_eq!(check.hear(Unknown, 1000), EndVerdict::Unknown);
    assert_eq!(check.hear(Ended, 1000), EndVerdict::Ended);
    assert_eq!(
        check.hear(Ended, 999 + apart),
        EndVerdict::Ended,
        "too soon"
    );
    assert_eq!(check.hear(Unknown, 1000 + apart), EndVerdict::Unknown);
    // Kept over a restart.
    let kept = serde_json::to_string(&check).unwrap();
    let mut check: EndCheck = serde_json::from_str(&kept).unwrap();
    assert_eq!(check.hear(Ended, 1000 + apart), EndVerdict::EndedForGood);

    // It was accepted in between: that starts anew.
    assert_eq!(check.hear(GoesOn, 2000 + apart), EndVerdict::GoesOn);
    assert_eq!(check.hear(Ended, 3000 + apart), EndVerdict::Ended);
    // So does a clock that was put back.
    assert_eq!(check.hear(Ended, 10), EndVerdict::Ended);
    assert_eq!(check.hear(Ended, 9 + apart), EndVerdict::Ended);
    assert_eq!(check.hear(Ended, 10 + apart), EndVerdict::EndedForGood);
}
