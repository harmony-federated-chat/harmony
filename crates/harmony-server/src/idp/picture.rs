// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The picture of an account's main profile, sent on to the bundled Pocket ID, one way only.
//! Never the picture of a persona, a bot, a community or an account of another server.
//!
//! One task sends, and each time it compares what the profile has now with what was last sent
//! (`idp_pictures`). So changes to an account go in order and the last one wins, and whatever was
//! missed (Pocket ID or this server down, pictures older than this) is found the same way.

use std::{sync::Arc, time::Duration};

use rand::{Rng, distributions::Alphanumeric};
use reqwest::{Method, StatusCode, header};
use sqlx::PgPool;
use uuid::Uuid;

use crate::state::AppState;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How the sender paces itself.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The pauses before the next tries after a failure.
    pub retry: Vec<Duration>,
    /// How often to look for differences when nothing changed here.
    pub rescan: Duration,
    /// Pause between two accounts.
    pub between: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            retry: [5, 30, 120, 600].map(Duration::from_secs).to_vec(),
            rescan: Duration::from_hours(6),
            // Pocket ID 3 allows one picture upload a second.
            between: Duration::from_millis(1100),
        }
    }
}

/// Why a request or a pass did not succeed. Holds no personal data.
#[derive(Debug)]
enum Failure {
    /// Nothing else would get through either: stop here and try again.
    Stop(String),
    /// This account only; the others can go on.
    Account(String),
}

impl From<sqlx::Error> for Failure {
    fn from(err: sqlx::Error) -> Self {
        Self::Stop(format!("database: {err}"))
    }
}

struct Sender {
    pool: PgPool,
    domain: String,
    http: reqwest::Client,
    base: String,
    key: String,
    between: Duration,
}

/// An account whose picture differs from the one last sent.
type Difference = (Uuid, String, Option<String>);

impl Sender {
    async fn differences(&self) -> Result<Vec<Difference>, sqlx::Error> {
        sqlx::query_as(
            "SELECT a.id, a.external_id, p.avatar FROM actors a \
             LEFT JOIN chat_profiles p ON p.fid = a.localpart || '@' || $1 \
             LEFT JOIN idp_pictures s ON s.actor_id = a.id \
             WHERE a.deleted_at IS NULL AND a.active AND p.bot IS NOT TRUE \
             AND p.avatar IS DISTINCT FROM s.image \
             AND NOT EXISTS (SELECT 1 FROM bots b \
                 WHERE b.localpart = a.localpart AND b.deleted_at IS NULL) \
             ORDER BY a.id",
        )
        .bind(&self.domain)
        .fetch_all(&self.pool)
        .await
    }

    /// Sends every difference.
    async fn pass(&self) -> Result<(), Failure> {
        let mut result = Ok(());
        for (actor, user, avatar) in self.differences().await? {
            match self.send(actor, &user, avatar.as_deref()).await {
                Ok(()) => {}
                Err(Failure::Account(why)) => result = Err(Failure::Account(why)),
                Err(stop) => return Err(stop),
            }
            tokio::time::sleep(self.between).await;
        }
        result
    }

    async fn send(&self, actor: Uuid, user: &str, avatar: Option<&str>) -> Result<(), Failure> {
        // Pocket ID's user IDs are UUIDs, and nothing else may become part of the path.
        let Ok(user) = Uuid::parse_str(user) else {
            return Ok(());
        };
        let found = if let Some(image) = avatar {
            let data: Option<(String, Vec<u8>)> =
                sqlx::query_as("SELECT content_type, data FROM chat_images WHERE id = $1")
                    .bind(image)
                    .fetch_optional(&self.pool)
                    .await?;
            let Some((content_type, data)) = data else {
                return Ok(());
            };
            // As stored: Pocket ID reads WebP, and crops and scales the picture itself.
            self.request(Method::PUT, user, Some((&content_type, &data)))
                .await?
        } else {
            self.request(Method::DELETE, user, None).await?
        };
        // Pocket ID has no such user: nothing is remembered, so a later pass asks again.
        if !found {
            return Ok(());
        }
        if let Some(image) = avatar {
            sqlx::query(
                "INSERT INTO idp_pictures (actor_id, image) VALUES ($1, $2) \
                 ON CONFLICT (actor_id) DO UPDATE SET image = EXCLUDED.image",
            )
            .bind(actor)
            .bind(image)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query("DELETE FROM idp_pictures WHERE actor_id = $1")
                .bind(actor)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Sets or resets the picture of `user`. `Ok(false)`: not found.
    async fn request(
        &self,
        method: Method,
        user: Uuid,
        picture: Option<(&str, &[u8])>,
    ) -> Result<bool, Failure> {
        // Pocket ID 3 has the route below `/api/admin`, Pocket ID 2 below `/api`.
        for api in ["/api/admin", "/api"] {
            let url = format!("{}{api}/users/{user}/profile-picture", self.base);
            let mut request = self
                .http
                .request(method.clone(), url)
                .header("X-API-KEY", &self.key)
                .timeout(REQUEST_TIMEOUT);
            if let Some((content_type, data)) = picture {
                let (header_value, body) = multipart(content_type, data);
                request = request
                    .header(header::CONTENT_TYPE, header_value)
                    .body(body);
            }
            let status = request
                .send()
                .await
                .map_err(|err| Failure::Stop(err.without_url().to_string()))?
                .status();
            if status.is_success() {
                return Ok(true);
            }
            if status == StatusCode::NOT_FOUND {
                continue;
            }
            let why = format!("Pocket ID answered {status}");
            let all = status.is_server_error()
                || matches!(
                    status,
                    StatusCode::UNAUTHORIZED
                        | StatusCode::FORBIDDEN
                        | StatusCode::TOO_MANY_REQUESTS
                );
            return Err(if all {
                Failure::Stop(why)
            } else {
                Failure::Account(why)
            });
        }
        Ok(false)
    }
}

/// A `multipart/form-data` body with one file, in the field `file`: its content type and bytes.
fn multipart(content_type: &str, data: &[u8]) -> (String, Vec<u8>) {
    let boundary: String = rand::thread_rng()
        .sample_iter(Alphanumeric)
        .take(48)
        .map(char::from)
        .collect();
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"picture\"\r\n\
         Content-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Starts the task that sends pictures, at once for what differs already. `None` without a
/// bundled Pocket ID (`HARMONY_POCKET_ID_URL`).
#[must_use]
pub fn spawn(state: &AppState, policy: Policy) -> Option<tokio::task::JoinHandle<()>> {
    let pocket = state.config.pocket_id.as_ref()?;
    let sender = Sender {
        pool: state.pool.clone(),
        domain: state.config.domain.clone(),
        http: crate::tls::client(),
        base: pocket.url.trim_end_matches('/').to_owned(),
        key: pocket.api_key.expose().to_owned(),
        between: policy.between,
    };
    let changed = Arc::clone(&state.picture_changed);
    Some(tokio::spawn(run(sender, changed, policy)))
}

async fn run(sender: Sender, changed: Arc<tokio::sync::Notify>, policy: Policy) {
    let mut failures = 0;
    let mut warned = false;
    loop {
        let pause = match sender.pass().await {
            Ok(()) => {
                failures = 0;
                warned = false;
                None
            }
            Err(Failure::Stop(why) | Failure::Account(why)) => {
                let pause = policy.retry.get(failures);
                failures += 1;
                if pause.is_none() && !warned {
                    tracing::warn!(
                        "cannot send profile pictures to Pocket ID ({why}); trying again later"
                    );
                    warned = true;
                }
                pause
            }
        };
        if let Some(pause) = pause {
            // A change meanwhile does not shorten the pause; its notice is kept.
            tokio::time::sleep(*pause).await;
        } else {
            // A change made during the pass has left its notice, so it is not missed.
            tokio::select! {
                () = changed.notified() => {}
                () = tokio::time::sleep(policy.rescan) => {}
            }
        }
    }
}
