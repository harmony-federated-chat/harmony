// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Closing communities, by a server administrator: a closed one is served to nobody, its owner
//! included, while its memberships and messages stay ([`crate::chat`] refuses it).

use crate::AppState;

/// Why a community could not be deleted.
#[derive(Debug)]
pub enum DeleteError {
    Unknown,
    /// Only a closed community can be deleted.
    Open,
    Failed,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for DeleteError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// One change at a time, held until its events are out: the last one heard is how it stands.
static CHANGING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs to the end even if the caller goes away, so that nothing is left half done.
async fn to_the_end<T, E>(work: impl Future<Output = Result<T, E>> + Send + 'static) -> Result<T, E>
where
    T: Send + 'static,
    E: From<sqlx::Error> + Send + 'static,
{
    tokio::spawn(work)
        .await
        .unwrap_or_else(|err| Err(sqlx::Error::Protocol(format!("closing failed: {err}")).into()))
}

/// Closes `community`, or changes the note on a closed one, which also repeats the clean-up in
/// case it failed. `false`: there is no such community.
///
/// # Errors
///
/// The database error.
pub async fn close(
    state: &AppState,
    community: &str,
    by: &str,
    note: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let (state, id) = (state.clone(), community.to_owned());
    let (by, note) = (by.to_owned(), note.map(str::to_owned));
    to_the_end(async move {
        let _changing = CHANGING.lock().await;
        let now = i64::try_from(crate::identity::now_secs()).unwrap_or(i64::MAX / 1000) * 1000;
        let closed = sqlx::query(
            "UPDATE chat_communities SET closed_at = $2, closed_by = $3, closed_note = $4 \
             WHERE id = $1 AND closed_at IS NULL",
        )
        .bind(&id)
        .bind(now)
        .bind(&by)
        .bind(&note)
        .execute(&state.pool)
        .await?
        .rows_affected();
        if closed == 0 {
            let noted = sqlx::query("UPDATE chat_communities SET closed_note = $2 WHERE id = $1")
                .bind(&id)
                .bind(&note)
                .execute(&state.pool)
                .await?;
            if noted.rows_affected() == 0 {
                return Ok(false);
            }
        }
        if let Some(hooks) = state.gateway.hooks() {
            hooks.community_closed(&id).await;
        }
        Ok(true)
    })
    .await
}

/// Opens a closed community again. `false`: there is no such community. One whose owner's account
/// was deleted stays closed.
///
/// # Errors
///
/// The database error.
pub async fn open(state: &AppState, community: &str) -> Result<bool, sqlx::Error> {
    let (state, id) = (state.clone(), community.to_owned());
    to_the_end(async move {
        let _changing = CHANGING.lock().await;
        let opened = sqlx::query(
            "UPDATE chat_communities SET closed_at = NULL, closed_by = NULL, closed_note = NULL \
             WHERE id = $1 AND closed_at IS NOT NULL AND owner <> ''",
        )
        .bind(&id)
        .execute(&state.pool)
        .await?
        .rows_affected();
        if opened > 0 {
            if let Some(hooks) = state.gateway.hooks() {
                hooks.community_opened(&id).await;
            }
            return Ok(true);
        }
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM chat_communities WHERE id = $1)")
            .bind(&id)
            .fetch_one(&state.pool)
            .await
    })
    .await
}

/// Deletes a closed community for good, as its owner's delete does.
///
/// # Errors
///
/// See [`DeleteError`].
pub async fn delete(state: &AppState, community: &str) -> Result<(), DeleteError> {
    let (state, id) = (state.clone(), community.to_owned());
    to_the_end(async move {
        let _changing = CHANGING.lock().await;
        let closed: Option<bool> =
            sqlx::query_scalar("SELECT closed_at IS NOT NULL FROM chat_communities WHERE id = $1")
                .bind(&id)
                .fetch_optional(&state.pool)
                .await?;
        match closed {
            None => Err(DeleteError::Unknown),
            Some(false) => Err(DeleteError::Open),
            Some(true) => match state.gateway.hooks() {
                Some(hooks) if hooks.delete_community(&id).await => Ok(()),
                _ => Err(DeleteError::Failed),
            },
        }
    })
    .await
}
