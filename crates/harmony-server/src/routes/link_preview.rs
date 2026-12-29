// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/invite/<code>` as the web client's page with tags in its head, from which chat services make
//! their preview cards (they run no script). The tags name a community only for an invite that
//! works; personal and dead ones all get one neutral text, so the page tells nothing the public
//! preview of the invite does not. Looking uses nothing up.

use std::{
    collections::HashMap,
    fmt::Write as _,
    io::Cursor,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
    routing::get,
};
use image::{DynamicImage, ImageFormat, imageops::FilterType};
use sqlx::PgPool;
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

use super::{download::percent_encode, invite_page::escape, web::WebService};
use crate::{
    AppState,
    chat::ids::now_ms,
    error::{ApiError, ErrorCode},
};

/// Longest side of the picture in a card.
const PICTURE_SIDE: u32 = 512;
/// Converted pictures kept in memory; all are dropped when there would be more.
const CACHED_PICTURES: usize = 64;
/// The page does not wait longer than this for the database.
const LOOKUP_TIME: Duration = Duration::from_secs(2);
/// Longest name and description in a card, in characters.
const NAME_LENGTH: usize = 100;
const DESCRIPTION_LENGTH: usize = 200;

struct Picture {
    data: Bytes,
    content_type: &'static str,
    width: u32,
    height: u32,
}

/// The stored WebP pictures as JPEG or PNG, which every service shows.
struct Pictures {
    made: Mutex<HashMap<String, Arc<Picture>>>,
    /// One picture is converted at a time.
    converting: Arc<Semaphore>,
}

impl Pictures {
    /// The picture `id`, if it is a community's icon now. Once begun it is made and kept even if
    /// the caller gives up.
    async fn get(self: &Arc<Self>, pool: &PgPool, id: &str) -> Option<Arc<Picture>> {
        let used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_communities WHERE icon = $1 AND closed_at IS NULL)",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .ok()?;
        if !used {
            return None;
        }
        if let Some(picture) = self.cached(id) {
            return Some(picture);
        }
        let turn = Arc::clone(&self.converting).acquire_owned().await.ok()?;
        if let Some(picture) = self.cached(id) {
            return Some(picture);
        }
        let (pictures, pool, id) = (Arc::clone(self), pool.clone(), id.to_owned());
        tokio::spawn(async move {
            // Held until the work ends.
            let _turn = turn;
            pictures.make(&pool, id).await
        })
        .await
        .ok()?
    }

    fn cached(&self, id: &str) -> Option<Arc<Picture>> {
        let made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        made.get(id).cloned()
    }

    async fn make(&self, pool: &PgPool, id: String) -> Option<Arc<Picture>> {
        let data: Vec<u8> = sqlx::query_scalar("SELECT data FROM chat_images WHERE id = $1")
            .bind(&id)
            .fetch_optional(pool)
            .await
            .ok()??;
        let picture = Arc::new(
            tokio::task::spawn_blocking(move || convert(&data))
                .await
                .ok()??,
        );
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if made.len() >= CACHED_PICTURES {
            made.clear();
        }
        made.insert(id, Arc::clone(&picture));
        Some(picture)
    }
}

/// JPEG, or PNG where something is see-through; at most [`PICTURE_SIDE`] wide and high.
fn convert(data: &[u8]) -> Option<Picture> {
    let mut img = image::load_from_memory(data).ok()?;
    if img.width() > PICTURE_SIDE || img.height() > PICTURE_SIDE {
        img = img.resize(PICTURE_SIDE, PICTURE_SIDE, FilterType::Lanczos3);
    }
    let see_through = img.color().has_alpha() && img.to_rgba8().pixels().any(|p| p.0[3] < 255);
    let (img, format, content_type) = if see_through {
        (
            DynamicImage::from(img.to_rgba8()),
            ImageFormat::Png,
            "image/png",
        )
    } else {
        (
            DynamicImage::from(img.to_rgb8()),
            ImageFormat::Jpeg,
            "image/jpeg",
        )
    };
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, format).ok()?;
    Some(Picture {
        data: out.into_inner().into(),
        content_type,
        width: img.width(),
        height: img.height(),
    })
}

/// One line without control characters and without those that change the writing direction,
/// cut to `length` characters.
fn clean(text: &str, length: usize) -> String {
    let text: String = text
        .chars()
        .filter(|c| {
            !matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}')
        })
        .collect();
    let line = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if line.chars().count() <= length {
        return line;
    }
    let cut: String = line.chars().take(length - 1).collect();
    format!("{}\u{2026}", cut.trim_end())
}

/// What a card says.
struct Card {
    title: String,
    description: String,
    /// Its id and the converted picture.
    picture: Option<(String, Arc<Picture>)>,
}

impl Card {
    fn neutral() -> Self {
        Self {
            title: "Invitation to Harmony".to_owned(),
            description: "Open the link to see the invite.".to_owned(),
            picture: None,
        }
    }
}

/// The card of the invite `code`. A picture that is not there by `deadline` is left out.
async fn card(
    pool: &PgPool,
    pictures: &Arc<Pictures>,
    code: &str,
    deadline: Instant,
) -> Option<Card> {
    let lookup = sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
        "SELECT c.name, c.description, c.icon FROM chat_invites i \
         JOIN chat_communities c ON c.id = i.community_id \
         WHERE i.code = $1 AND i.kind <> 'dm' AND c.closed_at IS NULL \
         AND (i.expires_at IS NULL OR i.expires_at > $2) \
         AND (i.max_uses IS NULL OR i.uses < i.max_uses)",
    )
    .bind(code)
    .bind(now_ms())
    .fetch_optional(pool);
    let community = timeout_at(deadline, lookup).await.ok()?.ok()?;
    let Some((name, description, icon)) = community else {
        return Some(Card::neutral());
    };
    let picture = match icon {
        Some(id) => timeout_at(deadline, pictures.get(pool, &id))
            .await
            .ok()
            .flatten()
            .map(|p| (id, p)),
        None => None,
    };
    let description = clean(&description.unwrap_or_default(), DESCRIPTION_LENGTH);
    Some(Card {
        title: format!("Join {} on Harmony", clean(&name, NAME_LENGTH)),
        description: if description.is_empty() {
            "You are invited to a community on Harmony.".to_owned()
        } else {
            description
        },
        picture,
    })
}

/// `index` with the title and the tags of `card` in its head, or `None` if it has no head.
fn with_head(index: &str, card: &Card, public_url: &str, code: &str) -> Option<String> {
    let title = escape(&card.title);
    let mut tags = format!("<title>{title}</title>");
    let mut tag = |key: &str, name: &str, content: &str| {
        let _ = write!(
            tags,
            "<meta {key}=\"{name}\" content=\"{}\">",
            escape(content)
        );
    };
    tag("property", "og:title", &card.title);
    tag("property", "og:description", &card.description);
    tag("property", "og:type", "website");
    tag(
        "property",
        "og:url",
        &format!("{public_url}/invite/{}", percent_encode(code)),
    );
    tag("property", "og:site_name", "Harmony");
    if let Some((id, picture)) = &card.picture {
        let url = format!("{public_url}/invite-image/{}", percent_encode(id));
        tag("property", "og:image", &url);
        tag("property", "og:image:type", picture.content_type);
        tag("property", "og:image:width", &picture.width.to_string());
        tag("property", "og:image:height", &picture.height.to_string());
    }
    tag("name", "twitter:card", "summary");

    let (head, rest) = index.split_once("</head>")?;
    let mut head = head.to_owned();
    // The page's own title gives way.
    if let Some(start) = head.find("<title>")
        && let Some(length) = head[start..].find("</title>")
    {
        head.replace_range(start..start + length + "</title>".len(), "");
    }
    Some(format!("{head}{tags}</head>{rest}"))
}

/// The invite page of the web client and the pictures of its cards.
pub fn routes(web: WebService) -> Router<AppState> {
    let pictures = Arc::new(Pictures {
        made: Mutex::default(),
        converting: Arc::new(Semaphore::new(1)),
    });
    let page = {
        let pictures = Arc::clone(&pictures);
        get(
            move |State(state): State<AppState>, Path(code): Path<String>| async move {
                let public_url = state.config.public_url.trim_end_matches('/');
                let with_tags = if state.config.chat.invite_previews {
                    let deadline = Instant::now() + LOOKUP_TIME;
                    card(&state.pool, &pictures, &code, deadline)
                        .await
                        .and_then(|card| with_head(web.index(), &card, public_url, &code))
                } else {
                    None
                };
                web.page(with_tags.unwrap_or_else(|| web.index().to_owned()))
            },
        )
    };
    let picture = get(
        move |State(state): State<AppState>, Path(id): Path<String>| async move {
            let picture = if state.config.chat.invite_previews {
                pictures.get(&state.pool, &id).await
            } else {
                None
            };
            picture.map_or_else(no_picture, |picture| {
                (
                    [
                        (header::CONTENT_TYPE, picture.content_type),
                        // A day: a community may change its icon.
                        (header::CACHE_CONTROL, "public, max-age=86400"),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    ],
                    picture.data.clone(),
                )
                    .into_response()
            })
        },
    );
    Router::new()
        .route("/invite/{code}", page)
        .route("/invite-image/{id}", picture)
}

fn no_picture() -> Response {
    ApiError::new(ErrorCode::NotFound)
        .detail("no such picture")
        .into_response()
}
