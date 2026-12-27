// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/download`: the desktop app, for anyone, from the files the administrator put in the
//! downloads folder. The folder lies in the data folder, which also holds the server's private
//! key: only the names of [`list`] and [`UPDATE_FILES`] are ever opened.

use std::{
    collections::HashMap,
    fmt::Write as _,
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::SystemTime,
};

use axum::{
    Json, Router,
    body::{Body, Bytes, HttpBody},
    extract::{Path as UrlPath, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use http_body::{Frame, SizeHint};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower::ServiceExt;
use tower_http::services::ServeFile;

use super::invite_page::escape;
use crate::{
    AppState,
    error::{ApiError, ErrorCode},
    http::NoCompression,
};

/// The most files being sent at the same time, to anyone.
const SENDING_AT_ONCE: usize = 20;

/// The optional file that names the version on offer.
const VERSION_FILE: &str = "version.txt";

/// What the desktop app reads to update itself, with the most bytes and the type of each. The
/// app checks the signature itself; the server only hands the two out.
const UPDATE_FILES: [(&str, u64, &str); 2] = [
    ("update.json", 64 * 1024, "application/json"),
    ("update.json.sig", 1024, "application/octet-stream"),
];

/// What a file is, by its name. The order is the one of the page.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Exe,
    Msi,
    AppImage,
    Flatpak,
    Deb,
    Rpm,
    Dmg,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum System {
    Windows,
    Linux,
    MacOs,
}

/// Who is looking, by the `User-Agent`: only for the order and what is pointed out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visitor {
    Computer(System),
    Phone,
    Unknown,
}

impl Kind {
    fn of(name: &str) -> Option<Self> {
        let (_, ending) = name.rsplit_once('.')?;
        Some(match ending.to_ascii_lowercase().as_str() {
            "exe" => Self::Exe,
            "msi" => Self::Msi,
            "appimage" => Self::AppImage,
            "flatpak" => Self::Flatpak,
            "deb" => Self::Deb,
            "rpm" => Self::Rpm,
            "dmg" => Self::Dmg,
            _ => return None,
        })
    }

    fn id(self) -> &'static str {
        match self {
            Self::Exe => "exe",
            Self::Msi => "msi",
            Self::AppImage => "appimage",
            Self::Flatpak => "flatpak",
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Dmg => "dmg",
        }
    }

    fn system(self) -> System {
        match self {
            Self::Exe | Self::Msi => System::Windows,
            Self::AppImage | Self::Flatpak | Self::Deb | Self::Rpm => System::Linux,
            Self::Dmg => System::MacOs,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Exe => "Windows",
            Self::Msi => "Windows (MSI installer)",
            Self::AppImage => "Linux (AppImage)",
            Self::Flatpak => "Linux (Flatpak)",
            Self::Deb => "Linux (Debian, Ubuntu)",
            Self::Rpm => "Linux (Fedora, openSUSE)",
            Self::Dmg => "macOS",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::Exe => "application/vnd.microsoft.portable-executable",
            Self::Msi => "application/x-msi",
            Self::AppImage => "application/vnd.appimage",
            Self::Flatpak => "application/vnd.flatpak",
            Self::Deb => "application/vnd.debian.binary-package",
            Self::Rpm => "application/x-rpm",
            Self::Dmg => "application/x-apple-diskimage",
        }
    }

    /// How to install the file called `name`, as HTML.
    fn instructions(self, name: &str) -> String {
        let file = escape(&shell_quote(&format!("./{name}")));
        match self {
            Self::Exe | Self::Msi => "Windows warns about an unknown publisher, because the app \
                 is not signed yet. In the blue window, press <b>More info</b>, then <b>Run \
                 anyway</b>. If in doubt, compare the SHA-256 checksum first: \
                 <code>Get-FileHash</code> in PowerShell shows it."
                .to_owned(),
            Self::AppImage => format!(
                "Make the file executable, then open it: tick \u{201c}Allow executing\u{201d} in \
                 its properties, or run <code>chmod +x {file} &amp;&amp; {file}</code>"
            ),
            Self::Flatpak => {
                format!("Install it with <code>flatpak install --user {file}</code>")
            }
            Self::Deb => format!("Install it with <code>sudo apt install {file}</code>"),
            Self::Rpm => format!("Install it with <code>sudo dnf install {file}</code>"),
            Self::Dmg => "Open the file and drag the app to Applications. The app is not signed \
                 yet, so macOS stops it the first time: allow it under System Settings, Privacy \
                 &amp; Security, <b>Open Anyway</b>."
                .to_owned(),
        }
    }
}

impl System {
    fn id(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
        }
    }
}

impl Visitor {
    fn of(headers: &HeaderMap) -> Self {
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let has = |word: &str| agent.contains(word);
        // Android says "Linux" too, and iOS "like Mac OS X".
        if has("Android") || has("iPhone") || has("iPad") || has("Mobile") {
            Self::Phone
        } else if has("Windows") {
            Self::Computer(System::Windows)
        } else if has("Macintosh") {
            Self::Computer(System::MacOs)
        } else if has("Linux") {
            Self::Computer(System::Linux)
        } else {
            Self::Unknown
        }
    }
}

struct Entry {
    name: String,
    kind: Kind,
    size: u64,
    modified: SystemTime,
    /// `None` until it is worked out.
    sha256: Option<String>,
}

struct Checksum {
    size: u64,
    modified: SystemTime,
    sha256: Option<String>,
    /// The file could not be read: it is not offered until its size or time changes.
    unreadable: bool,
}

struct Downloads {
    dir: PathBuf,
    /// By file name; an entry counts only for the size and time it was made for.
    checksums: Mutex<HashMap<String, Checksum>>,
    /// One file is read for its checksum at a time.
    hashing: Semaphore,
    /// Each file being sent holds one.
    sending: Arc<Semaphore>,
}

/// The files on offer: regular files of the folder itself (no symlinks, no dot files) with a name
/// of a known kind. A folder that is missing or unreadable offers nothing.
fn list(dir: &Path) -> Vec<Entry> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries: Vec<Entry> = read
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if name.starts_with('.') || name.chars().any(char::is_control) {
                return None;
            }
            let kind = Kind::of(&name)?;
            // Of the entry itself: a symlink is not followed.
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            Some(Entry {
                kind,
                size: meta.len(),
                modified: meta.modified().ok()?,
                sha256: None,
                name,
            })
        })
        .collect();
    entries.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    entries
}

/// The first line of [`VERSION_FILE`], if it is a regular file with one.
fn version(dir: &Path) -> Option<String> {
    let path = dir.join(VERSION_FILE);
    if !std::fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut start = Vec::new();
    File::open(path)
        .ok()?
        .take(256)
        .read_to_end(&mut start)
        .ok()?;
    let line = String::from_utf8_lossy(&start);
    let line: String = line.lines().next()?.trim().chars().take(64).collect();
    (!line.is_empty()).then_some(line)
}

/// The content of `path`, if it is a regular file (no symlink) of at most `most` bytes.
fn small_file(path: &Path, most: u64) -> Option<Vec<u8>> {
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut content = Vec::new();
    File::open(path)
        .ok()?
        .take(most + 1)
        .read_to_end(&mut content)
        .ok()?;
    (content.len() as u64 <= most).then_some(content)
}

fn sha256_of(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; 1 << 16];
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
    }
    Ok(hasher.finalize().iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

impl Downloads {
    /// The files and the version, with the checksums that are known; the others are started.
    async fn scan(self: &Arc<Self>) -> (Vec<Entry>, Option<String>) {
        let dir = self.dir.clone();
        let (mut entries, version) =
            tokio::task::spawn_blocking(move || (list(&dir), version(&dir)))
                .await
                .unwrap_or_default();
        let mut checksums = self.lock();
        checksums.retain(|name, _| entries.iter().any(|e| e.name == *name));
        entries.retain_mut(|entry| match checksums.get(&entry.name) {
            Some(c) if c.size == entry.size && c.modified == entry.modified => {
                entry.sha256.clone_from(&c.sha256);
                !c.unreadable
            }
            _ => {
                checksums.insert(
                    entry.name.clone(),
                    Checksum {
                        size: entry.size,
                        modified: entry.modified,
                        sha256: None,
                        unreadable: false,
                    },
                );
                self.hash(entry.name.clone(), entry.size, entry.modified);
                true
            }
        });
        (entries, version)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Checksum>> {
        self.checksums
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Works out a checksum in the background.
    fn hash(self: &Arc<Self>, name: String, size: u64, modified: SystemTime) {
        let downloads = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(_turn) = downloads.hashing.acquire().await else {
                return;
            };
            let current = |c: &Checksum| c.size == size && c.modified == modified;
            // The file may have changed again while waiting, as one being copied does.
            if !downloads.lock().get(&name).is_some_and(current) {
                return;
            }
            let path = downloads.dir.join(&name);
            let sum = tokio::task::spawn_blocking(move || sha256_of(&path)).await;
            let mut checksums = downloads.lock();
            let Some(c) = checksums.get_mut(&name).filter(|c| current(c)) else {
                return;
            };
            if let Ok(Ok(sum)) = sum {
                c.sha256 = Some(sum);
            } else {
                tracing::warn!(%name, "a download cannot be read; it is not offered");
                c.unreadable = true;
            }
        });
    }
}

/// The routes under `/download`. `web`: there is a web client to link to.
pub fn routes(dir: &Path, domain: &str, web: bool) -> Router<AppState> {
    let downloads = Arc::new(Downloads {
        dir: dir.to_owned(),
        checksums: Mutex::default(),
        hashing: Semaphore::new(1),
        sending: Arc::new(Semaphore::new(SENDING_AT_ONCE)),
    });
    // The checksums are ready before the first visitor. Some tests build the router outside a
    // runtime; the first look then starts them.
    if tokio::runtime::Handle::try_current().is_ok() {
        let downloads = Arc::clone(&downloads);
        drop(tokio::spawn(async move {
            downloads.scan().await;
        }));
    }
    let domain: Arc<str> = domain.into();
    let page = {
        let (downloads, domain) = (Arc::clone(&downloads), Arc::clone(&domain));
        get(move |headers: HeaderMap| async move {
            let (entries, version) = downloads.scan().await;
            page(
                &domain,
                web,
                Visitor::of(&headers),
                &entries,
                version.as_deref(),
            )
        })
    };
    let index = {
        let (downloads, domain) = (Arc::clone(&downloads), Arc::clone(&domain));
        get(move || async move {
            let (entries, version) = downloads.scan().await;
            index(&domain, &entries, version.as_deref())
        })
    };
    let mut router = Router::new();
    for (name, most, content_type) in UPDATE_FILES {
        let path = downloads.dir.join(name);
        router = router.route(
            &format!("/download/{name}"),
            get(move || async move {
                let read = tokio::task::spawn_blocking(move || small_file(&path, most));
                update_file(read.await.ok().flatten(), content_type)
            }),
        );
    }
    router
        .route("/download", page.clone())
        .route("/download/", page)
        .route("/download/index.json", index)
        .route(
            "/download/files/{name}",
            get(
                move |UrlPath(name): UrlPath<String>, request: Request| async move {
                    file(&downloads, &name, request).await
                },
            ),
        )
}

fn url(name: &str) -> String {
    format!("/download/files/{}", percent_encode(name))
}

/// Everything but the unreserved characters of RFC 3986.
pub(super) fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `text` as one word of a shell command, quoted only where that is needed.
fn shell_quote(text: &str) -> String {
    if text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._/+".contains(c))
    {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// `attachment`, with a plain name for old clients and the exact one for the others.
fn disposition(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| match c {
            '"' | '\\' => '_',
            c if c == ' ' || c.is_ascii_graphic() => c,
            _ => '_',
        })
        .collect();
    format!(
        "attachment; filename=\"{plain}\"; filename*=UTF-8''{}",
        percent_encode(name)
    )
}

fn index(domain: &str, entries: &[Entry], version: Option<&str>) -> Response {
    let files: Vec<_> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "name": e.name,
                "system": e.kind.system().id(),
                "kind": e.kind.id(),
                "size": e.size,
                "sha256": e.sha256,
                "url": url(&e.name),
            })
        })
        .collect();
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "server": domain, "version": version, "files": files })),
    )
        .into_response()
}

/// One of [`UPDATE_FILES`], or that there is none.
fn update_file(content: Option<Vec<u8>>, content_type: &'static str) -> Response {
    let Some(content) = content else {
        return ApiError::new(ErrorCode::NotFound)
            .detail("no such file")
            .into_response();
    };
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        content,
    )
        .into_response()
}

/// The file called `name`, if [`list`] has it. `ServeFile` streams it and answers ranges.
async fn file(downloads: &Downloads, name: &str, request: Request) -> Response {
    let dir = downloads.dir.clone();
    let entries = tokio::task::spawn_blocking(move || list(&dir))
        .await
        .unwrap_or_default();
    let Some(entry) = entries.into_iter().find(|e| e.name == name) else {
        return ApiError::new(ErrorCode::NotFound)
            .detail("no such file")
            .into_response();
    };
    // A `HEAD` sends no file.
    let permit = if request.method() == Method::HEAD {
        None
    } else {
        let Ok(permit) = Arc::clone(&downloads.sending).try_acquire_owned() else {
            return busy();
        };
        Some(permit)
    };
    let serve = ServeFile::new(downloads.dir.join(&entry.name));
    // The body of a GET is not needed, and held on it would keep the future on one thread.
    let (request, _) = request.into_parts();
    let send = |headers: HeaderMap| {
        let mut part = Request::new(Body::empty());
        part.method_mut().clone_from(&request.method);
        *part.headers_mut() = headers;
        serve.clone().oneshot(part)
    };
    let mut headers = request.headers.clone();
    let Ok(mut response) = send(headers.clone()).await;
    // `ServeFile` does not know `If-Range`: a part of a file that changed since the download
    // began would be glued to the old start, or refused as past the end of the new one.
    if matches!(
        response.status(),
        StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE
    ) && let Some(since) = headers.remove(header::IF_RANGE)
    {
        headers.remove(header::RANGE);
        let Ok(whole) = send(headers).await;
        if whole.headers().get(header::LAST_MODIFIED) != Some(&since) {
            response = whole;
        }
    }
    let mut response = response.map(|body| match permit {
        Some(permit) => Body::new(Sending {
            body: Body::new(body),
            _permit: permit,
        }),
        None => Body::new(body),
    });
    // Compressing would lose the length and the ranges, and these files are compressed already.
    response.extensions_mut().insert(NoCompression);
    let ok = response.status().is_success();
    let headers = response.headers_mut();
    if ok {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(entry.kind.content_type()),
        );
        if let Ok(value) = HeaderValue::from_str(&disposition(&entry.name)) {
            headers.insert(header::CONTENT_DISPOSITION, value);
        }
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// The body of a file being sent, which holds its place until it is dropped.
struct Sending {
    body: Body,
    _permit: OwnedSemaphorePermit,
}

impl HttpBody for Sending {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

fn busy() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::RETRY_AFTER, "60"),
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        ],
        "Too many downloads are running. Try again in a minute.\n",
    )
        .into_response()
}

fn size(bytes: u64) -> String {
    // Tenths of a megabyte (10^6 bytes), rounded.
    let tenths = bytes.saturating_add(50_000) / 100_000;
    if bytes < 100_000 {
        format!("{} kB", bytes.div_ceil(1000))
    } else {
        format!("{}.{} MB", tenths / 10, tenths % 10)
    }
}

fn card(entry: &Entry, yours: bool) -> String {
    let name = escape(&entry.name);
    let sum = entry.sha256.as_ref().map_or_else(
        || "being worked out, reload in a moment".to_owned(),
        |sum| format!("<code>{sum}</code>"),
    );
    format!(
        "<section class=\"card{class}\">{badge}<h2>{label}</h2>\
         <p class=\"name\">{name} <span class=\"muted\">{size}</span></p>\
         <a class=\"button\" href=\"{url}\" download>Download</a>\
         <p class=\"how\">{how}</p>\
         <p class=\"sum\">SHA-256: {sum}</p></section>",
        class = if yours { " yours" } else { "" },
        badge = if yours {
            "<p class=\"badge\">For your computer</p>"
        } else {
            ""
        },
        label = entry.kind.label(),
        size = size(entry.size),
        url = url(&entry.name),
        how = entry.kind.instructions(&entry.name),
    )
}

/// The colours and fonts of the web client (its design tokens), light and dark.
const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#f1f7f7;--card:#fcfefe;--text:#131418;--muted:#414b46;\
--line:#13141824;--accent:#2c6a49;--on:#fcfefe;--code:#f0e6cf}\
@media (prefers-color-scheme:dark){:root{--bg:#1b1f1f;--card:#2b3131;--text:#f1debe;\
--muted:#cfc4ad;--line:#f1debe24;--accent:#a5ca99;--on:#131418;--code:#302d1e}}\
body{margin:0;background:var(--bg);color:var(--text);\
font:15px/1.5 Inter,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}\
main{max-width:36rem;margin:0 auto;padding:3rem 1rem}\
h1,h2{font-family:Newsreader,'Source Serif 4',Georgia,serif;font-weight:500;line-height:1.25}\
h1{font-size:28px;margin:0 0 .5rem;overflow-wrap:anywhere}h2{font-size:22px;margin:0}\
a{color:var(--accent)}p{margin:.5rem 0}.muted,.sum{color:var(--muted)}\
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;\
padding:1.25rem;margin:1rem 0}.yours{border:2px solid var(--accent)}\
.badge{margin:0 0 .25rem;font-size:13px;font-weight:600;color:var(--accent)}\
.name,.sum,code{overflow-wrap:anywhere}\
code{font-family:ui-monospace,Menlo,Consolas,monospace;background:var(--code);\
border-radius:4px;padding:0 .25rem}.sum{font-size:12px;margin-bottom:0}\
.button{display:inline-block;margin:.25rem 0;padding:.55rem 1.4rem;border-radius:8px;\
border:1px solid var(--accent);text-decoration:none;font-weight:500}\
.yours .button{background:var(--accent);color:var(--on)}";

fn page(
    domain: &str,
    web: bool,
    visitor: Visitor,
    entries: &[Entry],
    version: Option<&str>,
) -> Response {
    let domain = escape(domain);
    let web_link = if web {
        " <a href=\"/\">Open the web client</a>"
    } else {
        ""
    };
    let mut body = format!("<h1>Harmony for {domain}</h1>");
    if entries.is_empty() {
        let _ = write!(
            body,
            "<p>This server does not offer the desktop app yet.{web_link}</p>"
        );
    } else {
        body.push_str("<p>The desktop app for this server.");
        if let Some(version) = version {
            let _ = write!(
                body,
                " <span class=\"muted\">Version {}</span>",
                escape(version)
            );
        }
        body.push_str("</p>");
        if visitor == Visitor::Phone {
            let _ = write!(
                body,
                "<section class=\"card yours\"><p>On a phone, use the web client: the files \
                 below are for computers.{web_link}</p></section>"
            );
        }
        let _ = write!(
            body,
            "<p>At the first start, type <code>{domain}</code> as the server.</p>"
        );
        let yours = |e: &Entry| visitor == Visitor::Computer(e.kind.system());
        for entry in entries.iter().filter(|e| yours(e)) {
            body.push_str(&card(entry, true));
        }
        for entry in entries.iter().filter(|e| !yours(e)) {
            body.push_str(&card(entry, false));
        }
        if web && visitor != Visitor::Phone {
            let _ = write!(body, "<p>Or use it in the browser.{web_link}</p>");
        }
    }
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Download - {domain}</title><style>{STYLE}</style></head>\
         <body><main>{body}</main></body></html>"
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::VARY, "user-agent"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
                 frame-ancestors 'none'",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        page,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_file_that_cannot_be_read_is_left_out_until_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.exe");
        std::fs::write(&path, "app").unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let downloads = Arc::new(Downloads {
            dir: dir.path().to_owned(),
            checksums: Mutex::default(),
            hashing: Semaphore::new(1),
            sending: Arc::new(Semaphore::new(SENDING_AT_ONCE)),
        });
        // Its checksum waits for a turn; then there is nothing there that can be read.
        let turn = downloads.hashing.acquire().await.unwrap();
        assert_eq!(downloads.scan().await.0.len(), 1);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        drop(turn);
        tokio::task::yield_now().await;
        drop(downloads.hashing.acquire().await.unwrap());

        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, "app").unwrap();
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(modified).unwrap();
        assert!(downloads.scan().await.0.is_empty());

        std::fs::write(&path, "a new app").unwrap();
        assert_eq!(downloads.scan().await.0.len(), 1);
    }
}
