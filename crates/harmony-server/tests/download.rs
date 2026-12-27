// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/download`: the desktop app the server offers from `<data folder>/downloads`.

mod common;

use std::{path::Path, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use tempfile::TempDir;
use tower::ServiceExt;

const INDEX: &str = "<html>Harmony index</html>";
const SECRET: &str = "PRIVATE KEY";
const APP: &[u8] = b"0123456789abcdef";
/// SHA-256 of [`APP`].
const APP_SHA256: &str = "9f9f5111f7b27a781f1f1ddde5ebc2dd2b796bfc7365c9c28b548e564176929f";
const WINDOWS_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0";
const LINUX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";
const PHONE_UA: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9) Chrome/140.0 Mobile Safari/537.36";

/// A server with a web client and a data folder that holds the server's key.
struct Server {
    router: Router,
    data: TempDir,
    _web: TempDir,
}

fn server() -> Server {
    let web = tempfile::tempdir().unwrap();
    std::fs::write(web.path().join("index.html"), INDEX).unwrap();
    let data = tempfile::tempdir().unwrap();
    std::fs::write(data.path().join("server-key.pem"), SECRET).unwrap();
    let router = common::with_config(&[
        ("HARMONY_WEB_DIR", web.path().to_str().unwrap()),
        ("HARMONY_DATA_DIR", data.path().to_str().unwrap()),
    ]);
    Server {
        router,
        data,
        _web: web,
    }
}

impl Server {
    fn dir(&self) -> std::path::PathBuf {
        let dir = self.data.path().join("downloads");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put(&self, name: &str, content: &[u8]) {
        std::fs::write(self.dir().join(name), content).unwrap();
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(header::HeaderName, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, headers, body.to_vec())
    }

    async fn get(&self, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.send(Method::GET, path, &[]).await
    }

    async fn page(&self, user_agent: &str) -> String {
        let (status, _, body) = self
            .send(
                Method::GET,
                "/download",
                &[(header::USER_AGENT, user_agent)],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        String::from_utf8(body).unwrap()
    }

    async fn index(&self) -> serde_json::Value {
        let (status, _, body) = self.get("/download/index.json").await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }
}

fn names(index: &serde_json::Value) -> Vec<&str> {
    index["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn without_files_the_page_says_so() {
    let server = server();
    for path in ["/download", "/download/"] {
        let (status, headers, body) = server.get(path).await;
        let body = String::from_utf8(body).unwrap();
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(body.contains("This server does not offer the desktop app yet"));
        assert!(body.contains("href=\"/\""), "a link to the web client");
        let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(policy.starts_with("default-src 'none'"), "{policy}");
        assert!(!policy.contains("script"), "{policy}");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
    assert_eq!(server.index().await["files"], serde_json::json!([]));
}

#[tokio::test]
async fn only_plain_files_of_known_kinds_are_listed() {
    let server = server();
    for name in [
        "h.exe",
        "h.msi",
        "h.AppImage",
        "h.flatpak",
        "h.deb",
        "h.rpm",
        "h.dmg",
        "notes.txt",
        "server-key.pem",
        ".hidden.exe",
        "h.exe.part",
    ] {
        server.put(name, APP);
    }
    let dir = server.dir();
    std::fs::create_dir(dir.join("folder.exe")).unwrap();
    std::os::unix::fs::symlink(
        server.data.path().join("server-key.pem"),
        dir.join("link.exe"),
    )
    .unwrap();
    server.put("version.txt", b" 1.2.3 \nmore\n");

    let index = server.index().await;
    assert_eq!(
        names(&index),
        [
            "h.exe",
            "h.msi",
            "h.AppImage",
            "h.flatpak",
            "h.deb",
            "h.rpm",
            "h.dmg"
        ]
    );
    assert_eq!(index["server"], "example.org");
    assert_eq!(index["version"], "1.2.3");
    let first = &index["files"][0];
    assert_eq!(first["system"], "windows");
    assert_eq!(first["kind"], "exe");
    assert_eq!(first["size"], APP.len());
    assert_eq!(first["url"], "/download/files/h.exe");
}

#[tokio::test]
async fn files_are_attachments_that_can_be_resumed() {
    let server = server();
    server.put("Harmony setup.exe", APP);
    let path = "/download/files/Harmony%20setup.exe";

    let (status, headers, body) = server
        .send(Method::GET, path, &[(header::ACCEPT_ENCODING, "zstd")])
        .await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, APP));
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert_eq!(headers[header::CONTENT_LENGTH], "16");
    assert_eq!(headers[header::ACCEPT_RANGES], "bytes");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/vnd.microsoft.portable-executable"
    );
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"Harmony setup.exe\"; filename*=UTF-8''Harmony%20setup.exe"
    );
    let modified = headers[header::LAST_MODIFIED].to_str().unwrap().to_owned();

    let (status, headers, body) = server
        .send(
            Method::GET,
            path,
            &[(header::RANGE, "bytes=10-"), (header::IF_RANGE, &modified)],
        )
        .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, b"abcdef");
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 10-15/16");

    // A file that changed since the download broke off is sent whole.
    let (status, _, body) = server
        .send(
            Method::GET,
            path,
            &[
                (header::RANGE, "bytes=10-"),
                (header::IF_RANGE, "Mon, 01 Jan 2001 00:00:00 GMT"),
            ],
        )
        .await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, APP));

    for if_range in [None, Some(modified.as_str())] {
        let mut ask = vec![(header::RANGE, "bytes=100-")];
        ask.extend(if_range.map(|v| (header::IF_RANGE, v)));
        let (status, _, _) = server.send(Method::GET, path, &ask).await;
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    }
    // The new file is shorter than what was already fetched of the old one.
    let (status, _, body) = server
        .send(
            Method::GET,
            path,
            &[
                (header::RANGE, "bytes=100-"),
                (header::IF_RANGE, "Mon, 01 Jan 2001 00:00:00 GMT"),
            ],
        )
        .await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, APP));

    let (status, headers, body) = server.send(Method::HEAD, path, &[]).await;
    assert_eq!((status, body.len()), (StatusCode::OK, 0));
    assert_eq!(headers[header::CONTENT_LENGTH], "16");

    // Large enough for the compression layer to take it, if it were not told otherwise.
    server.put("h.deb", &[b'a'; 4096]);
    let (_, headers, body) = server
        .send(
            Method::GET,
            "/download/files/h.deb",
            &[(header::ACCEPT_ENCODING, "zstd")],
        )
        .await;
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert_eq!(headers[header::CONTENT_LENGTH], "4096");
    assert_eq!(body.len(), 4096);
}

#[tokio::test]
async fn nothing_else_can_be_reached() {
    let server = server();
    server.put("h.exe", APP);
    server.put(".hidden.exe", SECRET.as_bytes());
    server.put("notes.txt", SECRET.as_bytes());
    server.put("version.txt", b"1");
    let dir = server.dir();
    let key = server.data.path().join("server-key.pem");
    std::os::unix::fs::symlink(&key, dir.join("link.exe")).unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/inner.exe"), SECRET).unwrap();
    std::fs::write(server.data.path().join("outside.exe"), SECRET).unwrap();

    let absolute = format!(
        "/download/files/{}",
        key.to_str().unwrap().replace('/', "%2F")
    );
    for path in [
        "/download/files/../server-key.pem",
        "/download/files/..%2Fserver-key.pem",
        "/download/files/..%2foutside.exe",
        "/download/files/%2e%2e%2Foutside.exe",
        "/download/files/%2E%2E/server-key.pem",
        "/download/files/..%5Coutside.exe",
        "/download/files/%252e%252e%252Foutside.exe",
        "/download/files/..",
        "/download/files/%2e%2e",
        "/download/files/link.exe",
        "/download/files/.hidden.exe",
        "/download/files/notes.txt",
        "/download/files/version.txt",
        "/download/files/sub",
        "/download/files/sub/inner.exe",
        "/download/files/sub%2Finner.exe",
        "/download/files/h.exe%00",
        "/download/files/%ff.exe",
        "/download/files/H.EXE",
        "/download/files/",
        "/download/server-key.pem",
        "/download/../server-key.pem",
        &absolute,
    ] {
        let (status, _, body) = server.get(path).await;
        let body = String::from_utf8_lossy(&body);
        assert!(!body.contains(SECRET), "{path}");
        // A path that leaves `/download` is a page of the web client.
        if path != "/download/../server-key.pem" {
            assert!(
                status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
                "{path}: {status}"
            );
        }
    }
}

#[tokio::test]
async fn new_files_are_seen_and_their_checksums_follow() {
    let server = server();
    assert_eq!(names(&server.index().await), [""; 0]);
    server.put("h.AppImage", b"old");
    server.put("h.AppImage", APP);
    let mut sum = serde_json::Value::Null;
    for _ in 0..200 {
        sum = server.index().await["files"][0]["sha256"].clone();
        if !sum.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sum, APP_SHA256);
    assert!(server.page(LINUX_UA).await.contains(APP_SHA256));
}

#[tokio::test]
async fn the_visitors_system_comes_first() {
    let server = server();
    server.put("h.exe", APP);
    server.put("h.AppImage", APP);
    server.put("h.flatpak", APP);
    let at = |page: &str, name: &str| page.find(&format!("/download/files/{name}\"")).unwrap();

    let page = server.page(WINDOWS_UA).await;
    assert!(at(&page, "h.exe") < at(&page, "h.AppImage"));
    assert!(page.contains("unknown publisher"));
    assert!(page.contains("example.org"));
    assert!(!page.contains("<script"));
    assert!(!page.contains("On a phone"));

    let page = server.page(LINUX_UA).await;
    assert!(at(&page, "h.AppImage") < at(&page, "h.exe"));
    assert!(page.contains("chmod +x"));
    assert!(page.contains("flatpak install"));

    let page = server.page(PHONE_UA).await;
    assert!(page.contains("On a phone, use the web client"));
}

#[tokio::test]
async fn names_are_escaped() {
    let server = server();
    server.put("a\"'<b>&#?%.AppImage", APP);
    server.put("version.txt", b"<i>");
    let page = server.page(LINUX_UA).await;
    assert!(!page.contains("<b>"), "{page}");
    assert!(!page.contains("<i>"), "{page}");
    let url = "/download/files/a%22%27%3Cb%3E%26%23%3F%25.AppImage";
    assert!(page.contains(url), "{page}");
    let (status, headers, body) = server.get(url).await;
    assert_eq!((status, body.as_slice()), (StatusCode::OK, APP));
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"a_'<b>&#?%.AppImage\"")
    );
}

#[tokio::test]
async fn the_downloads_folder_can_be_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(Path::new(dir.path()).join("h.deb"), APP).unwrap();
    let router = common::with_config(&[("HARMONY_DOWNLOADS_DIR", dir.path().to_str().unwrap())]);
    let response = router
        .clone()
        .oneshot(
            Request::get("/download/files/h.deb")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // Without a web client there is none to link to.
    let response = router
        .oneshot(Request::get("/download").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(!common::body_string(response).await.contains("href=\"/\""));
}

#[tokio::test]
async fn only_so_many_download_at_the_same_time() {
    let server = server();
    server.put("h.exe", APP);
    let ask = || {
        let request = Request::get("/download/files/h.exe").body(Body::empty());
        server.router.clone().oneshot(request.unwrap())
    };
    let mut running = Vec::new();
    for _ in 0..20 {
        let response = ask().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        running.push(response);
    }
    let (status, headers, body) = server.get("/download/files/h.exe").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
    assert!(String::from_utf8(body).unwrap().contains("Try again"));
    // Asking about a file downloads nothing.
    let (status, _, _) = server
        .send(Method::HEAD, "/download/files/h.exe", &[])
        .await;
    assert_eq!(status, StatusCode::OK);

    running.pop();
    assert_eq!(ask().await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn the_update_manifest_and_its_signature_are_served_as_they_are() {
    let server = server();
    for path in ["/download/update.json", "/download/update.json.sig"] {
        assert_eq!(server.get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    server.put("update.json", b"{\"build_time\":1}\n");
    server.put("update.json.sig", &[7; 64]);
    for (path, content) in [
        ("/download/update.json", &b"{\"build_time\":1}\n"[..]),
        ("/download/update.json.sig", &[7; 64][..]),
    ] {
        let (status, headers, body) = server.get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(body, content);
        assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
    // They are no programs on offer.
    assert_eq!(server.index().await["files"], serde_json::json!([]));
}

#[tokio::test]
async fn an_update_file_that_is_too_large_or_a_link_is_not_served() {
    let server = server();
    server.put("update.json", &vec![b' '; 64 * 1024 + 1]);
    server.put("update.json.sig", &[0; 1025]);
    for path in ["/download/update.json", "/download/update.json.sig"] {
        assert_eq!(server.get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    let dir = server.dir();
    std::fs::remove_file(dir.join("update.json")).unwrap();
    std::os::unix::fs::symlink(
        server.data.path().join("server-key.pem"),
        dir.join("update.json"),
    )
    .unwrap();
    let (status, _, body) = server.get("/download/update.json").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!String::from_utf8_lossy(&body).contains(SECRET));
    for path in [
        "/download/server-key.pem",
        "/download/files/update.json",
        "/download/version.txt",
    ] {
        assert_eq!(server.get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
}
