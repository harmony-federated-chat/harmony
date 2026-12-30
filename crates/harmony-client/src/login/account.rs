// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Account self-service and user administration of a logged-in client: the `harmony-admin`
//! extension of the home server (`docs/admin-api.md`). Destructive calls are sensitive
//! actions (core §6.6): the user confirms at the identity provider through a [`StepUpPrompt`].

use reqwest::Method;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{Hsat, LoginError, StepUpPrompt, base, check, ensure_success, run_sensitive};
use harmony_core::auth::SessionRecord;

/// Base path of the extension.
pub const BASE_PATH: &str = "/.p2/harmony-admin/v0";

/// A user as the administration shows them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct AccountUser {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    /// A server administrator (the Pocket ID flag or the configured `ADMIN_EMAIL`).
    pub is_admin: bool,
    /// Administrator because of the server's `ADMIN_EMAIL`: the flag cannot remove it.
    #[serde(default)]
    pub admin_by_config: bool,
    pub disabled: bool,
    /// UNIX seconds of the last use of one of their sessions.
    pub last_seen_at: Option<u64>,
}

/// A passkey.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Passkey {
    pub id: String,
    pub name: String,
    pub created_at: String,
}

/// The signed-in user's own account.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Me {
    pub user: AccountUser,
    /// Whether the administration is open to them.
    pub is_admin: bool,
    pub passkeys: Vec<Passkey>,
}

/// A one-time login link.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AccessLink {
    pub url: String,
    /// The code inside the link, for typing it in.
    pub token: String,
    /// UNIX seconds.
    pub expires_at: u64,
}

/// A login link a server administrator made for the caller (`GET /me/login-links`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminLoginLink {
    /// `admin`.
    pub kind: String,
    /// The administrator's FID.
    pub created_by: String,
    /// UNIX seconds.
    pub created_at: u64,
    /// UNIX seconds.
    pub expires_at: u64,
    /// The session record that signed in while it was outstanding, if any.
    pub session_record: Option<String>,
}

#[derive(Deserialize)]
struct AdminLoginLinks {
    items: Vec<AdminLoginLink>,
}

/// One page of users.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserList {
    pub users: Vec<AccountUser>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

/// One user with their passkeys and sessions.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserDetail {
    pub user: AccountUser,
    pub passkeys: Vec<Passkey>,
    pub sessions: Vec<SessionRecord>,
}

/// A signup link.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SignupLink {
    pub id: String,
    pub url: String,
    pub expires_at: String,
    pub usage_limit: u64,
    pub usage_count: u64,
}

/// Another server as the administration lists it. Domains are without port, times UNIX seconds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerRecord {
    pub domain: String,
    /// Its people the home server has seen, and how many are members of communities there.
    pub people: u64,
    pub members: u64,
    pub reports: u64,
    pub last_seen_at: Option<u64>,
    /// `no`, `config` (fixed) or `admin`.
    pub blocked: String,
    /// Of the administrator's block that covers this server: whether it covers subdomains, the
    /// domain it is on (the one to unblock), and why, by whom and when it was made.
    pub subdomains: Option<bool>,
    pub covered_by: Option<String>,
    pub note: Option<String>,
    pub by: Option<String>,
    pub at: Option<u64>,
}

/// One page of servers.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerList {
    pub servers: Vec<ServerRecord>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

/// The community a reported message is from.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReportCommunity {
    pub id: String,
    pub name: String,
    /// The community is gone; `name` is what it was called.
    #[serde(default)]
    pub deleted: bool,
}

/// A report in the administrator's inbox. Times are UNIX seconds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OperatorReport {
    pub id: String,
    /// `message`, `request` or `server`.
    pub kind: String,
    /// A reported request has none.
    #[serde(default)]
    pub reason: Option<String>,
    pub created_at: u64,
    pub reporter: String,
    /// A reported server has none.
    #[serde(default)]
    pub author: Option<String>,
    /// The server of the author, or the reported server.
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub community: Option<ReportCommunity>,
    /// The administrator's: `open`, `resolved` or `dismissed`.
    pub status: String,
    /// The same, as the community's moderators left it.
    #[serde(default)]
    pub moderators: Option<String>,
}

/// One page of reports; `open` counts all open ones, whatever was asked for.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReportList {
    pub reports: Vec<OperatorReport>,
    pub total: u64,
    pub open: u64,
    pub page: u64,
    pub pages: u64,
}

/// A reported message as its evidence shows it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReportedMessage {
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub at: Option<u64>,
    pub text: String,
    /// How many files came with it.
    pub attachments: u64,
}

/// One opened report.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OperatorReportDetail {
    #[serde(flatten)]
    pub report: OperatorReport,
    /// The reporter's.
    #[serde(default)]
    pub comment: Option<String>,
    /// The administrator's, with who last set the status and when.
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub by: Option<String>,
    #[serde(default)]
    pub at: Option<u64>,
    pub messages: Vec<ReportedMessage>,
    /// What was reported is sealed to its recipient: there is nothing to read.
    pub sealed: bool,
}

/// Why and by whom a community is closed.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClosedCommunity {
    pub by: String,
    pub at: u64,
    #[serde(default)]
    pub note: Option<String>,
}

/// A community as the administration lists it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminCommunity {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub members: u64,
    pub reports: u64,
    pub created_at: u64,
    #[serde(default)]
    pub closed: Option<ClosedCommunity>,
}

/// One page of communities.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminCommunityList {
    pub communities: Vec<AdminCommunity>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

/// Server settings of the administration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerSettings {
    /// Who may create communities on this server.
    #[serde(default)]
    pub community_creation: crate::chat::CreationPolicy,
    /// `disabled` or `withToken`.
    pub allow_signups: String,
    pub email_login_codes: bool,
    pub smtp_configured: bool,
}

#[derive(Deserialize)]
struct Passkeys {
    passkeys: Vec<Passkey>,
    /// Missing on older servers.
    #[serde(default)]
    required: bool,
}

#[derive(Deserialize)]
struct SignupLinks {
    links: Vec<SignupLink>,
}

#[derive(Deserialize)]
struct Revoked {
    revoked: usize,
}

/// The extension's calls with an HSAT.
#[derive(Clone, Debug)]
pub struct AccountClient {
    http: reqwest::Client,
    base: String,
    hsat: Hsat,
}

impl AccountClient {
    /// Creates a client for the home server at `server_url`.
    ///
    /// # Errors
    ///
    /// Fails if `server_url` is not an http(s) URL.
    pub fn new(http: reqwest::Client, server_url: &str, hsat: Hsat) -> Result<Self, LoginError> {
        Ok(Self {
            http,
            base: base(server_url)?,
            hsat,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{BASE_PATH}{path}", self.base)
    }

    fn request(&self, method: Method, path: &str, body: Option<&Value>) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .request(method, self.url(path))
            .bearer_auth(self.hsat.expose())
            .timeout(crate::rt::REQUEST_LIMIT);
        if let Some(body) = body {
            request = request.json(body);
        }
        request
    }

    pub(super) async fn plain<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, LoginError> {
        let response = check(self.request(method, path, body.as_ref()).send().await?).await?;
        let bytes = response.bytes().await?;
        // Calls without an answer body (204) deserialize as `null`.
        let bytes = if bytes.is_empty() {
            b"null".to_vec()
        } else {
            bytes.to_vec()
        };
        serde_json::from_slice(&bytes).map_err(|e| LoginError::Protocol(e.to_string()))
    }

    async fn sensitive<T: DeserializeOwned>(
        &self,
        prompt: &StepUpPrompt,
        method: Method,
        path: &str,
    ) -> Result<T, LoginError> {
        self.sensitive_with(prompt, method, path, None).await
    }

    /// [`Self::sensitive`] with a JSON body.
    pub(super) async fn sensitive_with<T: DeserializeOwned>(
        &self,
        prompt: &StepUpPrompt,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, LoginError> {
        let (status, body) = run_sensitive(&self.http, &self.base, &self.hsat, prompt, |proof| {
            let mut request = self.request(method.clone(), path, body);
            if let Some(proof) = proof {
                request = request.header(harmony_core::auth::SENSITIVE_SOLUTION_HEADER, proof);
            }
            async move {
                let response = request.send().await?;
                let status = response.status().as_u16();
                Ok((status, response.bytes().await?.to_vec()))
            }
        })
        .await?;
        ensure_success(status, &body)?;
        let body = if body.is_empty() {
            b"null".to_vec()
        } else {
            body
        };
        serde_json::from_slice(&body).map_err(|e| LoginError::Protocol(e.to_string()))
    }

    // ------------------------------------------------------------ own account

    /// The own account and whether the administration is open.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses or is unreachable.
    pub async fn me(&self) -> Result<Me, LoginError> {
        self.plain(Method::GET, "/me", None).await
    }

    /// Changes the own display name and email (`None` leaves a field alone). A new email is a
    /// sensitive action.
    ///
    /// # Errors
    ///
    /// Fails if a value is invalid or the server refuses.
    pub async fn update_profile(
        &self,
        prompt: &StepUpPrompt,
        display_name: Option<&str>,
        email: Option<&str>,
    ) -> Result<AccountUser, LoginError> {
        self.sensitive_with(
            prompt,
            Method::PATCH,
            "/me",
            Some(&json!({ "display_name": display_name, "email": email })),
        )
        .await
    }

    /// A one-time login link for the own account, for signing in on a new device. A sensitive
    /// action, so not the way to add a first passkey: see [`super::passkeys_page`].
    ///
    /// # Errors
    ///
    /// Fails if the server refuses (rate limit) or is unreachable.
    pub async fn login_link(
        &self,
        prompt: &StepUpPrompt,
        minutes: Option<u64>,
    ) -> Result<AccessLink, LoginError> {
        self.sensitive_with(
            prompt,
            Method::POST,
            "/me/login-link",
            Some(&json!({ "minutes": minutes })),
        )
        .await
    }

    /// The login links administrators made for the caller in the last 30 days, newest first.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses or is unreachable.
    pub async fn admin_login_links(&self) -> Result<Vec<AdminLoginLink>, LoginError> {
        self.plain::<AdminLoginLinks>(Method::GET, "/me/login-links", None)
            .await
            .map(|l| l.items)
    }

    /// Cancels a link of [`Self::login_link`] by using its token up. Fine for one that is already
    /// used or expired.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses (rate limit) or is unreachable.
    pub async fn cancel_login_link(&self, token: &str) -> Result<(), LoginError> {
        self.plain::<Value>(Method::DELETE, &api_path!("/me/login-link/{}", token), None)
            .await
            .map(drop)
    }

    /// The own passkeys.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses or is unreachable.
    pub async fn passkeys(&self) -> Result<Vec<Passkey>, LoginError> {
        let list: Passkeys = self.plain(Method::GET, "/me/passkeys", None).await?;
        Ok(list.passkeys)
    }

    /// Whether this server wants the account to have a passkey and it has none.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses or is unreachable.
    pub async fn needs_passkey(&self) -> Result<bool, LoginError> {
        let list: Passkeys = self.plain(Method::GET, "/me/passkeys", None).await?;
        Ok(list.required && list.passkeys.is_empty())
    }

    /// A one-time link that signs in at the identity provider, to add a first passkey. It is a
    /// way into the account: open it at once, and do not keep or show it.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses (for one, when the account has a passkey) or is unreachable.
    pub async fn passkey_link(&self) -> Result<String, LoginError> {
        #[derive(Deserialize)]
        struct Link {
            url: String,
        }
        let link: Link = self.plain(Method::POST, "/me/passkey-link", None).await?;
        Ok(link.url)
    }

    /// Removes an own passkey (a sensitive action). The last one stays.
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the server refuses.
    pub async fn remove_passkey(&self, prompt: &StepUpPrompt, id: &str) -> Result<(), LoginError> {
        self.sensitive::<Value>(prompt, Method::DELETE, &api_path!("/me/passkeys/{}", id))
            .await
            .map(drop)
    }

    // ------------------------------------------------------------ administration

    /// One page of users.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn users(&self, search: &str, page: u64) -> Result<UserList, LoginError> {
        let path = api_path!("/admin/users?search={}&page={}", search, page);
        self.plain(Method::GET, &path, None).await
    }

    /// One page of the servers seen or blocked, most reported first.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn servers(&self, search: &str, page: u64) -> Result<ServerList, LoginError> {
        let path = api_path!("/admin/servers?search={}&page={}", search, page);
        self.plain(Method::GET, &path, None).await
    }

    /// Blocks a server, or changes its block (a sensitive action). `subdomains`: everything
    /// below the domain too.
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm, or for this server itself or what is no domain.
    pub async fn block_server(
        &self,
        prompt: &StepUpPrompt,
        domain: &str,
        subdomains: bool,
        note: Option<&str>,
    ) -> Result<ServerRecord, LoginError> {
        self.sensitive_with(
            prompt,
            Method::PUT,
            &api_path!("/admin/servers/{}", domain),
            Some(&json!({ "subdomains": subdomains, "note": note })),
        )
        .await
    }

    /// Lifts an administrator's block (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if it is not blocked, or blocked in the server's configuration.
    pub async fn unblock_server(
        &self,
        prompt: &StepUpPrompt,
        domain: &str,
    ) -> Result<(), LoginError> {
        self.sensitive::<Value>(
            prompt,
            Method::DELETE,
            &api_path!("/admin/servers/{}", domain),
        )
        .await
        .map(drop)
    }

    /// One page of the report inbox, newest first, without what was written. `status` is
    /// `open` or `closed`, `kind` `message`, `request` or `server`; `None` is all of them.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn reports(
        &self,
        status: Option<&str>,
        kind: Option<&str>,
        domain: Option<&str>,
        page: u64,
    ) -> Result<ReportList, LoginError> {
        let path = api_path!(
            "/admin/reports?status={}&kind={}&domain={}&page={}",
            status.unwrap_or_default(),
            kind.unwrap_or_default(),
            domain.unwrap_or_default(),
            page
        );
        self.plain(Method::GET, &path, None).await
    }

    /// One report with the reported messages.
    ///
    /// # Errors
    ///
    /// Fails if there is no such report or the caller is no administrator.
    pub async fn report(&self, kind: &str, id: &str) -> Result<OperatorReportDetail, LoginError> {
        let path = api_path!("/admin/reports/{}/{}", kind, id);
        self.plain(Method::GET, &path, None).await
    }

    /// Sets the administrator's status of a report: `resolved`, `dismissed` or `open`. No
    /// `note` keeps the one there is, an empty one removes it.
    ///
    /// # Errors
    ///
    /// Fails if there is no such report or the caller is no administrator.
    pub async fn set_report_status(
        &self,
        kind: &str,
        id: &str,
        status: &str,
        note: Option<&str>,
    ) -> Result<OperatorReportDetail, LoginError> {
        self.plain(
            Method::PATCH,
            &api_path!("/admin/reports/{}/{}", kind, id),
            Some(json!({ "status": status, "note": note })),
        )
        .await
    }

    /// One page of the server's communities whose name holds `search`, most reported first.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn communities(
        &self,
        search: &str,
        page: u64,
    ) -> Result<AdminCommunityList, LoginError> {
        let path = api_path!("/admin/communities?search={}&page={}", search, page);
        self.plain(Method::GET, &path, None).await
    }

    /// Closes a community, so that nobody is served anything of it, or changes the note on a
    /// closed one (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or there is no such community.
    pub async fn close_community(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        note: Option<&str>,
    ) -> Result<AdminCommunity, LoginError> {
        self.sensitive_with(
            prompt,
            Method::PUT,
            &api_path!("/admin/communities/{}/closed", id),
            Some(&json!({ "note": note })),
        )
        .await
    }

    /// Opens a closed community again (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or there is no such community.
    pub async fn open_community(&self, prompt: &StepUpPrompt, id: &str) -> Result<(), LoginError> {
        let path = api_path!("/admin/communities/{}/closed", id);
        self.sensitive::<Value>(prompt, Method::DELETE, &path)
            .await
            .map(drop)
    }

    /// Deletes a closed community for good (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm, or the community is not closed.
    pub async fn delete_community(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
    ) -> Result<(), LoginError> {
        let path = api_path!("/admin/communities/{}", id);
        self.sensitive::<Value>(prompt, Method::DELETE, &path)
            .await
            .map(drop)
    }

    /// One user with passkeys and sessions.
    ///
    /// # Errors
    ///
    /// Fails if there is no such user or the caller is no administrator.
    pub async fn user(&self, id: &str) -> Result<UserDetail, LoginError> {
        self.plain(Method::GET, &api_path!("/admin/users/{}", id), None)
            .await
    }

    /// Creates a user.
    ///
    /// # Errors
    ///
    /// Fails if a field is invalid or taken.
    pub async fn create_user(
        &self,
        username: &str,
        email: &str,
        display_name: &str,
    ) -> Result<AccountUser, LoginError> {
        self.plain(
            Method::POST,
            "/admin/users",
            Some(json!({ "username": username, "email": email, "display_name": display_name })),
        )
        .await
    }

    /// Changes a user's display name and email. A new email is a sensitive action.
    ///
    /// # Errors
    ///
    /// Fails if a value is invalid.
    pub async fn update_user(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        display_name: Option<&str>,
        email: Option<&str>,
    ) -> Result<AccountUser, LoginError> {
        self.sensitive_with(
            prompt,
            Method::PATCH,
            &api_path!("/admin/users/{}", id),
            Some(&json!({ "display_name": display_name, "email": email })),
        )
        .await
    }

    /// Disables a user (a sensitive action; ends their sessions).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the server refuses.
    pub async fn disable_user(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
    ) -> Result<AccountUser, LoginError> {
        self.sensitive(
            prompt,
            Method::POST,
            &api_path!("/admin/users/{}/disable", id),
        )
        .await
    }

    /// Enables a user again.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses.
    pub async fn enable_user(&self, id: &str) -> Result<AccountUser, LoginError> {
        self.plain(Method::POST, &api_path!("/admin/users/{}/enable", id), None)
            .await
    }

    /// Makes a user a server administrator, or removes that (`PUT /admin/users/{id}/admin`).
    /// Granting it is a sensitive action.
    ///
    /// # Errors
    ///
    /// Fails (409) when it would remove the last administrator, (403) unless the caller is a
    /// server administrator.
    pub async fn set_user_admin(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        admin: bool,
    ) -> Result<AccountUser, LoginError> {
        self.sensitive_with(
            prompt,
            Method::PUT,
            &api_path!("/admin/users/{}/admin", id),
            Some(&json!({ "admin": admin })),
        )
        .await
    }

    /// Deletes a user (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the server refuses.
    pub async fn delete_user(&self, prompt: &StepUpPrompt, id: &str) -> Result<(), LoginError> {
        self.sensitive::<Value>(prompt, Method::DELETE, &api_path!("/admin/users/{}", id))
            .await
            .map(drop)
    }

    /// A one-time login link for a user, for example after they lost their passkey. A sensitive
    /// action.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses (rate limit) or the user is unknown.
    pub async fn user_login_link(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        minutes: Option<u64>,
    ) -> Result<AccessLink, LoginError> {
        self.sensitive_with(
            prompt,
            Method::POST,
            &api_path!("/admin/users/{}/login-link", id),
            Some(&json!({ "minutes": minutes })),
        )
        .await
    }

    /// Removes a passkey of a user (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the server refuses.
    pub async fn remove_user_passkey(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        passkey: &str,
    ) -> Result<(), LoginError> {
        self.sensitive::<Value>(
            prompt,
            Method::DELETE,
            &api_path!("/admin/users/{}/passkeys/{}", id, passkey),
        )
        .await
        .map(drop)
    }

    /// Revokes one session of a user (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the session is unknown.
    pub async fn revoke_user_session(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        session: &str,
    ) -> Result<(), LoginError> {
        self.sensitive::<Value>(
            prompt,
            Method::DELETE,
            &api_path!("/admin/users/{}/sessions/{}", id, session),
        )
        .await
        .map(drop)
    }

    /// Revokes every session of a user (a sensitive action). Returns how many ended.
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the server refuses.
    pub async fn revoke_user_sessions(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
    ) -> Result<usize, LoginError> {
        let revoked: Revoked = self
            .sensitive(
                prompt,
                Method::DELETE,
                &api_path!("/admin/users/{}/sessions", id),
            )
            .await?;
        Ok(revoked.revoked)
    }

    /// The signup links.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn signup_links(&self) -> Result<Vec<SignupLink>, LoginError> {
        let list: SignupLinks = self.plain(Method::GET, "/admin/signup-links", None).await?;
        Ok(list.links)
    }

    /// Makes a signup link that works for `hours` and `uses` sign-ups.
    ///
    /// # Errors
    ///
    /// Fails if a value is out of range or the server rate limits.
    pub async fn create_signup_link(
        &self,
        hours: u64,
        uses: u64,
    ) -> Result<SignupLink, LoginError> {
        self.plain(
            Method::POST,
            "/admin/signup-links",
            Some(json!({ "hours": hours, "uses": uses })),
        )
        .await
    }

    /// Deletes a signup link.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses.
    pub async fn delete_signup_link(&self, id: &str) -> Result<(), LoginError> {
        self.plain::<Value>(
            Method::DELETE,
            &api_path!("/admin/signup-links/{}", id),
            None,
        )
        .await
        .map(drop)
    }

    /// The server settings.
    ///
    /// # Errors
    ///
    /// Fails (403) unless the caller is a server administrator.
    pub async fn settings(&self) -> Result<ServerSettings, LoginError> {
        self.plain(Method::GET, "/admin/settings", None).await
    }

    /// Changes the server settings.
    ///
    /// # Errors
    ///
    /// Fails if a value is invalid.
    pub async fn set_settings(
        &self,
        allow_signups: Option<&str>,
        email_login_codes: Option<bool>,
        community_creation: Option<&crate::chat::CreationPolicy>,
    ) -> Result<ServerSettings, LoginError> {
        self.plain(
            Method::PATCH,
            "/admin/settings",
            Some(json!({
                "allow_signups": allow_signups,
                "email_login_codes": email_login_codes,
                "community_creation": community_creation,
            })),
        )
        .await
    }
}
