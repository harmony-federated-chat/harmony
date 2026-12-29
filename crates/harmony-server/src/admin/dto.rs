// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Request and answer bodies of the user administration routes (snake case JSON).

use harmony_core::auth::SessionRecord;
use serde::{Deserialize, Serialize};

use super::{bad_field, check_email, check_name};
use crate::{
    error::ApiError,
    idp::pocket_admin::{PocketAdmin, PocketPasskey, PocketSignupToken, PocketUser, UserFields},
};

#[derive(Serialize)]
pub struct UserDto {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub email: Option<String>,
    /// A server administrator: the Pocket ID flag or the `ADMIN_EMAIL` address.
    pub is_admin: bool,
    /// Appointed through the server's `ADMIN_EMAIL`, so the flag cannot remove the role.
    pub admin_by_config: bool,
    pub disabled: bool,
    /// The last time one of their sessions was used (UNIX seconds), if any.
    pub last_seen_at: Option<u64>,
    /// Why the user cannot sign in to Harmony: `username_reserved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<&'static str>,
}

impl UserDto {
    pub fn new(user: &PocketUser, last_seen_at: Option<u64>) -> Self {
        Self {
            id: user.id.clone(),
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone().unwrap_or_default(),
            email: user.email.clone(),
            is_admin: user.is_admin,
            admin_by_config: false,
            disabled: user.disabled,
            last_seen_at,
            problem: None,
        }
    }

    /// Marks the administrator appointed through `ADMIN_EMAIL` (always an administrator).
    #[must_use]
    pub fn with_config(mut self, appointed: Option<&str>) -> Self {
        if appointed == Some(self.id.as_str()) {
            self.is_admin = true;
            self.admin_by_config = true;
        }
        self
    }
}

#[derive(Serialize)]
pub struct PasskeyDto {
    pub id: String,
    pub name: String,
    pub created_at: String,
}

impl From<&PocketPasskey> for PasskeyDto {
    fn from(p: &PocketPasskey) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            created_at: p.created_at.clone(),
        }
    }
}

#[derive(Serialize)]
pub struct PasskeyList {
    pub passkeys: Vec<PasskeyDto>,
    /// Whether the server wants the caller to have one.
    pub required: bool,
}

#[derive(Serialize)]
pub struct MeDto {
    pub user: UserDto,
    /// Whether this is a server administrator (the `/admin` routes are open to them).
    pub is_admin: bool,
    pub passkeys: Vec<PasskeyDto>,
}

#[derive(Serialize)]
pub struct UserListDto {
    pub users: Vec<UserDto>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

/// Another server as the administrator sees it. Domains are without port, times UNIX seconds.
#[derive(Serialize)]
pub struct ServerDto {
    pub domain: String,
    /// Its people this server has seen, and how many of them are members of communities here.
    pub people: i64,
    pub members: i64,
    pub reports: i64,
    pub last_seen_at: Option<i64>,
    /// `no`, `config` or `admin`.
    pub blocked: &'static str,
    /// Of the administrator's block that covers this server, if any.
    pub subdomains: Option<bool>,
    pub covered_by: Option<String>,
    pub note: Option<String>,
    pub by: Option<String>,
    pub at: Option<i64>,
}

impl ServerDto {
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            people: 0,
            members: 0,
            reports: 0,
            last_seen_at: None,
            blocked: "no",
            subdomains: None,
            covered_by: None,
            note: None,
            by: None,
            at: None,
        }
    }
}

#[derive(Serialize)]
pub struct ServerListDto {
    pub servers: Vec<ServerDto>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

#[derive(Deserialize)]
pub struct BlockBody {
    #[serde(default)]
    pub subdomains: Option<bool>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct ReportQuery {
    pub status: Option<String>,
    pub kind: Option<String>,
    pub domain: Option<String>,
    pub page: Option<u64>,
    pub limit: Option<u64>,
}

#[derive(Serialize)]
pub struct ReportCommunityDto {
    pub id: String,
    pub name: String,
    /// The community is gone; `name` is what it was called.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

/// A report in the administrator's inbox. Times are UNIX seconds.
#[derive(Serialize)]
pub struct ReportDto {
    pub id: String,
    /// `message`, `request` or `server`.
    pub kind: String,
    /// A reported request has none.
    pub reason: Option<String>,
    pub created_at: i64,
    pub reporter: String,
    /// A reported server has none.
    pub author: Option<String>,
    /// The server of the author, or the reported server.
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub community: Option<ReportCommunityDto>,
    /// The administrator's: `open`, `resolved` or `dismissed`.
    pub status: String,
    /// The same, as the moderators of the community left it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moderators: Option<String>,
}

#[derive(Serialize)]
pub struct ReportListDto {
    pub reports: Vec<ReportDto>,
    pub total: u64,
    /// Open reports of all kinds, whatever the filter.
    pub open: u64,
    pub page: u64,
    pub pages: u64,
}

#[derive(Serialize)]
pub struct ReportMessageDto {
    pub author: Option<String>,
    pub at: Option<i64>,
    pub text: String,
    /// How many files came with it.
    pub attachments: usize,
}

#[derive(Serialize)]
pub struct ReportDetailDto {
    #[serde(flatten)]
    pub report: ReportDto,
    pub comment: Option<String>,
    pub note: Option<String>,
    pub by: Option<String>,
    pub at: Option<i64>,
    pub messages: Vec<ReportMessageDto>,
    pub sealed: bool,
}

#[derive(Deserialize)]
pub struct ReportStatusBody {
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct ClosedDto {
    pub by: String,
    pub at: i64,
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct CommunityDto {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub members: i64,
    pub reports: i64,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed: Option<ClosedDto>,
}

#[derive(Serialize)]
pub struct CommunityListDto {
    pub communities: Vec<CommunityDto>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

#[derive(Deserialize)]
pub struct CloseBody {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct UserDetailDto {
    pub user: UserDto,
    pub passkeys: Vec<PasskeyDto>,
    /// The person's usable Harmony sessions.
    pub sessions: Vec<SessionRecord>,
}

#[derive(Serialize)]
pub struct RevokedDto {
    pub revoked: usize,
}

#[derive(Serialize)]
pub struct LinkDto {
    /// Opens Pocket ID signed in as the user, once.
    pub url: String,
    /// The login code or token inside the link, for typing it in by hand.
    pub token: String,
    /// When the link stops working (UNIX seconds).
    pub expires_at: u64,
}

#[derive(Serialize)]
pub struct SignupLinkDto {
    pub id: String,
    pub url: String,
    pub expires_at: String,
    pub usage_limit: u64,
    pub usage_count: u64,
}

impl SignupLinkDto {
    pub fn new(token: &PocketSignupToken, pocket: &PocketAdmin) -> Self {
        Self {
            id: token.id.clone(),
            url: pocket.signup_link(&token.token),
            expires_at: token.expires_at.clone(),
            usage_limit: token.usage_limit,
            usage_count: token.usage_count,
        }
    }
}

#[derive(Serialize)]
pub struct SignupLinkList {
    pub links: Vec<SignupLinkDto>,
}

#[derive(Serialize)]
pub struct SettingsDto {
    /// Who may create communities: `local` (`everyone` or `admins`), `foreign` (`nobody`,
    /// `everyone` or `allowlist`) and `foreign_allow` (domains).
    pub community_creation: serde_json::Value,
    /// `disabled` (nobody signs up) or `withToken` (only with a signup link).
    pub allow_signups: String,
    /// Whether "email me a login code" is on at the sign-in page.
    pub email_login_codes: bool,
    /// Whether Pocket ID can send mail at all.
    pub smtp_configured: bool,
}

#[derive(Deserialize)]
pub struct CreationPatch {
    pub local: Option<String>,
    pub foreign: Option<String>,
    pub foreign_allow: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct SettingsPatch {
    pub community_creation: Option<CreationPatch>,
    pub allow_signups: Option<String>,
    pub email_login_codes: Option<bool>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub search: Option<String>,
    pub page: Option<u64>,
    pub limit: Option<u64>,
}

#[derive(Deserialize)]
pub struct NewUserBody {
    pub username: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub is_admin: bool,
}

#[derive(Deserialize)]
pub struct AdminBody {
    pub admin: bool,
}

/// What an administrator may change about a user: the profile, and the username as long as
/// the user has no ID-Cert.
#[derive(Deserialize)]
pub struct AdminProfileBody {
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
}

/// What a user (or an administrator) may change about a profile. The username stays fixed.
#[derive(Deserialize)]
pub struct ProfileBody {
    pub display_name: Option<String>,
    pub email: Option<String>,
}

impl ProfileBody {
    pub fn into_fields(self) -> Result<UserFields, ApiError> {
        if self.display_name.is_none() && self.email.is_none() {
            return Err(bad_field("display_name", "give a display name or an email"));
        }
        if let Some(name) = &self.display_name {
            check_name("display_name", name)?;
        }
        if let Some(email) = &self.email {
            check_email(email)?;
        }
        Ok(UserFields {
            first_name: self.display_name.clone(),
            display_name: self.display_name,
            email: self.email,
            ..UserFields::default()
        })
    }
}

#[derive(Deserialize)]
pub struct LinkBody {
    /// How long the link works, 1 to 1440 minutes. Default 15.
    pub minutes: Option<u64>,
}

impl LinkBody {
    pub fn minutes(&self) -> Result<Option<u64>, ApiError> {
        match self.minutes {
            Some(m) if !(1..=1440).contains(&m) => Err(bad_field("minutes", "must be 1 to 1440")),
            other => Ok(other),
        }
    }
}

#[derive(Deserialize)]
pub struct SignupLinkBody {
    /// How long the link works, 1 to 720 hours.
    pub hours: u64,
    /// How many people may sign up with it, 1 to 100.
    pub uses: u64,
}

impl SignupLinkBody {
    pub fn validated(&self) -> Result<(u64, u64), ApiError> {
        if !(1..=720).contains(&self.hours) {
            return Err(bad_field("hours", "must be 1 to 720"));
        }
        if !(1..=100).contains(&self.uses) {
            return Err(bad_field("uses", "must be 1 to 100"));
        }
        Ok((self.hours, self.uses))
    }
}
