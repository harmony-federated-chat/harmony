// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Passkeys with the WebAuthn PRF extension, which open the key backup (harmony-chat §4.9.2).
//!
//! The chat client asks a *PRF provider* (TypeScript `PrfProvider`) for the PRF output of a
//! passkey over the spec's salt, `SHA-256("harmony-chat.v0 vault prf")` ([`vault_prf_salt`]).
//! Everything after that, the wrapping key `WK = HKDF-SHA256(...)` and the wrapper, is Rust
//! (`harmony_e2ee::vault`), so native clients derive the same keys. The provider is a plain
//! JavaScript object:
//!
//! - `register(salt)` creates a passkey and returns `{ credentialId, rpId?, prfOutput? }`; when
//!   the platform gives no PRF output at creation, the client calls `evaluate` next;
//! - `evaluate(credentialId, salt)` returns the 32-byte PRF output of that passkey;
//! - `rpId` (optional): the relying party; only passkey wrappers of that RP are tried.
//!
//! [`web_authn_prf_provider`] is the browser's, with `navigator.credentials.create`/`get` and
//! the `prf` extension (`eval.first`). It registers a Harmony passkey on the client's own origin
//! (open question Q3: the login passkey belongs to the identity provider's RP). Tests pass a
//! fake, for example HMAC-SHA256 over the salt with a fixed secret.

use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** A passkey with the WebAuthn PRF extension that opens the key backup (harmony-chat §4.9.2):
 * `webAuthnPrfProvider()` in a browser, or a fake in tests. Byte values may be `Uint8Array` or
 * `ArrayBuffer`. */
export interface PrfProvider {
  /** The relying party ID. If set, only passkey wrappers of this RP are tried. */
  rpId?: string;
  /** Creates a passkey and evaluates its PRF over `salt` if the platform can at creation. */
  register(salt: Uint8Array): Promise<{
    credentialId: Uint8Array | ArrayBuffer;
    rpId?: string;
    prfOutput?: Uint8Array | ArrayBuffer;
  }>;
  /** The 32-byte PRF output (`eval.first`) of the passkey `credentialId` over `salt`. */
  evaluate(credentialId: Uint8Array, salt: Uint8Array): Promise<Uint8Array | ArrayBuffer>;
}
/** Options of `webAuthnPrfProvider`. */
export interface WebAuthnPrfOptions {
  /** The relying party ID; default the page's host name. */
  rpId?: string;
  /** The relying party's name shown by the platform; default "Harmony". */
  rpName?: string;
  /** The account name the passkey is saved under, e.g. the FID. */
  userName?: string;
  userDisplayName?: string;
}
"#;

#[wasm_bindgen(inline_js = r#"
const bytes = (b) => new Uint8Array(b);
const first = (credential) => {
  const out = credential.getClientExtensionResults().prf?.results?.first;
  return out ? bytes(out) : undefined;
};
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export function webauthn_prf_provider(options) {
  const opts = options ?? {};
  const rpId = opts.rpId ?? globalThis.location?.hostname;
  const name = opts.userName ?? "Harmony";
  return {
    rpId,
    async register(salt) {
      const credential = await navigator.credentials.create({
        publicKey: {
          rp: { id: rpId, name: opts.rpName ?? "Harmony" },
          user: { id: random(16), name, displayName: opts.userDisplayName ?? name },
          challenge: random(32),
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
            { type: "public-key", alg: -257 },
          ],
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      if (!credential) throw new Error("no passkey was created");
      const prf = credential.getClientExtensionResults().prf;
      if (!prf?.enabled && !prf?.results) {
        throw new Error("this passkey does not support the PRF extension");
      }
      return { credentialId: bytes(credential.rawId), rpId, prfOutput: first(credential) };
    },
    async evaluate(credentialId, salt) {
      const credential = await navigator.credentials.get({
        publicKey: {
          rpId,
          challenge: random(32),
          allowCredentials: [{ type: "public-key", id: credentialId }],
          userVerification: "required",
          extensions: { prf: { eval: { first: salt } } },
        },
      });
      const out = credential && first(credential);
      if (!out) throw new Error("the passkey gave no PRF output");
      return out;
    },
  };
}
"#)]
extern "C" {
    fn webauthn_prf_provider(options: &JsValue) -> JsValue;
}

/// `SHA-256("harmony-chat.v0 vault prf")`, the salt a PRF provider evaluates (harmony-chat
/// §4.9.2).
#[wasm_bindgen(js_name = vaultPrfSalt)]
#[must_use]
pub fn vault_prf_salt() -> Vec<u8> {
    harmony_e2ee::vault::prf_salt().to_vec()
}

/// The browser's PRF provider: WebAuthn passkeys with the `prf` extension on the page's origin
/// (or `options.rpId`). Each call to it is one passkey prompt.
#[wasm_bindgen(js_name = webAuthnPrfProvider, unchecked_return_type = "PrfProvider")]
#[must_use]
pub fn web_authn_prf_provider(
    #[wasm_bindgen(unchecked_param_type = "WebAuthnPrfOptions | undefined")] options: &JsValue,
) -> JsValue {
    webauthn_prf_provider(options)
}

/// An `Error` with `name`, which the TypeScript `ChatErrorName` lists.
pub(crate) fn named_error(name: &str, message: &str) -> JsValue {
    let error = js_sys::Error::new(message);
    error.set_name(name);
    error.into()
}

fn unavailable(message: &str) -> JsValue {
    named_error("PrfUnavailable", message)
}

fn message(value: &JsValue) -> String {
    value
        .dyn_ref::<js_sys::Error>()
        .map_or_else(|| format!("{value:?}"), |e| String::from(e.message()))
}

/// Calls `provider[name](...args)` and waits for its promise. A provider that throws or
/// rejects is `PrfUnavailable`.
async fn call(provider: &JsValue, name: &str, args: &js_sys::Array) -> Result<JsValue, JsValue> {
    let function = js_sys::Reflect::get(provider, &name.into())
        .ok()
        .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| unavailable(&format!("the PRF provider has no {name}()")))?;
    let answer = function
        .apply(provider, args)
        .map_err(|e| unavailable(&message(&e)))?;
    JsFuture::from(js_sys::Promise::resolve(&answer))
        .await
        .map_err(|e| unavailable(&message(&e)))
}

fn field(value: &JsValue, name: &str) -> Option<JsValue> {
    js_sys::Reflect::get(value, &name.into())
        .ok()
        .filter(|v| !v.is_undefined() && !v.is_null())
}

fn to_bytes(value: &JsValue) -> Vec<u8> {
    js_sys::Uint8Array::new(value).to_vec()
}

fn prf_output(value: &JsValue) -> Result<[u8; 32], JsValue> {
    to_bytes(value)
        .try_into()
        .map_err(|_| unavailable("the PRF output is not 32 bytes"))
}

/// The provider's relying party, if it names one.
pub(crate) fn rp_id(provider: &JsValue) -> Option<String> {
    field(provider, "rpId").and_then(|v| v.as_string())
}

/// The PRF output of the passkey `credential_id`.
pub(crate) async fn evaluate(
    provider: &JsValue,
    credential_id: &[u8],
) -> Result<[u8; 32], JsValue> {
    let salt = js_sys::Uint8Array::from(vault_prf_salt().as_slice());
    let id = js_sys::Uint8Array::from(credential_id);
    let out = call(provider, "evaluate", &js_sys::Array::of2(&id, &salt)).await?;
    prf_output(&out)
}

/// A new passkey: its credential ID, relying party and PRF output.
pub(crate) async fn register(provider: &JsValue) -> Result<(Vec<u8>, String, [u8; 32]), JsValue> {
    let salt = js_sys::Uint8Array::from(vault_prf_salt().as_slice());
    let created = call(provider, "register", &js_sys::Array::of1(&salt)).await?;
    let credential_id = field(&created, "credentialId")
        .map(|v| to_bytes(&v))
        .filter(|id| !id.is_empty())
        .ok_or_else(|| unavailable("the PRF provider returned no credentialId"))?;
    let rp = field(&created, "rpId")
        .and_then(|v| v.as_string())
        .or_else(|| rp_id(provider))
        .ok_or_else(|| unavailable("the PRF provider names no rpId"))?;
    let output = match field(&created, "prfOutput") {
        Some(out) => prf_output(&out)?,
        None => evaluate(provider, &credential_id).await?,
    };
    Ok((credential_id, rp, output))
}
