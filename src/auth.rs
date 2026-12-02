/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2024

   This program is free software: you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program. If not, see <https://www.gnu.org/licenses/>.
*/

use crate::aadsts_err_gen::AADSTSError;
use crate::error::{ErrorResponse, MsalError, AUTH_PENDING};
#[cfg(feature = "broker")]
use crate::ssh::{
    build_ssh_certificate_request_form, parse_ssh_certificate_response, ssh_rsa_public_key_to_jwk,
    EntraSshCertificate, SshCertificateTokenResponse, SshRsaJwk, AZURE_CLI_APP_ID,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use crypto_glue::aes256;
#[cfg(feature = "broker")]
use crypto_glue::spki::der::asn1::{BitString, OctetString, SetOfVec};
#[cfg(feature = "broker")]
use crypto_glue::spki::der::{Decode, Encode, Sequence};
#[cfg(feature = "broker")]
use crypto_glue::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
#[cfg(feature = "broker")]
use crypto_glue::traits::{SignatureEncoding, SpkiEncodePublicKey};
#[cfg(feature = "broker")]
use crypto_glue::x509::oiddb::rfc5912;
use crypto_glue::x509::Certificate;
#[cfg(feature = "broker")]
use crypto_glue::x509::Name;
use kanidm_hsm_crypto::structures::RS256Key;
use percent_encoding::percent_decode_str;
use reqwest::redirect::Policy;
#[cfg(feature = "proxyable")]
use reqwest::Proxy;
use reqwest::{header, Body, Client, Response, Url};
use scraper::{Html, Selector};
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::{from_str as json_from_str, json, Value};
#[cfg(feature = "set_timeout")]
use std::cmp::min;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::RwLock;
use std::thread::sleep;
use std::time::Duration;
use tracing::{error, info, warn};
use uuid::Uuid;
#[cfg(feature = "broker")]
use x509_cert::attr::Attribute;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "broker")]
use compact_jwt::{
    compact::{JwaAlg, JweAlg, JweCompact, JweEnc},
    crypto::{JwsTpmRs256Signer, MsOapxbcSessionKey},
    jwe::Jwe,
    jws::{Jws, JwsBuilder},
    traits::{JwsMutSigner, JwsSignable},
};

#[cfg(feature = "broker")]
use kanidm_hsm_crypto::{
    provider::{BoxedDynTpm, Tpm, TpmMsExtensions, TpmRS256},
    structures::{
        LoadableMsDeviceEnrolmentKey, LoadableMsHelloKey, LoadableMsOapxbcRsaKey, LoadableRS256Key,
        MsOapxbcRsaKey, SealedData, StorageKey,
    },
    PinValue,
};

#[cfg(feature = "broker")]
use openssl::asn1::{Asn1Time, Asn1TimeRef};
#[cfg(feature = "broker")]
use openssl::hash::{hash, MessageDigest};
#[cfg(feature = "broker")]
use openssl::pkey::{PKey, Public};
use openssl::rand::rand_bytes;
#[cfg(feature = "broker")]
use openssl::rsa::Rsa;
use openssl::sha::sha256;
#[cfg(feature = "broker")]
use openssl::sign::Signer;
#[cfg(feature = "broker")]
use openssl::x509::X509;
#[cfg(feature = "broker")]
use os_release::OsRelease;
#[cfg(feature = "broker")]
use regex::Regex;
#[cfg(feature = "broker")]
use serde_json::{from_slice as json_from_slice, to_vec as json_to_vec};
#[cfg(feature = "broker")]
use std::convert::TryInto;
#[cfg(feature = "broker")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "broker")]
use tracing::debug;

#[cfg(feature = "broker")]
use crate::discovery::Services;
#[cfg(feature = "broker")]
use crate::discovery::{BcryptRsaKeyBlob, EnrollAttrs};

#[cfg(feature = "broker")]
use libkrimes::ccache::{resolve as ccache_resolve, ResolvedCredentialCache};
#[cfg(feature = "broker")]
use libkrimes::proto::{AuthenticationReply, DerivedKey, KerberosCredentials, KerberosReply};
#[cfg(feature = "broker")]
use std::fs;
#[cfg(feature = "broker")]
use std::io::Read;

#[cfg(feature = "broker")]
use base64::engine::general_purpose::STANDARD;
#[cfg(feature = "broker")]
use compact_jwt::JwtError;
#[cfg(feature = "broker")]
use serde_json::to_string_pretty;
#[cfg(feature = "broker")]
use zeroize::Zeroizing;

use reqwest_cookie_store::{CookieStore, CookieStoreMutex};
use std::sync::Arc;

#[cfg(feature = "broker")]
const BROKER_CLIENT_IDENT: &str = "38aa3b87-a06d-4817-b275-7a316988d93b";
#[cfg(feature = "broker")]
pub const BROKER_APP_ID: &str = "29d9ed98-a469-4536-ade2-f981bc1d605e";
#[cfg(feature = "broker")]
pub const LINUX_BROKER_APP_ID: &str = "b743a22d-6705-4147-8670-d92fa515ee2b";
#[cfg(feature = "broker")]
const DRS_APP_ID: &str = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9";
#[cfg(feature = "broker")]
const AZURE_PORTAL_APP_ID: &str = "c44b4083-3bb0-49c1-b47d-974e53cbdf3c";
#[cfg(feature = "broker")]
const DRS_RESOURCE: &str = "https://enrollment.manage.microsoft.com/";
#[cfg(feature = "broker")]
const INTUNE_RESOURCE: &str = "0000000a-0000-0000-c000-000000000000";
const HIMMELBLAU_REDIRECT_URI: &str = "himmelblau://Himmelblau.EntraId.BrokerPlugin";

#[derive(Debug, Deserialize)]
pub struct SidToName {
    pub upn: String,
    pub email: Option<String>,
    pub name: String,
    pub family_name: Option<String>,
    pub sid: String,
    pub onprem_sam_account_name: Option<String>,
    pub domain_netbios_name: Option<String>,
    pub domain_dns_name: Option<String>,
}

/* FIDO Authentication requires specifying a user agent which
 * MS endorses as appropriate for FIDO */
#[cfg(feature = "broker")]
const FIDO_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";

/* RFC8628: 3.2. Device Authorization Response */
#[derive(Default, Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    // MS doesn't implement verification_uri_complete yet
    pub verification_uri_complete: Option<String>,
    pub expires_in: u32,
    pub interval: Option<u32>,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct ArrUserProofs {
    #[serde(rename = "authMethodId")]
    auth_method_id: String,
    #[serde(rename = "isDefault")]
    is_default: bool,
    display: String,
}

trait NativeMfaMethod {
    fn auth_method_id(&self) -> &str;
    fn is_default(&self) -> bool;
}

impl NativeMfaMethod for ArrUserProofs {
    fn auth_method_id(&self) -> &str {
        &self.auth_method_id
    }

    fn is_default(&self) -> bool {
        self.is_default
    }
}

// Keep this allowlist in sync with the native handlers in MFA initiation.
fn native_mfa_method_is_eligible(method: &str, skip_fido_for_mfa: bool) -> bool {
    match method {
        "PhoneAppOTP"
        | "OneWaySMS"
        | "ConsolidatedTelephony"
        | "EmailOTP"
        | "PhoneAppNotification"
        | "CompanionAppsNotification"
        | "TwoWayVoiceMobile"
        | "TwoWayVoiceAlternateMobile"
        | "TwoWayVoiceOffice"
        | "AccessPass" => true,
        "FidoKey" => !skip_fido_for_mfa,
        _ => false,
    }
}

#[tracing::instrument(level = "debug", skip_all)]
fn select_native_mfa_method<'a, T: NativeMfaMethod>(
    methods: &'a [T],
    requested: Option<&str>,
    skip_fido_for_mfa: bool,
) -> Result<Option<&'a T>, MsalError> {
    let eligible =
        |method: &&T| native_mfa_method_is_eligible(method.auth_method_id(), skip_fido_for_mfa);
    if let Some(requested) = requested {
        return methods
            .iter()
            .filter(eligible)
            .find(|method| method.auth_method_id() == requested)
            .map(Some)
            .ok_or_else(|| {
                let available = methods
                    .iter()
                    .map(NativeMfaMethod::auth_method_id)
                    .collect::<Vec<_>>()
                    .join(", ");
                MsalError::GeneralFailure(format!(
                    "Requested MFA method '{}' not available. Available methods: {}",
                    requested, available
                ))
            });
    }
    Ok(methods
        .iter()
        .filter(eligible)
        .find(|method| method.is_default())
        .or_else(|| {
            methods.iter().filter(eligible).find(|method| {
                skip_fido_for_mfa && method.auth_method_id() == "PhoneAppNotification"
            })
        })
        .or_else(|| methods.iter().find(eligible)))
}

/// Detailed information about an MFA method
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaMethodInfo {
    /// The authentication method identifier (e.g., "PhoneAppNotification", "PhoneAppOTP")
    pub auth_method_id: String,
    /// Human-readable display name for the method (e.g., phone number for SMS)
    pub display: String,
    /// Whether this is the default/preferred method
    pub is_default: bool,
}

impl From<&ArrUserProofs> for MfaMethodInfo {
    fn from(proof: &ArrUserProofs) -> Self {
        MfaMethodInfo {
            auth_method_id: proof.auth_method_id.clone(),
            display: proof.display.clone(),
            is_default: proof.is_default,
        }
    }
}

impl NativeMfaMethod for MfaMethodInfo {
    fn auth_method_id(&self) -> &str {
        &self.auth_method_id
    }

    fn is_default(&self) -> bool {
        self.is_default
    }
}

#[derive(Clone, Deserialize)]
struct AuthConfig {
    #[serde(rename = "sessionId")]
    session_id: String,
    #[serde(rename = "sFT")]
    sft: Option<String>,
    #[serde(rename = "sCtx")]
    sctx: Option<String>,
    #[serde(rename = "urlPost")]
    url_post: Option<String>,
    canary: String,
    #[serde(rename = "iAllowedIdentities")]
    allowed_identities: Option<u32>,
    #[serde(rename = "strServiceExceptionMessage")]
    service_exception_msg: Option<String>,
    pgid: Option<String>,
    #[serde(rename = "urlSkipMfaRegistration")]
    url_skip_mfa_registration: Option<String>,
    #[serde(rename = "iRemainingDaysToSkipMfaRegistration")]
    remaining_days_to_skip_mfa_reg: Option<u32>,
    #[serde(rename = "arrUserProofs")]
    arr_user_proofs: Option<Vec<ArrUserProofs>>,
    #[serde(rename = "arrFidoAllowList")]
    fido_allow_list: Option<Vec<String>>,
    #[serde(rename = "urlEndAuth")]
    url_end_auth: Option<String>,
    #[serde(rename = "urlBeginAuth")]
    url_begin_auth: Option<String>,
    #[serde(rename = "urlFidoLogin")]
    url_fido_login: Option<String>,
    #[serde(rename = "urlResume")]
    url_resume: Option<String>,
    #[serde(rename = "iMaxPollAttempts")]
    max_poll_attempts: Option<u32>,
    #[serde(rename = "iPollingInterval")]
    polling_interval: Option<u32>,
    #[serde(rename = "sErrorCode")]
    error_code: Option<String>,
    #[serde(rename = "iErrorCode")]
    error_code2: Option<u32>,
    #[serde(rename = "sErrTxt")]
    err_txt: Option<String>,
    #[serde(rename = "sFidoChallenge")]
    fido_challenge: Option<String>,
    #[serde(rename = "sCrossDomainCanary")]
    cross_domain_canary: Option<String>,
    #[serde(rename = "urlGetOneTimeCode")]
    url_get_one_time_code: Option<String>,
    #[serde(rename = "urlGetCredentialType")]
    url_get_credential_type: Option<String>,
    #[serde(rename = "urlSessionState")]
    url_session_state: Option<String>,
    #[cfg(feature = "changepassword")]
    #[serde(rename = "urlAsyncSsprBegin")]
    url_async_sspr_begin: Option<String>,
    #[cfg(feature = "changepassword")]
    #[serde(rename = "urlAsyncSsprPoll")]
    url_async_sspr_poll: Option<String>,
    #[serde(rename = "fIsPasskeySupportEnabled")]
    is_passkey_support_enabled: Option<bool>,
}

#[derive(Deserialize, Serialize, Default)]
pub struct MFAAuthContinue {
    pub msg: String,
    pub entropy: Option<u8>,
    pub max_poll_attempts: Option<u32>,
    pub polling_interval: Option<u32>,
    pub session_id: String,
    pub flow_token: String,
    pub ctx: String,
    pub canary: String,
    pub url_end_auth: Option<String>,
    pub url_post: String,
    pub url_session_state: Option<String>,
    pub resource: Option<String>,
    pub dag: Option<DeviceAuthorizationResponse>,
    pub fido_challenge: Option<String>,
    pub fido_allow_list: Option<Vec<String>>,
    pub cross_domain_canary: Option<String>,
    pub mfa_methods: Vec<String>,
    pub mfa_method_details: Vec<MfaMethodInfo>,
    pub selected_mfa_method_id: Option<String>,
    /// Authorization code received directly from login (when MFA not required).
    /// When set, acquire_token_by_mfa_flow should skip polling and exchange
    /// this code directly for an access token.
    pub auth_code: Option<String>,
    #[deprecated(note = "Use `skip_fido_for_mfa` instead")]
    pub fido_is_passkey: bool,
    /// Whether to skip FidoKey in MFA method selection.
    pub skip_fido_for_mfa: bool,
    /// Whether the account supports Entra password authentication.
    #[serde(skip)]
    pub has_password: bool,
    /// Whether the user has a physical USB security key.
    pub has_physical_security_key: bool,
    /// Whether the user has a cross-device capable passkey (e.g. MS Authenticator).
    pub has_cross_device_passkey: bool,
}

impl From<DeviceAuthorizationResponse> for MFAAuthContinue {
    fn from(item: DeviceAuthorizationResponse) -> Self {
        let msg = match &item.message {
            Some(msg) => msg.to_string(),
            None => format!(
                "Using a browser on another device, visit:\n{}\n \
                    And enter the code:\n{}",
                item.verification_uri, item.user_code
            ),
        };
        // Interval is in seconds, but polling_interval expects milliseconds
        let polling_interval = item.interval.unwrap_or(5);
        // Convert `expires_in` (a lifetime in seconds) to max_poll_attempts
        let max_poll_attempts = item.expires_in / polling_interval;
        MFAAuthContinue {
            msg,
            max_poll_attempts: Some(max_poll_attempts),
            polling_interval: Some(polling_interval * 1000),
            dag: Some(item),
            ..Default::default()
        }
    }
}

impl MFAAuthContinue {
    /// Get the active MFA method selected for this flow.
    pub fn mfa_method(&self) -> String {
        self.get_selected_mfa_method_details()
            .map(|method| method.auth_method_id)
            .unwrap_or_default()
    }

    /// Get all available MFA methods. Returns a vector containing all method IDs.
    pub fn get_available_mfa_methods(&self) -> Vec<String> {
        self.mfa_methods.clone()
    }

    /// Get detailed information about all available MFA methods.
    /// Returns detailed info including display names and default status.
    pub fn get_mfa_method_details(&self) -> Vec<MfaMethodInfo> {
        self.mfa_method_details.clone()
    }

    /// Check if a specific MFA method is available
    pub fn has_mfa_method(&self, method_id: &str) -> bool {
        self.get_available_mfa_methods()
            .contains(&method_id.to_string())
    }

    /// Get the count of available MFA methods
    pub fn mfa_method_count(&self) -> usize {
        self.get_available_mfa_methods().len()
    }

    /// Get the active MFA method for this flow.
    ///
    /// A stored selection must resolve to an eligible method. When no selection
    /// is stored, the same native selection policy used during initiation is
    /// applied to the advertised method details.
    pub fn get_selected_mfa_method_details(&self) -> Option<MfaMethodInfo> {
        select_native_mfa_method(
            &self.mfa_method_details,
            self.selected_mfa_method_id.as_deref(),
            self.skip_fido_for_mfa,
        )
        .ok()
        .flatten()
        .cloned()
    }

    /// Get the active MFA method using the historically named default-method accessor.
    ///
    /// When a selection is stored, this returns the selected method without
    /// changing its original `is_default` value. Use `get_mfa_method_details()`
    /// to inspect the account's advertised default flags.
    pub fn get_default_mfa_method_details(&self) -> Option<MfaMethodInfo> {
        self.get_selected_mfa_method_details()
    }

    /// Get detailed information about a specific MFA method by ID
    pub fn get_mfa_method_by_id(&self, method_id: &str) -> Option<MfaMethodInfo> {
        self.get_mfa_method_details()
            .into_iter()
            .find(|method| method.auth_method_id == method_id)
    }
}

#[derive(Deserialize)]
struct AuthResponse {
    #[serde(rename = "Success")]
    success: bool,
    #[serde(rename = "Retry")]
    retry: Option<bool>,
    #[serde(rename = "Message")]
    message: Option<String>,
    #[serde(rename = "ErrCode")] // AADSTS error code
    error_code: Option<u32>,
    #[serde(rename = "Ctx")]
    ctx: String,
    #[serde(rename = "FlowToken")]
    flow_token: String,
    #[serde(rename = "Entropy")]
    entropy: u8,
}

#[derive(Deserialize)]
struct DeviceCodeStatus {
    #[serde(rename = "AuthorizationState")]
    authorization_state: u8,
}

#[derive(Clone, Deserialize)]
struct RemoteNgcParams {
    #[serde(rename = "SessionIdentifier")]
    session_identifier: String,
    #[serde(rename = "Entropy")]
    entropy: u8,
}

#[derive(Deserialize)]
struct OTCError {
    message: String,
}

#[derive(Deserialize)]
struct OneTimeCode {
    #[serde(rename = "RemoteNgcParams")]
    remote_ngc_params: Option<RemoteNgcParams>,
    error: Option<OTCError>,
}

#[derive(Clone, Deserialize)]
struct FidoParams {
    #[serde(rename = "AllowList")]
    fido_allow_list: Vec<String>,
    #[serde(rename = "HasCrossDeviceCapablePasskey")]
    has_cross_device_capable_passkey: Option<bool>,
}

#[allow(dead_code)]
#[derive(Clone, Deserialize)]
struct Credentials {
    #[serde(rename = "FederationRedirectUrl")]
    federation_redirect_url: Option<String>,
    #[serde(rename = "HasPassword")]
    has_password: bool,
    #[serde(rename = "RemoteNgcParams")]
    remote_ngc_params: Option<RemoteNgcParams>,
    #[serde(rename = "FidoParams")]
    fido_params: Option<FidoParams>,
    // Entra may return values outside u8 (e.g. 1000).
    #[serde(rename = "PrefCredential")]
    pref_credential: Option<i32>,
    #[serde(rename = "HasAccessPass")]
    has_access_pass: Option<bool>,
    #[serde(rename = "HasFido")]
    has_fido: Option<bool>,
    #[serde(rename = "HasRemoteNGC")]
    has_remote_ngc: Option<bool>,
}

#[derive(Clone, Deserialize)]
struct CredType {
    #[serde(rename = "Credentials")]
    credentials: Credentials,
    #[serde(rename = "ThrottleStatus")]
    throttle_status: u8,
    #[serde(rename = "IfExistsResult")]
    if_exists_result: i32,
}

impl CredType {
    /// Record backend throttling telemetry returned by GetCredentialType.
    ///
    /// Microsoft's converged-login client defines these values as
    /// NotThrottled (0), AadThrottled (1), and MsaThrottled (2). This field is
    /// not the lookup outcome: IfExistsResult=2 is the terminal "Throttled"
    /// result. A nonzero ThrottleStatus can accompany an otherwise usable
    /// response, so it must not control authentication.
    fn log_throttle_status(&self) {
        match self.throttle_status {
            0 => {}
            1 => debug!("GetCredentialType reports AAD backend throttling"),
            2 => debug!("GetCredentialType reports MSA backend throttling"),
            other => warn!("GetCredentialType returned unknown ThrottleStatus={other}"),
        }
    }

    /// Whether the user exists in the directory
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn account_exists(&self) -> Result<bool, MsalError> {
        /* `ifExistsResult` meanings:
           — 0: the account exists and uses that domain for authentication (i.e., “normal” cloud account)
           — 1: the account does not exist
           — 2: response is being throttled (rate-limiting)
           — 4: some server error
           — 5: the account exists, but is set up to authenticate with a different identity provider (e.g. personal Microsoft account / consumer account / “other IdP”)
           — 6: the account exists, and is set up to support both the domain and a different ID provider (i.e. dual mode)
        */
        match self.if_exists_result {
            0 | 5 | 6 => Ok(true),
            1 => Ok(false),
            // TenantThrottlingError
            2 => Err(MsalError::AADSTSError(AADSTSError::new(90055, None))),
            // ExternalServerRetryableError
            -1 | 4 => Err(MsalError::AADSTSError(AADSTSError::new(90006, None))),
            other => {
                warn!(
                    "GetCredentialType returned unknown IfExistsResult={other}, ThrottleStatus={}",
                    self.throttle_status
                );
                Ok(true)
            }
        }
    }

    pub fn is_personal_account(&self) -> bool {
        self.if_exists_result == 5
    }
}

const MAX_ADFS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ADFS_REDIRECTS: usize = 5;

#[derive(Debug, PartialEq, Eq)]
struct WsFedForm {
    wa: String,
    wresult: String,
    wctx: String,
}

#[tracing::instrument(level = "debug", skip_all)]
fn parse_adfs_federation_url(value: &str) -> Result<Option<Url>, MsalError> {
    let url = Url::parse(value)
        .map_err(|e| MsalError::URLFormatFailed(format!("Invalid federation URL: {e}")))?;
    let is_adfs = url
        .path_segments()
        .map(|segments| {
            segments
                .into_iter()
                .any(|segment| segment.eq_ignore_ascii_case("adfs"))
        })
        .unwrap_or(false);
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !is_adfs
    {
        return Ok(None);
    }
    Ok(Some(url))
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdfsRequestMethod {
    Get,
    PostCredentials,
}

#[tracing::instrument(level = "debug", skip_all)]
fn resolve_adfs_redirect(
    origin: &Url,
    current: &Url,
    location: &str,
    status: u16,
    method: AdfsRequestMethod,
) -> Result<(Url, AdfsRequestMethod), MsalError> {
    let next = current
        .join(location)
        .map_err(|e| MsalError::URLFormatFailed(format!("Invalid AD FS redirect URL: {e}")))?;
    if next.scheme() != "https"
        || !same_origin(origin, &next)
        || !next.username().is_empty()
        || next.password().is_some()
        || next.fragment().is_some()
    {
        return Err(MsalError::GeneralFailure(
            "AD FS attempted an unsafe redirect".to_string(),
        ));
    }
    let next_method = if matches!(status, 307 | 308) {
        method
    } else {
        AdfsRequestMethod::Get
    };
    Ok((next, next_method))
}

fn entra_login_srf_url(authority: &str) -> Result<Url, MsalError> {
    let mut url = Url::parse(authority)
        .map_err(|e| MsalError::URLFormatFailed(format!("Invalid authority URL: {e}")))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(MsalError::URLFormatFailed(
            "Entra authority must be an absolute HTTPS URL".to_string(),
        ));
    }
    url.set_path("/login.srf");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

#[tracing::instrument(level = "debug", skip_all)]
fn parse_ws_fed_form(text: &str) -> Result<WsFedForm, MsalError> {
    let document = Html::parse_document(text);
    let form_selector = Selector::parse("form")
        .map_err(|e| MsalError::InvalidParse(format!("Failed parsing AD FS form: {e:?}")))?;
    let input_selector = Selector::parse("input")
        .map_err(|e| MsalError::InvalidParse(format!("Failed parsing AD FS inputs: {e:?}")))?;

    for form in document.select(&form_selector) {
        let mut wa = None;
        let mut wresult = None;
        let mut wctx = None;
        for input in form.select(&input_selector) {
            let Some(name) = input.value().attr("name") else {
                continue;
            };
            let Some(value) = input.value().attr("value") else {
                continue;
            };
            if name.eq_ignore_ascii_case("wa") {
                wa = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("wresult") {
                wresult = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("wctx") {
                wctx = Some(value.to_string());
            }
        }
        if let (Some(wa), Some(wresult), Some(wctx)) = (wa, wresult, wctx) {
            if wa == "wsignin1.0" && !wresult.is_empty() && !wctx.is_empty() {
                return Ok(WsFedForm { wa, wresult, wctx });
            }
        }
    }

    Err(MsalError::GeneralFailure(
        "AD FS did not return a supported WS-Federation sign-in response".to_string(),
    ))
}

#[derive(Default, Clone, Deserialize, Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq, Debug))]
pub struct IdToken {
    pub name: String,
    pub oid: String,
    pub preferred_username: Option<String>,
    pub puid: Option<String>,
    pub tenant_region_scope: Option<String>,
    pub tid: String,
    #[serde(skip_serializing)]
    pub raw: Option<String>,
}

#[tracing::instrument(level = "debug", skip_all)]
fn decode_string_or_struct<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    T: Deserialize<'de> + FromStr<Err = MsalError>,
    D: Deserializer<'de>,
{
    struct StringOrStruct<T>(PhantomData<fn() -> T>);

    impl<'de, T> Visitor<'de> for StringOrStruct<T>
    where
        T: Deserialize<'de> + FromStr<Err = MsalError>,
    {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("string or map")
        }

        fn visit_str<E>(self, value: &str) -> Result<T, E>
        where
            E: de::Error,
        {
            FromStr::from_str(value)
                .map_err(|e| serde::de::Error::custom(format!("Failed to parse string: {:?}", e)))
        }

        fn visit_map<M>(self, map: M) -> Result<T, M::Error>
        where
            M: MapAccess<'de>,
        {
            Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_any(StringOrStruct(PhantomData))
}

impl FromStr for IdToken {
    type Err = MsalError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut siter = s.splitn(3, '.');
        if siter.next().is_none() {
            return Err(MsalError::InvalidParse(
                "Failed parsing id_token header".to_string(),
            ));
        }
        let payload_str = match siter.next() {
            Some(payload_str) => URL_SAFE_NO_PAD
                .decode(payload_str)
                .map_err(|e| MsalError::InvalidParse(format!("Failed parsing id_token: {}", e)))
                .and_then(|bytes| {
                    String::from_utf8(bytes).map_err(|e| {
                        MsalError::InvalidParse(format!("Failed parsing id_token: {}", e))
                    })
                })?,
            None => {
                return Err(MsalError::InvalidParse(
                    "Failed parsing id_token payload".to_string(),
                ));
            }
        };
        let mut payload: IdToken = json_from_str(&payload_str).map_err(|e| {
            MsalError::InvalidParse(format!("Failed parsing id_token from json: {}", e))
        })?;
        payload.raw = Some(s.to_string());
        Ok(payload)
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq, Debug))]
pub struct ClientInfo {
    pub uid: Option<Uuid>,
    pub utid: Option<Uuid>,
}

impl FromStr for ClientInfo {
    type Err = MsalError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let client_info: Value = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| MsalError::InvalidParse(format!("Failed parsing client_info: {}", e)))
            .and_then(|bytes| {
                String::from_utf8(bytes).map_err(|e| {
                    MsalError::InvalidParse(format!("Failed parsing client_info: {}", e))
                })
            })
            .and_then(|client_info_str| {
                json_from_str(&client_info_str).map_err(|e| {
                    MsalError::InvalidParse(format!("Failed parsing client_info: {}", e))
                })
            })?;

        let uid_str = client_info["uid"].to_string();
        let uid = Uuid::parse_str(uid_str.trim_matches('"'))
            .map_err(|e| MsalError::InvalidParse(format!("Failed parsing client_info: {}", e)))?;

        let utid_str = client_info["utid"].to_string();
        let utid = Uuid::parse_str(utid_str.trim_matches('"'))
            .map_err(|e| MsalError::InvalidParse(format!("Failed parsing client_info: {}", e)))?;

        Ok(ClientInfo {
            uid: Some(uid),
            utid: Some(utid),
        })
    }
}

/// Convert a v2-style API scope to a v1 resource identifier by stripping the
/// permission suffix. The v1 `/oauth2/authorize` endpoint uses the `resource`
/// parameter (not `scope`) to determine the token audience.
///
/// Examples:
///   `api://<guid>/access_as_user`           → `api://<guid>`
///   `https://graph.microsoft.com/User.Read` → `https://graph.microsoft.com`
///   `https://graph.microsoft.com`           → `https://graph.microsoft.com`
fn v2_scope_to_v1_resource(scope: &str) -> String {
    if let Some(scheme_end) = scope.find("://") {
        let authority_start = scheme_end + 3;
        let after_authority = &scope[authority_start..];
        if let Some(slash_pos) = after_authority.find('/') {
            let permission = &after_authority[slash_pos + 1..];
            if !permission.is_empty() {
                return scope[..authority_start + slash_pos].to_string();
            }
        }
    }
    scope.trim_end_matches('/').to_string()
}

#[tracing::instrument(level = "debug", skip_all)]
fn decode_number_from_string<'de, D>(d: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let v: Value = Deserialize::deserialize(d)?;
    match v {
        Value::Number(n) => Ok(n
            .as_u64()
            .ok_or(serde::de::Error::custom("Expected number or string"))?
            as u32),
        Value::String(s) => s
            .parse::<u32>()
            .map_err(|e| serde::de::Error::custom(format!("{}", e))),
        _ => Err(serde::de::Error::custom("Expected number or string")),
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AccessTokenPayload {
    amr: Vec<String>,
    tid: String,
    // Some Entra token types (e.g. Authenticator number-match MFA flow) use
    // `unique_name` instead of `upn` in the JWT payload. Accept both.
    unique_name: Option<String>,
    upn: Option<String>,
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UserToken {
    pub token_type: String,
    pub scope: Option<String>,
    #[serde(deserialize_with = "decode_number_from_string")]
    pub expires_in: u32,
    #[serde(deserialize_with = "decode_number_from_string")]
    pub ext_expires_in: u32,
    pub access_token: Option<String>,
    pub refresh_token: String,
    #[serde(deserialize_with = "decode_string_or_struct", default)]
    #[zeroize(skip)]
    pub id_token: IdToken,
    #[serde(deserialize_with = "decode_string_or_struct", default)]
    #[zeroize(skip)]
    pub client_info: ClientInfo,
    #[cfg(feature = "broker")]
    #[zeroize(skip)]
    pub prt: Option<SealedData>,
}

#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct AuthorizationCodePkceFlow {
    pub auth_url: String,
    pub redirect_uri: String,
    pub state: String,
    scope: String,
    code_verifier: String,
}

impl AuthorizationCodePkceFlow {
    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub fn state(&self) -> &str {
        &self.state
    }
}

#[tracing::instrument(level = "debug", skip_all)]
fn generate_base64url_random(bytes_len: usize) -> Result<String, MsalError> {
    let mut bytes = vec![0u8; bytes_len];
    rand_bytes(&mut bytes)
        .map_err(|e| MsalError::CryptoFail(format!("Failed generating random bytes: {}", e)))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn pkce_code_challenge(code_verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(code_verifier.as_bytes()))
}

impl UserToken {
    /// Fetch the tenant id from the user token
    ///
    /// # Returns
    ///
    /// * Success: The user's tenant id
    /// * Failure: An MsalError, indicating the failure.
    pub fn tenant_id(&self) -> Result<String, MsalError> {
        if !self.id_token.tid.is_empty() {
            Ok(self.id_token.tid.clone())
        } else if let Some(utid) = self.client_info.utid {
            Ok(utid.to_string())
        } else if let Some(access_token) = &self.access_token {
            let mut siter = access_token.splitn(3, '.');
            siter.next(); // Ignore the header
            let payload: AccessTokenPayload = json_from_str(
                &String::from_utf8(
                    URL_SAFE_NO_PAD
                        .decode(siter.next().ok_or_else(|| {
                            MsalError::InvalidParse("Payload not present".to_string())
                        })?)
                        .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?,
                )
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
            )
            .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(payload.tid.clone())
        } else {
            Err(MsalError::GeneralFailure(
                "No tid available for UserToken".to_string(),
            ))
        }
    }

    /// Fetch the UUID from the user token
    ///
    /// # Returns
    ///
    /// * Success: The user Azure UUID
    /// * Failure: An MsalError, indicating the failure.
    pub fn uuid(&self) -> Result<Uuid, MsalError> {
        Uuid::parse_str(&self.id_token.oid).map_err(|e| MsalError::InvalidParse(format!("{}", e)))
    }

    /// Fetch the spn from the user token
    ///
    /// # Returns
    ///
    /// * Success: The user Azure spn
    /// * Failure: An MsalError, indicating the failure.
    pub fn spn(&self) -> Result<String, MsalError> {
        match &self.id_token.preferred_username {
            Some(spn) => Ok(spn.to_string()),
            // If all else fails, extract the upn from the access_token
            None => match &self.access_token {
                Some(access_token) => {
                    let mut siter = access_token.splitn(3, '.');
                    siter.next(); // Ignore the header
                    let payload: AccessTokenPayload = json_from_str(
                        &String::from_utf8(
                            URL_SAFE_NO_PAD
                                .decode(siter.next().ok_or_else(|| {
                                    MsalError::InvalidParse("Payload not present".to_string())
                                })?)
                                .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?,
                        )
                        .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
                    )
                    .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                    if let Some(upn) = &payload.upn {
                        Ok(upn.clone())
                    } else if let Some(unique_name) = &payload.unique_name {
                        Ok(unique_name.clone())
                    } else {
                        Err(MsalError::GeneralFailure(
                            "No spn available for UserToken".to_string(),
                        ))
                    }
                }
                None => Err(MsalError::GeneralFailure(
                    "No spn available for UserToken".to_string(),
                )),
            },
        }
    }

    /// Check if the access token amr contains an MFA authorization
    ///
    /// # Returns
    ///
    /// * Success: Whether or not the token has MFA authorization.
    /// * Failure: An MsalError, indicating the failure.
    pub fn amr_mfa(&self) -> Result<bool, MsalError> {
        match &self.access_token {
            Some(access_token) => {
                let mut siter = access_token.splitn(3, '.');
                siter.next(); // Ignore the header
                let payload: AccessTokenPayload = json_from_str(
                    &String::from_utf8(
                        URL_SAFE_NO_PAD
                            .decode(siter.next().ok_or_else(|| {
                                MsalError::InvalidParse("Payload not present".to_string())
                            })?)
                            .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?,
                    )
                    .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
                )
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                Ok(payload.amr.iter().any(|s| s == "ngcmfa" || s == "mfa"))
            }
            None => Err(MsalError::GeneralFailure(
                "No access token available for UserToken".to_string(),
            )),
        }
    }

    /// Check if the access token amr contains an NGC MFA authorization
    ///
    /// Sometimes it isn't sufficient simply to know if MFA has been
    /// performed. Key enrollment (such as a Hello Key), for example,
    /// explicitly requires an NGC MFA authorization.
    ///
    /// # Returns
    ///
    /// * Success: Whether or not the token has an NGC MFA authorization.
    /// * Failure: An MsalError, indicating the failure.
    pub fn amr_ngcmfa(&self) -> Result<bool, MsalError> {
        match &self.access_token {
            Some(access_token) => {
                let mut siter = access_token.splitn(3, '.');
                siter.next(); // Ignore the header
                let payload: AccessTokenPayload = json_from_str(
                    &String::from_utf8(
                        URL_SAFE_NO_PAD
                            .decode(siter.next().ok_or_else(|| {
                                MsalError::InvalidParse("Payload not present".to_string())
                            })?)
                            .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?,
                    )
                    .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
                )
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                Ok(payload.amr.iter().any(|s| s == "ngcmfa"))
            }
            None => Err(MsalError::GeneralFailure(
                "No access token available for UserToken".to_string(),
            )),
        }
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct UsernamePasswordAuthenticationPayload {
    client_id: String,
    request_nonce: String,
    scope: String,
    win_ver: Option<String>,
    grant_type: String,
    username: String,
    password: String,
}

#[cfg(feature = "broker")]
impl UsernamePasswordAuthenticationPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(username: &str, password: &str, request_nonce: &str) -> Self {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        UsernamePasswordAuthenticationPayload {
            client_id: BROKER_CLIENT_IDENT.to_string(),
            request_nonce: request_nonce.to_string(),
            scope: "openid aza ugs".to_string(),
            win_ver: os_release,
            grant_type: "password".to_string(),
            username: username.to_string(),
            password: password.to_string(),
        }
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct RefreshTokenAuthenticationPayload {
    client_id: String,
    request_nonce: String,
    scope: String,
    win_ver: Option<String>,
    grant_type: String,
    refresh_token: String,
}

#[cfg(feature = "broker")]
impl RefreshTokenAuthenticationPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(refresh_token: &str, request_nonce: &str) -> Self {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        RefreshTokenAuthenticationPayload {
            client_id: BROKER_APP_ID.to_string(),
            request_nonce: request_nonce.to_string(),
            scope: "openid aza ugs".to_string(),
            win_ver: os_release,
            grant_type: "refresh_token".to_string(),
            refresh_token: refresh_token.to_string(),
        }
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct HelloForBusinessAssertion {
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
    scope: String,
    request_nonce: String,
}

#[cfg(feature = "broker")]
impl HelloForBusinessAssertion {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(username: &str, request_nonce: &str) -> Result<Self, MsalError> {
        let iat: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| MsalError::GeneralFailure(format!("Failed choosing iat: {}", e)))?
            .as_secs();
        Ok(HelloForBusinessAssertion {
            iss: username.to_string(),
            aud: "common".to_string(),
            iat: iat - 300,
            exp: iat + 300,
            scope: "openid aza ugs".to_string(),
            request_nonce: request_nonce.to_string(),
        })
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct HelloForBusinessPayload {
    client_id: String,
    request_nonce: String,
    scope: String,
    win_ver: Option<String>,
    grant_type: String,
    username: String,
    assertion: String,
}

#[cfg(feature = "broker")]
impl HelloForBusinessPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(username: &str, assertion: &str, request_nonce: &str) -> Self {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        HelloForBusinessPayload {
            client_id: BROKER_APP_ID.to_string(),
            request_nonce: request_nonce.to_string(),
            scope: "openid aza ugs".to_string(),
            win_ver: os_release,
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
            username: username.to_string(),
            assertion: assertion.to_string(),
        }
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default)]
struct ExchangePRTPayload {
    win_ver: Option<String>,
    scope: String,
    resource: Option<String>,
    request_nonce: String,
    refresh_token: String,
    iss: String,
    grant_type: String,
    client_id: String,
    aud: String,
}

#[cfg(feature = "broker")]
impl ExchangePRTPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(
        prt: &PrimaryRefreshToken,
        nonce: &str,
        resource: Option<String>,
        request_prt: bool,
    ) -> Result<Self, MsalError> {
        let mut scopes = "openid ugs".to_string();
        if request_prt {
            scopes = format!("{} aza", scopes);
        }
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        Ok(ExchangePRTPayload {
            win_ver: os_release,
            scope: scopes,
            resource,
            request_nonce: nonce.to_string(),
            refresh_token: prt.refresh_token.clone(),
            iss: "aad:brokerplugin".to_string(),
            grant_type: "refresh_token".to_string(),
            client_id: BROKER_CLIENT_IDENT.to_string(),
            aud: "login.microsoftonline.com".to_string(),
        })
    }
}

/// JWT payload for exchanging a PRT directly for an access token via the
/// JWT bearer grant. Used for PoP (Proof of Possession) token requests
/// where the authorize -> auth_code -> token flow is not supported.
#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default)]
struct ExchangePRTForATPayload {
    win_ver: Option<String>,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    request_nonce: String,
    refresh_token: String,
    iss: String,
    grant_type: String,
    client_id: String,
    redirect_uri: String,
    aud: String,
}

#[cfg(feature = "broker")]
impl ExchangePRTForATPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(
        prt: &PrimaryRefreshToken,
        nonce: &str,
        scopes: &str,
        client_id: &str,
        redirect_uri: &str,
        resource: Option<&str>,
    ) -> Result<Self, MsalError> {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        Ok(ExchangePRTForATPayload {
            win_ver: os_release,
            scope: scopes.to_string(),
            resource: resource.map(|r| r.to_string()),
            request_nonce: nonce.to_string(),
            refresh_token: prt.refresh_token.clone(),
            iss: "aad:brokerplugin".to_string(),
            grant_type: "refresh_token".to_string(),
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            aud: "login.microsoftonline.com".to_string(),
        })
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct PrtV3TokenPayload {
    scope: String,
    request_nonce: String,
    refresh_token: String,
    iss: String,
    grant_type: String,
    client_id: String,
    redirect_uri: String,
    aud: String,
    iat: u64,
    nbf: u64,
    exp: u64,
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct RefreshTokenCredentialPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    iat: Option<i64>,
    refresh_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_nonce: Option<String>,
    ua_client_id: Option<String>,
    ua_redirect_uri: Option<String>,
    x_client_platform: Option<String>,
    win_ver: Option<String>,
    windows_api_version: Option<String>,
}

#[cfg(feature = "broker")]
impl RefreshTokenCredentialPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(prt: &PrimaryRefreshToken, nonce: Option<&str>) -> Result<Self, MsalError> {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        // When a nonce is provided (from the sso_nonce URL parameter),
        // use it as request_nonce and omit iat.
        // When no nonce is provided (proactive SSO flow), use iat only.
        let (iat, request_nonce) = match nonce {
            Some(n) => (None, Some(n.to_string())),
            None => {
                let iat: i64 = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| MsalError::GeneralFailure(format!("Failed choosing iat: {}", e)))?
                    .as_secs()
                    .try_into()
                    .map_err(|e| {
                        MsalError::GeneralFailure(format!("Failed choosing iat: {}", e))
                    })?;
                (Some(iat), None)
            }
        };
        Ok(RefreshTokenCredentialPayload {
            iat,
            refresh_token: prt.refresh_token.clone(),
            request_nonce,
            ua_client_id: None,
            ua_redirect_uri: None,
            x_client_platform: None,
            win_ver: os_release,
            windows_api_version: Some("2.0.1".to_string()),
        })
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct DeviceCredentialPayload {
    grant_type: String,
    iss: String,
    request_nonce: String,
    ua_client_id: Option<String>,
    ua_redirect_uri: Option<String>,
    x_client_platform: Option<String>,
    win_ver: Option<String>,
    windows_api_version: Option<String>,
}

#[cfg(feature = "broker")]
impl DeviceCredentialPayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(nonce: &str) -> Result<Self, MsalError> {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        Ok(DeviceCredentialPayload {
            grant_type: "device_auth".to_string(),
            iss: "aad:brokerplugin".to_string(),
            request_nonce: nonce.to_string(),
            ua_client_id: None,
            ua_redirect_uri: None,
            x_client_platform: None,
            win_ver: os_release,
            windows_api_version: Some("2.0.1".to_string()),
        })
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct P2PDeviceCertificatePayload {
    client_id: String,
    request_nonce: String,
    win_ver: Option<String>,
    grant_type: String,
    cert_token_use: String,
    csr_type: String,
    csr: String,
    netbios_name: String,
    dns_names: Vec<String>,
}

#[cfg(feature = "broker")]
impl P2PDeviceCertificatePayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(nonce: &str, csr: &str, device_name: &str, dns_names: &[String]) -> Self {
        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };
        P2PDeviceCertificatePayload {
            client_id: BROKER_CLIENT_IDENT.to_string(),
            request_nonce: nonce.to_string(),
            win_ver: os_release,
            grant_type: "device_auth".to_string(),
            cert_token_use: "device_cert".to_string(),
            csr_type: "http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10"
                .to_string(),
            csr: csr.to_string(),
            netbios_name: device_name.to_string(),
            dns_names: dns_names.to_vec(),
        }
    }
}

#[cfg(feature = "broker")]
#[derive(Serialize)]
struct P2PDeviceCertificateHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    /// The broker sends the device certificate as a single base64 string here,
    /// not as the array of certificates specified by RFC 7515. Entra rejects
    /// the request when the standard array form is used, so this must stay a
    /// string.
    x5c: &'a str,
}

#[cfg(feature = "broker")]
#[derive(Serialize)]
struct P2PUserCertificateHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    ctx: &'a str,
}

#[cfg(feature = "broker")]
#[derive(Serialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
struct P2PUserCertificatePayload {
    iss: String,
    grant_type: String,
    aud: String,
    request_nonce: String,
    scope: String,
    refresh_token: String,
    client_id: String,
    cert_token_use: String,
    csr_type: String,
    csr: String,
}

#[cfg(feature = "broker")]
impl P2PUserCertificatePayload {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(prt: &PrimaryRefreshToken, nonce: &str, csr: &str) -> Self {
        P2PUserCertificatePayload {
            iss: "aad:brokerplugin".to_string(),
            grant_type: "refresh_token".to_string(),
            aud: "login.microsoftonline.com".to_string(),
            request_nonce: nonce.to_string(),
            scope: "openid aza ugs".to_string(),
            refresh_token: prt.refresh_token.clone(),
            client_id: BROKER_CLIENT_IDENT.to_string(),
            cert_token_use: "user_cert".to_string(),
            csr_type: "http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10"
                .to_string(),
            csr: csr.to_string(),
        }
    }

    /// Serialize the payload with the refresh token replaced, for logging.
    fn redacted(&self) -> Result<Value, MsalError> {
        let mut value = serde_json::to_value(self).map_err(|e| {
            MsalError::InvalidJson(format!("Failed serializing P2P user payload: {}", e))
        })?;
        value["refresh_token"] = "**********".into();
        Ok(value)
    }
}

#[cfg(feature = "broker")]
#[derive(Deserialize)]
struct P2PCertificateResponse {
    x5c: String,
    x5c_ca: String,
}

#[cfg(feature = "broker")]
#[derive(Debug, Deserialize)]
struct Nonce {
    #[serde(rename = "Nonce")]
    nonce: String,
}

#[cfg(feature = "broker")]
trait Tgt {
    /// Returs the long-term key to decrypt the enc-part field in the AS-REP.
    fn derived_key(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        session_key: &SessionKey,
    ) -> Result<DerivedKey, MsalError>;

    /// Returns the AS-REP
    fn as_rep(&self) -> Result<AuthenticationReply, MsalError>;
}

#[cfg(feature = "broker")]
impl FromStr for StructuredTgt {
    type Err = MsalError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        json_from_str(s).map_err(|e| MsalError::InvalidParse(format!("Failed parsing tgt: {}", e)))
    }
}

#[cfg(feature = "broker")]
#[derive(Default, Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(Eq, PartialEq, Debug))]
pub struct StructuredTgt {
    #[serde(rename = "clientKey")]
    client_key: Option<String>,
    #[serde(rename = "keyType")]
    key_type: u32,
    error: Option<String>,
    #[serde(rename = "messageBuffer")]
    message_buffer: Option<String>,
    pub realm: Option<String>,
    pub sn: Option<String>,
    pub cn: Option<String>,
    #[serde(rename = "sessionKeyType")]
    pub session_key_type: u32,
    #[serde(rename = "accountType")]
    pub account_type: u32,
}

#[cfg(feature = "broker")]
impl Tgt for StructuredTgt {
    fn derived_key(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        session_key: &SessionKey,
    ) -> Result<DerivedKey, MsalError> {
        let client_key = match self.client_key.as_deref() {
            Some(k) => {
                // Check if the client_key is a JWE compact serialization (5 parts separated by dots)
                // or a raw base64-encoded key (no dots)
                if k.contains('.') {
                    // JWE format - decrypt it
                    let jwe = JweCompact::from_str(k)
                        .map_err(|e| MsalError::InvalidParse(format!("{:?}", e)))?;
                    session_key
                        .decipher_tgt_client_key(tpm, transport_key, storage_key, &jwe)
                        .map_err(|e| {
                            MsalError::CryptoFail(format!(
                                "Failed to unwrap the TGT session key: {:?}",
                                e
                            ))
                        })?
                } else {
                    // Raw base64-encoded key - just decode it
                    Zeroizing::new(STANDARD.decode(k).map_err(|e| {
                        MsalError::CryptoFail(format!(
                            "Failed to decode base64 client key: {:?}",
                            e
                        ))
                    })?)
                }
            }
            None => {
                return Err(MsalError::CryptoFail(
                    "TGT client key is missing".to_string(),
                ))
            }
        };

        match self.key_type {
            18 => {
                let Some(k) = aes256::key_from_slice(client_key.as_slice()) else {
                    return Err(MsalError::CryptoFail(
                        "Failed to build AES256 key from client key".to_string(),
                    ));
                };
                let dk = DerivedKey::Aes256CtsHmacSha196 {
                    k,
                    i: 0,
                    s: String::new(),
                    kvno: 1,
                };
                Ok(dk)
            }
            _ => Err(MsalError::CryptoFail(format!(
                "Unexpected TGT session key type {}",
                self.key_type
            ))),
        }
    }

    fn as_rep(&self) -> Result<AuthenticationReply, MsalError> {
        let buf = match self.message_buffer.as_deref() {
            Some(buf) => STANDARD
                .decode(buf)
                .map_err(|e| MsalError::CryptoFail(format!("{:?}", e)))?,
            None => {
                return Err(MsalError::CryptoFail(
                    "TGT message buffer is missing".to_string(),
                ))
            }
        };

        let reply = match KerberosReply::try_from(buf.as_slice()) {
            Ok(r) => r,
            Err(e) => {
                return Err(MsalError::GeneralFailure(format!(
                    "Failed to decode the cloud kerberos reply: {:?}",
                    e
                )));
            }
        };

        match reply {
            KerberosReply::AS(as_rep) => Ok(as_rep),
            _ => Err(MsalError::GeneralFailure(
                "Unexpected kerberos reply message".to_string(),
            )),
        }
    }
}

#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(Eq, PartialEq, Debug))]
struct RawTgt {
    /// Base64 encoded KERB_MESSAGE_BUFFER.
    tgt_message_buffer: String,

    /// Base64 encoded client key (secret). This key is the client secret used
    /// to protect the TGT. In this passwordless scenario, the client secret is
    /// generated by the server as part of each TGT request and then returned to
    /// the client in the response.
    tgt_client_key: String,

    /// The on-premises AD DS key type used for both the client key and the
    /// Kerberos session key included in the KERB_MESSAGE_BUFFER.
    tgt_key_type: u32,
}

#[cfg(feature = "broker")]
impl Tgt for RawTgt {
    fn derived_key(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        session_key: &SessionKey,
    ) -> Result<DerivedKey, MsalError> {
        let jwe = JweCompact::from_str(&self.tgt_client_key)
            .map_err(|e| MsalError::InvalidParse(format!("{:?}", e)))?;
        let long_term_krb_session_key = session_key
            .decipher_tgt_client_key(tpm, transport_key, storage_key, &jwe)
            .map_err(|e| {
                MsalError::CryptoFail(format!("Failed to unwrap the TGT session key: {:?}", e))
            })?;

        let dk = match self.tgt_key_type {
            18 => {
                let Some(k) = aes256::key_from_slice(long_term_krb_session_key.as_slice()) else {
                    return Err(MsalError::CryptoFail(
                        "Failed to build AES256 key from session key".to_string(),
                    ));
                };
                DerivedKey::Aes256CtsHmacSha196 {
                    k,
                    i: 0,
                    s: String::new(),
                    kvno: 1,
                }
            }
            _ => {
                return Err(MsalError::CryptoFail(format!(
                    "Unexpected TGT session key type {}",
                    self.tgt_key_type
                )));
            }
        };
        Ok(dk)
    }

    fn as_rep(&self) -> Result<AuthenticationReply, MsalError> {
        let buf = STANDARD
            .decode(&self.tgt_message_buffer)
            .map_err(|e| MsalError::CryptoFail(format!("{:?}", e)))?;

        let reply = match KerberosReply::try_from(buf.as_slice()) {
            Ok(r) => r,
            Err(e) => {
                return Err(MsalError::GeneralFailure(format!(
                    "Failed to decode the cloud kerberos reply: {:?}",
                    e
                )));
            }
        };

        match reply {
            KerberosReply::AS(as_rep) => Ok(as_rep),
            _ => Err(MsalError::GeneralFailure(
                "Unexpected kerberos reply message".to_string(),
            )),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(Eq, PartialEq, Debug))]
enum OnPremTgt {
    /// `{ "tgt_message_buffer": "...", "tgt_client_key": "...", "tgt_key_type": 18 }`
    Raw(RawTgt),
    /// `{ "tgt_ad": { ... } }`
    Structured {
        tgt_ad: StructuredTgt,
    },
    Absent,
}

impl Serialize for OnPremTgt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            // Raw is itself a struct with 3 fields -> emit them inline
            OnPremTgt::Raw(raw) => {
                let mut m = serializer.serialize_map(Some(3))?;
                m.serialize_entry("tgt_message_buffer", &raw.tgt_message_buffer)?;
                m.serialize_entry("tgt_client_key", &raw.tgt_client_key)?;
                m.serialize_entry("tgt_key_type", &raw.tgt_key_type)?;
                m.end()
            }
            OnPremTgt::Structured { tgt_ad } => {
                let mut m = serializer.serialize_map(Some(1))?;
                m.serialize_entry("tgt_ad", tgt_ad)?;
                m.end()
            }
            // emit nothing at all
            OnPremTgt::Absent => serializer.serialize_map(Some(0))?.end(),
        }
    }
}

impl<'de> Deserialize<'de> for OnPremTgt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;

        impl<'de> Visitor<'de> for V {
            type Value = OnPremTgt;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("on-prem TGT fields (raw or structured)")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut tgt_message_buffer = None;
                let mut tgt_client_key = None;
                let mut tgt_key_type = None;
                let mut tgt_ad: Option<StructuredTgt> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "tgt_message_buffer" => tgt_message_buffer = Some(map.next_value()?),
                        "tgt_client_key" => tgt_client_key = Some(map.next_value()?),
                        "tgt_key_type" => tgt_key_type = Some(map.next_value()?),
                        "tgt_ad" => {
                            let value: Value = map.next_value()?;
                            tgt_ad = Some(match value {
                                Value::String(value) => {
                                    StructuredTgt::from_str(&value).map_err(de::Error::custom)?
                                }
                                value => {
                                    serde_json::from_value(value).map_err(de::Error::custom)?
                                }
                            });
                        }
                        // critical: other flattened/sibling fields land here
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                match (tgt_ad, tgt_message_buffer, tgt_client_key, tgt_key_type) {
                    (Some(tgt_ad), None, None, None) => Ok(OnPremTgt::Structured { tgt_ad }),
                    (None, Some(buf), Some(key), Some(kt)) => Ok(OnPremTgt::Raw(RawTgt {
                        tgt_message_buffer: buf,
                        tgt_client_key: key,
                        tgt_key_type: kt,
                    })),
                    (None, None, None, None) => Ok(OnPremTgt::Absent),
                    _ => Err(de::Error::custom(
                        "on-prem TGT is a mix of raw and structured, or is incomplete",
                    )),
                }
            }
        }

        deserializer.deserialize_map(V)
    }
}

#[cfg(feature = "broker")]
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(test, derive(Debug, Eq, PartialEq))]
struct PrimaryRefreshToken {
    token_type: String,
    expires_in: String,
    ext_expires_in: String,
    expires_on: String,
    refresh_token: String,
    refresh_token_expires_in: u64,
    session_key_jwe: Option<String>,
    #[serde(deserialize_with = "decode_string_or_struct")]
    #[zeroize(skip)]
    id_token: IdToken,
    #[serde(deserialize_with = "decode_string_or_struct", default)]
    #[zeroize(skip)]
    client_info: ClientInfo,
    device_tenant_id: Option<String>,
    #[serde(flatten)]
    tgt_on_prem: OnPremTgt,
    #[serde(deserialize_with = "decode_string_or_struct", default)]
    tgt_cloud: StructuredTgt,
    kerberos_top_level_names: Option<String>,
}

#[cfg(feature = "broker")]
impl PrimaryRefreshToken {
    fn name(&self) -> String {
        self.id_token.name.clone()
    }

    fn spn(&self) -> Result<String, MsalError> {
        match &self.id_token.preferred_username {
            Some(spn) => Ok(spn.to_string()),
            None => Err(MsalError::GeneralFailure(
                "No spn available for PRT".to_string(),
            )),
        }
    }

    fn uuid(&self) -> Result<Uuid, MsalError> {
        Uuid::parse_str(&self.id_token.oid).map_err(|e| MsalError::InvalidParse(format!("{}", e)))
    }

    fn session_key(&self) -> Result<SessionKey, MsalError> {
        match &self.session_key_jwe {
            Some(session_key_jwe) => SessionKey::new(session_key_jwe),
            None => Err(MsalError::CryptoFail("session_key_jwe missing".to_string())),
        }
    }

    fn clone_session_key(&self, new_prt: &mut PrimaryRefreshToken) {
        new_prt.session_key_jwe.clone_from(&self.session_key_jwe);
    }

    fn is_expired(&self) -> bool {
        match self.expires_on.parse::<u64>() {
            Ok(expiry_ts) => match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(now) => {
                    let now = now.as_secs();
                    now >= expiry_ts
                }
                Err(_) => true,
            },
            Err(e) => {
                error!(?e, "Failed parsing PRT expires_on '{}'", self.expires_on);
                true
            }
        }
    }
}

#[cfg(feature = "broker")]
struct SessionKey {
    session_key_jwe: JweCompact,
}

#[cfg(feature = "broker")]
impl SessionKey {
    #[tracing::instrument(level = "debug", skip_all)]
    fn new(session_key_jwe: &str) -> Result<Self, MsalError> {
        Ok(SessionKey {
            session_key_jwe: JweCompact::from_str(session_key_jwe)
                .map_err(|e| MsalError::InvalidParse(format!("Failed parsing jwe: {}", e)))?,
        })
    }

    fn decipher_prt_v2(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        jwe: &JweCompact,
    ) -> Result<Jwe, MsalError> {
        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = MsOapxbcSessionKey::complete_tpm_rsa_oaep_key_agreement(
            tpm,
            storage_key,
            transport_key,
            &self.session_key_jwe,
        )
        .map_err(|e| MsalError::CryptoFail(format!("Unable to decipher session_key_jwe: {}", e)))?;
        session_key
            .decipher_prt_v2(tpm, storage_key, jwe)
            .map_err(|e| MsalError::CryptoFail(format!("Failed to decipher Jwe: {}", e)))
    }

    fn decipher_prt_v3(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        jwe: &JweCompact,
    ) -> Result<Jwe, MsalError> {
        if jwe.get_alg_enc() != (JweAlg::DIRECT, JweEnc::A256GCM) {
            return Err(MsalError::CryptoFail(
                "PRT protocol v3 requires a dir/A256GCM response".to_string(),
            ));
        }
        let context =
            jwe.header().ctx.as_deref().ok_or_else(|| {
                MsalError::Missing("PRT protocol v3 response context".to_string())
            })?;
        let context = STANDARD.decode(context).map_err(|e| {
            MsalError::InvalidBase64(format!("Invalid PRT response context: {}", e))
        })?;
        let derived_key = self.derive_key(tpm, transport_key, storage_key, &context)?;
        let sealed_session_key = tpm
            .seal_data(storage_key, derived_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed sealing PRT response key: {:?}", e)))?;

        // v3 authenticates AES-GCM with the context-derived key, not v2's CBC decoder.
        MsOapxbcSessionKey::A256GCM { sealed_session_key }
            .decipher(tpm, storage_key, jwe)
            .map_err(|e| {
                MsalError::CryptoFail(format!("Failed to decipher PRT v3 response: {}", e))
            })
    }

    fn derive_key(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, MsalError> {
        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);
        let session_key = MsOapxbcSessionKey::complete_tpm_rsa_oaep_key_agreement(
            tpm,
            storage_key,
            transport_key,
            &self.session_key_jwe,
        )
        .map_err(|e| MsalError::CryptoFail(format!("Unable to decipher session_key_jwe: {}", e)))?;
        let MsOapxbcSessionKey::A256GCM { sealed_session_key } = session_key;
        let session_key = tpm
            .unseal_data(storage_key, &sealed_session_key)
            .map_err(|e| {
                MsalError::TPMFail(format!("Failed unsealing PRT session key: {:?}", e))
            })?;
        crypto_glue::nist_sp800_108_kdf_hmac_sha256::derive_key_aes256(
            &session_key,
            b"AzureAD-SecureConversation",
            context,
        )
        .ok_or_else(|| MsalError::CryptoFail("Failed deriving PRT session key".to_string()))
    }

    #[allow(dead_code)]
    fn decipher_tgt_client_key(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        jwe: &JweCompact,
    ) -> Result<Zeroizing<Vec<u8>>, MsalError> {
        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = MsOapxbcSessionKey::complete_tpm_rsa_oaep_key_agreement(
            tpm,
            prt_storage_key,
            transport_key,
            &self.session_key_jwe,
        )
        .map_err(|e| MsalError::CryptoFail(format!("Unable to decipher session_key_jwe: {}", e)))?;
        match session_key.decipher_prt_v2(tpm, prt_storage_key, jwe) {
            Ok(decrypted) => Ok(Zeroizing::new(decrypted.payload().to_vec())),
            Err(JwtError::OpenSSLError) => match session_key.decipher(tpm, prt_storage_key, jwe) {
                Ok(decrypted) => Ok(Zeroizing::new(decrypted.payload().to_vec())),
                Err(e) => Err(MsalError::CryptoFail(format!(
                    "Failed to decipher Jwe: {}",
                    e
                ))),
            },
            Err(e) => Err(MsalError::CryptoFail(format!(
                "Failed to decipher Jwe: {}",
                e
            ))),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn sign<V: JwsSignable>(
        &self,
        tpm: &mut BoxedDynTpm,
        transport_key: &MsOapxbcRsaKey,
        storage_key: &StorageKey,
        jws: &V,
    ) -> Result<V::Signed, MsalError> {
        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = MsOapxbcSessionKey::complete_tpm_rsa_oaep_key_agreement(
            tpm,
            storage_key,
            transport_key,
            &self.session_key_jwe,
        )
        .map_err(|e| MsalError::CryptoFail(format!("Unable to decipher session_key_jwe: {}", e)))?;

        session_key
            .sign(tpm, storage_key, jws)
            .map_err(|e| MsalError::CryptoFail(format!("Failed signing jwk: {}", e)))
    }
}

/// Determines whether passwordless security key authentication should be
/// attempted (physical USB FIDO2 key).
///
/// Attempts whenever any FIDO method is registered for the user
/// (FidoParams present in GetCredentialType). The actual key matching
/// happens via the allow list at the WebAuthn level.
pub(crate) fn should_attempt_passwordless_security_key(
    options: &[AuthOption],
    has_fido_params: bool,
) -> bool {
    let enabled = options.contains(&AuthOption::PasswordlessSecurityKey)
        || options.contains(&AuthOption::PasswordlessFido);
    if !enabled {
        debug!("passwordless_security_key: skipped (not enabled in config)");
        return false;
    }
    if !has_fido_params {
        debug!("passwordless_security_key: skipped (no FIDO params from GetCredentialType)");
        return false;
    }
    debug!("passwordless_security_key: user has FIDO params, attempting");
    true
}

/// Determines whether passwordless QR/Bluetooth (caBLE hybrid transport)
/// authentication should be attempted.
///
/// Uses `has_cross_device_capable_passkey` from GetCredentialType to
/// determine if the user has a cross-device passkey. No Graph permission
/// required. Bluetooth hardware availability is checked at runtime in the
/// PAM layer, not here.
pub(crate) fn should_attempt_passwordless_qr_bluetooth(
    options: &[AuthOption],
    has_fido_params: bool,
    user_has_any_cross_device_fido: bool,
) -> bool {
    if !options.contains(&AuthOption::PasswordlessQrBluetooth) {
        debug!("passwordless_qr_bluetooth: skipped (not enabled in config)");
        return false;
    }
    if !has_fido_params {
        debug!("passwordless_qr_bluetooth: skipped (no FIDO params from GetCredentialType)");
        return false;
    }
    if !user_has_any_cross_device_fido {
        debug!("passwordless_qr_bluetooth: skipped (user has no cross-device passkey)");
        return false;
    }
    debug!("passwordless_qr_bluetooth: user has cross-device passkey, attempting");
    true
}

#[repr(C)]
#[derive(PartialEq)]
pub enum AuthOption {
    Fido,
    Passwordless,
    PasswordlessFido,
    PasswordlessSecurityKey,
    PasswordlessQrBluetooth,
    NoDAGFallback,
    /// Demand ngcmfa in the amr_values, which forces MFA authentication.
    /// This should be used for remote connections (SSH) where we want to ensure
    /// MFA is enforced. For local terminal authentication (GDM, etc.), this
    /// should NOT be set - let the natural passwordless auth flow happen without
    /// prematurely triggering MFA notifications.
    #[cfg(feature = "optional_mfa")]
    ForceMFA,
    /// Indicates this is a remote session (e.g., SSH). When set, if the user
    /// has not enrolled in MFA, authentication will be denied rather than
    /// falling back to DAG. Users must enroll in MFA before remote
    /// authentication is permitted.
    #[cfg(feature = "optional_mfa")]
    RemoteSession,
    /// Use the Microsoft Intune service principal for enrollment authentication.
    ///
    /// This allows Conditional Access exclusions for Microsoft Intune to apply.
    /// Without this option, enrollment authentication uses the Device
    /// Registration Service resource.
    IntuneEnable,
}

#[cfg(feature = "broker")]
fn device_enrollment_resource(options: &[AuthOption]) -> &'static str {
    if options.contains(&AuthOption::IntuneEnable) {
        // Use the Intune service principal as the resource for the initial
        // auth config request. This avoids Conditional Access policies that
        // block access to enrollment.manage.microsoft.com from non-compliant
        // devices, since CA exclusions for "Microsoft Intune" and "Microsoft
        // Intune Company Portal for Linux" will match this resource+client
        // combination. This app id is documented at:
        // https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership
        INTUNE_RESOURCE
    } else {
        DRS_RESOURCE
    }
}

#[cfg(feature = "ipvers")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

pub(crate) struct ClientApplication {
    pub(crate) client: Client,
    pub(crate) client_id: String,
    authority: RwLock<String>,
    jar: Arc<CookieStoreMutex>,
    #[cfg(feature = "ipvers")]
    pub(crate) ip_version: Vec<IpVersion>,
    #[cfg(feature = "set_timeout")]
    pub(crate) timeout: Duration,
}

impl ClientApplication {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        client_id: &str,
        authority: Option<&str>,
        #[cfg(feature = "set_timeout")] timeout: Duration,
        #[cfg(feature = "ipvers")] ip_version: &[IpVersion],
    ) -> Result<Self, MsalError> {
        let jar = Arc::new(CookieStoreMutex::new(CookieStore::default()));

        #[cfg(feature = "set_timeout")]
        let (timeout, connect_timeout) = { (timeout, min(timeout / 2, Duration::from_secs(3))) };
        #[cfg(not(feature = "set_timeout"))]
        let (timeout, connect_timeout) = (Duration::from_secs(3), Duration::from_secs(1));

        #[allow(unused_mut)]
        let mut builder = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .redirect(Policy::none())
            .cookie_provider(jar.clone());

        #[cfg(feature = "proxyable")]
        {
            if let Some(proxy_var) = std::env::var("HTTPS_PROXY")
                .ok()
                .or_else(|| std::env::var("ALL_PROXY").ok())
            {
                let proxy = Proxy::https(proxy_var)
                    .map_err(|e| MsalError::GeneralFailure(format!("{:?}", e)))?;
                builder = builder.proxy(proxy).danger_accept_invalid_certs(true);
            }
        }

        #[cfg(feature = "ipvers")]
        {
            let has_v4 = ip_version.contains(&IpVersion::V4);
            let has_v6 = ip_version.contains(&IpVersion::V6);
            if has_v4 && !has_v6 {
                builder =
                    builder.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            } else if !has_v4 && has_v6 {
                builder =
                    builder.local_address(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
            }
        }

        let client = builder
            .build()
            .map_err(|e| MsalError::RequestFailed(format!("{}", e)))?;

        Ok(ClientApplication {
            client,
            client_id: client_id.to_string(),
            authority: RwLock::new(match authority {
                Some(authority) => authority.to_string(),
                None => "https://login.microsoftonline.com/common".to_string(),
            }),
            jar,
            #[cfg(feature = "ipvers")]
            ip_version: ip_version.to_vec(),
            #[cfg(feature = "set_timeout")]
            timeout,
        })
    }

    pub(crate) fn clear_cookies(&self) {
        match self.jar.lock() {
            Ok(mut jar) => jar.clear(),
            Err(e) => error!("Failed to clear cookies: {:?}", e),
        }
    }

    pub(crate) fn authority(&self) -> Result<String, MsalError> {
        self.authority
            .read()
            .map_err(|e| {
                MsalError::GeneralFailure(format!(
                    "Failed to lock authority URL for reading: {:?}",
                    e
                ))
            })
            .map(|authority| authority.clone())
    }

    pub(crate) fn set_authority(&self, new_authority: &str) -> Result<(), MsalError> {
        self.authority
            .write()
            .map_err(|e| {
                MsalError::GeneralFailure(format!(
                    "Failed to acquire authority write lock: {:?}",
                    e
                ))
            })
            .map(|mut auth| *auth = new_authority.to_string())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_token_by_username_password(
        &self,
        username: &str,
        password: &str,
        scopes: Vec<&str>,
    ) -> Result<UserToken, MsalError> {
        let mut all_scopes = vec!["openid", "profile", "offline_access"];
        all_scopes.extend(scopes);
        let scopes_str = all_scopes.join(" ");

        let params = [
            ("client_id", self.client_id.as_str()),
            ("scope", &scopes_str),
            ("username", username),
            ("password", password),
            ("grant_type", "password"),
            ("client_info", "1"),
        ];

        let resp = self
            .client
            .post(format!("{}/oauth2/v2.0/token", self.authority()?))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
    ) -> Result<UserToken, MsalError> {
        let mut all_scopes = vec!["openid", "profile", "offline_access"];
        all_scopes.extend(scopes);
        let scopes_str = all_scopes.join(" ");

        let params = [
            ("client_id", self.client_id.as_str()),
            ("scope", &scopes_str),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_info", "1"),
        ];

        let resp = self
            .client
            .post(format!("{}/oauth2/v2.0/token", self.authority()?))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    fn get_auth_redirect_uri(&self, client_id: Option<&str>, resource: Option<&str>) -> String {
        let client_id = client_id.unwrap_or(self.client_id.as_str());
        let resource = resource.unwrap_or("");

        match client_id {
            "1fec8e78-bce4-4aaf-ab1b-5451cc387264" => {
                "https://login.microsoftonline.com/common/oauth2/nativeclient".to_string()
            },
            "9bc3ab49-b65d-410a-85ad-de819febfddc" => {
                "https://oauth.spops.microsoft.com/".to_string()
            },
            "c44b4083-3bb0-49c1-b47d-974e53cbdf3c" => {
                "https://portal.azure.com/signin/index/?feature.prefetchtokens=true&feature.showservicehealthalerts=true&feature.usemsallogin=true".to_string()
            },
            "0000000c-0000-0000-c000-000000000000" => {
                "https://account.activedirectory.windowsazure.com/".to_string()
            },
            "19db86c3-b2b9-44cc-b339-36da233a3be2" => {
                "https://mysignins.microsoft.com".to_string()
            },
            "29d9ed98-a469-4536-ade2-f981bc1d605e" => {
                if resource.contains("enrollment.manage.microsoft.com") {
                    "ms-aadj-redir://auth/drs".to_string()
                } else {
                    "msauth://Microsoft.AAD.BrokerPlugin".to_string()
                }
            },
            "b743a22d-6705-4147-8670-d92fa515ee2b" => {
                "companyportal://com.microsoft.CompanyPortal".to_string()
            }
            "d3590ed6-52b3-4102-aeff-aad2292ab01c" => {
                "ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c".to_string()
            },
            "0c1307d4-29d6-4389-a11c-5cbe7f65d7fa" => {
                "https://azureapp".to_string()
            },
            "33be1cef-03fb-444b-8fd3-08ca1b4d803f" => {
                "https://admin.onedrive.com/".to_string()
            },
            "ab9b8c07-8f02-4f72-87fa-80105867a763" => {
                "https://login.windows.net/common/oauth2/nativeclient".to_string()
            },
            "3d5cffa9-04da-4657-8cab-c7f074657cad" => {
                "http://localhost/m365/commerce".to_string()
            },
            "4990cffe-04e8-4e8b-808a-1175604b879f" => {
                "https://partner.microsoft.com/aad/authPostGateway".to_string()
            },
            "fb78d390-0c51-40cd-8e17-fdbfab77341b" |
            "fdd7719f-d61e-4592-b501-793734eb8a0e" |
            "a0c73c16-a7e3-4564-9a95-2bdf47383716" => {
                "https://login.microsoftonline.com/common/oauth2/nativeclient".to_string()
            },
            "3b511579-5e00-46e1-a89e-a6f0870e2f5a" => {
                "https://windows365.microsoft.com/signin-oidc".to_string()
            },
            "08e18876-6177-487e-b8b5-cf950c1e598c" => {
                "https://*-admin.sharepoint.com/_forms/spfxsinglesignon.aspx".to_string()
            },
            "dd762716-544d-4aeb-a526-687b73838a22" => {
                "ms-appx-web://microsoft.aad.brokerplugin/dd762716-544d-4aeb-a526-687b73838a22".to_string()
            },
            "4765445b-32c6-49b0-83e6-1d93765276ca" => {
                "https://www.office.com/landingv2".to_string()
            },
            _ => {
                "https://login.microsoftonline.com/common/oauth2/nativeclient".to_string()
            },
        }
    }
}

#[derive(Clone)]
pub struct AuthInit {
    auth_config: AuthConfig,
    cred_type: CredType,
}

impl AuthInit {
    /// Whether the user exists in the directory
    ///
    /// Legacy/best-effort API. If the GetCredentialType response indicates a
    /// transient lookup failure, log it and preserve the historical 'error
    /// indicates non-existence' behavior.
    #[deprecated(
        since = "0.8.25",
        note = "use AuthInit::try_exists() to distinguish nonexistent accounts from transient Entra ID lookup failures"
    )]
    pub fn exists(&self) -> bool {
        match self.cred_type.account_exists() {
            Ok(exists) => exists,
            Err(err) => {
                warn!("Unable to determine account existence from GetCredentialType: {err:?}");
                false
            }
        }
    }

    /// Checked account-existence result for callers that need to distinguish
    /// nonexistent users from transient Entra ID lookup failures.
    pub fn try_exists(&self) -> Result<bool, MsalError> {
        self.cred_type.account_exists()
    }

    pub fn is_personal_account(&self) -> bool {
        self.cred_type.is_personal_account()
    }

    /// Whether passwordless authentication was negotiated
    pub fn passwordless(&self) -> bool {
        // Just list whether any passwordless type is possible to negotiate. If
        // we attempt to pick the preferred method, that method might not even
        // be enabled or possible (facepalm MS).
        // If it's a personal account, we skip the password prompt since we have
        // to perform a DAG anyway.
        self.cred_type.credentials.has_access_pass.unwrap_or(false)
            || (self.cred_type.credentials.has_remote_ngc.unwrap_or(false)
                && self.cred_type.credentials.remote_ngc_params.is_some())
            || (self.cred_type.credentials.has_fido.unwrap_or(false)
                && self.cred_type.credentials.fido_params.is_some())
            || self.cred_type.is_personal_account()
    }
}

#[cfg(feature = "changepassword")]
#[derive(Deserialize)]
struct SsprResponse {
    #[serde(rename = "IsJobPending")]
    is_job_pending: bool,
    #[serde(rename = "Ctx")]
    ctx: String,
    #[serde(rename = "FlowToken")]
    flow_token: String,
    #[serde(rename = "CoupledDataCenter")]
    coupled_data_center: String,
    #[serde(rename = "CoupledScaleUnit")]
    coupled_scale_unit: String,
    #[serde(rename = "ErrorMessage")]
    error_message: Option<String>,
}

pub struct PublicClientApplication {
    app: ClientApplication,
}

impl PublicClientApplication {
    /// Create an instance of an application.
    ///
    /// # Arguments
    ///
    /// * `client_id` - Your app has a client_id after you register it on
    ///   AAD.
    ///
    /// * `authority` - A URL that identifies a token authority. It should
    ///   be of the format <https://login.microsoftonline.com/your_tenant> By
    ///   default, we will use <https://login.microsoftonline.com/common>.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        client_id: &str,
        authority: Option<&str>,
        #[cfg(feature = "set_timeout")] timeout: Duration,
        #[cfg(feature = "ipvers")] ip_version: &[IpVersion],
    ) -> Result<Self, MsalError> {
        Ok(PublicClientApplication {
            app: ClientApplication::new(
                client_id,
                authority,
                #[cfg(feature = "set_timeout")]
                timeout,
                #[cfg(feature = "ipvers")]
                ip_version,
            )?,
        })
    }

    fn client(&self) -> &Client {
        &self.app.client
    }

    fn client_id(&self) -> &str {
        &self.app.client_id
    }

    /// Clears all cookies stored in the internal cookie jar
    ///
    /// This forcibly removes all session and persistent cookies
    /// currently held by the HTTP client. Useful for resetting
    /// authentication state or periodically cycling cookies to
    /// avoid issues with long-lived sessions.
    ///
    /// # Remarks
    ///
    /// This function does not return an error on failure, but will
    /// log an error message if the internal cookie store cannot be
    /// locked.
    pub fn clear_cookies(&self) {
        self.app.clear_cookies()
    }

    fn authority(&self) -> Result<String, MsalError> {
        self.app.authority()
    }

    /// Changes the authority url set at initialization time
    ///
    /// # Arguments
    ///
    /// * `new_authority` - The new authority url to be used when communicating
    ///   with Entra Id.
    ///
    /// # Returns
    /// * Failure: An MsalError, indicating the failure.
    pub fn set_authority(&self, new_authority: &str) -> Result<(), MsalError> {
        self.app.set_authority(new_authority)
    }

    /// Gets a token for a given resource via user credentials.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_username_password(
        &self,
        username: &str,
        password: &str,
        scopes: Vec<&str>,
    ) -> Result<UserToken, MsalError> {
        self.app
            .acquire_token_by_username_password(username, password, scopes)
            .await
    }

    /// Acquire token(s) based on a refresh token (RT) obtained from elsewhere.
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - The old refresh token, as a string.
    ///
    /// * `scopes` - The scopes associated with this old RT.
    ///
    /// # Returns
    ///
    /// * Success: A UserToken, which means migration was successful.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
    ) -> Result<UserToken, MsalError> {
        self.app
            .acquire_token_by_refresh_token(refresh_token, scopes)
            .await
    }

    /// Initiate an OAuth 2.0 authorization code flow with PKCE.
    ///
    /// This returns the authentication URL and flow state. The caller is
    /// responsible for opening or presenting the URL and capturing the final
    /// redirect URI.
    ///
    /// # Arguments
    ///
    /// * `scopes` - Scopes requested to access a protected API.
    /// * `redirect_uri` - A redirect URI registered for the application.
    ///
    /// # Returns
    ///
    /// * Success: An AuthorizationCodePkceFlow containing the authentication URL.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn initiate_authorization_code_pkce_flow(
        &self,
        scopes: Vec<&str>,
        redirect_uri: &str,
    ) -> Result<AuthorizationCodePkceFlow, MsalError> {
        if redirect_uri.trim().is_empty() {
            return Err(MsalError::ConfigError(
                "redirect_uri must not be empty".to_string(),
            ));
        }

        let mut all_scopes = vec!["openid", "profile", "offline_access"];
        all_scopes.extend(scopes);
        let scope = all_scopes.join(" ");
        let code_verifier = generate_base64url_random(32)?;
        let code_challenge = pkce_code_challenge(&code_verifier);
        let state = generate_base64url_random(32)?;

        let url = Url::parse_with_params(
            &format!("{}/oauth2/v2.0/authorize", self.authority()?),
            [
                ("client_id", self.client_id()),
                ("response_type", "code"),
                ("redirect_uri", redirect_uri),
                ("response_mode", "query"),
                ("scope", &scope),
                ("state", &state),
                ("code_challenge", &code_challenge),
                ("code_challenge_method", "S256"),
            ],
        )
        .map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;

        Ok(AuthorizationCodePkceFlow {
            auth_url: url.to_string(),
            redirect_uri: redirect_uri.to_string(),
            state,
            scope,
            code_verifier,
        })
    }

    /// Exchange a captured authorization-code redirect for a token.
    ///
    /// The supplied `redirect_url` should be the full URI received by the
    /// caller after the user-agent redirects back to the registered redirect
    /// URI. This function parses the authorization code, validates `state`,
    /// and submits the PKCE verifier.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_authorization_code_pkce_flow(
        &self,
        flow: &AuthorizationCodePkceFlow,
        redirect_url: &str,
    ) -> Result<UserToken, MsalError> {
        let url =
            Url::parse(redirect_url).map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();

        if let Some(error) = params.get("error") {
            return Err(MsalError::AcquireTokenFailed(ErrorResponse {
                error: error.clone(),
                error_description: params.get("error_description").cloned().unwrap_or_default(),
                suberror: params.get("suberror").cloned(),
                error_codes: Vec::new(),
            }));
        }

        let returned_state = params
            .get("state")
            .ok_or_else(|| MsalError::InvalidParse("state missing from redirect".to_string()))?;
        if returned_state != &flow.state {
            return Err(MsalError::InvalidParse(
                "state returned by redirect does not match the PKCE flow".to_string(),
            ));
        }

        let code = params
            .get("code")
            .ok_or_else(|| MsalError::InvalidParse("code missing from redirect".to_string()))?;

        let form = self.authorization_code_pkce_token_form(flow, code);

        let resp = self
            .client()
            .post(format!("{}/oauth2/v2.0/token", self.authority()?))
            .header(header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    fn authorization_code_pkce_token_form<'a>(
        &'a self,
        flow: &'a AuthorizationCodePkceFlow,
        code: &'a str,
    ) -> [(&'static str, &'a str); 7] {
        [
            ("client_id", self.client_id()),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", flow.redirect_uri.as_str()),
            ("scope", flow.scope.as_str()),
            ("code_verifier", flow.code_verifier.as_str()),
            ("client_info", "1"),
        ]
    }

    /// Initiate a Device Flow instance, which will be used in
    /// acquire_token_by_device_flow.
    ///
    /// # Arguments
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// # Returns
    ///
    /// * Success: A DeviceAuthorizationResponse containing a user_code key,
    ///   among others
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn initiate_device_flow(
        &self,
        scopes: Vec<&str>,
    ) -> Result<DeviceAuthorizationResponse, MsalError> {
        let mut all_scopes = vec!["openid", "profile", "offline_access"];
        all_scopes.extend(scopes);
        let scopes_str = all_scopes.join(" ");

        let params = [("client_id", self.client_id()), ("scope", &scopes_str)];

        let resp = self
            .client()
            .post(format!("{}/oauth2/v2.0/devicecode", self.authority()?))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: DeviceAuthorizationResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(json_resp)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn initiate_personal_device_flow(
        &self,
        scopes: Vec<&str>,
    ) -> Result<DeviceAuthorizationResponse, MsalError> {
        let mut all_scopes = vec!["openid", "profile", "offline_access"];
        all_scopes.extend(scopes);
        let scopes_str = all_scopes.join(" ");

        let params = [("client_id", self.client_id()), ("scope", &scopes_str)];

        let resp = self
            .client()
            .post("https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: DeviceAuthorizationResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(json_resp)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    /// Obtain token by a device flow object, with customizable polling effect.
    ///
    /// # Arguments
    ///
    /// * `flow` - A DeviceAuthorizationResponse previously generated by
    ///   initiate_device_flow.
    ///
    /// # Returns
    ///
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_device_flow(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> Result<UserToken, MsalError> {
        let params = [
            ("client_id", self.client_id()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &flow.device_code),
        ];

        let resp = self
            .client()
            .post(format!("{}/oauth2/v2.0/token", self.authority()?))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_token_by_personal_device_flow(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> Result<UserToken, MsalError> {
        let params = [
            ("client_id", self.client_id()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", &flow.device_code),
        ];

        let resp = self
            .client()
            .post("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[allow(unused_variables)]
    #[tracing::instrument(level = "debug", skip_all)]
    fn parse_auth_config(
        &self,
        text: &str,
        initial: bool,
        password_change: bool,
    ) -> Result<AuthConfig, MsalError> {
        let document = Html::parse_document(text);
        for script in
            document.select(&Selector::parse("script").map_err(|e| {
                MsalError::GeneralFailure(format!("Failed parsing auth config: {}", e))
            })?)
        {
            let text = script.inner_html();
            if let Some(config_index) = text.find(r"$Config=") {
                let sconfig = &text[config_index + 8..];
                if let Some(end_index) = sconfig.rfind(r"//]]&gt;") {
                    let config = &sconfig[..end_index - 2];
                    let auth_config: AuthConfig = json_from_str(config).map_err(|e| {
                        MsalError::InvalidJson(format!("Failed parsing auth config: {}", e))
                    })?;
                    // MS always throws errors when we're just setting up the
                    // *initial* authorize. MS then ignores them, so shall we.
                    if !initial {
                        let error_code = match auth_config.error_code {
                            Some(ref error_code) => {
                                Some(error_code.parse::<u32>().map_err(|e| {
                                    MsalError::InvalidParse(format!(
                                        "error_code {}: {:?}",
                                        error_code, e
                                    ))
                                })?)
                            }
                            None => auth_config.error_code2,
                        };
                        if let Some(error_code) = error_code {
                            let description =
                                auth_config.err_txt.or(auth_config.service_exception_msg);

                            // Check to see if we can get the failure message
                            if let Some(err_txt) = description.clone() {
                                if !err_txt.is_empty() {
                                    error!("{}", err_txt);
                                }
                            }

                            // AADSTS50203: User has not registered the authenticator app
                            if error_code == 50203 {
                                if let Some(url_skip_mfa_registration) =
                                    auth_config.url_skip_mfa_registration
                                {
                                    return Err(MsalError::SkipMfaRegistration(
                                        url_skip_mfa_registration,
                                        auth_config.sft,
                                        auth_config.canary,
                                    ));
                                }
                            }
                            return Err(MsalError::AADSTSError(AADSTSError::new(
                                error_code,
                                description,
                            )));
                        }
                    }
                    #[cfg(feature = "changepassword")]
                    if !password_change {
                        if let Some(ref pgid) = auth_config.pgid {
                            if pgid == "ConvergedChangePassword" {
                                return Err(MsalError::ChangePassword);
                            }
                        }
                    }
                    if let Some(ref pgid) = auth_config.pgid {
                        if pgid == "ConvergedConsent" {
                            return Err(MsalError::ConsentRequested(
                                "The client application requires additional consent to proceed."
                                    .to_string(),
                            ));
                        }
                    }
                    return Ok(auth_config);
                }
            }
        }
        Err(MsalError::GeneralFailure(
            "Auth config was not found".to_string(),
        ))
    }

    /// Change the password for an Entra Id user.
    ///
    /// This function allows changing the password for an Entra Id user. It
    /// requires the current username and password to validate the user's
    /// identity before updating the password.
    ///
    /// # Arguments
    ///
    /// * `username` - The username associated with the account for which the
    ///   password is being changed.
    /// * `password` - The current password for the account.
    /// * `new_password` - The new password that will replace the current
    ///   password.
    ///
    /// # Returns
    ///
    /// * Success: An empty Ok result indicating the password has been changed
    ///   successfully.
    /// * Failure: An MsalError, indicating problems such as authentication
    ///   failures or password complexity requirements not met.
    #[cfg(feature = "changepassword")]
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn handle_password_change(
        &self,
        username: &str,
        password: &str,
        new_password: &str,
    ) -> Result<(), MsalError> {
        let request_id = Uuid::new_v4().to_string();
        let auth_config = self
            .request_auth_config_internal(vec![], &request_id, None, false)
            .await?;
        let ctx = auth_config
            .sctx
            .clone()
            .ok_or(MsalError::GeneralFailure("ctx is missing".to_string()))?;
        let flow_token = auth_config
            .sft
            .clone()
            .ok_or(MsalError::GeneralFailure("sft is missing".to_string()))?;

        let params = vec![
            ("login", username),
            ("passwd", password),
            ("ctx", &ctx),
            ("flowToken", &flow_token),
            ("canary", &auth_config.canary),
            ("client_id", self.client_id()),
            ("client-request-id", &request_id),
        ];
        let auth_config = self
            .handle_auth_config_req_internal(&params, &auth_config, &[], true)
            .await?;

        let payload = json!({
            "Ctx": &auth_config
                    .sctx
                    .ok_or(MsalError::GeneralFailure("ctx is missing".to_string()))?,
            "FlowToken": &auth_config
                    .sft
                    .ok_or(MsalError::GeneralFailure("sft is missing".to_string()))?,
            "OldPassword": password,
            "NewPassword": new_password,
        });

        let url_async_sspr_begin = match &auth_config.url_async_sspr_begin {
            Some(url_async_sspr_begin) => url_async_sspr_begin.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "url_async_sspr_begin missing from auth config".to_string(),
                ))
            }
        };
        let url = match url_async_sspr_begin.starts_with('/') {
            true => {
                let authority = self.authority()?.to_string();
                let index = authority.rfind('/').ok_or(MsalError::GeneralFailure(
                    "Failed to splice auth config url".to_string(),
                ))?;
                format!("{}/{}", &authority[..index], url_async_sspr_begin)
            }
            false => url_async_sspr_begin.clone(),
        };

        let resp = self
            .client()
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let mut sspr_response: SsprResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            let url_async_sspr_poll = match &auth_config.url_async_sspr_poll {
                Some(url_async_sspr_poll) => url_async_sspr_poll.clone(),
                None => {
                    return Err(MsalError::GeneralFailure(
                        "url_async_sspr_poll missing from auth config".to_string(),
                    ))
                }
            };
            let url = match url_async_sspr_poll.starts_with('/') {
                true => {
                    let authority = self.authority()?.to_string();
                    let index = authority.rfind('/').ok_or(MsalError::GeneralFailure(
                        "Failed to splice auth config url".to_string(),
                    ))?;
                    format!("{}/{}", &authority[..index], url_async_sspr_poll)
                }
                false => url_async_sspr_poll.clone(),
            };

            while sspr_response.is_job_pending {
                sleep(Duration::from_secs(1));
                let poll_body = json!({
                    "Ctx": sspr_response.ctx,
                    "FlowToken": sspr_response.flow_token,
                    "CoupledDataCenter": sspr_response.coupled_data_center,
                    "CoupledScaleUnit": sspr_response.coupled_scale_unit,
                });
                sspr_response = self
                    .client()
                    .post(&url)
                    .json(&poll_body)
                    .send()
                    .await
                    .map_err(|e| MsalError::request_failed(&e))?
                    .json()
                    .await
                    .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

                if let Some(e) = sspr_response.error_message {
                    return Err(MsalError::GeneralFailure(format!(
                        "Failed changing password: {}",
                        e
                    )));
                }
            }

            let url_post = match &auth_config.url_post {
                Some(url_post) => url_post.clone(),
                None => {
                    return Err(MsalError::GeneralFailure(
                        "urlPost missing from auth config".to_string(),
                    ))
                }
            };
            let url = match url_post.starts_with('/') {
                true => {
                    let authority = self.authority()?.to_string();
                    let index = authority.rfind('/').ok_or(MsalError::GeneralFailure(
                        "Failed to splice auth config url".to_string(),
                    ))?;
                    format!("{}/{}", &authority[..index], url_post)
                }
                false => url_post.clone(),
            };

            let final_body = json!({
                "Ctx": sspr_response.ctx,
                "FlowToken": sspr_response.flow_token,
                "currentpasswd": password,
                "confirmnewpasswd": new_password,
                "canary": auth_config.canary,
            });
            let resp = self
                .client()
                .post(&url)
                .json(&final_body)
                .send()
                .await
                .map_err(|e| MsalError::request_failed(&e))?;
            if resp.status().is_success() {
                Ok(())
            } else {
                let text = resp.text().await.map_err(|e| {
                    MsalError::GeneralFailure(format!("Failed changing password: {}", e))
                })?;
                Err(MsalError::GeneralFailure(format!(
                    "Failed changing password: {}",
                    text
                )))
            }
        } else {
            let text = resp.text().await.map_err(|e| {
                MsalError::GeneralFailure(format!("Failed changing password: {}", e))
            })?;
            Err(MsalError::GeneralFailure(format!(
                "Failed changing password: {}",
                text
            )))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn handle_auth_config_fido_get(
        &self,
        username: &str,
        auth_config: &AuthConfig,
        request_id: &str,
    ) -> Result<AuthConfig, MsalError> {
        let url_post = match &auth_config.url_post {
            Some(url_post) => url_post.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "urlPost missing from auth config".to_string(),
                ))
            }
        };

        let url_resume = match &auth_config.url_resume {
            Some(url_resume) => url_resume.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "urlResume missing from auth config".to_string(),
                ))
            }
        };

        let credentials_json = match auth_config.fido_allow_list.as_deref() {
            Some([credentials_json, ..]) => credentials_json,
            _ => {
                return Err(MsalError::GeneralFailure(
                    "arrFidoAllowList missing from auth config".to_string(),
                ))
            }
        };

        let sctx = match &auth_config.sctx {
            Some(sctx) => sctx.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "sCtx missing from auth config".to_string(),
                ));
            }
        };

        let sft = match &auth_config.sft {
            Some(sft) => sft.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "sFt missing from auth config".to_string(),
                ));
            }
        };

        let allowed_identities = match &auth_config.allowed_identities {
            Some(allowed_identities) => format!("{}", allowed_identities),
            None => {
                return Err(MsalError::GeneralFailure(
                    "iAllowedIdentities missing from auth config".to_string(),
                ));
            }
        };

        let params = [
            ("flow", "mfa"),
            ("allowedIdentities", &allowed_identities),
            ("canary", &sft),
            ("serverChallenge", &sft),
            ("postBackUrl", &url_post),
            ("postBackUrlAad", &url_post),
            ("cancelUrl", &url_resume),
            ("resumeUrl", &url_resume),
            ("correlationId", request_id),
            ("credentialsJson", credentials_json),
            ("ctx", &sctx),
            ("username", username),
            ("loginCanary", &auth_config.canary),
        ];

        let url_fido_login = match &auth_config.url_fido_login {
            Some(url_fido_login) => url_fido_login.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "urlFidoLogin missing from auth config".to_string(),
                ))
            }
        };

        let mut resp = self
            .client()
            .post(url_fido_login)
            .header(header::USER_AGENT, FIDO_USER_AGENT)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let text;
        (text, resp) = self.await_working(resp).await?;
        if resp.status().is_success() {
            self.parse_auth_config(&text, false, false)
        } else {
            Err(MsalError::GeneralFailure(resp.text().await.map_err(
                |e| MsalError::GeneralFailure(format!("Request to FIDO login URL failed: {}", e)),
            )?))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn handle_auth_config_req_internal(
        &self,
        req_params: &[(&str, &str)],
        auth_config: &AuthConfig,
        options: &[AuthOption],
        password_change: bool,
    ) -> Result<AuthConfig, MsalError> {
        let url_post = match &auth_config.url_post {
            Some(url_post) => url_post.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "urlPost missing from auth config".to_string(),
                ))
            }
        };
        let url = match url_post.starts_with('/') {
            true => {
                let authority = self.authority()?.to_string();
                let index = authority.rfind('/').ok_or(MsalError::GeneralFailure(
                    "Failed to splice auth config url".to_string(),
                ))?;
                format!("{}/{}", &authority[..index], url_post)
            }
            false => url_post.clone(),
        };

        let user_agent = if options.contains(&AuthOption::Fido) {
            FIDO_USER_AGENT
        } else {
            env!("CARGO_PKG_NAME")
        };
        let resp = self
            .client()
            .post(url)
            .header(header::USER_AGENT, user_agent)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(req_params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        self.handle_auth_config_response_internal(resp, password_change)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn handle_auth_config_response_internal(
        &self,
        mut resp: Response,
        password_change: bool,
    ) -> Result<AuthConfig, MsalError> {
        let text;
        (text, resp) = self.await_working(resp).await?;
        if resp.status().is_success() {
            self.parse_auth_config(&text, false, password_change)
        } else if resp.status().is_redirection() {
            let redirect = resp
                .headers()
                .get(header::LOCATION)
                .ok_or_else(|| MsalError::InvalidParse("Redirect location is missing".to_string()))?
                .to_str()
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let url =
                Url::parse(redirect).map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let params = url.query_pairs().collect::<Vec<_>>();

            // Check for errors returned in the redirect URL parameters.
            if let Some((_, error_description)) =
                params.iter().find(|(k, _)| k == "error_description")
            {
                let error_code_regex = Regex::new(r"AADSTS(\d+):");

                if let Ok(regex) = error_code_regex {
                    if let Some(captures) = regex.captures(error_description) {
                        if let Some(code_match) = captures.get(1) {
                            if let Ok(code) = code_match.as_str().parse::<u32>() {
                                return Err(MsalError::AADSTSError(AADSTSError::new(
                                    code,
                                    Some(error_description.to_string()),
                                )));
                            }
                        }
                    }
                }

                return Err(MsalError::GeneralFailure(format!(
                    "Unknown error in request to {}: {}",
                    url, error_description
                )));
            }

            let (_, code) =
                params
                    .iter()
                    .find(|(k, _)| k == "code")
                    .ok_or(MsalError::InvalidParse(
                        "Authorization code missing from redirect".to_string(),
                    ))?;
            debug!("Received auth code directly from login redirect");
            Err(MsalError::AuthCodeReceived(code.to_string()))
        } else {
            Err(MsalError::GeneralFailure(resp.text().await.map_err(
                |e| {
                    MsalError::GeneralFailure(format!(
                        "Request for handle_auth_config_req_internal() failed: {}",
                        e
                    ))
                },
            )?))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn read_adfs_response_body(&self, mut resp: Response) -> Result<String, MsalError> {
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| MsalError::RequestFailed(format!("Failed reading AD FS response: {e}")))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_ADFS_RESPONSE_BYTES {
                return Err(MsalError::GeneralFailure(
                    "AD FS response exceeded the 2 MiB limit".to_string(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        String::from_utf8(body)
            .map_err(|e| MsalError::InvalidParse(format!("AD FS response was not UTF-8: {e}")))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_adfs_form_internal(
        &self,
        federation_url: Url,
        username: &str,
        password: &str,
    ) -> Result<String, MsalError> {
        let origin = federation_url.clone();
        let mut url = federation_url;
        let mut method = AdfsRequestMethod::PostCredentials;

        for redirect_count in 0..=MAX_ADFS_REDIRECTS {
            let response = if method == AdfsRequestMethod::PostCredentials {
                self.client()
                    .post(url.clone())
                    .header(header::USER_AGENT, FIDO_USER_AGENT)
                    .form(&[
                        ("UserName", username),
                        ("Password", password),
                        ("Kmsi", ""),
                        ("AuthMethod", "FormsAuthentication"),
                    ])
                    .send()
                    .await
            } else {
                self.client()
                    .get(url.clone())
                    .header(header::USER_AGENT, FIDO_USER_AGENT)
                    .send()
                    .await
            }
            .map_err(|e| MsalError::request_failed(&e))?;

            if response.status().is_redirection() {
                if redirect_count == MAX_ADFS_REDIRECTS {
                    return Err(MsalError::GeneralFailure(
                        "AD FS redirect limit exceeded".to_string(),
                    ));
                }
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .ok_or_else(|| {
                        MsalError::InvalidParse(
                            "AD FS redirect did not include a location".to_string(),
                        )
                    })?
                    .to_str()
                    .map_err(|e| {
                        MsalError::InvalidParse(format!("Invalid AD FS redirect location: {e}"))
                    })?;
                (url, method) = resolve_adfs_redirect(
                    &origin,
                    &url,
                    location,
                    response.status().as_u16(),
                    method,
                )?;
                continue;
            }

            if !response.status().is_success() {
                return Err(MsalError::GeneralFailure(format!(
                    "AD FS authentication failed with HTTP status {}",
                    response.status()
                )));
            }
            let content_type = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_default();
            if !content_type.starts_with("text/html")
                && !content_type.starts_with("application/xhtml+xml")
            {
                return Err(MsalError::GeneralFailure(
                    "AD FS returned an unsupported content type".to_string(),
                ));
            }
            return self.read_adfs_response_body(response).await;
        }

        Err(MsalError::GeneralFailure(
            "AD FS redirect limit exceeded".to_string(),
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn submit_ws_fed_form_internal(&self, form: &WsFedForm) -> Result<AuthConfig, MsalError> {
        let login_srf = entra_login_srf_url(&self.authority()?)?;
        let resp = self
            .client()
            .post(login_srf)
            .header(header::USER_AGENT, FIDO_USER_AGENT)
            .form(&[
                ("wa", form.wa.as_str()),
                ("wresult", form.wresult.as_str()),
                ("wctx", form.wctx.as_str()),
            ])
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        self.handle_auth_config_response_internal(resp, false).await
    }

    /// Check if a user exists in Azure Entra ID
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `options` - Authentication options to enable, such as Fido and
    ///   Passwordless auth.
    ///
    /// # Returns
    /// * Success: An AuthInit object. Call `exists` to get the result.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn check_user_exists(
        &self,
        username: &str,
        resource: Option<&str>,
        options: &[AuthOption],
    ) -> Result<AuthInit, MsalError> {
        let request_id = Uuid::new_v4().to_string();
        // Only demand ngcmfa if ForceMFA option is set. This allows callers to
        // decide based on context (local terminal vs remote connection) whether
        // to trigger MFA notifications during the user existence check.
        #[cfg(feature = "optional_mfa")]
        let force_mfa = options.contains(&AuthOption::ForceMFA);
        #[cfg(not(feature = "optional_mfa"))]
        let force_mfa = true;
        let auth_config = self
            .request_auth_config_internal(vec![], &request_id, resource, force_mfa)
            .await?;
        let cred_type = self
            .get_cred_type(username, &auth_config, &request_id, options)
            .await?;
        Ok(AuthInit {
            auth_config,
            cred_type,
        })
    }

    /// Initiate an MFA flow via user credentials.
    ///
    /// For accounts whose GetCredentialType response identifies a standard
    /// HTTPS AD FS endpoint, this automatically performs AD FS forms
    /// authentication and submits the resulting WS-Federation assertion to
    /// Entra before continuing with the normal MFA or authorization-code flow.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// * `resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `options` - Authentication options to enable, such as Fido.
    ///
    /// * `auth_init` - The result of `check_user_exists`, required if called
    ///   prior to `initiate_acquire_token_by_mfa_flow`.
    ///
    /// # Returns
    /// * Success: A MFAAuthContinue containing the information needed to continue the
    ///   authentication flow.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn initiate_acquire_token_by_mfa_flow(
        &self,
        username: &str,
        password: Option<&str>,
        scopes: Vec<&str>,
        resource: Option<&str>,
        options: &[AuthOption],
        auth_init: Option<AuthInit>,
        #[cfg(feature = "mfa_method_selection")] mfa_method: Option<&str>,
    ) -> Result<MFAAuthContinue, MsalError> {
        #[cfg(not(feature = "mfa_method_selection"))]
        let mfa_method: Option<&str> = None;

        #[cfg(feature = "optional_mfa")]
        let force_mfa = options.contains(&AuthOption::ForceMFA);
        #[cfg(not(feature = "optional_mfa"))]
        let force_mfa = true;

        macro_rules! dag_fallback {
            () => {
                if !options.contains(&AuthOption::NoDAGFallback) {
                    let mut dag_scopes: Vec<String> =
                        scopes.into_iter().map(|s| s.to_string()).collect();
                    // Enforce MFA via the azure portal, but only when the caller
                    // has not requested scopes for a specific non-Portal resource.
                    // The token endpoint rejects .default combined with explicit
                    // permission scopes from a different audience (AADSTS70011).
                    let has_resource_scope =
                        dag_scopes.iter().any(|s| s.contains("://"));
                    if force_mfa && !has_resource_scope {
                        dag_scopes.push(format!("{}/.default", AZURE_PORTAL_APP_ID));
                    }
                    info!("MFA auth failed, falling back to Device Authorization Grant.");
                    let flow = self
                        .initiate_device_flow(dag_scopes.iter().map(|i| i.as_str()).collect())
                        .await?;
                    let mut flow: MFAAuthContinue = flow.into();
                    flow.resource = resource.map(|s| s.to_string());
                    return Ok(flow);
                } else {
                    return Err(MsalError::MFADAGFallbackDisabled);
                }
            };
            ($err:expr) => {
                if !options.contains(&AuthOption::NoDAGFallback) {
                    // If we got a change password request, return it.
                    #[cfg(feature = "changepassword")]
                    if let MsalError::ChangePassword = $err {
                        return Err($err);
                    }

                    // If we got an AADSTSError, then we don't want to perform a
                    // fallback, since the authentication legitimately failed.
                    if let MsalError::AADSTSError(ref e) = $err {
                        // For remote sessions, if the user hasn't enrolled in MFA,
                        // deny authentication. DAG cannot reliably enforce MFA for
                        // unenrolled users, so we require MFA enrollment before
                        // permitting remote access.
                        // AADSTS50072: UserStrongAuthEnrollmentRequiredInterrupt
                        // AADSTS50203: User has not registered the authenticator app
                        #[cfg(feature = "optional_mfa")]
                        if options.contains(&AuthOption::RemoteSession)
                            && [50072, 50203].contains(&e.code)
                        {
                            error!(
                                "Remote session with unenrolled MFA user denied. \
                                 User must enroll in MFA before remote authentication is permitted."
                            );
                            return Err($err);
                        }
                        // There are a couple of exceptions to the rule. If
                        // interaction is required, or MFA enrollment is required,
                        // continue with the fallback (for local sessions or when
                        // optional_mfa feature is not enabled).
                        // AADSTS16000: InteractionRequired
                        // AADSTS50072: UserStrongAuthEnrollmentRequiredInterrupt
                        // AADSTS50203: User has not registered the authenticator app
                        if ![16000, 50072, 50203].contains(&e.code) {
                            return Err($err);
                        }
                    }

                    let mut dag_scopes: Vec<String> =
                        scopes.into_iter().map(|s| s.to_string()).collect();
                    // Enforce MFA via the azure portal, but only when the caller
                    // has not requested scopes for a specific non-Portal resource.
                    // The token endpoint rejects .default combined with explicit
                    // permission scopes from a different audience (AADSTS70011).
                    let has_resource_scope =
                        dag_scopes.iter().any(|s| s.contains("://"));
                    if force_mfa && !has_resource_scope {
                        dag_scopes.push(format!("{}/.default", AZURE_PORTAL_APP_ID));
                    }
                    info!("MFA auth failed, falling back to Device Authorization Grant.");
                    let flow = self
                        .initiate_device_flow(dag_scopes.iter().map(|i| i.as_str()).collect())
                        .await?;
                    let mut flow: MFAAuthContinue = flow.into();
                    flow.resource = resource.map(|s| s.to_string());
                    return Ok(flow);
                } else {
                    return Err($err);
                }
            };
        }
        macro_rules! dag_personal_fallback {
            () => {
                let flow = self.initiate_personal_device_flow(scopes).await?;
                let mut flow: MFAAuthContinue = flow.into();
                flow.resource = resource.map(|s| s.to_string());
                return Ok(flow);
            };
        }

        // The auth config page uses the v1 /oauth2/authorize endpoint, where the
        // `resource` parameter (not `scope`) drives the token audience. If the caller
        // passed v2-style API scopes (e.g. `api://<guid>/access_as_user`) without an
        // explicit resource, derive the v1 resource from the first non-OIDC scope so
        // that the login page sees the correct audience and returns a valid sCtx.
        const OIDC_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];
        let _derived_resource: Option<String>;
        let resource: Option<&str> = match resource {
            Some(r) => Some(r),
            None => {
                _derived_resource = scopes
                    .iter()
                    .find(|&&s| !OIDC_SCOPES.contains(&s))
                    .map(|&s| v2_scope_to_v1_resource(s));
                _derived_resource.as_deref()
            }
        };

        let request_id = Uuid::new_v4().to_string();
        let (mut auth_config, cred_type) = if let Some(auth_init) = auth_init {
            (auth_init.auth_config, auth_init.cred_type)
        } else {
            let auth_config = match self
                .request_auth_config_internal(scopes.clone(), &request_id, resource, force_mfa)
                .await
            {
                Ok(auth_config) => auth_config,
                Err(e) => {
                    error!("{:?}", e);
                    dag_fallback!();
                }
            };
            let cred_type = match self
                .get_cred_type(username, &auth_config, &request_id, options)
                .await
            {
                Ok(cred_type) => cred_type,
                Err(e) => {
                    error!("{:?}", e);
                    dag_fallback!(e);
                }
            };
            (auth_config, cred_type)
        };
        let has_password = cred_type.credentials.has_password;
        let sctx = match &auth_config.sctx {
            Some(sctx) => sctx.clone(),
            None => {
                info!("sCtx is missing");
                dag_fallback!();
            }
        };
        let sft = match &auth_config.sft {
            Some(sft) => sft.clone(),
            None => {
                info!("sFt is missing");
                dag_fallback!();
            }
        };

        macro_rules! passwordless_tap {
            () => {
                if cred_type.credentials.has_access_pass.unwrap_or(false) {
                    debug!("passwordless_tap: attempting (has_access_pass=true)");
                    let msg = "Enter Temporary Access Pass: ".to_string();
                    let url_post = match &auth_config.url_post {
                        Some(url_post) => url_post.clone(),
                        None => {
                            return Err(MsalError::GeneralFailure(
                                "urlBeginAuth is missing".to_string(),
                            ))
                        }
                    };
                    return Ok(MFAAuthContinue {
                        msg,
                        entropy: None,
                        max_poll_attempts: None,
                        polling_interval: None,
                        session_id: auth_config.session_id,
                        flow_token: sft,
                        ctx: sctx,
                        canary: auth_config.canary,
                        url_end_auth: None,
                        url_post,
                        resource: resource.map(|s| s.to_string()),
                        dag: None,
                        fido_challenge: None,
                        fido_allow_list: None,
                        cross_domain_canary: None,
                        url_session_state: auth_config.url_session_state,
                        mfa_methods: vec!["AccessPass".to_string()].into(),
                        mfa_method_details: vec![MfaMethodInfo {
                            auth_method_id: "AccessPass".to_string(),
                            display: "AccessPass".to_string(),
                            is_default: true,
                        }],
                        selected_mfa_method_id: Some("AccessPass".to_string()),
                        auth_code: None,
                        #[allow(deprecated)]
                        fido_is_passkey: false,
                        skip_fido_for_mfa: false,
                        has_physical_security_key: false,
                        has_cross_device_passkey: false,
                        has_password,
                    });
                } else {
                    debug!("passwordless_tap: skipped (has_access_pass=false)");
                }
            };
        }

        // `get_one_time_code` might fail, and we don't want this tried twice
        // if it's failing. Just move on to other mechanisms.
        // Note: This is a per-request flag, NOT a static, so each authentication
        // attempt gets a fresh chance to try passwordless auth.
        let mut passwordless_remote_ngc_called = false;
        // Track if a push notification was potentially sent via remote NGC, so we
        // don't send a duplicate push via mfa_begin_auth_internal later.
        let mut remote_ngc_push_attempted = false;
        macro_rules! passwordless_remote_ngc {
            () => {
                if !passwordless_remote_ngc_called {
                    passwordless_remote_ngc_called = true;
                    if let Some(ref remote_ngc_params) = cred_type.credentials.remote_ngc_params {
                        debug!("passwordless_remote_ngc: attempting (remote_ngc_params present)");
                        // Mark that we're about to attempt a push via remote NGC
                        remote_ngc_push_attempted = true;
                        // Ensure the one time code didn't fail, if it did, we need to continue
                        if let Ok(remote_ngc_params) = self
                            .get_one_time_code(&auth_config, &remote_ngc_params, &request_id)
                            .await
                        {
                            // Passwordless MS Authenticator is enabled, we can drop out here
                            let msg = format!(
                                "Open your Authenticator app, and enter the number '{}' to sign in.",
                                remote_ngc_params.entropy
                            );
                            let url_post = match &auth_config.url_post {
                                Some(url_post) => url_post.clone(),
                                None => {
                                    return Err(MsalError::GeneralFailure(
                                        "urlBeginAuth is missing".to_string(),
                                    ))
                                }
                            };
                            return Ok(MFAAuthContinue {
                                msg,
                                entropy: Some(remote_ngc_params.entropy),
                                max_poll_attempts: auth_config.max_poll_attempts,
                                polling_interval: Some(5000),
                                session_id: remote_ngc_params.session_identifier,
                                flow_token: sft,
                                ctx: sctx,
                                canary: auth_config.canary,
                                url_end_auth: None,
                                url_post,
                                resource: resource.map(|s| s.to_string()),
                                dag: None,
                                fido_challenge: None,
                                fido_allow_list: None,
                                cross_domain_canary: None,
                                url_session_state: auth_config.url_session_state,
                                mfa_methods: vec!["PhoneAppNotification".to_string()].into(),
                                mfa_method_details: vec![MfaMethodInfo {
                                    auth_method_id: "PhoneAppNotification".to_string(),
                                    display: "PhoneAppNotification".to_string(),
                                    is_default: true
                                }],
                                selected_mfa_method_id: Some("PhoneAppNotification".to_string()),
                                auth_code: None,
                                #[allow(deprecated)]
                                fido_is_passkey: false,
                                skip_fido_for_mfa: false,
                                has_physical_security_key: false,
                                has_cross_device_passkey: false,
                                has_password,
                            });
                        }
                    } else {
                        debug!("passwordless_remote_ngc: skipped (remote_ngc_params absent)");
                    }
                } else {
                    debug!("passwordless_remote_ngc: skipped (already called)");
                }
            };
        }

        debug!("Credential type: pref_credential={:?}, has_password={}, has_fido={:?}, has_remote_ngc={:?}, has_access_pass={:?}, is_passkey_support_enabled={:?}",
            cred_type.credentials.pref_credential,
            cred_type.credentials.has_password,
            cred_type.credentials.has_fido,
            cred_type.credentials.has_remote_ngc,
            cred_type.credentials.has_access_pass,
            auth_config.is_passkey_support_enabled,
        );
        if let Some(ref fido_params) = cred_type.credentials.fido_params {
            debug!(
                "FIDO params: has_cross_device_capable_passkey={:?}, allow_list_count={}",
                fido_params.has_cross_device_capable_passkey,
                fido_params.fido_allow_list.len(),
            );
        }

        let user_has_any_cross_device_fido = cred_type
            .credentials
            .fido_params
            .as_ref()
            .map(|fido_params| {
                fido_params
                    .has_cross_device_capable_passkey
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        let attempt_security_key = should_attempt_passwordless_security_key(
            options,
            cred_type.credentials.fido_params.is_some(),
        );
        let attempt_qr_bluetooth = should_attempt_passwordless_qr_bluetooth(
            options,
            cred_type.credentials.fido_params.is_some(),
            user_has_any_cross_device_fido,
        );

        macro_rules! passwordless_fido {
            () => {
                if attempt_security_key || attempt_qr_bluetooth {
                    let fido_params = cred_type.credentials.fido_params.as_ref().unwrap();
                    let url_post = match &auth_config.url_post {
                        Some(url_post) => url_post.clone(),
                        None => {
                            return Err(MsalError::GeneralFailure(
                                "urlBeginAuth is missing".to_string(),
                            ))
                        }
                    };
                    auth_config.fido_allow_list = Some(fido_params.fido_allow_list.clone());
                    let fido_auth_config = self
                        .handle_auth_config_fido_get(username, &auth_config, &request_id)
                        .await?;
                    return Ok(MFAAuthContinue {
                        msg: "".to_string(),
                        entropy: None,
                        max_poll_attempts: auth_config.max_poll_attempts,
                        polling_interval: Some(5000),
                        session_id: fido_auth_config.session_id,
                        flow_token: sft,
                        ctx: sctx,
                        canary: auth_config.canary,
                        url_end_auth: auth_config.url_end_auth,
                        url_post,
                        resource: resource.map(|s| s.to_string()),
                        dag: None,
                        fido_challenge: fido_auth_config.fido_challenge,
                        fido_allow_list: Some(fido_params.fido_allow_list.clone()),
                        cross_domain_canary: fido_auth_config.cross_domain_canary,
                        url_session_state: auth_config.url_session_state,
                        mfa_methods: vec!["FidoKey".to_string()].into(),
                        mfa_method_details: vec![MfaMethodInfo {
                            auth_method_id: "FidoKey".to_string(),
                            display: "FidoKey".to_string(),
                            is_default: true,
                        }],
                        selected_mfa_method_id: Some("FidoKey".to_string()),
                        auth_code: None,
                        #[allow(deprecated)]
                        fido_is_passkey: false,
                        skip_fido_for_mfa: false,
                        has_physical_security_key: attempt_security_key,
                        has_cross_device_passkey: attempt_qr_bluetooth,
                        has_password,
                    });
                }
            };
        }

        // Methods are attempted most-secure-first: FIDO (phishing-resistant)
        // always before remote_ngc (number matching), regardless of the
        // pref_credential value returned by Microsoft. This ensures users
        // under a phishing-resistant CAP are offered a compliant method.
        match cred_type.credentials.pref_credential {
            Some(13) => passwordless_tap!(),
            Some(2) | Some(7) => {
                debug!(
                    "passwordless_fido triggered via pref_credential={:?}",
                    cred_type.credentials.pref_credential
                );
                passwordless_fido!();
                passwordless_remote_ngc!();
            }
            _ => {}
        }

        // Now attempt to emulate the old behavior, attempting passwordless
        // auth even if it isn't the preferred method.
        debug!("passwordless_tap triggered via fallthrough");
        passwordless_tap!();
        debug!("passwordless_fido triggered via fallthrough");
        passwordless_fido!();
        debug!("passwordless_remote_ngc triggered via fallthrough");
        passwordless_remote_ngc!();

        if !cred_type.account_exists()? {
            // IfExistsResult=1: account not in tenant; return AADSTS50034 so callers can route.
            return Err(MsalError::AADSTSError(AADSTSError::new(50034, None)));
        }
        if cred_type.is_personal_account() {
            dag_personal_fallback!();
        }

        let auth_response = if let Some(ref federation_redirect_url) =
            cred_type.credentials.federation_redirect_url
        {
            let federation_url = match parse_adfs_federation_url(federation_redirect_url) {
                Ok(Some(url)) => url,
                Ok(None) => {
                    info!("Federated identity is not a supported AD FS HTTPS endpoint.");
                    dag_fallback!();
                }
                Err(e) => {
                    error!("Unable to parse federation endpoint: {e}");
                    dag_fallback!(e);
                }
            };
            info!(
                "Attempting AD FS forms authentication against {}",
                federation_url.host_str().unwrap_or("unknown host")
            );
            let password = password.ok_or(MsalError::PasswordRequired)?;
            match self
                .request_adfs_form_internal(federation_url, username, password)
                .await
                .and_then(|text| parse_ws_fed_form(&text))
            {
                Ok(form) => self.submit_ws_fed_form_internal(&form).await,
                Err(e) => Err(e),
            }
        } else {
            if !cred_type.credentials.has_password {
                info!("Password authentication is not supported.");
                dag_fallback!();
            }
            let sctx = match &auth_config.sctx {
                Some(sctx) => sctx.clone(),
                None => {
                    info!("sCtx is missing");
                    dag_fallback!();
                }
            };
            let sft = match &auth_config.sft {
                Some(sft) => sft.clone(),
                None => {
                    info!("sFt is missing");
                    dag_fallback!();
                }
            };
            let params = vec![
                ("login", username),
                ("passwd", password.ok_or(MsalError::PasswordRequired)?),
                ("ctx", &sctx),
                ("flowToken", &sft),
                ("canary", &auth_config.canary),
                ("client_id", self.client_id()),
                ("client-request-id", &request_id),
            ];
            self.handle_auth_config_req_internal(&params, &auth_config, options, false)
                .await
        };
        match auth_response {
            Ok(mut auth_config) => {
                if let Some(msg) = auth_config.service_exception_msg {
                    error!("{}", msg);
                    dag_fallback!();
                }
                if let Some(ref pgid) = auth_config.pgid {
                    if pgid == "KmsiInterrupt" {
                        let sctx = match &auth_config.sctx {
                            Some(sctx) => sctx.clone(),
                            None => {
                                info!("sCtx is missing");
                                dag_fallback!();
                            }
                        };
                        let sft = match &auth_config.sft {
                            Some(sft) => sft.clone(),
                            None => {
                                info!("sFt is missing");
                                dag_fallback!();
                            }
                        };
                        let params = vec![
                            ("LoginOptions", "1"),
                            ("ctx", &sctx),
                            ("flowToken", &sft),
                            ("canary", &auth_config.canary),
                            ("client-request-id", &request_id),
                        ];
                        auth_config = match self
                            .handle_auth_config_req_internal(&params, &auth_config, options, false)
                            .await
                        {
                            Ok(auth_config) => auth_config,
                            Err(e) => {
                                error!("{:?}", e);
                                dag_fallback!(e);
                            }
                        };
                    }
                }
                if let Some(ref pgid) = auth_config.pgid {
                    if pgid == "ConvergedProofUpRedirect" {
                        if let Some(remaining_days) = auth_config.remaining_days_to_skip_mfa_reg {
                            info!("MFA must be set up in {} days", remaining_days);
                            let params = vec![
                                ("LoginOptions", "1"),
                                ("ctx", &sctx),
                                ("flowToken", &sft),
                                ("canary", &auth_config.canary),
                                ("client-request-id", &request_id),
                            ];
                            auth_config = match self
                                .handle_auth_config_req_internal(
                                    &params,
                                    &auth_config,
                                    options,
                                    false,
                                )
                                .await
                            {
                                Ok(auth_config) => auth_config,
                                Err(e) => {
                                    error!("{:?}", e);
                                    dag_fallback!(e);
                                }
                            };
                        } else {
                            info!("MFA method must be registered.");
                            dag_fallback!();
                        }
                    }
                }
                if let Some(ref pgid) = auth_config.pgid {
                    if pgid == "ConvergedChangePassword" {
                        info!("Password is expired!");
                        #[cfg(feature = "changepassword")]
                        return Err(MsalError::ChangePassword);
                        #[cfg(not(feature = "changepassword"))]
                        dag_fallback!();
                    }
                }
                if let Some(ref arr_user_proofs) = auth_config.arr_user_proofs {
                    debug!("MFA methods available: {:?}", arr_user_proofs);
                    let skip_fido_for_mfa = user_has_any_cross_device_fido
                        || auth_config.is_passkey_support_enabled.unwrap_or(false);

                    if let Some(requested) = mfa_method {
                        if !native_mfa_method_is_eligible(requested, skip_fido_for_mfa) {
                            info!(
                                "Requested MFA method {} has no usable native handler",
                                requested
                            );
                        }
                    }
                    let selected_auth_method = match select_native_mfa_method(
                        arr_user_proofs,
                        mfa_method,
                        skip_fido_for_mfa,
                    )? {
                        Some(method) => method,
                        None => {
                            info!("No usable native MFA methods found");
                            dag_fallback!();
                        }
                    };

                    let sctx = match &auth_config.sctx {
                        Some(sctx) => sctx.clone(),
                        None => {
                            info!("sCtx is missing");
                            dag_fallback!();
                        }
                    };
                    let sft = match &auth_config.sft {
                        Some(sft) => sft.clone(),
                        None => {
                            info!("sFt is missing");
                            dag_fallback!();
                        }
                    };
                    let url_begin_auth = match &auth_config.url_begin_auth {
                        Some(url_begin_auth) => url_begin_auth.clone(),
                        None => {
                            info!("urlBeginAuth is missing");
                            dag_fallback!();
                        }
                    };
                    let url_post = match &auth_config.url_post {
                        Some(url_post) => url_post.clone(),
                        None => {
                            info!("urlPost is missing");
                            dag_fallback!();
                        }
                    };
                    let (flow_token, ctx, msg) = if selected_auth_method.auth_method_id == "FidoKey"
                    {
                        let fido_auth_config = self
                            .handle_auth_config_fido_get(username, &auth_config, &request_id)
                            .await?;
                        auth_config.fido_challenge = fido_auth_config.fido_challenge.clone();
                        auth_config.session_id = fido_auth_config.session_id.clone();
                        auth_config.cross_domain_canary =
                            fido_auth_config.cross_domain_canary.clone();
                        (sft, sctx, "".to_string())
                    } else if selected_auth_method.auth_method_id == "AccessPass" {
                        (sft, sctx, "Enter Temporary Access Pass: ".to_string())
                    } else if remote_ngc_push_attempted
                        && (selected_auth_method.auth_method_id == "PhoneAppNotification"
                            || selected_auth_method.auth_method_id == "CompanionAppsNotification")
                    {
                        // We already tried to send a push via get_one_time_code (remote NGC).
                        // If it failed, we might have sent a push but didn't get the entropy.
                        // Calling mfa_begin_auth_internal would send a SECOND push, causing
                        // the user to see two prompts on their phone.
                        // Fall back to Device Authorization Grant instead.
                        info!(
                            "Remote NGC push was attempted but failed. Avoiding duplicate push for {}. Falling back to DAG.",
                            selected_auth_method.auth_method_id
                        );
                        dag_fallback!();
                    } else {
                        let auth_response = match self
                            .mfa_begin_auth_internal(
                                &selected_auth_method.auth_method_id,
                                &url_begin_auth,
                                &sctx,
                                &sft,
                                &auth_config.canary,
                            )
                            .await
                        {
                            Ok(auth_response) => match auth_response.success {
                                true => auth_response,
                                false => {
                                    return Err(MsalError::GeneralFailure(
                                        "Begin Auth failed".to_string(),
                                    ))
                                }
                            },
                            Err(e) => {
                                error!("{:?}", e);
                                dag_fallback!(e);
                            }
                        };
                        let msg = match selected_auth_method.auth_method_id.as_str() {
                            "PhoneAppNotification" | "CompanionAppsNotification" => format!("Open your Authenticator app, and enter the number '{}' to sign in.", auth_response.entropy),
                            "PhoneAppOTP" =>
                                "Please type in the code displayed on your authenticator app from your device:".to_string(),
                            "ConsolidatedTelephony" | "OneWaySMS" =>
                                format!("We texted your phone {}. Please enter the code to sign in:", selected_auth_method.display),
                            "EmailOTP" if selected_auth_method.display.trim().is_empty() =>
                                "We emailed you a code. Please enter it to sign in:".to_string(),
                            "EmailOTP" =>
                                format!("We emailed a code to {}. Please enter it to sign in:", selected_auth_method.display),
                            "TwoWayVoiceMobile" =>
                                format!("We're calling your phone {}. Please answer it to continue.", selected_auth_method.display),
                            "TwoWayVoiceAlternateMobile" =>
                                format!("We're calling your phone {}. Please answer it to continue.", selected_auth_method.display),
                            "TwoWayVoiceOffice" =>
                                format!("We're calling your office phone {}. Please answer it to continue.", selected_auth_method.display),
                            method => {
                                info!("Unsupported MFA method {}", method);
                                dag_fallback!();
                            }
                        };
                        (auth_response.flow_token, auth_response.ctx, msg)
                    };
                    Ok(MFAAuthContinue {
                        msg,
                        entropy: None,
                        max_poll_attempts: auth_config.max_poll_attempts,
                        polling_interval: auth_config.polling_interval,
                        session_id: auth_config.session_id,
                        flow_token,
                        ctx,
                        canary: auth_config.canary,
                        url_end_auth: auth_config.url_end_auth,
                        url_post,
                        resource: resource.map(|s| s.to_string()),
                        dag: None,
                        fido_challenge: auth_config.fido_challenge.clone(),
                        fido_allow_list: auth_config.fido_allow_list.clone(),
                        cross_domain_canary: auth_config.cross_domain_canary.clone(),
                        url_session_state: None,
                        mfa_methods: arr_user_proofs
                            .iter()
                            .map(|proof| proof.auth_method_id.clone())
                            .collect(),
                        mfa_method_details: arr_user_proofs
                            .iter()
                            .map(|proof| proof.into())
                            .collect(),
                        selected_mfa_method_id: Some(selected_auth_method.auth_method_id.clone()),
                        auth_code: None,
                        #[allow(deprecated)]
                        fido_is_passkey: skip_fido_for_mfa,
                        skip_fido_for_mfa,
                        has_physical_security_key: false,
                        has_cross_device_passkey: false,
                        has_password,
                    })
                } else {
                    info!("No MFA methods found");
                    dag_fallback!();
                }
            }
            Err(MsalError::AuthCodeReceived(auth_code)) => {
                // We received an auth code directly from the login response.
                // Create a flow that tells PAM to poll once, and we'll exchange
                // the auth code for tokens.
                Ok(MFAAuthContinue {
                    msg: "".to_string(),
                    entropy: None,
                    max_poll_attempts: Some(1),
                    polling_interval: Some(0),
                    session_id: String::new(),
                    flow_token: String::new(),
                    ctx: String::new(),
                    canary: String::new(),
                    url_end_auth: None,
                    url_post: String::new(),
                    url_session_state: None,
                    resource: resource.map(|s| s.to_string()),
                    dag: None,
                    fido_challenge: None,
                    fido_allow_list: None,
                    cross_domain_canary: None,
                    mfa_methods: vec![],
                    mfa_method_details: vec![],
                    selected_mfa_method_id: None,
                    auth_code: Some(auth_code),
                    #[allow(deprecated)]
                    fido_is_passkey: false,
                    skip_fido_for_mfa: false,
                    has_physical_security_key: false,
                    has_cross_device_passkey: false,
                    has_password,
                })
            }
            Err(e) => {
                error!("{:?}", e);
                dag_fallback!(e);
            }
        }
    }

    async fn get_one_time_code(
        &self,
        auth_config: &AuthConfig,
        remote_ngc_params: &RemoteNgcParams,
        request_id: &str,
    ) -> Result<RemoteNgcParams, MsalError> {
        let payload = json!({
            "Channel": "Authenticator",
            "FlowToken": &auth_config.sft,
            "OldDeviceCode": remote_ngc_params.session_identifier,
            "OriginalRequest": &auth_config.sctx,
        });

        let url = match &auth_config.url_get_one_time_code {
            Some(url) => url.to_string(),
            None => format!("{}/GetOneTimeCode", self.authority()?),
        };

        let resp = self
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/json; charset=UTF-8")
            .header("client-request-id", request_id)
            .header("Canary", &auth_config.canary)
            .json(&payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: OneTimeCode = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            if let Some(error) = &json_resp.error {
                return Err(MsalError::GeneralFailure(format!(
                    "Failed to parse response for /GetOneTimeCode: {}",
                    error.message.clone()
                )));
            }
            json_resp.remote_ngc_params.ok_or(MsalError::GeneralFailure(
                "remote_ngc_params missing".to_string(),
            ))
        } else {
            let text = resp
                .text()
                .await
                .map_err(|e| MsalError::GeneralFailure(format!("Failed getting otc: {}", e)))?;
            Err(MsalError::GeneralFailure(format!(
                "Request to /GetOneTimeCode failed: {}",
                text
            )))
        }
    }

    async fn get_cred_type(
        &self,
        username: &str,
        auth_config: &AuthConfig,
        request_id: &str,
        options: &[AuthOption],
    ) -> Result<CredType, MsalError> {
        let payload = json!({
            "username": username,
            "isOtherIdpSupported": true,
            "checkPhones": true,
            "isRemoteNGCSupported": options.contains(&AuthOption::Passwordless),
            "isCookieBannerShown": false,
            "isFidoSupported": options.contains(&AuthOption::Fido),
            "isAccessPassSupported": true,
            "originalRequest": &auth_config.sctx,
            "flowToken": &auth_config.sft,
        });

        let url = match &auth_config.url_get_credential_type {
            Some(url) => url.to_string(),
            None => format!("{}/GetCredentialType", self.authority()?),
        };

        let resp = self
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/json; charset=UTF-8")
            .header("client-request-id", request_id)
            .header(header::USER_AGENT, FIDO_USER_AGENT)
            .json(&payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: CredType = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{:?}", e)))?;
            json_resp.log_throttle_status();
            Ok(json_resp)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{:?}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_auth_config_internal(
        &self,
        scopes: Vec<&str>,
        request_id: &str,
        resource: Option<&str>,
        mfa: bool,
    ) -> Result<AuthConfig, MsalError> {
        let scope = format!("openid profile {}", scopes.join(" "));
        let redirect_uri = self.app.get_auth_redirect_uri(None, resource);
        let caller_app_redirect_uri = self
            .app
            .get_auth_redirect_uri(Some(LINUX_BROKER_APP_ID), resource);

        debug!("request_auth_config_internal() client_id={} redirect_uri={} scope={} resource={} caller_app_redirect_uri={}",
            self.client_id(),
            redirect_uri.as_str(),
            &scope,
            resource.unwrap_or("https://graph.microsoft.com"),
            caller_app_redirect_uri.as_str()
        );

        // TODO: the sso_reload, resource, caller_app_client_id, caller_app_redirect_uri, and amr_values parameters are only
        // supported with the "v1" /oauth2/authorize endpoint and are not supported by /oauth/v2.0/authorize
        // See: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow for details
        let mut params = vec![
            ("client_id", self.client_id()),
            ("response_type", "code"),
            ("redirect_uri", redirect_uri.as_str()),
            ("client-request-id", request_id),
            ("prompt", "login"),
            ("scope", &scope),
            ("response_mode", "query"),
            ("sso_reload", "True"),
            (
                "resource",
                (resource.unwrap_or("https://graph.microsoft.com")),
            ),
            ("caller_app_client_id", LINUX_BROKER_APP_ID),
            ("caller_app_redirect_uri", caller_app_redirect_uri.as_str()),
        ];
        // This will almost always be true. We have to disable it for password
        // changes though.
        if mfa {
            params.push(("amr_values", "ngcmfa"));
        }
        let url = Url::parse_with_params(
            &format!("{}/oauth2/authorize", self.authority()?),
            &params.to_vec(),
        )
        .map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;

        let resp = self
            .client()
            .get(url)
            .header(header::USER_AGENT, FIDO_USER_AGENT)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            self.parse_auth_config(
                &resp.text().await.map_err(|e| {
                    MsalError::GeneralFailure(format!("Failed parsing auth config: {}", e))
                })?,
                true,
                false,
            )
        } else {
            Err(MsalError::GeneralFailure(
                "Failed requesting auth config".to_string(),
            ))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn mfa_begin_auth_internal(
        &self,
        mfa_method: &str,
        url_begin_auth: &str,
        ctx: &str,
        flow_token: &str,
        canary: &str,
    ) -> Result<AuthResponse, MsalError> {
        let payload = json!({
            "AuthMethodId": mfa_method,
            "ctx": ctx,
            "flowToken": flow_token,
            "Method": "BeginAuth",
        });

        let resp = self
            .client()
            .post(url_begin_auth)
            .header(header::USER_AGENT, FIDO_USER_AGENT)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header("canary", canary)
            .json(&payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let text = resp
                .text()
                .await
                .map_err(|e| MsalError::GeneralFailure(format!("{}", e)))?;
            let auth_response: AuthResponse =
                json_from_str(&text).map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            if auth_response.success {
                Ok(auth_response)
            } else if let Some(error_code) = auth_response.error_code {
                Err(MsalError::AADSTSError(AADSTSError::new(error_code, None)))
            } else if let Some(msg) = auth_response.message {
                Err(MsalError::GeneralFailure(format!(
                    "BeginAuth failed with message: {}",
                    msg
                )))
            } else {
                Err(MsalError::GeneralFailure("BeginAuth failed".to_string()))
            }
        } else {
            Err(MsalError::GeneralFailure(
                "BeginAuth Authentication request failed".to_string(),
            ))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn await_working(&self, mut resp: Response) -> Result<(String, Response), MsalError> {
        // We have to read the response in chunks, because Response.text()
        // consumes the Response object.
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            MsalError::GeneralFailure(format!("Error reading response chunks: {}", e))
        })? {
            body.extend(&chunk);
        }
        let mut text = String::from_utf8(body)
            .map_err(|e| MsalError::GeneralFailure(format!("UTF-8 error: {}", e)))?;
        for _ in 0..10 {
            if !text.contains("Click Submit to continue")
                && !text.contains("Working...")
                && !text.contains("Click here to finish the authorization process")
                && !text.contains("<input type=\"submit\"")
            {
                return Ok((text, resp));
            }
            sleep(Duration::from_secs(1));
            let (post_url, form_data) = tokio::task::spawn_blocking(
                move || -> Result<(String, HashMap<String, String>), MsalError> {
                    let document = Html::parse_document(&text);
                    let form_selector = Selector::parse("form")
                        .map_err(|e| MsalError::InvalidParse(format!("{:?}", e)))?;
                    let input_selector = Selector::parse("input")
                        .map_err(|e| MsalError::InvalidParse(format!("{:?}", e)))?;

                    let form = document
                        .select(&form_selector)
                        .next()
                        .ok_or(MsalError::InvalidParse("Document parse failed".to_string()))?;
                    let post_url = form
                        .value()
                        .attr("action")
                        .ok_or(MsalError::InvalidParse("Form action not found".to_string()))?;

                    let mut form_data = HashMap::new();

                    for input in form.select(&input_selector) {
                        if let Some(name) = input.value().attr("name") {
                            if let Some(value) = input.value().attr("value") {
                                form_data.insert(name.to_string(), value.to_string());
                            }
                        }
                    }

                    Ok((post_url.to_string(), form_data))
                },
            )
            .await
            .map_err(|e| MsalError::InvalidParse(format!("{:?}", e)))??;

            resp = self
                .client()
                .post(post_url)
                .form(&form_data)
                .send()
                .await
                .map_err(|e| MsalError::request_failed(&e))?;
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                MsalError::GeneralFailure(format!("Error reading response chunks: {}", e))
            })? {
                body.extend(&chunk);
            }
            text = String::from_utf8(body)
                .map_err(|e| MsalError::GeneralFailure(format!("UTF-8 error: {}", e)))?;
        }
        Err(MsalError::GeneralFailure(
            "Pending request timed out after 10 seconds".to_string(),
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn auth_code_intercept_internal(
        &self,
        url: &str,
        params: &[(&str, &str)],
    ) -> Result<String, MsalError> {
        let mut resp = self
            .client()
            .post(url)
            .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let text;
        (text, resp) = self.await_working(resp).await?;
        if resp.status().is_redirection() {
            let redirect = resp.headers()["location"]
                .to_str()
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let url =
                Url::parse(redirect).map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let params = url.query_pairs().collect::<Vec<_>>();

            // Check for errors returned in the redirect URL parameters.
            if let Some((_, error_description)) =
                params.iter().find(|(k, _)| k == "error_description")
            {
                let error_code_regex = Regex::new(r"AADSTS(\d+):");

                if let Ok(regex) = error_code_regex {
                    if let Some(captures) = regex.captures(error_description) {
                        if let Some(code_match) = captures.get(1) {
                            if let Ok(code) = code_match.as_str().parse::<u32>() {
                                return Err(MsalError::AADSTSError(AADSTSError::new(
                                    code,
                                    Some(error_description.to_string()),
                                )));
                            }
                        }
                    }
                }

                return Err(MsalError::GeneralFailure(format!(
                    "Unknown error in request to {}: {}",
                    url, error_description
                )));
            }

            let (_, code) =
                params
                    .iter()
                    .find(|(k, _)| k == "code")
                    .ok_or(MsalError::InvalidParse(
                        "Authorization code missing from redirect".to_string(),
                    ))?;
            Ok(code.to_string())
        } else if resp.status().is_success() {
            // MS may have returned an AuthConfig here with an error attached.
            // Return the error from that AuthConfig if possible. If a required
            // password change is indicated, raise an error.
            match self.parse_auth_config(&text, false, false) {
                #[cfg(feature = "changepassword")]
                Err(MsalError::ChangePassword) => Err(MsalError::ChangePassword),
                Err(MsalError::AADSTSError(e)) => Err(MsalError::AADSTSError(e)),
                Err(MsalError::SkipMfaRegistration(url_skip_mfa_registration, sft, canary)) => Err(
                    MsalError::SkipMfaRegistration(url_skip_mfa_registration, sft, canary),
                ),
                Err(error) => Err(MsalError::GeneralFailure(format!(
                    "MsalError in auth_code_intercept_internal(), {}: {}",
                    error, text
                ))),
                // It looks like pgid=KmsiInterrupt ("keep me signed in") can occur in some cases with a successful response, but no redirect
                Ok(value) => Ok(format!(
                    "auth_code_intercept_internal() succeeded without redirect, pgid={:?}",
                    value.pgid
                )),
            }
        } else {
            Err(MsalError::GeneralFailure(
                "ProcessAuth Authorization request failed".to_string(),
            ))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_authorization_passwordless_internal(
        &self,
        username: &str,
        flow: &MFAAuthContinue,
    ) -> Result<String, MsalError> {
        let entropy = format!(
            "{}",
            flow.entropy
                .ok_or(MsalError::GeneralFailure("Missing entropy".to_string()))?
        );
        let params = [
            ("code", &flow.session_id),
            ("psRNGCSLK", &flow.session_id),
            ("login", &username.to_string()),
            ("loginfmt", &username.to_string()),
            ("psRNGCEntropy", &entropy),
            ("flowToken", &flow.flow_token),
            ("canary", &flow.canary),
            ("ctx", &flow.ctx),
        ];

        let url = match &flow.url_post.starts_with('/') {
            true => {
                let authority = self.authority()?.to_string();
                let index = authority.rfind('/').ok_or(MsalError::GeneralFailure(
                    "Failed to splice auth config url".to_string(),
                ))?;
                format!("{}/{}", &authority[..index], flow.url_post)
            }
            false => flow.url_post.clone(),
        };

        let mut resp = self
            .client()
            .post(url)
            .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let _text;
        (_text, resp) = self.await_working(resp).await?;
        if resp.status().is_redirection() {
            let redirect = resp.headers()["location"]
                .to_str()
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let url =
                Url::parse(redirect).map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let params = url.query_pairs().collect::<Vec<_>>();

            // Check for errors returned in the redirect URL parameters.
            if let Some((_, error_description)) =
                params.iter().find(|(k, _)| k == "error_description")
            {
                return Err(MsalError::GeneralFailure(format!("Error found in redirect URL parameters for request_authorization_passwordless_internal() redirect: {}", error_description)));
            }

            let (_, code) =
                params
                    .iter()
                    .find(|(k, _)| k == "code")
                    .ok_or(MsalError::InvalidParse(
                        "Authorization code missing from redirect".to_string(),
                    ))?;
            Ok(code.to_string())
        } else {
            Err(MsalError::GeneralFailure(
                "ProcessAuth Authorization request failed".to_string(),
            ))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_authorization_internal(
        &self,
        username: &str,
        flow: &MFAAuthContinue,
        selected_mfa_method: &MfaMethodInfo,
    ) -> Result<String, MsalError> {
        let mfa_method = match selected_mfa_method.auth_method_id.as_str() {
            // ConsolidatedTelephony simply means OneWaySMS internally to Azure,
            // it seems. If we don't swap them during the ProcessAuth though,
            // this request is rejected. I observed this odd behavior in a
            // browser auth to Azure also.
            "ConsolidatedTelephony" => "OneWaySMS".to_string(),
            other => other.to_string(),
        };
        let params: &[(&str, &str)] = &[
            ("request", &flow.ctx),
            ("mfaAuthMethod", &mfa_method),
            ("login", username),
            ("flowToken", &flow.flow_token),
            ("canary", &flow.canary),
        ];

        match self
            .auth_code_intercept_internal(&flow.url_post, params)
            .await
        {
            Ok(code) => Ok(code),
            Err(MsalError::SkipMfaRegistration(url_skip_mfa_registration, sft, canary)) => {
                let params: &[(&str, &str)] = &[
                    (
                        "flowtoken",
                        &sft.ok_or(MsalError::GeneralFailure("Missing flow token".to_string()))?,
                    ),
                    ("ctx", &flow.ctx),
                    ("canary", &canary),
                ];
                self.auth_code_intercept_internal(&url_skip_mfa_registration, params)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_authorization_code_for_access_token_internal(
        &self,
        authorization_code: String,
        resource: Option<&str>,
        custom_redirect_uri: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        let redirect_uri = if let Some(custom_redirect_uri) = custom_redirect_uri {
            custom_redirect_uri.to_string()
        } else {
            self.app.get_auth_redirect_uri(None, resource)
        };
        let params = [
            ("client_id", self.client_id()),
            ("grant_type", "authorization_code"),
            ("code", &authorization_code),
            ("redirect_uri", &redirect_uri),
        ];

        let resp = self
            .client()
            .post(format!("{}/oauth2/token", self.authority()?))
            .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("Failed to parse UserToken: {}", e)))?;

            Ok(token)
        } else {
            let text = resp.text().await.map_err(|e| {
                MsalError::RequestFailed(format!("Failed to read response text: {}", e))
            })?;

            let json_resp: ErrorResponse = json_from_str(&text).map_err(|e| {
                MsalError::InvalidJson(format!(
                    "Failed to parse ErrorResponse: {}. Raw response: {}",
                    e, text
                ))
            })?;
            error!(
                "exchange_authorization_code_for_access_token_internal: {}",
                json_resp.error_description
            );
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_accesspass_for_auth_code_internal(
        &self,
        username: &str,
        accesspass: &str,
        flow: &mut MFAAuthContinue,
    ) -> Result<String, MsalError> {
        let mut params = vec![
            ("login", username),
            ("loginfmt", username),
            ("accesspass", accesspass),
            ("canary", &flow.canary),
            ("hpgrequestid", &flow.session_id),
            ("flowToken", &flow.flow_token),
        ];
        if flow.url_post.contains("ProcessAuth") {
            params.push(("request", &flow.ctx));
        } else {
            params.push(("ctx", &flow.ctx));
        }
        self.auth_code_intercept_internal(&flow.url_post, &params)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_fido_assertion_for_auth_code_internal(
        &self,
        assertion: &str,
        flow: &mut MFAAuthContinue,
    ) -> Result<String, MsalError> {
        let cross_domain_canary = flow.cross_domain_canary.clone().ok_or(MsalError::Missing(
            "sCrossDomainCanary missing from response".to_string(),
        ))?;
        let params = [
            ("type", "23"),
            ("ps", "23"),
            ("assertion", assertion),
            ("lmcCanary", &cross_domain_canary),
            ("hpgrequestid", &flow.session_id),
            ("ctx", &flow.ctx),
            ("canary", &flow.canary),
            ("flowToken", &flow.flow_token),
        ];
        // Percent-encode the values: the assertion is a JSON string and the
        // canary/flowToken values are base64, so they contain characters
        // ('=', '+', '{', '"', ...) that corrupt a naively joined
        // application/x-www-form-urlencoded body.
        let payload = serde_urlencoded::to_string(params).map_err(|e| {
            MsalError::GeneralFailure(format!("Failed to encode FIDO assertion payload: {}", e))
        })?;

        let mut resp = self
            .client()
            .post(&flow.url_post)
            .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let text;
        (text, resp) = self.await_working(resp).await?;
        debug!(
            "exchange_fido_assertion_for_auth_code_internal: status={}, body length={}",
            resp.status(),
            text.len()
        );
        if resp.status().is_redirection() {
            // First try the Location header directly, which is the standard
            // mechanism (matching auth_code_intercept_internal).
            if let Some(location) = resp.headers().get("location") {
                if let Ok(redirect) = location.to_str() {
                    if let Ok(url) = Url::parse(redirect) {
                        let params = url.query_pairs().collect::<Vec<_>>();

                        if let Some((_, error_description)) =
                            params.iter().find(|(k, _)| k == "error_description")
                        {
                            return Err(MsalError::GeneralFailure(format!(
                                "Error in FIDO redirect: {}",
                                error_description
                            )));
                        }

                        if let Some((_, code)) = params.iter().find(|(k, _)| k == "code") {
                            return Ok(code.to_string());
                        }
                    }
                }
            }

            // Fall back to parsing the HTML body for an <a href> containing
            // the authorization code (legacy redirect body format).
            let document = Html::parse_document(&text);
            let selector = Selector::parse("a[href]").map_err(|_| {
                MsalError::InvalidParse("Failed parsing auth code response".to_string())
            })?;
            if let Some(element) = document.select(&selector).next() {
                if let Some(href_encoded) = element.value().attr("href") {
                    let href = percent_decode_str(href_encoded)
                        .decode_utf8()
                        .map_err(|e| {
                            MsalError::URLFormatFailed(format!("Failed decoding url: {:?}", e))
                        })?;
                    if let Ok(url) = Url::parse(&href) {
                        return url
                            .query_pairs()
                            .find_map(|(key, value)| {
                                if key == "code" {
                                    Some(value.into_owned())
                                } else {
                                    None
                                }
                            })
                            .ok_or(MsalError::GeneralFailure(format!(
                                "Authorization code not found in FIDO redirect. Body: {}",
                                text
                            )));
                    }
                }
            }
            Err(MsalError::GeneralFailure(format!(
                "Authorization code not found in FIDO redirect. Body: {}",
                text
            )))
        } else if resp.status().is_success() {
            // Check for a JavaScript document.location.replace redirect
            // containing the auth code (some Entra responses use this instead
            // of an HTTP redirect).
            let re = Regex::new(r#"document\.location\.replace\("([^"]+)"\)"#)
                .map_err(|e| MsalError::InvalidRegex(format!("{}", e)))?;
            if let Some(m) = re.captures(&text) {
                if let Some(redirect) = m.get(1) {
                    let redirect_decoded = Url::parse(&redirect.as_str().replace(r#"\u0026"#, "&"))
                        .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
                    for (k, v) in redirect_decoded.query_pairs().collect::<Vec<_>>() {
                        if k == "code" {
                            return Ok(v.to_string());
                        }
                        if k == "error_description" {
                            return Err(MsalError::GeneralFailure(v.to_string()));
                        }
                    }
                }
            }

            // Try HTML <a href> parsing for error_description or code.
            let document = Html::parse_document(&text);
            let selector = Selector::parse("a[href]").map_err(|_| {
                MsalError::InvalidParse(format!("Failed parsing error response: {}", text))
            })?;
            if let Some(element) = document.select(&selector).next() {
                if let Some(href_encoded) = element.value().attr("href") {
                    let href = percent_decode_str(href_encoded)
                        .decode_utf8()
                        .map_err(|e| {
                            MsalError::URLFormatFailed(format!("Failed decoding url: {:?}", e))
                        })?;
                    if let Ok(url) = Url::parse(&href) {
                        for (key, value) in url.query_pairs() {
                            if key == "code" {
                                return Ok(value.to_string());
                            }
                            if key == "error_description" {
                                return Err(MsalError::GeneralFailure(format!(
                                    "error_description in FIDO response: {}",
                                    value
                                )));
                            }
                        }
                    }
                }
            }

            // Try parsing an AuthConfig for specific errors.
            match self.parse_auth_config(&text, false, false) {
                #[cfg(feature = "changepassword")]
                Err(MsalError::ChangePassword) => return Err(MsalError::ChangePassword),
                Err(MsalError::AADSTSError(e)) => return Err(MsalError::AADSTSError(e)),
                Err(MsalError::ConsentRequested(e)) => return Err(MsalError::ConsentRequested(e)),
                Ok(auth_config) if auth_config.pgid.as_deref() == Some("ConvergedTFA") => {
                    return Err(MsalError::MFARequired);
                }
                _ => {}
            }

            Err(MsalError::GeneralFailure(format!(
                "Authorization code not found in FIDO response. Body: {}",
                text
            )))
        } else {
            Err(MsalError::GeneralFailure(format!(
                "FIDO assertion request failed with status {}. Body: {}",
                resp.status(),
                text
            )))
        }
    }

    /// Obtain token by a MFA flow object.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `auth_data` - An optional token received for the MFA flow (some MFA
    ///   flows do not require input). For a FidoKey flow, this will be a fido
    ///   assertion.
    ///
    /// * `poll_attempt` - The polling attempt number.
    ///
    /// * `flow` - A MFAAuthContinue previously generated by
    ///   initiate_acquire_token_by_mfa_flow.
    ///
    /// # Returns
    ///
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_mfa_flow(
        &self,
        username: &str,
        auth_data: Option<&str>,
        poll_attempt: Option<u32>,
        flow: &mut MFAAuthContinue,
    ) -> Result<UserToken, MsalError> {
        // If we received an auth code directly from login (no MFA required),
        // exchange it for tokens immediately.
        if let Some(auth_code) = flow.auth_code.take() {
            return self
                .exchange_authorization_code_for_access_token_internal(
                    auth_code,
                    flow.resource.as_deref(),
                    None,
                )
                .await;
        }

        if let Some(dag_flow) = &flow.dag {
            // This is a personal account DAG, not a work/school account DAG.
            if dag_flow.verification_uri.contains("www.microsoft.com/link") {
                return match self
                    .acquire_token_by_personal_device_flow(dag_flow.clone())
                    .await
                {
                    Ok(token) => {
                        if token.spn()?.to_lowercase() != username.to_lowercase() {
                            return Err(MsalError::GeneralFailure(
                                "The authenticating user did not match".to_string(),
                            ));
                        }
                        // Exchange the Portal MFA token for the requested token
                        // (unless the resource is enrollment.manage.microsoft.com,
                        // which a personal account cannot request).
                        if let Some(resource) = &flow.resource {
                            if !resource.contains("enrollment.manage.microsoft.com") {
                                let scope = format!("{}/.default", resource);
                                return self
                                    .acquire_token_by_refresh_token(
                                        &token.refresh_token,
                                        vec![&scope],
                                    )
                                    .await;
                            }
                        }
                        Ok(token)
                    }
                    Err(MsalError::AcquireTokenFailed(ref resp)) => {
                        if resp.error_codes.contains(&AUTH_PENDING) {
                            info!("Polling for acquire_token_by_personal_device_flow");
                            return Err(MsalError::MFAPollContinue);
                        }
                        error!(
                            "acquire_token_by_mfa_flow_internal: {}",
                            resp.error_description
                        );
                        Err(MsalError::AcquireTokenFailed(resp.clone()))
                    }
                    Err(e) => Err(e),
                };
            } else {
                // The initiate phase already fell back to a DAG
                return match self.acquire_token_by_device_flow(dag_flow.clone()).await {
                    Ok(token) => {
                        if token.spn()?.to_lowercase() != username.to_lowercase() {
                            return Err(MsalError::GeneralFailure(
                                "The authenticating user did not match".to_string(),
                            ));
                        }
                        // Exchange the Portal MFA token for the requested token
                        let token = if let Some(resource) = &flow.resource {
                            let scope = format!("{}/.default", resource);
                            self.acquire_token_by_refresh_token(&token.refresh_token, vec![&scope])
                                .await?
                        } else {
                            token
                        };
                        Ok(token)
                    }
                    Err(MsalError::AcquireTokenFailed(ref resp)) => {
                        if resp.error_codes.contains(&AUTH_PENDING) {
                            info!("Polling for acquire_token_by_device_flow");
                            return Err(MsalError::MFAPollContinue);
                        }
                        error!(
                            "acquire_token_by_mfa_flow_internal: {}",
                            resp.error_description
                        );
                        Err(MsalError::AcquireTokenFailed(resp.clone()))
                    }
                    Err(e) => Err(e),
                };
            }
        }

        // Use the method that was selected during initiate_acquire_token
        let mfa_method = flow.selected_mfa_method_id.as_deref();

        // Validate the selected method if provided
        if let Some(method) = mfa_method {
            if !flow.has_mfa_method(method) {
                return Err(MsalError::GeneralFailure(format!(
                    "Stored MFA method '{}' is not available. Available methods: {:?}",
                    method,
                    flow.get_available_mfa_methods().join(", ")
                )));
            }
        }

        let selected_mfa_method = flow.get_selected_mfa_method_details();

        let selected_mfa_method = match selected_mfa_method {
            Some(value) => value,
            None => {
                let method_desc = mfa_method.unwrap_or("default");
                return Err(MsalError::GeneralFailure(format!(
                    "Unable to determine MFA method details - selected method was: {}",
                    method_desc
                )));
            }
        };

        match auth_data {
            Some(auth_data) => {
                if selected_mfa_method.auth_method_id == "FidoKey" {
                    let auth_code = self
                        .exchange_fido_assertion_for_auth_code_internal(auth_data, flow)
                        .await?;
                    self.exchange_authorization_code_for_access_token_internal(
                        auth_code,
                        flow.resource.as_deref(),
                        None,
                    )
                    .await
                } else if selected_mfa_method.auth_method_id == "AccessPass" {
                    let auth_code = self
                        .exchange_accesspass_for_auth_code_internal(username, auth_data, flow)
                        .await?;
                    self.exchange_authorization_code_for_access_token_internal(
                        auth_code,
                        flow.resource.as_deref(),
                        None,
                    )
                    .await
                } else {
                    let payload = json!({
                        "AdditionalAuthData": auth_data.trim(),
                        "AuthMethodId": &selected_mfa_method.auth_method_id,
                        "SessionId": &flow.session_id,
                        "FlowToken": &flow.flow_token,
                        "Ctx": &flow.ctx,
                        "Method": "EndAuth",
                    });
                    let url_end_auth = match &flow.url_end_auth {
                        Some(url_end_auth) => url_end_auth,
                        None => {
                            return Err(MsalError::GeneralFailure(
                                "urlEndAuth is missing".to_string(),
                            ))
                        }
                    };

                    let resp = self
                        .client()
                        .post(url_end_auth)
                        .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
                        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                        .header("canary", &flow.canary)
                        .json(&payload)
                        .send()
                        .await
                        .map_err(|e| match MsalError::request_failed(&e) {
                            MsalError::RequestFailed(msg) => MsalError::RequestFailed(format!(
                                "Request to {} failed: {}",
                                url_end_auth, msg
                            )),
                            other => other,
                        })?;
                    if resp.status().is_success() {
                        let text = resp.text().await.map_err(|e| {
                            MsalError::GeneralFailure(format!("Response decoding failed: {}", e))
                        })?;
                        // Check for an error in an auth Config
                        if let Ok(auth_config) = self.parse_auth_config(&text, false, false) {
                            if let Some(service_exception_msg) = auth_config.service_exception_msg {
                                return Err(MsalError::GeneralFailure(
                                    format!("Service exception during acquire_token_by_mfa_flow_internal(): {}", service_exception_msg),
                                ));
                            }
                        }
                        // Parse what should be a json response otherwise
                        let auth_response: AuthResponse = json_from_str(&text)
                            .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                        if auth_response.success {
                            flow.ctx = auth_response.ctx;
                            flow.flow_token = auth_response.flow_token;
                            let auth_code = self
                                .request_authorization_internal(
                                    username,
                                    flow,
                                    &selected_mfa_method,
                                )
                                .await?;
                            self.exchange_authorization_code_for_access_token_internal(
                                auth_code,
                                flow.resource.as_deref(),
                                None,
                            )
                            .await
                        } else if let Some(msg) = auth_response.message {
                            // The submitted code was wrong/expired but the flow
                            // is still valid. Surface a structured error so
                            // consumers can re-prompt for the code. We don't
                            // gate on auth_response.retry here because Entra's
                            // code-submission path is not confirmed to always
                            // include it (unlike the polling branch), and
                            // every message-bearing failure on this path is
                            // retryable in practice.
                            Err(MsalError::MFAInvalidCode(msg))
                        } else {
                            Err(MsalError::GeneralFailure("EndAuth failed".to_string()))
                        }
                    } else {
                        Err(MsalError::GeneralFailure(
                            "EndAuth Authentication request failed".to_string(),
                        ))
                    }
                }
            }
            None => {
                let resp = if let Some(url_end_auth) = &flow.url_end_auth {
                    let url = Url::parse_with_params(
                        url_end_auth,
                        [
                            ("authMethodId", &selected_mfa_method.auth_method_id),
                            (
                                "pollCount",
                                &format!(
                                    "{}",
                                    poll_attempt.ok_or(MsalError::GeneralFailure(
                                        "Poll attempt required".to_string()
                                    ))?
                                ),
                            ),
                        ],
                    )
                    .map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;

                    self.client()
                        .get(url)
                        .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
                        .header("x-ms-sessionId", &flow.session_id)
                        .header("x-ms-flowToken", &flow.flow_token)
                        .header("x-ms-ctx", &flow.ctx)
                        .send()
                        .await
                        .map_err(|e| MsalError::request_failed(&e))?
                } else if let Some(url_session_state) = &flow.url_session_state {
                    let url =
                        Url::parse_with_params(url_session_state, [("code", &flow.session_id)])
                            .map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;
                    let payload = json!({
                        "DeviceCode": &flow.session_id,
                    });

                    self.client()
                        .post(url)
                        .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("canary", &flow.canary)
                        .json(&payload)
                        .send()
                        .await
                        .map_err(|e| MsalError::request_failed(&e))?
                } else {
                    return Err(MsalError::GeneralFailure("Request invalid".to_string()));
                };
                if resp.status().is_success() {
                    let text = resp.text().await.map_err(|e| {
                        MsalError::GeneralFailure(format!("Response decoding failed: {}", e))
                    })?;
                    if flow.url_end_auth.is_some() {
                        // Check for an error in an auth Config
                        if let Ok(auth_config) = self.parse_auth_config(&text, false, false) {
                            if let Some(service_exception_msg) = auth_config.service_exception_msg {
                                return Err(MsalError::GeneralFailure(format!(
                                    "Service exception: {}",
                                    service_exception_msg
                                )));
                            }
                        }
                        // Parse what should be a json response otherwise
                        let auth_response: AuthResponse = json_from_str(&text)
                            .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                        if auth_response.success {
                            flow.ctx = auth_response.ctx;
                            flow.flow_token = auth_response.flow_token;
                            let auth_code = self
                                .request_authorization_internal(
                                    username,
                                    flow,
                                    &selected_mfa_method,
                                )
                                .await?;
                            return self
                                .exchange_authorization_code_for_access_token_internal(
                                    auth_code,
                                    flow.resource.as_deref(),
                                    None,
                                )
                                .await;
                        } else if !auth_response.retry.ok_or(MsalError::GeneralFailure(
                            "Auth response Retry missing".to_string(),
                        ))? {
                            // The server explicitly said not to retry. Treat
                            // this terminal MFA response as an authorization
                            // denial rather than restarting a dead flow.
                            return Err(MsalError::AuthorizationDenied);
                        }
                        Err(MsalError::MFAPollContinue)
                    } else {
                        let status: DeviceCodeStatus = json_from_str(&text)
                            .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
                        if status.authorization_state == 0 {
                            Err(MsalError::MFAPollContinue)
                        } else if status.authorization_state == 1 {
                            Err(MsalError::AuthorizationDenied)
                        } else if status.authorization_state == 2 {
                            let auth_code = self
                                .request_authorization_passwordless_internal(username, flow)
                                .await?;
                            return self
                                .exchange_authorization_code_for_access_token_internal(
                                    auth_code,
                                    flow.resource.as_deref(),
                                    None,
                                )
                                .await;
                        } else {
                            Err(MsalError::GeneralFailure(format!(
                                "Unexpected authorization_state in DeviceCodeStatus {}: {}",
                                status.authorization_state, text
                            )))
                        }
                    }
                } else {
                    Err(MsalError::GeneralFailure(
                        "EndAuth Authentication request failed".to_string(),
                    ))
                }
            }
        }
    }

    fn get_auth_redirect_uri(&self, client_id: Option<&str>, resource: Option<&str>) -> String {
        self.app.get_auth_redirect_uri(client_id, resource)
    }
}

struct EnrollmentKeyWrapper {
    key: RS256Key,
    cert: Certificate,
}

/// The private key a P2P certificate is bound to.
///
/// The device certificate is issued against the existing device enrolment key,
/// while a user certificate is issued against a key generated for the request.
/// A user key must be persisted by the caller alongside the certificate, or the
/// certificate is useless.
#[cfg(feature = "broker")]
#[derive(Clone, Serialize, Deserialize)]
pub enum P2PPrivateKey {
    ExistingDevice(LoadableMsDeviceEnrolmentKey),
    GeneratedUser(LoadableRS256Key),
}

#[cfg(feature = "broker")]
#[derive(Clone, Serialize, Deserialize)]
pub struct P2PCertificate {
    pub certificate_der: Vec<u8>,
    /// The DER encoded issuing CA certificate, as returned by Entra.
    pub ca_certificate_der: Vec<u8>,
    /// The PEM encoded issuing CA certificate. `None` when the CA material
    /// returned by Entra could not be parsed as a certificate.
    pub ca_certificate_pem: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub thumbprint_sha1: String,
    pub dns_names: Vec<String>,
    /// The certificate expiry, in seconds since the unix epoch.
    pub not_after_unix: i64,
    pub private_key: P2PPrivateKey,
}

#[cfg(feature = "broker")]
impl fmt::Debug for P2PCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2PCertificate")
            .field("subject", &self.subject)
            .field("issuer", &self.issuer)
            .field("thumbprint_sha1", &self.thumbprint_sha1)
            .field("dns_names", &self.dns_names)
            .field("not_after_unix", &self.not_after_unix)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// PKCS#10 CertificationRequestInfo with an EMPTY constructed context [0] tag.
/// Microsoft requires the attributes field to be present as an empty CONSTRUCTED
/// tag, which is why this is hand rolled rather than using
/// `x509_cert::request::CertReqInfo`.
#[cfg(feature = "broker")]
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct P2PCertReqInfo {
    pub version: crypto_glue::x509::Version,
    pub subject: Name,
    pub public_key: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    pub attributes: SetOfVec<Attribute>,
}

#[cfg(feature = "broker")]
pub struct BrokerClientApplication {
    app: PublicClientApplication,
    transport_key: Option<LoadableMsOapxbcRsaKey>,
    cert_key: Option<LoadableMsDeviceEnrolmentKey>,
    on_behalf_of_client_id: Option<String>,
    // Replaces the device registration discovery URL in tests.
    discovery_url: Option<String>,
}

/// A Hello key loaded with its PIN.
///
/// It holds the signing key and the storage key from one PIN-authorized load
/// of a LoadableMsHelloKey. Functions that accept it use these keys without
/// loading the Hello key again. Drop it when the authentication operation
/// that unlocked it ends.
#[cfg(feature = "broker")]
pub struct LoadedMsHelloKey {
    signing_key: RS256Key,
    storage_key: StorageKey,
}

#[cfg(feature = "broker")]
impl LoadedMsHelloKey {
    /// Load a Hello key with its PIN.
    ///
    /// # Arguments
    ///
    /// * `hello_key` - A LoadableMsHelloKey provisioned using
    ///   provision_hello_for_business_key.
    ///
    /// * `pin` - The PIN code required to unlock the key.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: The loaded Hello key.
    /// * Failure: An MsalError, indicating the failure. An incorrect PIN
    ///   results in MsalError::TPMFail.
    pub fn load(
        hello_key: &LoadableMsHelloKey,
        pin: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Self, MsalError> {
        let pin = PinValue::new(pin)
            .map_err(|e| MsalError::TPMFail(format!("Failed setting pin value: {:?}", e)))?;
        let (signing_key, hello_storage_key) = tpm
            .ms_hello_key_load(storage_key, hello_key, &pin)
            .map_err(|e| MsalError::TPMFail(format!("{:?}", e)))?;
        Ok(LoadedMsHelloKey {
            signing_key,
            storage_key: hello_storage_key,
        })
    }

    /// The storage key unlocked by the Hello PIN.
    ///
    /// Use it with the TPM to seal and unseal other data for the user, such
    /// as refresh tokens.
    pub fn storage_key(&self) -> &StorageKey {
        &self.storage_key
    }
}

#[cfg(feature = "broker")]
impl BrokerClientApplication {
    /// Create an instance of an application.
    ///
    /// # Arguments
    ///
    /// * `authority` - A URL that identifies a token authority. It should
    ///   be of the format <https://login.microsoftonline.com/your_tenant> By
    ///   default, we will use <https://login.microsoftonline.com/common>.
    ///
    /// * `client_id` - The optional client id of an app which you may
    ///   register in Azure Entra Id. If not specified, certain group
    ///   attributes will be unresolvable. This app may also delegate
    ///   permissions for your logon script access token.
    ///
    /// * `transport_key` - An optional LoadableMsOapxbcRsaKey transport key
    ///   from enrolling the device.
    ///
    /// * `cert_key` - An optional LoadableMsDeviceEnrolmentKey which was used to create
    ///   the enrollment CSR.
    ///
    /// NOTE: If `transport_key` and `cert_key` are not provided from a previous
    /// device enrollment, then enrollment will be required.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        authority: Option<&str>,
        client_id: Option<&str>,
        transport_key: Option<LoadableMsOapxbcRsaKey>,
        cert_key: Option<LoadableMsDeviceEnrolmentKey>,
        #[cfg(feature = "set_timeout")] timeout: Duration,
        #[cfg(feature = "ipvers")] ip_version: &[IpVersion],
    ) -> Result<Self, MsalError> {
        Ok(BrokerClientApplication {
            app: PublicClientApplication::new(
                BROKER_APP_ID,
                authority,
                #[cfg(feature = "set_timeout")]
                timeout,
                #[cfg(feature = "ipvers")]
                ip_version,
            )?,
            transport_key,
            cert_key,
            on_behalf_of_client_id: client_id.map(|s| s.to_string()),
            discovery_url: None,
        })
    }

    fn client(&self) -> &Client {
        self.app.client()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn discover_services(
        &self,
        access_token: &str,
        domain_name: &str,
    ) -> Result<Services, MsalError> {
        match &self.discovery_url {
            Some(discovery_url) => {
                Services::new_with_discovery_url(
                    access_token,
                    domain_name,
                    discovery_url,
                    #[cfg(feature = "set_timeout")]
                    self.app.app.timeout,
                    #[cfg(feature = "ipvers")]
                    &self.app.app.ip_version,
                )
                .await
            }
            None => {
                Services::new(
                    access_token,
                    domain_name,
                    #[cfg(feature = "set_timeout")]
                    self.app.app.timeout,
                    #[cfg(feature = "ipvers")]
                    &self.app.app.ip_version,
                )
                .await
            }
        }
    }

    /// Clears all cookies stored in the internal cookie jar
    ///
    /// This forcibly removes all session and persistent cookies
    /// currently held by the HTTP client. Useful for resetting
    /// authentication state or periodically cycling cookies to
    /// avoid issues with long-lived sessions.
    ///
    /// # Remarks
    ///
    /// This function does not return an error on failure, but will
    /// log an error message if the internal cookie store cannot be
    /// locked.
    pub fn clear_cookies(&self) {
        self.app.clear_cookies()
    }

    fn authority(&self) -> Result<String, MsalError> {
        self.app.authority()
    }

    /// Changes the authority url set at initialization time
    ///
    /// # Arguments
    ///
    /// * `new_authority` - The new authority url to be used when communicating
    ///   with Entra Id.
    ///
    /// # Returns
    /// * Failure: An MsalError, indicating the failure.
    pub fn set_authority(&self, new_authority: &str) -> Result<(), MsalError> {
        self.app.set_authority(new_authority)
    }

    fn transport_key(
        &self,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<MsOapxbcRsaKey, MsalError> {
        let transport_key = &self.transport_key.as_ref()
            .ok_or_else(||
                MsalError::ConfigError("The transport key was not found. Please provide the transport key during initialize of the BrokerClientApplication, or enroll the device.".to_string())
            )?;

        tpm.msoapxbc_rsa_key_load(storage_key, transport_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed to load Msoapxbc: {:?}", e)))
    }

    /// Set the enrollment transport key
    ///
    /// # Arguments
    ///
    /// * `transport_key` - An optional LoadableMsOapxbcRsaKey transport key
    ///   from enrolling the device.
    pub fn set_transport_key(&mut self, transport_key: Option<LoadableMsOapxbcRsaKey>) {
        self.transport_key = transport_key;
    }

    fn cert_key(
        &self,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<EnrollmentKeyWrapper, MsalError> {
        let cert_key = self.cert_key.clone()
            .ok_or_else(||
                MsalError::ConfigError("The certificate key was not found. Please provide the certificate key during initialize of the BrokerClientApplication, or enroll the device.".to_string())
            )?;

        let (key, cert) = tpm
            .ms_device_enrolment_key_load(storage_key, cert_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed to load IdentityKey: {:?}", e)))?;
        Ok(EnrollmentKeyWrapper { key, cert })
    }

    /// Set the enrollment certificate key
    ///
    /// # Arguments
    ///
    /// * `cert_key` - An optional LoadableMsDeviceEnrolmentKey which was used to create
    ///   the enrollment CSR.
    pub fn set_cert_key(&mut self, cert_key: Option<LoadableMsDeviceEnrolmentKey>) {
        self.cert_key = cert_key;
    }

    /// Request a device P2P certificate using the enrolled device certificate.
    ///
    /// # Arguments
    ///
    /// * `tenant_id` - A fallback Entra tenant id or verified domain, used only
    ///   when the device certificate carries no tenant OID. When the certificate
    ///   does carry one it takes precedence and this argument is ignored.
    /// * `device_name` - Device name used as the netbios name and default DNS name.
    /// * `dns_names` - Optional DNS names to request. Defaults to `device_name`.
    /// * `tpm` - The TPM object.
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: The issued P2P certificate material and metadata.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_device_p2p_certificate(
        &self,
        tenant_id: &str,
        device_name: &str,
        dns_names: Option<&[&str]>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<P2PCertificate, MsalError> {
        debug!("Acquiring a device P2P certificate");

        let loadable_cert_key = self.cert_key.clone().ok_or_else(|| {
            MsalError::ConfigError(
                "The certificate key was not found. Please provide the certificate key during initialize of the BrokerClientApplication, or enroll the device.".to_string(),
            )
        })?;
        let cert_key = self.cert_key(tpm, storage_key)?;
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed to convert certificate to DER: {:?}", e))
        })?;
        let request_tenant_id =
            Self::device_certificate_tenant_id(&cert_der)?.unwrap_or_else(|| tenant_id.to_string());
        if request_tenant_id != tenant_id {
            warn!(
                "P2P device certificate tenant {} differs from requested tenant {}; using certificate tenant",
                request_tenant_id, tenant_id
            );
        }
        let token_endpoint = self.tenant_token_endpoint(&request_tenant_id)?;
        let nonce = self.request_nonce_from_endpoint(&token_endpoint).await?;
        let cert = X509::from_der(&cert_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed to create X509 from DER: {:?}", e))
        })?;
        let subject = Name::from_der(
            cert.subject_name()
                .to_der()
                .map_err(|e| MsalError::CryptoFail(format!("Failed encoding subject: {}", e)))?
                .as_slice(),
        )
        .map_err(|e| MsalError::CryptoFail(format!("Failed parsing subject: {:?}", e)))?;
        let (csr_der, public_key_der) = Self::create_p2p_csr(tpm, &cert_key.key, subject)?;
        let csr = STANDARD.encode(&csr_der);
        let dns_names_vec = dns_names
            .map(|names| names.iter().map(|name| name.to_string()).collect())
            .unwrap_or_else(|| vec![device_name.to_string()]);

        let payload = P2PDeviceCertificatePayload::new(&nonce, &csr, device_name, &dns_names_vec);
        if let Ok(pretty) = to_string_pretty(&payload) {
            debug!("P2P Device Certificate Payload: {}", pretty);
        }

        let signed_jwt = Self::sign_p2p_device_jwt(&payload, &cert_der, tpm, &cert_key.key)?;
        let response = self
            .post_p2p_certificate_request(&token_endpoint, &signed_jwt, "2.0")
            .await?;

        Self::p2p_certificate_from_response(
            &response,
            P2PPrivateKey::ExistingDevice(loadable_cert_key),
            &public_key_der,
        )
    }

    /// Request a user P2P certificate using a sealed Primary Refresh Token.
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` - An encrypted Primary Refresh Token.
    /// * `tpm` - The TPM object.
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: The issued P2P certificate material and metadata.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_user_p2p_certificate(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<P2PCertificate, MsalError> {
        debug!("Acquiring a user P2P certificate");

        let transport_key = self.transport_key(tpm, storage_key)?;
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);
        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let tenant_id = if !prt.id_token.tid.is_empty() {
            prt.id_token.tid.clone()
        } else if let Some(utid) = prt.client_info.utid {
            utid.to_string()
        } else {
            return Err(MsalError::GeneralFailure(
                "No tenant id available for P2P user certificate request".to_string(),
            ));
        };
        let token_endpoint = self.tenant_token_endpoint(&tenant_id)?;
        let nonce = self.request_nonce_from_endpoint(&token_endpoint).await?;
        let session_key = prt.session_key()?;

        let loadable_user_key = tpm
            .rs256_create(storage_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed creating P2P user key: {:?}", e)))?;
        let user_key = tpm
            .rs256_load(storage_key, &loadable_user_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed loading P2P user key: {:?}", e)))?;
        let subject = Name::from_str("CN=")
            .map_err(|e| MsalError::CryptoFail(format!("Failed parsing subject: {:?}", e)))?;
        let (csr_der, public_key_der) = Self::create_p2p_csr(tpm, &user_key, subject)?;
        let csr = STANDARD.encode(&csr_der);

        let payload = P2PUserCertificatePayload::new(&prt, &nonce, &csr);
        if let Ok(pretty) = payload.redacted().and_then(|redacted| {
            to_string_pretty(&redacted).map_err(|e| MsalError::InvalidJson(format!("{}", e)))
        }) {
            debug!("P2P User Certificate Payload: {}", pretty);
        }

        let signed_jwt =
            self.sign_p2p_user_jwt(&payload, tpm, storage_key, &transport_key, &session_key)?;
        let response = self
            .post_p2p_certificate_request(&token_endpoint, &signed_jwt, "1.0")
            .await?;

        Self::p2p_certificate_from_response(
            &response,
            P2PPrivateKey::GeneratedUser(loadable_user_key),
            &public_key_der,
        )
    }

    /// Enroll the device in the directory.
    ///
    /// # Arguments
    ///
    /// * `token` - Token obtained via either
    ///   acquire_token_by_username_password_for_device_enrollment
    ///   or acquire_token_by_device_flow.
    ///
    /// * `domain` - The domain the device is to be enrolled in.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    ///
    /// * Success: A LoadableMsOapxbcRsaKey transport key, a LoadableMsDeviceEnrolmentKey certificate key,
    ///   and a `device_id`.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn enroll_device(
        &mut self,
        refresh_token: &str,
        attrs: EnrollAttrs,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<(LoadableMsOapxbcRsaKey, LoadableMsDeviceEnrolmentKey, String), MsalError> {
        // Acquire an actual enrollment token from the token received.
        let token = self
            .acquire_token_by_refresh_token_for_device_enrollment(refresh_token)
            .await?;
        // Create the transport and cert keys
        // Create the CSR
        let (in_progess_enrolment, csr) = tpm
            .ms_device_enrolment_begin(storage_key, "7E980AD9-B86D-4306-9425-9AC066FB014A")
            .map_err(|e| MsalError::TPMFail(format!("Failed creating certificate key: {:?}", e)))?;

        // We need to make the csr into der here, or we can can just yield the der from ms_device_enrolment_begining.
        let csr_der = csr.to_der().map_err(|_|
                // TODO: David, is this the right error here?
                MsalError::GeneralFailure("Unable to convert X509 Request to DER".into()))?;

        let loadable_transport_key = tpm
            .msoapxbc_rsa_key_create(storage_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed creating transport key: {:?}", e)))?;
        self.transport_key = Some(loadable_transport_key.clone());

        // Load the transport key
        let transport_key = match tpm.msoapxbc_rsa_key_load(storage_key, &loadable_transport_key) {
            Ok(transport_key) => transport_key,
            Err(e) => {
                return Err(MsalError::TPMFail(format!(
                    "Failed loading id key: {:?}",
                    e
                )))
            }
        };

        let transport_key_der = tpm
            .msoapxbc_rsa_public_as_der(&transport_key)
            .map_err(|err| {
                MsalError::TPMFail(format!("Failed getting transport key as der: {:?}", err))
            })?;

        let transport_key_rsa = Rsa::public_key_from_der(&transport_key_der)
            .map_err(|e| MsalError::TPMFail(format!("{}", e)))?;

        let (cert, device_id) = match &token.access_token {
            Some(access_token) => {
                self.enroll_device_internal(access_token, attrs, &transport_key_rsa, &csr_der)
                    .await?
            }
            None => {
                return Err(MsalError::GeneralFailure(
                    "Access token not found".to_string(),
                ))
            }
        };

        let cert_der = cert.to_der().map_err(|_|
                // TODO: David, is this the right error here?
                MsalError::GeneralFailure("Unable to convert X509 to DER".into()))?;

        // To help prevent mismatches between the tpm crypto lib and openssl, we
        // want the certificate *der* here. This way you don't have to worry about it
        // as much when you load, and it saves you having to do the translation.
        let new_loadable_cert_key = tpm
            .ms_device_enrolment_finalise(storage_key, in_progess_enrolment, &cert_der)
            .map_err(|err| {
                MsalError::TPMFail(format!("Failed creating loadable identity key: {:?}", err))
            })?;

        self.cert_key = Some(new_loadable_cert_key.clone());
        Ok((
            loadable_transport_key,
            new_loadable_cert_key,
            device_id.to_string(),
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn enroll_device_internal(
        &self,
        access_token: &str,
        attrs: EnrollAttrs,
        transport_key: &Rsa<Public>,
        csr_der: &Vec<u8>,
    ) -> Result<(X509, String), MsalError> {
        let services = self
            .discover_services(access_token, &attrs.target_domain)
            .await?;
        services
            .enroll_device(access_token, attrs, transport_key, csr_der)
            .await
    }

    /// Gets a token for a given resource via user credentials.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// * `request_resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `on_behalf_of_client_id`: Request a resource or scope on behalf of
    ///   the specified client_id. Optional. This option requires libhimmelblau
    ///   be built with the `on_behalf_of` feature.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_username_password(
        &self,
        username: &str,
        password: &str,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        let v2_endpoint = !scopes.is_empty();
        if !scopes.is_empty() && request_resource.is_some() {
            return Err(MsalError::GeneralFailure(
                "Scopes cannot be specified with a request_resource".to_string(),
            ));
        }
        let prt = self
            .acquire_user_prt_by_username_password_internal(username, password, tpm, storage_key)
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = prt.session_key()?;
        let mut token = self
            .exchange_prt_for_access_token_internal(
                &prt,
                scopes.clone(),
                v2_endpoint,
                tpm,
                storage_key,
                &transport_key,
                &session_key,
                request_resource,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                None,
                #[cfg(feature = "pop_support")]
                None,
                false,
            )
            .await?;
        token.client_info = prt.client_info.clone();
        token.prt = Some(self.seal_user_prt(&prt, tpm, prt_storage_key)?);
        Ok(token)
    }

    /// Acquire token(s) based on a refresh token (RT) obtained from elsewhere.
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - The old refresh token, as a string.
    ///
    /// * `scopes` - The scopes associated with this old RT.
    ///
    /// * `request_resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `on_behalf_of_client_id`: Request a resource or scope on behalf of
    ///   the specified client_id. Optional. This option requires libhimmelblau
    ///   be built with the `on_behalf_of` feature.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A UserToken, which means migration was successful.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_refresh_token(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        self.acquire_token_by_refresh_token_internal(
            refresh_token,
            scopes,
            request_resource,
            #[cfg(feature = "on_behalf_of")]
            on_behalf_of_client_id,
            false,
            tpm,
            storage_key,
        )
        .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_token_by_refresh_token_internal(
        &self,
        refresh_token: &str,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        demand_mfa: bool,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        let prt = self
            .acquire_user_prt_by_refresh_token_internal(refresh_token, tpm, storage_key)
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = prt.session_key()?;
        let v2_endpoint = !scopes.is_empty();
        if !scopes.is_empty() && request_resource.is_some() {
            return Err(MsalError::GeneralFailure(
                "Scopes cannot be specified with a request_resource".to_string(),
            ));
        }
        let mut token = self
            .exchange_prt_for_access_token_internal(
                &prt,
                scopes.clone(),
                v2_endpoint,
                tpm,
                storage_key,
                &transport_key,
                &session_key,
                request_resource,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                None,
                #[cfg(feature = "pop_support")]
                None,
                demand_mfa,
            )
            .await?;
        token.client_info = prt.client_info.clone();
        token.prt = Some(self.seal_user_prt(&prt, tpm, prt_storage_key)?);
        Ok(token)
    }

    /// Initiate an OAuth 2.0 authorization code flow with PKCE.
    ///
    /// The caller is responsible for opening or presenting the returned URL
    /// and capturing the final redirect URI.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn initiate_authorization_code_pkce_flow(
        &self,
        scopes: Vec<&str>,
        redirect_uri: &str,
    ) -> Result<AuthorizationCodePkceFlow, MsalError> {
        self.app
            .initiate_authorization_code_pkce_flow(scopes, redirect_uri)
    }

    /// Exchange a captured authorization-code redirect for a token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_authorization_code_pkce_flow(
        &self,
        flow: &AuthorizationCodePkceFlow,
        redirect_url: &str,
    ) -> Result<UserToken, MsalError> {
        self.app
            .acquire_token_by_authorization_code_pkce_flow(flow, redirect_url)
            .await
    }

    /// Gets a token for enrollment via user credentials.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_username_password_for_device_enrollment(
        &self,
        username: &str,
        password: &str,
    ) -> Result<UserToken, MsalError> {
        let drs_scope = "https://enrollment.manage.microsoft.com/.default";
        self.app
            .acquire_token_by_username_password(username, password, vec![drs_scope])
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_token_by_refresh_token_for_device_enrollment(
        &self,
        refresh_token: &str,
    ) -> Result<UserToken, MsalError> {
        let drs_scope = format!("{}/.default", DRS_APP_ID);
        self.app
            .acquire_token_by_refresh_token(refresh_token, vec![&drs_scope])
            .await
    }

    /// Initiate a Device Flow instance for enrollment, which will be
    /// used in acquire_token_by_device_flow.
    ///
    /// # Returns
    ///
    /// * Success: A DeviceAuthorizationResponse containing a user_code key,
    ///   among others
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn initiate_device_flow_for_device_enrollment(
        &self,
        #[cfg(feature = "optional_mfa")] options: &[AuthOption],
    ) -> Result<DeviceAuthorizationResponse, MsalError> {
        #[cfg(feature = "optional_mfa")]
        let portal_scope = if options.contains(&AuthOption::ForceMFA) {
            format!("{}/.default", AZURE_PORTAL_APP_ID)
        } else {
            format!("{}/.default", DRS_APP_ID)
        };
        #[cfg(not(feature = "optional_mfa"))]
        let portal_scope = format!("{}/.default", AZURE_PORTAL_APP_ID);
        self.app.initiate_device_flow(vec![&portal_scope]).await
    }

    /// Obtain token for enrollment by a device flow object, with customizable
    /// polling effect.
    ///
    /// # Arguments
    ///
    /// * `flow` - A DeviceAuthorizationResponse previously generated by
    ///   initiate_device_flow.
    ///
    /// # Returns
    ///
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_device_flow(
        &self,
        flow: DeviceAuthorizationResponse,
    ) -> Result<UserToken, MsalError> {
        let portal_token = self.app.acquire_token_by_device_flow(flow).await?;
        let drs_scope = "https://enrollment.manage.microsoft.com/.default";
        self.app
            .acquire_token_by_refresh_token(&portal_token.refresh_token, vec![&drs_scope])
            .await
    }

    /// Check if a user exists in Azure Entra ID
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `options` - Authentication options to enable, such as Fido and
    ///   Passwordless auth. Pass `IntuneEnable` to use the Microsoft Intune
    ///   service principal instead of the Device Registration Service resource.
    ///
    /// # Returns
    /// * Success: An AuthInit object. Call `exists` to get the result.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn check_user_exists(
        &self,
        username: &str,
        options: &[AuthOption],
    ) -> Result<AuthInit, MsalError> {
        let resource = device_enrollment_resource(options);
        self.app
            .check_user_exists(username, Some(resource), options)
            .await
    }

    /// Initiate an MFA flow for enrollment via user credentials.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `options` - Authentication options to enable, such as Fido. Pass
    ///   `IntuneEnable` to use the Microsoft Intune service principal instead
    ///   of the Device Registration Service resource.
    ///
    /// * `auth_init` - The result of `check_user_exists`, required if called
    ///   prior to `initiate_acquire_token_by_mfa_flow_for_device_enrollment`.
    ///
    /// * `selected_method` - Optional specific MFA method ID to use. Only available when
    ///   the `mfa_method_selection` feature is enabled.
    ///
    /// # Returns
    /// * Success: A MFAAuthContinue containing the information needed to continue the
    ///   authentication flow.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn initiate_acquire_token_by_mfa_flow_for_device_enrollment(
        &self,
        username: &str,
        password: Option<&str>,
        options: &[AuthOption],
        auth_init: Option<AuthInit>,
        #[cfg(feature = "mfa_method_selection")] selected_method: Option<&str>,
    ) -> Result<MFAAuthContinue, MsalError> {
        let resource = device_enrollment_resource(options);
        self.app
            .initiate_acquire_token_by_mfa_flow(
                username,
                password,
                vec![],
                Some(resource),
                options,
                auth_init,
                #[cfg(feature = "mfa_method_selection")]
                selected_method,
            )
            .await
    }

    /// Initiate an MFA flow via user credentials (without enrollment-specific
    /// resource scoping).
    ///
    /// This is the non-enrollment counterpart of
    /// `initiate_acquire_token_by_mfa_flow_for_device_enrollment`. The resulting
    /// token is scoped to the default resource (MS Graph) rather than Intune,
    /// making it suitable for scenarios where device enrollment is not desired.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `options` - Authentication options to enable, such as Fido.
    ///
    /// * `auth_init` - The result of `check_user_exists`.
    ///
    /// * `selected_method` - Optional specific MFA method ID to use. Only available
    ///   when the `mfa_method_selection` feature is enabled.
    ///
    /// # Returns
    /// * Success: A MFAAuthContinue containing the information needed to continue the
    ///   authentication flow.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn initiate_acquire_token_by_mfa_flow(
        &self,
        username: &str,
        password: Option<&str>,
        options: &[AuthOption],
        auth_init: Option<AuthInit>,
        #[cfg(feature = "mfa_method_selection")] selected_method: Option<&str>,
    ) -> Result<MFAAuthContinue, MsalError> {
        self.app
            .initiate_acquire_token_by_mfa_flow(
                username,
                password,
                vec![],
                None,
                options,
                auth_init,
                #[cfg(feature = "mfa_method_selection")]
                selected_method,
            )
            .await
    }

    /// Obtain token by a MFA flow object.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `auth_data` - An optional token received for the MFA flow (some MFA
    ///   flows do not require input).
    ///
    /// * `poll_attempt` - The polling attempt number.
    ///
    /// * `flow` - A MFAAuthContinue previously generated by
    ///   initiate_acquire_token_by_mfa_flow.
    ///
    /// # Returns
    ///
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_mfa_flow(
        &self,
        username: &str,
        auth_data: Option<&str>,
        poll_attempt: Option<u32>,
        flow: &mut MFAAuthContinue,
    ) -> Result<UserToken, MsalError> {
        self.app
            .acquire_token_by_mfa_flow(username, auth_data, poll_attempt, flow)
            .await
    }

    // TODO: add condition here to support v2 endpoints?
    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_nonce(&self) -> Result<String, MsalError> {
        let token_endpoint = format!("{}/oauth2/token", self.authority()?);
        self.request_nonce_from_endpoint(&token_endpoint).await
    }

    fn tenant_token_endpoint(&self, tenant_id: &str) -> Result<String, MsalError> {
        if tenant_id.is_empty() || tenant_id.contains('/') {
            return Err(MsalError::ConfigError(
                "Invalid tenant id for P2P certificate request".to_string(),
            ));
        }

        let mut authority = Url::parse(&self.authority()?)
            .map_err(|e| MsalError::URLFormatFailed(format!("{}", e)))?;
        authority.set_path(&format!("{}/oauth2/token", tenant_id));
        authority.set_query(None);
        authority.set_fragment(None);
        Ok(authority.to_string())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn request_nonce_from_endpoint(&self, token_endpoint: &str) -> Result<String, MsalError> {
        let resp = self
            .client()
            .post(token_endpoint)
            .form(&[("grant_type", "srv_challenge")])
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: Nonce = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(json_resp.nonce)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    fn device_certificate_tenant_id(cert_der: &[u8]) -> Result<Option<String>, MsalError> {
        const TENANT_ID_OID: &str = "1.2.840.113556.1.5.284.5";

        let cert = crypto_glue::x509::Certificate::from_der(cert_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed parsing device certificate DER: {:?}", e))
        })?;
        let extensions = match cert.tbs_certificate().extensions() {
            Some(extensions) => extensions,
            None => return Ok(None),
        };
        let raw = extensions
            .iter()
            .find(|ext| ext.extn_id.to_string() == TENANT_ID_OID)
            .map(|ext| ext.extn_value.as_bytes());
        let raw = match raw {
            Some(raw) => raw,
            None => return Ok(None),
        };
        // A tenant OID we can't make sense of is not fatal, since the caller
        // supplies a fallback tenant id.
        match Self::tenant_id_from_device_certificate_oid(raw) {
            Ok(tenant_id) => Ok(Some(tenant_id)),
            Err(e) => {
                warn!("Ignoring device certificate tenant OID: {:?}", e);
                Ok(None)
            }
        }
    }

    fn tenant_id_from_device_certificate_oid(raw: &[u8]) -> Result<String, MsalError> {
        let tenant_bytes = Self::device_certificate_oid_guid(raw).ok_or_else(|| {
            MsalError::CryptoFail("Invalid device certificate tenant OID length".to_string())
        })?;

        Ok(Uuid::from_bytes_le(tenant_bytes).to_string())
    }

    /// The tenant OID value is an OCTET STRING wrapping the raw tenant GUID,
    /// but the encoding varies, so take whichever reading yields a GUID.
    fn device_certificate_oid_guid(raw: &[u8]) -> Option<[u8; 16]> {
        // Canonical DER, `04 10 <guid>`.
        if let Ok(octet_string) = OctetString::from_der(raw) {
            if let Ok(guid) = octet_string.as_bytes().try_into() {
                return Some(guid);
            }
        }
        // A BER long form length, `04 81 10 <guid>`, which the der crate
        // rejects as non canonical but Entra does emit.
        if let [0x04, 0x81, len, guid @ ..] = raw {
            if usize::from(*len) == guid.len() {
                if let Ok(guid) = guid.try_into() {
                    return Some(guid);
                }
            }
        }
        // The bare GUID, with no OCTET STRING wrapper at all.
        raw.try_into().ok()
    }

    fn p2p_compact_signing_input<T: Serialize, U: Serialize>(
        header: &T,
        payload: &U,
    ) -> Result<String, MsalError> {
        let header_json = json_to_vec(header).map_err(|e| {
            MsalError::InvalidJson(format!("Failed serializing P2P JWT header: {}", e))
        })?;
        let payload_json = json_to_vec(payload).map_err(|e| {
            MsalError::InvalidJson(format!("Failed serializing P2P JWT payload: {}", e))
        })?;

        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(payload_json)
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn sign_p2p_device_jwt(
        payload: &P2PDeviceCertificatePayload,
        cert_der: &[u8],
        tpm: &mut BoxedDynTpm,
        signing_key: &RS256Key,
    ) -> Result<String, MsalError> {
        let x5c = STANDARD.encode(cert_der);
        let header = P2PDeviceCertificateHeader {
            alg: "RS256",
            typ: "JWT",
            x5c: &x5c,
        };
        debug!(
            "P2P Device Certificate Header: {}",
            json!({
                "alg": header.alg,
                "typ": header.typ,
                "x5c": "<base64 DER certificate>"
            })
        );
        let signing_input = Self::p2p_compact_signing_input(&header, payload)?;
        let signature = tpm
            .rs256_sign(signing_key, signing_input.as_bytes())
            .map_err(|e| MsalError::TPMFail(format!("Failed signing P2P device JWT: {:?}", e)))?;
        let signature_bytes: Box<[u8]> = signature.into();

        Ok(format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(&signature_bytes)
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn sign_p2p_user_jwt_with_key(
        payload: &P2PUserCertificatePayload,
        ctx: &[u8],
        hmac_key: &[u8],
    ) -> Result<String, MsalError> {
        let ctx = STANDARD.encode(ctx);
        let header = P2PUserCertificateHeader {
            alg: "HS256",
            typ: "JWT",
            ctx: &ctx,
        };
        debug!(
            "P2P User Certificate Header: {}",
            json!({
                "alg": header.alg,
                "typ": header.typ,
                "ctx": "<base64 context>"
            })
        );
        let signing_input = Self::p2p_compact_signing_input(&header, payload)?;
        let signature = Self::hmac_sha256(hmac_key, signing_input.as_bytes())?;

        Ok(format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(signature)
        ))
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, MsalError> {
        let key = PKey::hmac(key)
            .map_err(|e| MsalError::CryptoFail(format!("Failed creating HMAC key: {}", e)))?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)
            .map_err(|e| MsalError::CryptoFail(format!("Failed creating HMAC signer: {}", e)))?;
        signer
            .update(data)
            .map_err(|e| MsalError::CryptoFail(format!("Failed updating HMAC signer: {}", e)))?;
        signer
            .sign_to_vec()
            .map_err(|e| MsalError::CryptoFail(format!("Failed signing HMAC: {}", e)))
    }

    /// Sign a P2P user certificate request with the PRT session key.
    ///
    /// This deliberately avoids `sign_session_key_jwt`, which goes through
    /// compact_jwt's `MsOapxbcSessionKey::sign`. That implementation embeds a
    /// `kid` header and uses a 32 byte context, while the broker sends exactly
    /// three header fields (`alg`, `typ`, `ctx`) and a 24 byte context. Entra
    /// rejects the P2P request otherwise. The KDF label and the
    /// `derive_key_aes256(key, label, ctx)` argument order below match
    /// compact_jwt, so the server derives the same key from our `ctx`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn sign_p2p_user_jwt(
        &self,
        payload: &P2PUserCertificatePayload,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
    ) -> Result<String, MsalError> {
        const P2P_CTX_LEN: usize = 24;
        const AAD_KDF_LABEL: &[u8; 26] = b"AzureAD-SecureConversation";

        let mut ctx = [0u8; P2P_CTX_LEN];
        rand_bytes(&mut ctx)
            .map_err(|e| MsalError::CryptoFail(format!("Failed creating P2P context: {}", e)))?;

        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);
        let session_key = MsOapxbcSessionKey::complete_tpm_rsa_oaep_key_agreement(
            tpm,
            prt_storage_key,
            transport_key,
            &session_key.session_key_jwe,
        )
        .map_err(|e| MsalError::CryptoFail(format!("Unable to decipher session_key_jwe: {}", e)))?;
        let MsOapxbcSessionKey::A256GCM { sealed_session_key } = session_key;
        let aes_key = tpm
            .unseal_data(prt_storage_key, &sealed_session_key)
            .map_err(|e| {
                MsalError::TPMFail(format!("Failed unsealing PRT session key: {:?}", e))
            })?;
        let derived_key = crypto_glue::nist_sp800_108_kdf_hmac_sha256::derive_key_aes256(
            &aes_key,
            AAD_KDF_LABEL,
            &ctx,
        )
        .ok_or_else(|| {
            MsalError::CryptoFail("Failed deriving P2P user JWT signing key".to_string())
        })?;

        Self::sign_p2p_user_jwt_with_key(payload, &ctx, &derived_key)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn create_p2p_csr(
        tpm: &mut BoxedDynTpm,
        signing_key: &RS256Key,
        subject: Name,
    ) -> Result<(Vec<u8>, Vec<u8>), MsalError> {
        let public_key = tpm
            .rs256_public(signing_key)
            .map_err(|e| MsalError::TPMFail(format!("Failed getting public key: {:?}", e)))?;
        let public_key_der = public_key
            .to_public_key_der()
            .map_err(|e| MsalError::CryptoFail(format!("Failed encoding public key: {:?}", e)))?;
        let spki = SubjectPublicKeyInfoOwned::try_from(public_key_der.as_bytes())
            .map_err(|e| MsalError::CryptoFail(format!("Failed parsing SPKI: {:?}", e)))?;

        let cert_req_info = P2PCertReqInfo {
            version: crypto_glue::x509::Version::V1,
            subject,
            public_key: spki,
            attributes: SetOfVec::new(),
        };
        let tbs_der = cert_req_info
            .to_der()
            .map_err(|e| MsalError::CryptoFail(format!("Failed encoding CSR info: {:?}", e)))?;
        let signature = tpm
            .rs256_sign(signing_key, &tbs_der)
            .map_err(|e| MsalError::TPMFail(format!("Failed signing CSR: {:?}", e)))?;
        let signature_bytes: Box<[u8]> = signature.into();
        let signature_algorithm = AlgorithmIdentifierOwned {
            oid: rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
            parameters: Some(
                crypto_glue::der::asn1::AnyRef::from(crypto_glue::der::asn1::Null).into(),
            ),
        };

        #[derive(Sequence)]
        struct P2PCertReq {
            info: P2PCertReqInfo,
            algorithm: AlgorithmIdentifierOwned,
            signature: BitString,
        }

        let cert_req = P2PCertReq {
            info: cert_req_info,
            algorithm: signature_algorithm,
            signature: BitString::from_bytes(&signature_bytes).map_err(|e| {
                MsalError::CryptoFail(format!("Failed creating CSR signature: {:?}", e))
            })?,
        };
        let csr_der = cert_req
            .to_der()
            .map_err(|e| MsalError::CryptoFail(format!("Failed encoding CSR: {:?}", e)))?;

        Ok((csr_der, public_key_der.to_vec()))
    }

    fn x509_name_to_string(name: &openssl::x509::X509NameRef) -> String {
        name.entries()
            .map(|entry| {
                let key = entry.object().nid().short_name().unwrap_or("OID");
                let value = entry
                    .data()
                    .to_string()
                    .map(|value| value.to_string())
                    .unwrap_or_else(|_| "<non-utf8>".to_string());
                format!("{}={}", key, value)
            })
            .collect::<Vec<String>>()
            .join(", ")
    }

    fn p2p_certificate_from_response(
        response: &P2PCertificateResponse,
        private_key: P2PPrivateKey,
        expected_public_key_der: &[u8],
    ) -> Result<P2PCertificate, MsalError> {
        let certificate_der = STANDARD
            .decode(&response.x5c)
            .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?;
        let cert = X509::from_der(&certificate_der)
            .map_err(|e| MsalError::CryptoFail(format!("Failed parsing P2P certificate: {}", e)))?;
        let cert_public_key_der = cert
            .public_key()
            .and_then(|key| key.public_key_to_der())
            .map_err(|e| {
                MsalError::CryptoFail(format!("Failed reading P2P certificate public key: {}", e))
            })?;
        if cert_public_key_der != expected_public_key_der {
            return Err(MsalError::CryptoFail(
                "P2P certificate public key does not match CSR key".to_string(),
            ));
        }

        let thumbprint_sha1 = hash(MessageDigest::sha1(), &certificate_der)
            .map_err(|e| MsalError::CryptoFail(format!("{}", e)))?
            .iter()
            .map(|byte| format!("{:02X}", byte))
            .collect::<String>();
        let dns_names = cert
            .subject_alt_names()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|name| name.dnsname().map(|dns| dns.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let not_after_unix = Self::asn1_time_to_unix(cert.not_after())?;

        // x5c_ca carries the DER encoded issuing CA certificate. Failing to
        // parse it isn't fatal, since the issued certificate is what the caller
        // asked for, but don't claim it's a certificate when it doesn't parse.
        let ca_certificate_der = STANDARD
            .decode(&response.x5c_ca)
            .map_err(|e| MsalError::InvalidBase64(format!("{}", e)))?;
        let ca_certificate_pem = match X509::from_der(&ca_certificate_der) {
            Ok(_) => Some(format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                response.x5c_ca
            )),
            Err(e) => {
                warn!("Failed parsing the P2P issuing CA certificate: {}", e);
                None
            }
        };

        Ok(P2PCertificate {
            certificate_der,
            ca_certificate_der,
            ca_certificate_pem,
            subject: Self::x509_name_to_string(cert.subject_name()),
            issuer: Self::x509_name_to_string(cert.issuer_name()),
            thumbprint_sha1,
            dns_names,
            not_after_unix,
            private_key,
        })
    }

    fn asn1_time_to_unix(time: &Asn1TimeRef) -> Result<i64, MsalError> {
        let epoch = Asn1Time::from_unix(0)
            .map_err(|e| MsalError::CryptoFail(format!("Failed creating unix epoch: {}", e)))?;
        let diff = epoch.diff(time).map_err(|e| {
            MsalError::CryptoFail(format!("Failed comparing certificate time: {}", e))
        })?;

        Ok(i64::from(diff.days) * 86400 + i64::from(diff.secs))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn post_p2p_certificate_request(
        &self,
        token_endpoint: &str,
        signed_jwt: &str,
        windows_api_version: &str,
    ) -> Result<P2PCertificateResponse, MsalError> {
        let params = [
            ("windows_api_version", windows_api_version),
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("request", signed_jwt),
        ];

        let mut debug_payload = params;
        debug_payload[2] = ("request", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_payload) {
            debug!("POST {}: {}", token_endpoint, pretty);
        }

        let resp = self
            .client()
            .post(token_endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            resp.json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn build_jwt_by_username_password(
        &self,
        username: &str,
        password: &str,
        cert: Option<&X509>,
    ) -> Result<Jws, MsalError> {
        let nonce = self.request_nonce().await?;

        let mut builder = JwsBuilder::from(
            serde_json::to_vec(&UsernamePasswordAuthenticationPayload::new(
                username, password, &nonce,
            ))
            .map_err(|e| {
                MsalError::InvalidJson(format!("Failed serializing UsernamePassword JWT: {}", e))
            })?,
        )
        .set_typ(Some("JWT"));

        if let Some(cert) = cert {
            builder = builder.set_x5c(Some(vec![cert
                .to_der()
                .map_err(|e| MsalError::CryptoFail(format!("{}", e)))?]));
        }

        let jwt = builder.build();

        if let Ok(mut debug_jwt) = jwt.from_json::<Value>() {
            debug_jwt["password"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&debug_jwt) {
                debug!("Username/Password JWT: {}", pretty);
            }
        }

        Ok(jwt)
    }

    /// Gets a Primary Refresh Token (PRT) via user credentials.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `password` - The password.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: An encrypted PrimaryRefreshToken, containing a refresh_token and tgt.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_user_prt_by_username_password(
        &self,
        username: &str,
        password: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let prt = self
            .acquire_user_prt_by_username_password_internal(username, password, tpm, storage_key)
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        self.seal_user_prt(&prt, tpm, prt_storage_key)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_user_prt_by_username_password_internal(
        &self,
        username: &str,
        password: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<PrimaryRefreshToken, MsalError> {
        debug!("Acquiring User PRT via Username/Password");

        let cert_key = self.cert_key(tpm, storage_key)?;
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed to convert certificate to DER: {:?}", e))
        })?;
        let cert = X509::from_der(&cert_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed to create X509 from DER: {:?}", e))
        })?;
        let jwt = self
            .build_jwt_by_username_password(username, password, Some(&cert))
            .await?;
        let signed_jwt = self.sign_jwt(&jwt, tpm, storage_key).await?;

        self.acquire_user_prt_jwt(&signed_jwt).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn build_jwt_by_refresh_token(
        &self,
        refresh_token: &str,
        cert: Option<&X509>,
    ) -> Result<Jws, MsalError> {
        let nonce = self.request_nonce().await?;

        let mut builder = JwsBuilder::from(
            serde_json::to_vec(&RefreshTokenAuthenticationPayload::new(
                refresh_token,
                &nonce,
            ))
            .map_err(|e| {
                MsalError::InvalidJson(format!("Failed serializing RefreshToken JWT: {}", e))
            })?,
        )
        .set_typ(Some("JWT"));

        if let Some(cert) = cert {
            builder = builder.set_x5c(Some(vec![cert
                .to_der()
                .map_err(|e| MsalError::CryptoFail(format!("{}", e)))?]));
        }

        let jwt = builder.build();

        if let Ok(mut debug_jwt) = jwt.from_json::<Value>() {
            debug_jwt["refresh_token"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&debug_jwt) {
                debug!("Refresh Token JWT: {}", pretty);
            }
        }

        Ok(jwt)
    }

    /// Gets a Primary Refresh Token (PRT) via a refresh token (RT) obtained
    /// previously.
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - The old refresh token, as a string.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: An encrypted PrimaryRefreshToken, containing a refresh_token and tgt.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_user_prt_by_refresh_token(
        &self,
        refresh_token: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let prt = self
            .acquire_user_prt_by_refresh_token_internal(refresh_token, tpm, storage_key)
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        self.seal_user_prt(&prt, tpm, prt_storage_key)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_user_prt_by_refresh_token_internal(
        &self,
        refresh_token: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<PrimaryRefreshToken, MsalError> {
        debug!("Acquiring User PRT via Refresh Token");

        let cert_key = self.cert_key(tpm, storage_key)?;
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed to convert certificate to DER: {:?}", e))
        })?;
        let cert = X509::from_der(&cert_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed to create X509 from DER: {:?}", e))
        })?;
        let jwt = self
            .build_jwt_by_refresh_token(refresh_token, Some(&cert))
            .await?;
        let signed_jwt = self.sign_jwt(&jwt, tpm, storage_key).await?;

        self.acquire_user_prt_jwt(&signed_jwt).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn sign_jwt(
        &self,
        jwt: &Jws,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        let cert_key = self.cert_key(tpm, storage_key)?;
        let mut jws_tpm_signer = match JwsTpmRs256Signer::new(tpm, &cert_key.key) {
            Ok(jws_tpm_signer) => jws_tpm_signer,
            Err(e) => {
                return Err(MsalError::TPMFail(format!(
                    "Failed loading tpm signer: {}",
                    e
                )))
            }
        };

        let signed_jwt = match jws_tpm_signer.sign(jwt) {
            Ok(signed_jwt) => signed_jwt,
            Err(e) => return Err(MsalError::TPMFail(format!("Failed signing jwk: {}", e))),
        };

        Ok(format!("{}", signed_jwt))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn sign_jwt_with_loaded_cert_key(
        &self,
        jwt: &Jws,
        tpm: &mut BoxedDynTpm,
        cert_key: &EnrollmentKeyWrapper,
    ) -> Result<String, MsalError> {
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed encoding device certificate: {e}"))
        })?;
        let cert = X509::from_der(&cert_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed parsing device certificate: {e}"))
        })?;
        let public_key = cert
            .public_key()
            .map_err(|e| MsalError::CryptoFail(format!("Failed reading certificate key: {e}")))?;
        let public_key_der = public_key
            .public_key_to_der()
            .map_err(|e| MsalError::CryptoFail(format!("Failed encoding certificate key: {e}")))?;
        let key_id = hash(MessageDigest::sha256(), &public_key_der).map_err(|e| {
            MsalError::CryptoFail(format!("Failed fingerprinting certificate key: {e}"))
        })?;
        let key_id = key_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        let mut header = jwt.header().clone();
        header.alg = JwaAlg::RS256;
        if header.kid.is_none() {
            header.kid = Some(key_id);
        }
        let header = serde_json::to_vec(&header)
            .map_err(|e| MsalError::InvalidJson(format!("Failed serializing JWT header: {e}")))?;
        let header = URL_SAFE_NO_PAD.encode(header);
        let payload = URL_SAFE_NO_PAD.encode(jwt.payload());
        let signing_input = format!("{header}.{payload}");
        let signature = tpm
            .rs256_sign(&cert_key.key, signing_input.as_bytes())
            .map_err(|e| MsalError::TPMFail(format!("Failed signing JWT: {e:?}")))?;

        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_vec())
        ))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_user_prt_jwt(
        &self,
        signed_jwt: &str,
    ) -> Result<PrimaryRefreshToken, MsalError> {
        debug!("Acquiring User PRT via JWT");

        // [MS-OAPXBC] 3.2.5.1.2 POST (Request for Primary Refresh Token)
        let params = [
            ("windows_api_version", "2.0"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("request", signed_jwt),
            ("client_info", "1"),
            ("tgt", "true"),
        ];

        // TODO: add condition here to support v2 endpoints?
        let url = format!("{}/oauth2/token", self.authority()?);

        let mut debug_payload = params;
        debug_payload[2] = ("request", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_payload) {
            debug!("POST {}: {}", url, pretty);
        }

        let resp = self
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let json_resp: PrimaryRefreshToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(json_resp)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn sign_session_key_jwt(
        &self,
        jwt: &Jws,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
    ) -> Result<String, MsalError> {
        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let signed_jwt = session_key.sign(tpm, transport_key, prt_storage_key, jwt)?;

        Ok(format!("{}", signed_jwt))
    }

    /// Request a Microsoft-issued OpenSSH user certificate using a sealed PRT.
    ///
    /// This reuses the PRT JWT-bearer exchange to obtain a normal refresh token,
    /// then performs the Azure SSH certificate token exchange. The caller owns
    /// the matching RSA private key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn exchange_prt_for_ssh_certificate(
        &self,
        sealed_prt: &SealedData,
        openssh_public_key: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<EntraSshCertificate, MsalError> {
        let jwk = ssh_rsa_public_key_to_jwk(openssh_public_key)?;
        let transport_key = self.transport_key(tpm, storage_key)?;
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);
        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let session_key = prt.session_key()?;
        let redirect_uri = self.app.get_auth_redirect_uri(Some(AZURE_CLI_APP_ID), None);
        let bearer_token = self
            .exchange_prt_for_refresh_token_jwt_bearer(
                &prt,
                tpm,
                storage_key,
                &transport_key,
                &session_key,
                AZURE_CLI_APP_ID,
                &redirect_uri,
                None,
            )
            .await?;
        self.acquire_ssh_certificate_with_refresh_token(&bearer_token.refresh_token, &jwk)
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_ssh_certificate_with_refresh_token(
        &self,
        refresh_token: &str,
        jwk: &SshRsaJwk,
    ) -> Result<EntraSshCertificate, MsalError> {
        let payload = build_ssh_certificate_request_form(refresh_token, jwk)?;
        let url = format!("{}/oauth2/v2.0/token", self.authority()?);
        debug!("POST SSH certificate request {} for key {}", url, jwk.kid);

        let response = self
            .client()
            .post(&url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if response.status().is_success() {
            let response: SshCertificateTokenResponse = response
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            parse_ssh_certificate_response(response, jwk)
        } else {
            let response: ErrorResponse = response
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(response))
        }
    }

    /// Given the primary refresh token, this method requests an access token.
    ///
    /// Scoped bearer requests use PRT protocol v3 with the target scopes in the
    /// signed request. PoP retains its two-step exchange, while v1 resource
    /// requests retain authorization-code handling.
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `scope` - The scope that the client requests for the access token.
    ///
    /// * `request_resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `on_behalf_of_client_id`: Request a resource or scope on behalf of
    ///   the specified client_id. Optional. This option requires libhimmelblau
    ///   be built with the `on_behalf_of` feature.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn exchange_prt_for_access_token(
        &self,
        sealed_prt: &SealedData,
        scope: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        #[cfg(feature = "redirect_uri")] redirect_uri: Option<&str>,
        #[cfg(feature = "pop_support")] req_cnf: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        #[cfg(not(feature = "pop_support"))]
        let req_cnf: Option<&str> = None;

        let v2_endpoint = !scope.is_empty();
        if !scope.is_empty() && request_resource.is_some() {
            return Err(MsalError::GeneralFailure(
                "Scopes cannot be specified with a request_resource".to_string(),
            ));
        }
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let session_key = prt.session_key()?;
        let mut token = if v2_endpoint && req_cnf.is_none() {
            self.exchange_prt_for_access_token_v3(
                &prt,
                scope,
                tpm,
                storage_key,
                &transport_key,
                &session_key,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                redirect_uri,
            )
            .await?
        } else {
            self.exchange_prt_for_access_token_internal(
                &prt,
                scope,
                v2_endpoint,
                tpm,
                // TODO: Is this the correct storage key to pass here? I think it may not be?
                storage_key,
                &transport_key,
                &session_key,
                request_resource,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                redirect_uri,
                #[cfg(feature = "pop_support")]
                req_cnf,
                false,
            )
            .await?
        };
        token.client_info = prt.client_info.clone();
        Ok(token)
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_access_token_internal(
        &self,
        prt: &PrimaryRefreshToken,
        scope: Vec<&str>,
        v2_endpoint: bool,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri: Option<&str>,
        #[cfg(feature = "pop_support")] req_cnf: Option<&str>,
        demand_mfa: bool,
    ) -> Result<UserToken, MsalError> {
        debug!("Exchanging a PRT for an Access Token");

        #[cfg(not(feature = "pop_support"))]
        let req_cnf: Option<&str> = None;

        // When PoP (req_cnf) is requested, use the JWT bearer grant directly
        // to the token endpoint. This is needed for scopes like
        // ms-device-service:// that require PoP and don't work with the
        // authorize -> auth_code -> token flow.
        if let Some(req_cnf_val) = req_cnf {
            return self
                .exchange_prt_for_access_token_jwt_bearer(
                    prt,
                    scope,
                    v2_endpoint,
                    tpm,
                    storage_key,
                    transport_key,
                    session_key,
                    request_resource,
                    req_cnf_val,
                    #[cfg(feature = "on_behalf_of")]
                    on_behalf_of_client_id,
                    #[cfg(feature = "redirect_uri")]
                    redirect_uri,
                )
                .await;
        }

        let request_id = Uuid::new_v4().to_string();
        let auth_code = self
            .exchange_prt_for_auth_code(
                prt,
                scope.clone(),
                &request_id,
                request_resource.as_deref(),
                v2_endpoint,
                session_key,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                tpm,
                storage_key,
                transport_key,
                #[cfg(feature = "redirect_uri")]
                redirect_uri,
                req_cnf,
                demand_mfa,
            )
            .await?;

        self.exchange_auth_code_for_access_token_internal(
            scope,
            &request_id,
            v2_endpoint,
            auth_code,
            request_resource.as_deref(),
            #[cfg(feature = "on_behalf_of")]
            on_behalf_of_client_id,
            #[cfg(feature = "redirect_uri")]
            redirect_uri,
            req_cnf,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_refresh_token_jwt_bearer(
        &self,
        prt: &PrimaryRefreshToken,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
        client_id: &str,
        redirect_uri: &str,
        request_resource: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        let nonce = self.request_nonce().await?;
        let jwt_payload = ExchangePRTForATPayload::new(
            prt,
            &nonce,
            "openid profile offline_access",
            client_id,
            redirect_uri,
            request_resource,
        )?;
        let jwt = JwsBuilder::from(serde_json::to_vec(&jwt_payload).map_err(|e| {
            MsalError::InvalidJson(format!("Failed serializing ExchangePRTForAT JWT: {}", e))
        })?)
        .set_typ(Some("JWT"))
        .build();

        if let Ok(mut payload) = jwt.from_json::<Value>() {
            payload["refresh_token"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&payload) {
                debug!("Exchange PRT for refresh token payload: {}", pretty);
            }
        }

        let signed_jwt = self
            .sign_session_key_jwt(&jwt, tpm, storage_key, transport_key, session_key)
            .await?;
        let params = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("windows_api_version", "2.2"),
            ("request", signed_jwt.as_str()),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("client_info", "1"),
        ];
        let url = format!("{}/oauth2/token", self.authority()?);
        let mut debug_params = params;
        debug_params[2] = ("request", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_params) {
            debug!("POST PRT refresh-token exchange {}: {}", url, pretty);
        }

        let response = self
            .client()
            .post(&url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let token: UserToken = if response.status().is_success() {
            let response_text = response
                .text()
                .await
                .map_err(|e| MsalError::GeneralFailure(format!("{}", e)))?;
            let transport_key = self.transport_key(tpm, storage_key)?;
            let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
            let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);
            if let Ok(jwe) = JweCompact::from_str(&response_text) {
                let decrypted =
                    session_key.decipher_prt_v2(tpm, &transport_key, prt_storage_key, &jwe)?;
                json_from_str(
                    std::str::from_utf8(decrypted.payload())
                        .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
                )
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?
            } else {
                json_from_str(&response_text)
                    .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?
            }
        } else {
            let response: ErrorResponse = response
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            return Err(MsalError::AcquireTokenFailed(response));
        };
        debug!(
            "PRT refresh-token exchange succeeded, refresh_token present={}",
            !token.refresh_token.is_empty()
        );
        Ok(token)
    }

    fn token_client_and_redirect_uri(
        &self,
        v2_endpoint: bool,
        request_resource: Option<&str>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri_override: Option<&str>,
    ) -> (String, String) {
        #[cfg(not(feature = "on_behalf_of"))]
        let on_behalf_of_client_id: Option<&str> = None;
        #[cfg(not(feature = "redirect_uri"))]
        let redirect_uri_override: Option<&str> = None;

        if let Some(uri) = redirect_uri_override {
            let cid = if v2_endpoint {
                if let Some(obo) = on_behalf_of_client_id {
                    obo.to_string()
                } else if let Some(obo) = &self.on_behalf_of_client_id {
                    obo.clone()
                } else {
                    LINUX_BROKER_APP_ID.to_string()
                }
            } else {
                self.app.client_id().to_string()
            };
            (cid, uri.to_string())
        } else if v2_endpoint {
            if let Some(obo) = on_behalf_of_client_id {
                (
                    obo.to_string(),
                    self.app.get_auth_redirect_uri(Some(obo), request_resource),
                )
            } else if let Some(obo) = &self.on_behalf_of_client_id {
                (obo.clone(), HIMMELBLAU_REDIRECT_URI.to_string())
            } else {
                (
                    LINUX_BROKER_APP_ID.to_string(),
                    self.app
                        .get_auth_redirect_uri(Some(LINUX_BROKER_APP_ID), request_resource),
                )
            }
        } else {
            (
                self.app.client_id().to_string(),
                self.app.get_auth_redirect_uri(None, request_resource),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_access_token_v3(
        &self,
        prt: &PrimaryRefreshToken,
        scope: Vec<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        let (client_id, redirect_uri) = self.token_client_and_redirect_uri(
            true,
            None,
            #[cfg(feature = "on_behalf_of")]
            on_behalf_of_client_id,
            #[cfg(feature = "redirect_uri")]
            redirect_uri,
        );
        let url = format!("{}/oauth2/v2.0/token", self.authority()?);
        let nonce = self.request_nonce_from_endpoint(&url).await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| MsalError::GeneralFailure(format!("Failed choosing JWT time: {}", e)))?
            .as_secs();
        let payload = PrtV3TokenPayload {
            scope: format!("openid profile offline_access {}", scope.join(" ")),
            request_nonce: nonce,
            refresh_token: prt.refresh_token.clone(),
            iss: BROKER_APP_ID.to_string(),
            grant_type: "refresh_token".to_string(),
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            aud: url.clone(),
            iat: now,
            nbf: now,
            exp: now + 300,
        };
        let mut context = [0u8; 24];
        rand_bytes(&mut context)
            .map_err(|e| MsalError::CryptoFail(format!("Failed creating PRT context: {}", e)))?;
        let derived_key = session_key.derive_key(tpm, transport_key, storage_key, &context)?;
        let header = json!({
            "alg": "HS256",
            "typ": "JWT",
            "kid": "session",
            "ctx": STANDARD.encode(context),
        });
        let payload_bytes = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| {
            MsalError::InvalidJson(format!("Failed serializing PRT v3 request: {}", e))
        })?);
        let mut signed_jwt = Zeroizing::new(URL_SAFE_NO_PAD.encode(header.to_string()));
        signed_jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(payload_bytes.as_slice(), &mut signed_jwt);
        let signature = Self::hmac_sha256(&derived_key, signed_jwt.as_bytes())?;
        signed_jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(signature, &mut signed_jwt);
        let params = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("prt_protocol_version", "3.0"),
            ("request", signed_jwt.as_str()),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_info", "1"),
        ];
        debug!(
            "POST PRT v3 token exchange {} for scopes {}",
            url, payload.scope
        );
        let response = self
            .client()
            .post(&url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if !response.status().is_success() {
            let error: ErrorResponse = response
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            return Err(MsalError::AcquireTokenFailed(error));
        }

        let response_text = Zeroizing::new(
            response
                .text()
                .await
                .map_err(|e| MsalError::request_failed(&e))?,
        );
        if response_text.trim_start().starts_with('{') {
            json_from_str(&response_text).map_err(|e| MsalError::InvalidJson(format!("{}", e)))
        } else {
            let jwe = JweCompact::from_str(&response_text)
                .map_err(|e| MsalError::InvalidParse(format!("Invalid PRT v3 response: {}", e)))?;
            let decrypted = session_key.decipher_prt_v3(tpm, transport_key, storage_key, &jwe)?;
            json_from_slice(decrypted.payload())
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))
        }
    }

    /// Exchange a PRT for an access token using a two-step PoP flow:
    /// 1. Use JWT bearer grant with PRT to get a bearer token + refresh_token
    ///    for basic scopes (openid profile offline_access)
    /// 2. Use that refresh_token with grant_type=refresh_token + target scope
    ///    + token_type=pop + req_cnf to get the PoP access token
    ///
    /// This is required because Azure rejects PRT-based flows (both
    /// authorize -> auth_code and JWT bearer) for certain scopes like
    /// ms-device-service:// with AADSTS50132 (SsoArtifactInvalidOrExpired).
    /// Using a standard refresh_token from a prior token acquisition bypasses
    /// this restriction.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_access_token_jwt_bearer(
        &self,
        prt: &PrimaryRefreshToken,
        scope: Vec<&str>,
        v2_endpoint: bool,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        session_key: &SessionKey,
        request_resource: Option<String>,
        req_cnf: &str,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri_override: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        debug!("Exchanging a PRT for an Access Token via JWT bearer (PoP)");
        let (client_id, redirect_uri) = self.token_client_and_redirect_uri(
            v2_endpoint,
            request_resource.as_deref(),
            #[cfg(feature = "on_behalf_of")]
            on_behalf_of_client_id,
            #[cfg(feature = "redirect_uri")]
            redirect_uri_override,
        );

        let bearer_token = self
            .exchange_prt_for_refresh_token_jwt_bearer(
                prt,
                tpm,
                storage_key,
                transport_key,
                session_key,
                &client_id,
                &redirect_uri,
                request_resource.as_deref(),
            )
            .await?;

        // Step 2: Use the refresh_token from step 1 with
        // grant_type=refresh_token + target scope + token_type=pop + req_cnf
        let target_scopes = if v2_endpoint {
            format!("openid profile offline_access {}", scope.join(" "))
        } else {
            "openid".to_string()
        };

        let mut step2_params = vec![
            ("client_id", client_id.as_str()),
            ("scope", target_scopes.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", &bearer_token.refresh_token),
            ("client_info", "1"),
            ("token_type", "pop"),
            ("req_cnf", req_cnf),
        ];
        if !v2_endpoint {
            if let Some(resource) = request_resource.as_deref() {
                step2_params.push(("resource", resource));
            }
        }

        // Step 2 uses the v2 endpoint when v2 scopes are present, so the
        // target scope (e.g. ms-device-service://) is correctly resolved.
        let step2_url = if v2_endpoint {
            format!("{}/oauth2/v2.0/token", self.authority()?)
        } else {
            format!("{}/oauth2/token", self.authority()?)
        };

        let mut debug_params2 = step2_params.clone();
        debug_params2[3] = ("refresh_token", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_params2) {
            debug!("Step 2 POST {}: {}", step2_url, pretty);
        }

        let resp2 = self
            .client()
            .post(&step2_url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .form(&step2_params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;

        if resp2.status().is_success() {
            let token: UserToken = resp2
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp2
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    /// Given the primary refresh token, this method requests a new primary
    /// refresh token
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// * `request_tgt` - Whether to include a request for a TGT.
    ///
    /// # Returns
    /// * Success: An encrypted PrimaryRefreshToken, containing a refresh_token
    ///   and optionally a tgt. The session key is copied from the old PRT.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn exchange_prt_for_prt(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        request_tgt: bool,
    ) -> Result<SealedData, MsalError> {
        debug!("Exchanging a PRT for a new PRT");

        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let session_key = prt.session_key()?;
        let nonce = self.request_nonce().await?;
        let jwt = JwsBuilder::from(
            serde_json::to_vec(&ExchangePRTPayload::new(&prt, &nonce, None, true)?).map_err(
                |e| MsalError::InvalidJson(format!("Failed serializing ExchangePRT JWT: {}", e)),
            )?,
        )
        .set_typ(Some("JWT"))
        .build();

        if let Ok(mut payload) = jwt.from_json::<Value>() {
            payload["refresh_token"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&payload) {
                debug!("Exchange PRT Payload JWT: {}", pretty);
            }
        }

        let signed_jwt = self
            .sign_session_key_jwt(&jwt, tpm, storage_key, &transport_key, &session_key)
            .await?;

        let mut params = vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("windows_api_version", "2.2"),
            ("request", &signed_jwt),
            ("client_info", "1"),
        ];
        if request_tgt {
            params.push(("tgt", "true"));
        }

        // TODO: add condition here to support v2 endpoints?
        let url = format!("{}/oauth2/token", self.authority()?);

        let mut debug_payload = params.clone();
        debug_payload[2] = ("request", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_payload) {
            debug!("POST {}: {}", url, pretty);
        }

        let resp = self
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let enc = resp
                .text()
                .await
                .map_err(|e| MsalError::GeneralFailure(format!("{}", e)))?;
            let jwe = JweCompact::from_str(&enc)
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
            let mut new_prt: PrimaryRefreshToken = json_from_str(
                std::str::from_utf8(
                    session_key
                        .decipher_prt_v2(tpm, &transport_key, prt_storage_key, &jwe)?
                        .payload(),
                )
                .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?,
            )
            .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            prt.clone_session_key(&mut new_prt);
            self.seal_user_prt(&new_prt, tpm, prt_storage_key)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    /// Provision a new Hello for Business Key
    ///
    /// # Arguments
    ///
    /// * `token` - Token obtained via either
    ///   acquire_token_by_username_password_for_device_enrollment
    ///   or acquire_token_by_device_flow.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// * `pin` - The PIN code which will be used to unlock the key.
    ///
    /// # Returns
    /// * Success: Either the existing LoadableMsHelloKey, or a new created
    ///   key if none was provided.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn provision_hello_for_business_key(
        &self,
        token: &UserToken,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        pin: &str,
    ) -> Result<LoadableMsHelloKey, MsalError> {
        self.provision_loaded_ms_hello_key(token, tpm, storage_key, pin)
            .await
            .map(|(hello_key, _)| hello_key)
    }

    /// Provision a new Hello for Business Key and keep it loaded
    ///
    /// Like provision_hello_for_business_key, but also returns the Hello key
    /// loaded during provisioning, so it can be used without loading it again.
    ///
    /// # Arguments
    ///
    /// * `token` - Token obtained via either
    ///   acquire_token_by_username_password_for_device_enrollment
    ///   or acquire_token_by_device_flow.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// * `pin` - The PIN code which will be used to unlock the key.
    ///
    /// # Returns
    /// * Success: The new LoadableMsHelloKey and the same key loaded.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn provision_loaded_ms_hello_key(
        &self,
        token: &UserToken,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        pin: &str,
    ) -> Result<(LoadableMsHelloKey, LoadedMsHelloKey), MsalError> {
        debug!("Provisioning a Hello for Business Key");

        // If we at least have the mfa amr already, we can request a token
        // containing ngcmfa. If we have neither, we cannot proceed.
        if !token.amr_ngcmfa()? && !token.amr_mfa()? {
            error!("Key provisioning is impossible without an ngcmfa amr!");
            return Err(MsalError::GeneralFailure(
                "Token is missing an ngcmfa amr".to_string(),
            ));
        }

        let pin = PinValue::new(pin)
            .map_err(|e| MsalError::TPMFail(format!("Failed setting pin value: {:?}", e)))?;

        // Discover the KeyProvisioningService
        let access_token = match &token.access_token {
            Some(access_token) => access_token.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "Access token missing".to_string(),
                ))
            }
        };
        let services = self
            .discover_services(&access_token, &token.tenant_id()?)
            .await?;
        let resource_id = services.key_provisioning_resource_id();

        // Acquire an access token for the key provisioning service
        let token = self
            .acquire_token_by_refresh_token_internal(
                &token.refresh_token,
                vec![],
                Some(resource_id),
                #[cfg(feature = "on_behalf_of")]
                None,
                true, // Hello enrollment must demand MFA
                tpm,
                storage_key,
            )
            .await?;

        // Create a new hello key (using the TPM)
        let loadable_win_hello_key = tpm.ms_hello_key_create(storage_key, &pin).map_err(|e| {
            MsalError::TPMFail(format!("Failed creating Windows Hello Key: {:?}", e))
        })?;

        let (win_hello_key, win_hello_storage_key) = tpm
            .ms_hello_key_load(storage_key, &loadable_win_hello_key, &pin)
            .map_err(|e| {
                MsalError::TPMFail(format!("Failed loading Windows Hello Key: {:?}", e))
            })?;

        let win_hello_pub_der = tpm
            .ms_hello_rsa_public_as_der(&win_hello_key)
            .map_err(|e| {
                MsalError::TPMFail(format!("Failed getting Windows Hello Key as der: {:?}", e))
            })?;

        let win_hello_rsa = Rsa::public_key_from_der(&win_hello_pub_der)
            .map_err(|e| MsalError::TPMFail(format!("{}", e)))?;

        let access_token = match &token.access_token {
            Some(access_token) => access_token.clone(),
            None => {
                return Err(MsalError::GeneralFailure(
                    "Access token missing".to_string(),
                ))
            }
        };

        match services.provision_key(&access_token, &win_hello_rsa).await {
            Ok(()) => Ok((
                loadable_win_hello_key,
                LoadedMsHelloKey {
                    signing_key: win_hello_key,
                    storage_key: win_hello_storage_key,
                },
            )),
            Err(_) => Err(MsalError::GeneralFailure(
                "Failed registering Windows Hello Key".to_string(),
            )),
        }
    }

    /// Gets a token for a given resource via a Hello for Business Key
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `key` - A LoadableMsHelloKey provisioned using
    ///   provision_hello_for_business_key.
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// * `request_resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `on_behalf_of_client_id`: Request a resource or scope on behalf of
    ///   the specified client_id. Optional. This option requires libhimmelblau
    ///   be built with the `on_behalf_of` feature.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// * `pin` - The PIN code required to unlock the key.
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_hello_for_business_key(
        &self,
        username: &str,
        key: &LoadableMsHelloKey,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        pin: &str,
    ) -> Result<UserToken, MsalError> {
        let hello_key = LoadedMsHelloKey::load(key, pin, tpm, storage_key)?;
        self.acquire_token_by_loaded_ms_hello_key(
            username,
            &hello_key,
            scopes,
            request_resource,
            #[cfg(feature = "on_behalf_of")]
            on_behalf_of_client_id,
            tpm,
            storage_key,
        )
        .await
    }

    /// Gets a token for a given resource via an already loaded Hello for
    /// Business Key
    ///
    /// Like acquire_token_by_hello_for_business_key, but signs with a Hello
    /// key loaded by LoadedMsHelloKey::load or provision_loaded_ms_hello_key,
    /// without loading it again.
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `hello_key` - The loaded Hello key.
    ///
    /// * `scopes` - Scopes requested to access a protected API (a resource).
    ///
    /// * `request_resource` - A resource for obtaining an access token.
    ///   Default is the MS Graph API (00000002-0000-0000-c000-000000000000).
    ///
    /// * `on_behalf_of_client_id`: Request a resource or scope on behalf of
    ///   the specified client_id. Optional. This option requires libhimmelblau
    ///   be built with the `on_behalf_of` feature.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A UserToken containing an access_token.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_token_by_loaded_ms_hello_key(
        &self,
        username: &str,
        hello_key: &LoadedMsHelloKey,
        scopes: Vec<&str>,
        request_resource: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<UserToken, MsalError> {
        let v2_endpoint = !scopes.is_empty();
        if !scopes.is_empty() && request_resource.is_some() {
            return Err(MsalError::GeneralFailure(
                "Scopes cannot be specified with a request_resource".to_string(),
            ));
        }

        let prt = self
            .acquire_user_prt_by_hello_for_business_key_internal(
                username,
                &hello_key.signing_key,
                tpm,
                storage_key,
            )
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let session_key = prt.session_key()?;
        let mut token = self
            .exchange_prt_for_access_token_internal(
                &prt,
                scopes.clone(),
                v2_endpoint,
                tpm,
                storage_key,
                &transport_key,
                &session_key,
                request_resource,
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                None,
                #[cfg(feature = "pop_support")]
                None,
                false,
            )
            .await?;
        token.client_info = prt.client_info.clone();
        // TODO: You should change this to the hello key's related storage key.
        token.prt = Some(self.seal_user_prt(&prt, tpm, prt_storage_key)?);
        Ok(token)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn build_hello_for_business_assertion(
        username: &str,
        request_nonce: &str,
        tpm: &mut BoxedDynTpm,
        signing_key: &RS256Key,
    ) -> Result<String, MsalError> {
        let win_hello_pub_der = tpm.ms_hello_rsa_public_as_der(signing_key).map_err(|e| {
            MsalError::TPMFail(format!("Failed getting Windows Hello Key as der: {:?}", e))
        })?;
        let win_hello_rsa = Rsa::public_key_from_der(&win_hello_pub_der)
            .map_err(|e| MsalError::TPMFail(format!("{}", e)))?;
        let win_hello_blob: Vec<u8> = BcryptRsaKeyBlob::new(
            2048,
            &win_hello_rsa.e().to_vec(),
            &win_hello_rsa.n().to_vec(),
        )
        .try_into()?;
        let kid = STANDARD.encode(
            hash(MessageDigest::sha256(), &win_hello_blob)
                .map_err(|e| MsalError::CryptoFail(format!("{}", e)))?,
        );
        let assertion_jwt = JwsBuilder::from(
            serde_json::to_vec(
                &HelloForBusinessAssertion::new(username, request_nonce)
                    .map_err(|e| MsalError::GeneralFailure(format!("{:?}", e)))?,
            )
            .map_err(|e| {
                MsalError::InvalidJson(format!(
                    "Failed serializing Hello for Business Assertion JWT: {}",
                    e
                ))
            })?,
        )
        .set_typ(Some("JWT"))
        .set_use(Some("ngc"))
        .set_kid(Some(&kid))
        .build();

        if let Ok(payload) = assertion_jwt.from_json::<Value>() {
            if let Ok(pretty) = to_string_pretty(&payload) {
                debug!("Hello for Business Assertion: {}", pretty);
            }
        }

        let mut jws_tpm_signer = match JwsTpmRs256Signer::new(tpm, signing_key) {
            Ok(jws_tpm_signer) => jws_tpm_signer,
            Err(e) => {
                return Err(MsalError::TPMFail(format!(
                    "Failed loading tpm signer: {}",
                    e
                )))
            }
        };
        let signed_assertion = match jws_tpm_signer.sign(&assertion_jwt) {
            Ok(signed_jwt) => signed_jwt,
            Err(e) => return Err(MsalError::TPMFail(format!("Failed signing jwk: {}", e))),
        };
        Ok(format!("{}", signed_assertion))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn build_jwt_by_hello_for_business_key(
        &self,
        username: &str,
        signing_key: &RS256Key,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Jws, MsalError> {
        debug!("Building a Hello for Business JWT");

        let mut nonce = self.request_nonce().await?;
        let assertion =
            Self::build_hello_for_business_assertion(username, &nonce, tpm, signing_key)?;

        nonce = self.request_nonce().await?;

        let cert_key = self.cert_key(tpm, storage_key)?;
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed to convert certificate to DER: {:?}", e))
        })?;
        let jwt = JwsBuilder::from(
            serde_json::to_vec(&HelloForBusinessPayload::new(username, &assertion, &nonce))
                .map_err(|e| {
                    MsalError::InvalidJson(format!(
                        "Failed serializing Hello for Business JWT: {}",
                        e
                    ))
                })?,
        )
        .set_typ(Some("JWT"))
        .set_x5c(Some(vec![cert_der]))
        .build();

        if let Ok(mut jwt_debug) = jwt.from_json::<Value>() {
            jwt_debug["assertion"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&jwt_debug) {
                debug!("Hello for Business Payload: {}", pretty);
            }
        }

        Ok(jwt)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn acquire_user_prt_by_hello_for_business_key_internal(
        &self,
        username: &str,
        signing_key: &RS256Key,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<PrimaryRefreshToken, MsalError> {
        debug!("Acquiring a User PRT via a Hello for Business Key");

        let jwt = self
            .build_jwt_by_hello_for_business_key(username, signing_key, tpm, storage_key)
            .await?;
        let signed_jwt = self.sign_jwt(&jwt, tpm, storage_key).await?;

        self.acquire_user_prt_jwt(&signed_jwt).await
    }

    /// Gets a Primary Refresh Token (PRT) via a Hello for Business Key
    ///
    /// # Arguments
    ///
    /// * `username` - Typically a UPN in the form of an email address.
    ///
    /// * `key` - A LoadableMsHelloKey provisioned using
    ///   provision_hello_for_business_key.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// * `pin` - The PIN code required to unlock the key.
    ///
    /// # Returns
    /// * Success: An encrypted PrimaryRefreshToken, containing a refresh_token and tgt.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_user_prt_by_hello_for_business_key(
        &self,
        username: &str,
        key: &LoadableMsHelloKey,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        pin: &str,
    ) -> Result<SealedData, MsalError> {
        let hello_key = LoadedMsHelloKey::load(key, pin, tpm, storage_key)?;

        let prt = self
            .acquire_user_prt_by_hello_for_business_key_internal(
                username,
                &hello_key.signing_key,
                tpm,
                storage_key,
            )
            .await?;
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        self.seal_user_prt(&prt, tpm, prt_storage_key)
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_auth_code_internal(
        &self,
        scope: Vec<&str>,
        request_id: &str,
        resource: Option<&str>,
        v2_endpoint: bool,
        signed_prt_payload: Option<String>,
        signed_device_payload: Option<String>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri_override: Option<&str>,
        _req_cnf: Option<&str>,
        demand_mfa: bool,
    ) -> Result<String, MsalError> {
        #[cfg(not(feature = "on_behalf_of"))]
        let on_behalf_of_client_id: Option<&str> = None;
        #[cfg(not(feature = "redirect_uri"))]
        let redirect_uri_override: Option<&str> = None;

        let scope = format!("openid profile {}", scope.join(" "));
        let (client_id, redirect_uri) = if let Some(uri) = redirect_uri_override {
            // Use the caller-supplied redirect URI with the appropriate client_id
            let cid = if v2_endpoint {
                if let Some(obo) = on_behalf_of_client_id {
                    obo.to_string()
                } else if let Some(obo) = &self.on_behalf_of_client_id {
                    obo.clone()
                } else {
                    LINUX_BROKER_APP_ID.to_string()
                }
            } else {
                self.app.client_id().to_string()
            };
            (cid, uri.to_string())
        } else if v2_endpoint {
            if let Some(on_behalf_of_client_id) = on_behalf_of_client_id {
                (
                    on_behalf_of_client_id.to_string(),
                    self.app
                        .get_auth_redirect_uri(Some(on_behalf_of_client_id), resource),
                )
            } else if let Some(on_behalf_of_client_id) = &self.on_behalf_of_client_id {
                (
                    on_behalf_of_client_id.clone(),
                    HIMMELBLAU_REDIRECT_URI.to_string(),
                )
            } else {
                (
                    LINUX_BROKER_APP_ID.to_string(),
                    self.app
                        .get_auth_redirect_uri(Some(LINUX_BROKER_APP_ID), resource),
                )
            }
        } else {
            (
                self.app.client_id().to_string(),
                self.app.get_auth_redirect_uri(None, resource),
            )
        };

        let mut params = vec![
            ("client_id", client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", redirect_uri.as_str()),
            ("client-request-id", request_id),
        ];
        if v2_endpoint {
            params.push(("scope", &scope));
        } else if let Some(resource) = resource {
            params.push(("resource", resource));
        } else {
            params.push(("resource", "https://graph.microsoft.com"));
        }
        if !v2_endpoint && demand_mfa {
            params.push(("amr_values", "ngcmfa"));
        }

        let base_url = if v2_endpoint {
            format!("{}/oAuth2/v2.0/authorize", self.authority()?)
        } else {
            format!("{}/oauth2/authorize", self.authority()?)
        };
        let url: String = Url::parse_with_params(&base_url, &params)
            .map_err(|e| MsalError::URLFormatFailed(format!("Failed encoding URL: {:?}", e)))?
            .into();

        debug!("GET {}", url);

        let mut req = self.client().get(url).header(header::USER_AGENT, "");
        if let Some(signed_prt_payload) = signed_prt_payload {
            req = req.header("x-ms-RefreshTokenCredential", signed_prt_payload);
        }
        if let Some(signed_device_payload) = signed_device_payload {
            req = req.header("x-ms-DeviceCredential", signed_device_payload);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        let text;
        (text, resp) = self.app.await_working(resp).await?;
        if resp.status().is_redirection() {
            let document = Html::parse_document(&text);
            let selector = Selector::parse("a[href]").map_err(|_| {
                MsalError::InvalidParse("Failed parsing auth code response".to_string())
            })?;
            if let Some(element) = document.select(&selector).next() {
                if let Some(href_encoded) = element.value().attr("href") {
                    let href = percent_decode_str(href_encoded)
                        .decode_utf8()
                        .map_err(|e| {
                            MsalError::URLFormatFailed(format!("Failed decoding url: {:?}", e))
                        })?;
                    if let Ok(url) = Url::parse(&href) {
                        return url
                            .query_pairs()
                            .find_map(|(key, value)| {
                                if key == "code" {
                                    Some(value.into_owned())
                                } else {
                                    None
                                }
                            })
                            .ok_or(MsalError::GeneralFailure(
                                "Authorization code not found".to_string(),
                            ));
                    }
                }
            }

            // MS may have returned an AuthConfig here with an error attached.
            // Return the error from that AuthConfig if possible. If a required
            // password change or MFA is indicated, raise an error.
            match self.app.parse_auth_config(&text, false, false) {
                #[cfg(feature = "changepassword")]
                Err(MsalError::ChangePassword) => return Err(MsalError::ChangePassword),
                Err(MsalError::AADSTSError(e)) => return Err(MsalError::AADSTSError(e)),
                Err(MsalError::ConsentRequested(e)) => return Err(MsalError::ConsentRequested(e)),
                Ok(auth_config) if auth_config.pgid.as_deref() == Some("ConvergedTFA") => {
                    return Err(MsalError::MFARequired);
                }
                _ => {}
            }

            Err(MsalError::GeneralFailure(format!(
                "Authorization code not found in: {}",
                text
            )))
        } else if resp.status().is_success() {
            let re = Regex::new(r#"document\.location\.replace\("([^"]+)"\)"#)
                .map_err(|e| MsalError::InvalidRegex(format!("{}", e)))?;
            if let Some(m) = re.captures(&text) {
                if let Some(redirect) = m.get(1) {
                    let redirect_decoded = Url::parse(&redirect.as_str().replace(r#"\u0026"#, "&"))
                        .map_err(|e| MsalError::InvalidParse(format!("{}", e)))?;
                    for (k, v) in redirect_decoded.query_pairs().collect::<Vec<_>>() {
                        if k == "code" {
                            return Ok(v.to_string());
                        }
                        if k == "error_description" {
                            return Err(MsalError::GeneralFailure(v.to_string()));
                        }
                    }
                }
            }

            // MS may have returned an AuthConfig here with an error attached.
            // Return the error from that AuthConfig if possible. If a required
            // password change or MFA is indicated, raise an error.
            match self.app.parse_auth_config(&text, false, false) {
                #[cfg(feature = "changepassword")]
                Err(MsalError::ChangePassword) => return Err(MsalError::ChangePassword),
                Err(MsalError::AADSTSError(e)) => return Err(MsalError::AADSTSError(e)),
                Err(MsalError::ConsentRequested(e)) => return Err(MsalError::ConsentRequested(e)),
                Ok(auth_config) if auth_config.pgid.as_deref() == Some("ConvergedTFA") => {
                    return Err(MsalError::MFARequired);
                }
                _ => {}
            }

            Err(MsalError::GeneralFailure(format!(
                "Authorization code not found in: {}",
                text
            )))
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    /// Creates a single sign-on (SSO) JWT Cookie from an encrypted Primary
    /// Refresh Token (PRT).
    ///
    /// # Arguments
    ///
    /// * `prt` - The encrypted Primary Refresh Token (PRT) that will be used
    ///   to generate the SSO cookie.
    ///
    /// * `tpm` - The TPM object used to interface with the hardware for
    ///   cryptographic operations.
    ///
    /// * `storage_key` - The TPM MachineKey associated with the current
    ///   device/application.
    ///
    /// # Returns
    /// * Success: A JWT (as a String) that can be used for single sign-on
    ///   (SSO) authentication.
    /// * Failure: An MsalError, indicating the failure.
    ///
    /// Given the primary refresh token, this method creates a PRT SSO
    /// cookie that can be used for browser single sign-on (SSO).
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` - An encrypted primary refresh token.
    ///
    /// * `sso_nonce` - An optional SSO nonce extracted from a login URL's
    ///   `sso_nonce` query parameter. When `None`, the cookie is generated
    ///   with an `iat` (issued-at) claim instead, suitable for proactive
    ///   SSO where the cookie is set as a static header. When `Some`, the
    ///   provided nonce is included as `request_nonce` in the cookie.
    ///
    /// * `tpm` - The TPM object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A JWT (as a String) that can be used for single sign-on
    ///   (SSO) authentication.
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_prt_sso_cookie(
        &self,
        prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        self.acquire_prt_sso_cookie_with_nonce(prt, None, tpm, storage_key)
            .await
    }

    /// Like [`acquire_prt_sso_cookie`](Self::acquire_prt_sso_cookie), but
    /// accepts an optional SSO nonce.
    ///
    /// When `sso_nonce` is `None`, the cookie uses an `iat` (issued-at)
    /// claim, making it suitable for proactive SSO (e.g., the linux-entra-sso
    /// extension's static header injection). When `Some`, the provided
    /// nonce is included as `request_nonce`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn acquire_prt_sso_cookie_with_nonce(
        &self,
        prt: &SealedData,
        sso_nonce: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        debug!("Creating a prt sso cookie");

        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(prt, tpm, prt_storage_key)?;
        let session_key = prt.session_key()?;

        let jwt = JwsBuilder::from(
            serde_json::to_vec(&RefreshTokenCredentialPayload::new(&prt, sso_nonce)?).map_err(
                |e| MsalError::InvalidJson(format!("Failed serializing Authorization JWT: {}", e)),
            )?,
        )
        .set_typ(Some("JWT"))
        .build();

        self.sign_session_key_jwt(&jwt, tpm, storage_key, &transport_key, &session_key)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_prt_for_auth_code(
        &self,
        prt: &PrimaryRefreshToken,
        scope: Vec<&str>,
        request_id: &str,
        resource: Option<&str>,
        v2_endpoint: bool,
        session_key: &SessionKey,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
        transport_key: &MsOapxbcRsaKey,
        #[cfg(feature = "redirect_uri")] redirect_uri: Option<&str>,
        req_cnf: Option<&str>,
        demand_mfa: bool,
    ) -> Result<String, MsalError> {
        debug!("Exchanging a PRT for an Authorization Code");

        let nonce = self.request_nonce().await?;

        let jwt = JwsBuilder::from(
            serde_json::to_vec(&RefreshTokenCredentialPayload::new(prt, Some(&nonce))?).map_err(
                |e| MsalError::InvalidJson(format!("Failed serializing Authorization JWT: {}", e)),
            )?,
        )
        .set_typ(Some("JWT"))
        .build();
        let signed_prt_payload = self
            .sign_session_key_jwt(&jwt, tpm, storage_key, transport_key, session_key)
            .await?;
        if let Ok(mut payload) = jwt.from_json::<Value>() {
            payload["refresh_token"] = "**********".into();
            if let Ok(pretty) = to_string_pretty(&payload) {
                debug!("Refresh Token Credential Payload: {}", pretty);
            }
        }

        let cert_key = self.cert_key(tpm, storage_key)?;
        let cert_der = cert_key.cert.to_der().map_err(|e| {
            MsalError::CryptoFail(format!("Failed to convert certificate to DER: {:?}", e))
        })?;
        let jwt = JwsBuilder::from(
            serde_json::to_vec(&DeviceCredentialPayload::new(&nonce)?).map_err(|e| {
                MsalError::InvalidJson(format!("Failed serializing Authorization JWT: {}", e))
            })?,
        )
        .set_typ(Some("JWT"))
        .set_x5c(Some(vec![cert_der]))
        .build();
        let signed_device_payload = self.sign_jwt_with_loaded_cert_key(&jwt, tpm, &cert_key)?;
        if let Ok(payload) = jwt.from_json::<Value>() {
            if let Ok(pretty) = to_string_pretty(&payload) {
                debug!("Device Credential Payload: {}", pretty);
            }
        }

        let result = self
            .exchange_prt_for_auth_code_internal(
                scope.clone(),
                request_id,
                resource,
                v2_endpoint,
                Some(signed_prt_payload.clone()),
                Some(signed_device_payload.clone()),
                #[cfg(feature = "on_behalf_of")]
                on_behalf_of_client_id,
                #[cfg(feature = "redirect_uri")]
                redirect_uri,
                req_cnf,
                demand_mfa,
            )
            .await;

        // AADSTS16000 (InteractionRequired) can occur due to stale session
        // cookies. Clear cookies and retry once.
        match result {
            Err(MsalError::AADSTSError(ref e)) if e.code == 16000 => {
                warn!("PRT exchange failed with AADSTS16000, clearing cookies and retrying");
                self.clear_cookies();
                self.exchange_prt_for_auth_code_internal(
                    scope,
                    request_id,
                    resource,
                    v2_endpoint,
                    Some(signed_prt_payload),
                    Some(signed_device_payload),
                    #[cfg(feature = "on_behalf_of")]
                    on_behalf_of_client_id,
                    #[cfg(feature = "redirect_uri")]
                    redirect_uri,
                    req_cnf,
                    demand_mfa,
                )
                .await
            }
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(level = "debug", skip_all)]
    async fn exchange_auth_code_for_access_token_internal(
        &self,
        scope: Vec<&str>,
        request_id: &str,
        v2_endpoint: bool,
        authorization_code: String,
        request_resource: Option<&str>,
        #[cfg(feature = "on_behalf_of")] on_behalf_of_client_id: Option<&str>,
        #[cfg(feature = "redirect_uri")] redirect_uri_override: Option<&str>,
        req_cnf: Option<&str>,
    ) -> Result<UserToken, MsalError> {
        debug!("Exchanging an Authorization Code for an Access Token");
        #[cfg(not(feature = "on_behalf_of"))]
        let on_behalf_of_client_id: Option<&str> = None;
        #[cfg(not(feature = "redirect_uri"))]
        let redirect_uri_override: Option<&str> = None;

        let scopes_str = format!("openid profile offline_access {}", scope.join(" "));
        let (client_id, redirect_uri) = if let Some(uri) = redirect_uri_override {
            // Use the caller-supplied redirect URI with the appropriate client_id
            let cid = if v2_endpoint {
                if let Some(obo) = on_behalf_of_client_id {
                    obo.to_string()
                } else if let Some(obo) = &self.on_behalf_of_client_id {
                    obo.clone()
                } else {
                    LINUX_BROKER_APP_ID.to_string()
                }
            } else {
                self.app.client_id().to_string()
            };
            (cid, uri.to_string())
        } else if v2_endpoint {
            if let Some(on_behalf_of_client_id) = on_behalf_of_client_id {
                (
                    on_behalf_of_client_id.to_string(),
                    self.app
                        .get_auth_redirect_uri(Some(on_behalf_of_client_id), request_resource),
                )
            } else if let Some(on_behalf_of_client_id) = &self.on_behalf_of_client_id {
                (
                    on_behalf_of_client_id.clone(),
                    HIMMELBLAU_REDIRECT_URI.to_string(),
                )
            } else {
                (
                    LINUX_BROKER_APP_ID.to_string(),
                    self.app
                        .get_auth_redirect_uri(Some(LINUX_BROKER_APP_ID), request_resource),
                )
            }
        } else {
            (
                self.app.client_id().to_string(),
                self.app.get_auth_redirect_uri(None, request_resource),
            )
        };
        let mut params = vec![
            ("client_id", client_id.as_str()),
            ("grant_type", "authorization_code"),
            ("code", &authorization_code),
            ("redirect_uri", &redirect_uri),
            ("client-request-id", request_id),
        ];
        if v2_endpoint {
            params.push(("scope", &scopes_str));
        } else if let Some(request_resource) = request_resource {
            params.push(("resource", request_resource));
        } else {
            params.push(("resource", "https://graph.microsoft.com"));
        }
        if let Some(req_cnf) = req_cnf {
            params.push(("req_cnf", req_cnf));
        }

        let url = if v2_endpoint {
            format!("{}/oAuth2/v2.0/token", self.authority()?)
        } else {
            format!("{}/oauth2/token", self.authority()?)
        };
        let mut debug_payload = params.clone();
        debug_payload[2] = ("code", "**********");
        if let Ok(pretty) = to_string_pretty(&debug_payload) {
            debug!("POST {}: {}", url, pretty);
        }

        let resp = self
            .client()
            .post(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .form(&params)
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;
        if resp.status().is_success() {
            let token: UserToken = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;

            Ok(token)
        } else {
            let json_resp: ErrorResponse = resp
                .json()
                .await
                .map_err(|e| MsalError::InvalidJson(format!("{}", e)))?;
            Err(MsalError::AcquireTokenFailed(json_resp))
        }
    }

    /// Change the password for an Entra Id user.
    ///
    /// This function allows changing the password for an Entra Id user. It
    /// requires the current username and password to validate the user's
    /// identity before updating the password.
    ///
    /// # Arguments
    ///
    /// * `username` - The username associated with the account for which the
    ///   password is being changed.
    /// * `password` - The current password for the account.
    /// * `new_password` - The new password that will replace the current
    ///   password.
    ///
    /// # Returns
    ///
    /// * Success: An empty Ok result indicating the password has been changed
    ///   successfully.
    /// * Failure: An MsalError, indicating problems such as authentication
    ///   failures or password complexity requirements not met.
    #[cfg(feature = "changepassword")]
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn handle_password_change(
        &self,
        username: &str,
        password: &str,
        new_password: &str,
    ) -> Result<(), MsalError> {
        self.app
            .handle_password_change(username, password, new_password)
            .await
    }

    /// Fetch the name (GECOS) from the PRT
    ///
    /// # Arguments
    ///
    /// * `prt` - The encrypted Primary Refresh Token (PRT) that will be used
    ///   to generate the SSO cookie.
    ///
    /// * `tpm` - The TPM object used to interface with the hardware for
    ///   cryptographic operations.
    ///
    /// * `storage_key` - The TPM MachineKey associated with the current
    ///   device/application.
    ///
    /// # Returns
    ///
    /// * Success: The user Azure spn
    /// * Failure: An MsalError, indicating the failure.
    pub fn name_from_prt(
        &self,
        sealed_data: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_data, tpm, prt_storage_key)?;
        Ok(prt.name())
    }

    /// Fetch the spn from the PRT
    ///
    /// # Arguments
    ///
    /// * `prt` - The encrypted Primary Refresh Token (PRT) that will be used
    ///   to generate the SSO cookie.
    ///
    /// * `tpm` - The TPM object used to interface with the hardware for
    ///   cryptographic operations.
    ///
    /// * `storage_key` - The TPM MachineKey associated with the current
    ///   device/application.
    ///
    /// # Returns
    ///
    /// * Success: The user Azure spn
    /// * Failure: An MsalError, indicating the failure.
    pub fn spn_from_prt(
        &self,
        sealed_data: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_data, tpm, prt_storage_key)?;
        prt.spn()
    }

    /// Fetch the UUID from the PRT
    ///
    /// # Arguments
    ///
    /// * `prt` - The encrypted Primary Refresh Token (PRT) that will be used
    ///   to generate the SSO cookie.
    ///
    /// * `tpm` - The TPM object used to interface with the hardware for
    ///   cryptographic operations.
    ///
    /// * `storage_key` - The TPM MachineKey associated with the current
    ///   device/application.
    ///
    /// # Returns
    ///
    /// * Success: The user Azure UUID
    /// * Failure: An MsalError, indicating the failure.
    pub fn uuid_from_prt(
        &self,
        sealed_data: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Uuid, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_data, tpm, prt_storage_key)?;
        prt.uuid()
    }

    /// Gets the Cloud TGT from a sealed PRT and stores it in the Kerberos CCache
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `filename` - The filename for the Kerberos Credential Cache.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Failure: An MsalError, indicating the failure.
    pub fn store_cloud_tgt(
        &self,
        _sealed_prt: &SealedData,
        _filename: &str,
        _tpm: &mut BoxedDynTpm,
        _storage_key: &StorageKey,
    ) -> Result<(), MsalError> {
        Err(MsalError::NotImplemented)
    }

    /// Gets the AD TGT from a sealed PRT and stores it in the Kerberos CCache
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `filename` - The filename for the Kerberos Credential Cache.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Failure: An MsalError, indicating the failure.
    pub fn store_ad_tgt(
        &self,
        _sealed_prt: &SealedData,
        _filename: &str,
        _tpm: &mut BoxedDynTpm,
        _storage_key: &StorageKey,
    ) -> Result<(), MsalError> {
        Err(MsalError::NotImplemented)
    }

    /// Converts KerberosCredentials to MIT ccache file format bytes
    fn kerberos_credentials_to_ccache_bytes(
        credentials: &KerberosCredentials,
    ) -> Result<Vec<u8>, MsalError> {
        // Generate a unique temp file path
        let temp_path = format!("/tmp/himmelblau_ccache_{}", Uuid::new_v4().as_hyphenated());
        let ccache_name = format!("FILE:{}", temp_path);
        let ccache_name = OsString::from(ccache_name);

        // Create and initialize the ccache
        let ResolvedCredentialCache::Subsidiary(mut ccache) = ccache_resolve(Some(&ccache_name))
            .map_err(|e| {
                error!("Failed to resolve ccache: {:?}", e);
                MsalError::CryptoFail("Failed to resolve ccache".to_string())
            })?
        else {
            return Err(MsalError::CryptoFail(
                "Expected a subsidiary credential cache".to_string(),
            ));
        };

        ccache.init(credentials.name(), None).map_err(|e| {
            error!("Failed to init ccache: {:?}", e);
            MsalError::CryptoFail("Failed to init ccache".to_string())
        })?;

        ccache.store(credentials).map_err(|e| {
            error!("Failed to store credentials in ccache: {:?}", e);
            MsalError::CryptoFail("Failed to store credentials in ccache".to_string())
        })?;

        // Read the file bytes
        let mut file = fs::File::open(&temp_path).map_err(|e| {
            error!("Failed to open ccache file: {:?}", e);
            MsalError::CryptoFail("Failed to open ccache file".to_string())
        })?;

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(|e| {
            error!("Failed to read ccache file: {:?}", e);
            MsalError::CryptoFail("Failed to read ccache file".to_string())
        })?;

        // Clean up the temp file
        let _ = fs::remove_file(&temp_path);

        Ok(bytes)
    }

    /// Gets the Cloud TGT from a sealed PRT and returns it in a Kerberos CCache
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: Byte representation of a Kerberos CCache
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fetch_cloud_ccache(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Vec<u8>, MsalError> {
        let credentials = self.fetch_cloud_tgt(sealed_prt, tpm, storage_key)?;
        Self::kerberos_credentials_to_ccache_bytes(&credentials)
    }

    /// Gets the AD TGT from a sealed PRT and returns it in a Kerberos CCache
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: Byte representation of a Kerberos CCache
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fetch_ad_ccache(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Vec<u8>, MsalError> {
        let credentials = self.fetch_ad_tgt(sealed_prt, tpm, storage_key)?;
        Self::kerberos_credentials_to_ccache_bytes(&credentials)
    }

    /// Gets the Cloud TGT from a sealed PRT and returns it
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: Boxed KerberosCredentials struct
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fetch_cloud_tgt(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Box<KerberosCredentials>, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        if let Some(error) = &prt.tgt_cloud.error {
            return Err(MsalError::Missing(error.to_string()));
        }

        let session_key = prt.session_key()?;
        let client_key =
            prt.tgt_cloud
                .derived_key(tpm, &transport_key, storage_key, &session_key)?;

        let as_rep = prt.tgt_cloud.as_rep()?;
        let kdc_reply = as_rep
            .enc_part
            .decrypt_enc_kdc_rep(&client_key)
            .map_err(|e| {
                let msg = format!("Failed to decrypt KDC reply part from AS reply: {:?}", e);
                MsalError::CryptoFail(msg)
            })?;

        let creds = KerberosCredentials::new(as_rep.name, as_rep.ticket, kdc_reply);
        Ok(Box::new(creds))
    }

    /// Gets the AD TGT from a sealed PRT and returns it
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: Boxed KerberosCredentials struct
    /// * Failure: An MsalError, indicating the failure.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fetch_ad_tgt(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<Box<KerberosCredentials>, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let session_key = prt.session_key()?;

        let (client_key, as_rep) = match &prt.tgt_on_prem {
            OnPremTgt::Structured { tgt_ad } => {
                if let Some(error) = tgt_ad.error.as_ref() {
                    return Err(MsalError::Missing(error.clone()));
                }
                let client_key =
                    tgt_ad.derived_key(tpm, &transport_key, storage_key, &session_key)?;
                let as_rep = tgt_ad.as_rep()?;
                (client_key, as_rep)
            }
            OnPremTgt::Raw(raw_tgt) => {
                let client_key =
                    raw_tgt.derived_key(tpm, &transport_key, storage_key, &session_key)?;
                let as_rep = raw_tgt.as_rep()?;
                (client_key, as_rep)
            }
            OnPremTgt::Absent => {
                return Err(MsalError::Missing(
                    "No on-prem partial ticket bundled".to_string(),
                ))
            }
        };

        let kdc_reply = as_rep
            .enc_part
            .decrypt_enc_kdc_rep(&client_key)
            .map_err(|e| {
                let msg = format!("Failed to decrypt KDC reply part from AS reply: {:?}", e);
                MsalError::CryptoFail(msg)
            })?;

        let creds = KerberosCredentials::new(as_rep.name, as_rep.ticket, kdc_reply);
        Ok(Box::new(creds))
    }

    /// Get the Kerberos top level names from a sealed PRT
    ///
    /// # Arguments
    ///
    /// * `sealed_prt` -  An encrypted primary refresh token that was
    ///   previously received from the server.
    ///
    /// * `tpm` - The tpm object.
    ///
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: The Kerberos top level names
    /// * Failure: An MsalError, indicating the failure.
    pub fn unseal_prt_kerberos_top_level_names(
        &self,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<String, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;
        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        // NOTE: This dance is to make sure that transport_storage_key lives long enough.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(sealed_prt, tpm, prt_storage_key)?;
        let kerberos_top_level_names =
            prt.kerberos_top_level_names
                .clone()
                .ok_or(MsalError::Missing(
                    "kerberos_top_level_names missing from PRT".to_string(),
                ))?;
        Ok(kerberos_top_level_names.clone())
    }

    fn seal_user_prt(
        &self,
        prt: &PrimaryRefreshToken,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let prt_data = json_to_vec(prt)
            .map(Zeroizing::new)
            .map_err(|e| MsalError::InvalidJson(format!("Failed serializing PRT {:?}", e)))?;
        tpm.seal_data(storage_key, prt_data)
            .map_err(|e| MsalError::TPMFail(format!("Failed sealing PRT {:?}", e)))
    }

    fn unseal_user_prt(
        &self,
        sealed_data: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<PrimaryRefreshToken, MsalError> {
        let prt_data = tpm
            .unseal_data(storage_key, sealed_data)
            .map_err(|e| MsalError::TPMFail(format!("Failed unsealing PRT {:?}", e)))?;
        json_from_slice(&prt_data)
            .map_err(|e| MsalError::InvalidJson(format!("Failed deserializing PRT {:?}", e)))
    }

    /// Seal a user Primary Refresh Token (PRT) with a Linux Hello key, bound to the user PIN
    ///
    /// This function first decrypts the provided PRT, which is normally encrypted
    /// using the host credentials, and then re-encrypts (seals) it using the user’s
    /// Hello PIN. This allows safely persisting the PRT to disk such that it is only
    /// decryptable by the same user on the same host, requiring both the physical TPM
    /// and the user’s Hello PIN for access. This mitigates the risk of PRT exfiltration
    /// by ensuring that an attacker would need both the PIN and the hardware TPM.
    ///
    /// This is particularly useful to support scenarios such as offline authentication
    /// where the network is unavailable. It allows a user to authenticate and retrieve
    /// Single Sign-On (SSO) credentials immediately when the network becomes available,
    /// without re-entering full credentials, even if their Hello PIN was entered before
    /// network connectivity was established.
    ///
    /// # Arguments
    ///
    /// * `prt` - The existing sealed PRT, encrypted using the host credentials.
    /// * `hello_key` - The user's loadable Linux Hello key.
    /// * `pin` - The Hello PIN provided by the user.
    /// * `tpm` - The TPM object used for cryptographic operations.
    /// * `storage_key` - The TPM MachineKey used to load the Hello key and perform sealing.
    ///
    /// # Returns
    /// * Success: A new `SealedData` containing the PRT encrypted (sealed) using the user’s Hello PIN.
    /// * Failure: An `MsalError` indicating why the operation failed.
    pub fn seal_user_prt_with_hello_key(
        &self,
        prt: &SealedData,
        hello_key: &LoadableMsHelloKey,
        pin: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let hello_key = LoadedMsHelloKey::load(hello_key, pin, tpm, storage_key)?;
        self.seal_user_prt_with_loaded_ms_hello_key(prt, &hello_key, tpm, storage_key)
    }

    /// Seal a user Primary Refresh Token (PRT) with an already loaded Linux Hello key
    ///
    /// Like seal_user_prt_with_hello_key, but seals with the storage key of a
    /// Hello key loaded by LoadedMsHelloKey::load or
    /// provision_loaded_ms_hello_key, without loading it again.
    ///
    /// # Arguments
    ///
    /// * `prt` - The existing sealed PRT, encrypted using the host credentials.
    /// * `hello_key` - The loaded Hello key.
    /// * `tpm` - The TPM object used for cryptographic operations.
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: A new `SealedData` containing the PRT sealed with the Hello key.
    /// * Failure: An `MsalError` indicating why the operation failed.
    pub fn seal_user_prt_with_loaded_ms_hello_key(
        &self,
        prt: &SealedData,
        hello_key: &LoadedMsHelloKey,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(prt, tpm, prt_storage_key)?;
        let prt_data = json_to_vec(&prt)
            .map(Zeroizing::new)
            .map_err(|e| MsalError::InvalidJson(format!("Failed serializing PRT {:?}", e)))?;
        tpm.seal_data(&hello_key.storage_key, prt_data)
            .map_err(|e| MsalError::TPMFail(format!("Failed sealing PRT {:?}", e)))
    }

    /// Unseal a user Primary Refresh Token (PRT) that is protected with the user Hello PIN
    ///
    /// This function decrypts (unseals) a PRT that was previously encrypted using
    /// the user’s Hello PIN. It loads the Hello key into the TPM using the provided
    /// PIN, then decrypts the sealed PRT data. After obtaining the decrypted PRT,
    /// it immediately re-encrypts it using the standard host credentials, so it can
    /// be used in memory for SSO or other operations while still maintaining security
    /// if kept transient.
    ///
    /// This mechanism ensures that even when a PRT is persisted on disk for offline
    /// scenarios, it remains protected by both the hardware TPM and the user’s Hello PIN.
    ///
    /// # Arguments
    ///
    /// * `sealed_data` - The PRT sealed (encrypted) using the user’s Hello PIN and TPM.
    /// * `hello_key` - The user's loadable Linux Hello key.
    /// * `pin` - The Hello PIN provided by the user.
    /// * `tpm` - The TPM object used for cryptographic operations.
    /// * `storage_key` - The TPM MachineKey used to load the Hello key and perform unsealing.
    ///
    /// # Returns
    /// * Success: A new `SealedData` containing the PRT re-sealed using host credentials for in-memory use.
    /// * Failure: An `MsalError` indicating why the operation failed.
    pub fn unseal_user_prt_with_hello_key(
        &self,
        sealed_data: &SealedData,
        hello_key: &LoadableMsHelloKey,
        pin: &str,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<SealedData, MsalError> {
        let hello_key = LoadedMsHelloKey::load(hello_key, pin, tpm, storage_key)?;
        self.unseal_user_prt_with_loaded_ms_hello_key(sealed_data, &hello_key, tpm, storage_key)
            .map(|(sealed_prt, _)| sealed_prt)
    }

    /// Unseal a user PRT with an already loaded Hello storage key.
    ///
    /// The caller must keep the returned storage key within the same
    /// authentication transaction that unlocked it with the Hello PIN.
    /// The returned boolean reports the expiry state of the PRT read during
    /// this operation, avoiding a second PRT unseal.
    #[deprecated(
        since = "0.8.44",
        note = "use unseal_user_prt_with_loaded_ms_hello_key, which takes a LoadedMsHelloKey"
    )]
    pub fn unseal_user_prt_with_loaded_hello_key(
        &self,
        sealed_data: &SealedData,
        hello_storage_key: &StorageKey,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<(SealedData, bool), MsalError> {
        self.unseal_user_prt_with_hello_storage_key(
            sealed_data,
            hello_storage_key,
            tpm,
            storage_key,
        )
    }

    /// Unseal a user Primary Refresh Token (PRT) with an already loaded Linux Hello key
    ///
    /// Like unseal_user_prt_with_hello_key, but unseals with the storage key
    /// of a Hello key loaded by LoadedMsHelloKey::load or
    /// provision_loaded_ms_hello_key, without loading it again. It also
    /// reports whether the PRT has expired, which avoids unsealing it again to
    /// check.
    ///
    /// # Arguments
    ///
    /// * `sealed_data` - The PRT sealed (encrypted) using the user’s Hello PIN and TPM.
    /// * `hello_key` - The loaded Hello key.
    /// * `tpm` - The TPM object used for cryptographic operations.
    /// * `storage_key` - The TPM MachineKey associated with this application.
    ///
    /// # Returns
    /// * Success: The PRT re-sealed using host credentials for in-memory use,
    ///   and whether it has expired.
    /// * Failure: An `MsalError` indicating why the operation failed.
    pub fn unseal_user_prt_with_loaded_ms_hello_key(
        &self,
        sealed_data: &SealedData,
        hello_key: &LoadedMsHelloKey,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<(SealedData, bool), MsalError> {
        self.unseal_user_prt_with_hello_storage_key(
            sealed_data,
            &hello_key.storage_key,
            tpm,
            storage_key,
        )
    }

    fn unseal_user_prt_with_hello_storage_key(
        &self,
        sealed_data: &SealedData,
        hello_storage_key: &StorageKey,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<(SealedData, bool), MsalError> {
        let prt_data = tpm
            .unseal_data(hello_storage_key, sealed_data)
            .map_err(|e| MsalError::TPMFail(format!("Failed unsealing PRT {:?}", e)))?;
        let prt: PrimaryRefreshToken = json_from_slice(&prt_data)
            .map_err(|e| MsalError::InvalidJson(format!("Failed deserializing PRT {:?}", e)))?;
        let expired = prt.is_expired();
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        self.seal_user_prt(&prt, tpm, prt_storage_key)
            .map(|sealed_prt| (sealed_prt, expired))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn resolve_nametosid(
        &self,
        username: &str,
        tpm: &mut BoxedDynTpm,
        machine_key: &StorageKey,
    ) -> Result<SidToName, MsalError> {
        let nonce = self.request_nonce().await?;

        let os_release = match OsRelease::new() {
            Ok(os_release) => Some(format!(
                "{} {}",
                os_release.pretty_name, os_release.version_id
            )),
            Err(_) => None,
        };

        let jwt_body = json!({
            "win_ver": os_release,
            "version": "1.0",
            "nonce": nonce,
            "username": username,
        });

        let jwt = JwsBuilder::from(
            serde_json::to_vec(&jwt_body)
                .map_err(|e| MsalError::InvalidJson(format!("Failed to serialize JWT: {}", e)))?,
        )
        .set_typ(Some("JWT"))
        .build();

        let signed_jwt = self.sign_jwt(&jwt, tpm, machine_key).await?;

        let form_body = serde_urlencoded::to_string([
            ("windows_api_version", "2.2"),
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("signedRequest", &signed_jwt),
        ])
        .map_err(|e| MsalError::InvalidJson(format!("Failed to encode form: {}", e)))?;

        let url = format!("{}/sidtoname", self.authority()?);

        let resp = self
            .client()
            .get(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form_body))
            .send()
            .await
            .map_err(|e| MsalError::request_failed(&e))?;

        if resp.status().is_success() {
            let json_resp: SidToName = resp
                .json()
                .await
                .map_err(|e| MsalError::RequestFailed(format!("{:?}", e)))?;
            Ok(json_resp)
        } else {
            Err(MsalError::RequestFailed(format!("{}", resp.status())))
        }
    }

    /// Determine whether the Primary Refresh Token (PRT) is expired.
    ///
    /// This function decrypts the provided `SealedData` PRT and checks
    /// whether the token has passed its `expires_on` timestamp.
    ///
    /// # Arguments
    ///
    /// * `prt` - The sealed and encrypted Primary Refresh Token.
    /// * `tpm` - The TPM object used for cryptographic operations.
    /// * `storage_key` - The TPM MachineKey used to load the Hello key and perform unsealing.
    ///
    /// # Returns
    /// * Success: Whether or not the token is expired.
    /// * Failure: An MsalError, indicating the failure.
    pub fn is_prt_expired(
        &self,
        prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        storage_key: &StorageKey,
    ) -> Result<bool, MsalError> {
        let transport_key = self.transport_key(tpm, storage_key)?;

        // This allows a transition, where existing msoapxbc keys will provide
        // their sealing content encryption keys, but newer keys will not, falling back
        // to the provided key.
        let maybe_transport_storage_key = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = maybe_transport_storage_key.as_ref().unwrap_or(storage_key);

        let prt = self.unseal_user_prt(prt, tpm, prt_storage_key)?;

        Ok(prt.is_expired())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(feature = "broker")]
    use kanidm_hsm_crypto::{provider::SoftTpm, AuthValue};
    #[cfg(feature = "broker")]
    use openssl::{
        asn1::{Asn1Object, Asn1OctetString, Asn1Time},
        bn::BigNum,
        pkey::{PKey, Private},
        sign::Verifier,
        x509::{X509Builder, X509Extension, X509NameBuilder},
    };

    fn test_cred_type(if_exists_result: i32, throttle_status: u8) -> CredType {
        serde_json::from_value(json!({
            "Credentials": {
                "PrefCredential": 1,
                "HasPassword": true
            },
            "ThrottleStatus": throttle_status,
            "IfExistsResult": if_exists_result
        }))
        .expect("test credential type should deserialize")
    }

    #[cfg(feature = "broker")]
    #[test]
    fn device_enrollment_resource_defaults_to_drs() {
        assert_eq!(device_enrollment_resource(&[]), DRS_RESOURCE);
        assert_eq!(
            device_enrollment_resource(&[AuthOption::NoDAGFallback]),
            DRS_RESOURCE
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn device_enrollment_resource_uses_intune_when_enabled() {
        assert_eq!(
            device_enrollment_resource(&[AuthOption::IntuneEnable]),
            INTUNE_RESOURCE
        );
    }

    #[test]
    fn adfs_url_detection_requires_a_secure_complete_path_segment() {
        for value in [
            "https://fs.example.com/adfs/ls/?wa=wsignin1.0",
            "https://fs.example.com/ADFS/LS/",
            "https://fs.example.com:8443/prefix/adfs/ls",
        ] {
            assert!(parse_adfs_federation_url(value).unwrap().is_some());
        }

        for value in [
            "http://fs.example.com/adfs/ls/",
            "https://user:secret@fs.example.com/adfs/ls/",
            "https://adfs.example.com/login/",
            "https://fs.example.com/notadfs/ls/",
            "https://fs.example.com/login/?next=/adfs/ls/",
            "https://fs.example.com/adfs/ls/#fragment",
        ] {
            assert!(parse_adfs_federation_url(value).unwrap().is_none());
        }
        assert!(parse_adfs_federation_url("not a URL").is_err());
    }

    #[test]
    fn ws_fed_form_parser_selects_complete_form_and_decodes_entities() {
        let html = r#"
            <html><body>
              <form><input name="UserName" value="ignored"></form>
              <form action="https://untrusted.example/collect">
                <input type="hidden" name="WCTX" value="ctx&amp;value">
                <input type="hidden" name="wresult" value="&lt;Assertion&gt;ok&lt;/Assertion&gt;">
                <input type="hidden" name="WA" value="wsignin1.0">
                <input type="hidden" name="Password" value="must-not-be-forwarded">
              </form>
            </body></html>
        "#;
        let form = parse_ws_fed_form(html).unwrap();
        assert_eq!(form.wa, "wsignin1.0");
        assert_eq!(form.wctx, "ctx&value");
        assert_eq!(form.wresult, "<Assertion>ok</Assertion>");
    }

    #[test]
    fn ws_fed_form_parser_rejects_login_and_incomplete_forms() {
        for html in [
            r#"<form><input name="UserName"><input name="Password"></form>"#,
            r#"<form><input name="wa" value="wsignin1.0"><input name="wctx" value="ctx"></form>"#,
            r#"<form><input name="wa" value="wrong"><input name="wctx" value="ctx"><input name="wresult" value="assertion"></form>"#,
            r#"<form><input name="wa" value="wsignin1.0"><input name="wctx" value=""><input name="wresult" value="assertion"></form>"#,
        ] {
            assert!(parse_ws_fed_form(html).is_err());
        }
    }

    #[test]
    fn login_srf_is_derived_from_authority_origin() {
        assert_eq!(
            entra_login_srf_url("https://login.microsoftonline.com/common/?ignored=true")
                .unwrap()
                .as_str(),
            "https://login.microsoftonline.com/login.srf"
        );
        assert_eq!(
            entra_login_srf_url("https://login.microsoftonline.us:8443/tenant")
                .unwrap()
                .as_str(),
            "https://login.microsoftonline.us:8443/login.srf"
        );
        assert!(entra_login_srf_url("http://login.example.com/common").is_err());
    }

    #[test]
    fn adfs_redirects_stay_on_https_origin_and_control_password_replay() {
        let origin = Url::parse("https://fs.example.com/adfs/ls/").unwrap();
        let (next, method) = resolve_adfs_redirect(
            &origin,
            &origin,
            "../continue",
            302,
            AdfsRequestMethod::PostCredentials,
        )
        .unwrap();
        assert_eq!(next.as_str(), "https://fs.example.com/adfs/continue");
        assert_eq!(method, AdfsRequestMethod::Get);

        let (_, method) = resolve_adfs_redirect(
            &origin,
            &origin,
            "/adfs/resubmit",
            307,
            AdfsRequestMethod::PostCredentials,
        )
        .unwrap();
        assert_eq!(method, AdfsRequestMethod::PostCredentials);

        for location in [
            "http://fs.example.com/adfs/continue",
            "https://other.example.com/adfs/continue",
            "https://user:secret@fs.example.com/adfs/continue",
            "/adfs/continue#fragment",
        ] {
            assert!(resolve_adfs_redirect(
                &origin,
                &origin,
                location,
                302,
                AdfsRequestMethod::PostCredentials,
            )
            .is_err());
        }
    }

    #[test]
    fn usable_account_result_is_not_rejected_by_backend_throttle_status() {
        for throttle_status in [0, 1, 2, u8::MAX] {
            let cred_type = test_cred_type(0, throttle_status);
            assert!(cred_type.account_exists().unwrap());
        }
    }

    #[test]
    fn pref_credential_accepts_values_beyond_u8() {
        let cred_type: CredType = serde_json::from_value(json!({
            "Credentials": {
                "PrefCredential": 1000,
                "HasPassword": true,
                "HasRemoteNGC": true,
                "RemoteNgcParams": null
            },
            "ThrottleStatus": 0,
            "IfExistsResult": 0
        }))
        .expect("PrefCredential=1000 should deserialize");
        assert_eq!(cred_type.credentials.pref_credential, Some(1000));
        assert!(cred_type.account_exists().unwrap());
    }

    #[test]
    fn throttled_account_lookup_remains_retryable_error() {
        let cred_type = test_cred_type(2, 0);
        assert!(matches!(
            cred_type.account_exists(),
            Err(MsalError::AADSTSError(err)) if err.code == 90055
        ));
    }

    #[test]
    fn retryable_account_lookup_failures_keep_existing_error() {
        for if_exists_result in [-1, 4] {
            let cred_type = test_cred_type(if_exists_result, 0);
            assert!(matches!(
                cred_type.account_exists(),
                Err(MsalError::AADSTSError(err)) if err.code == 90006
            ));
        }
    }

    fn build_access_token(payload_json: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#.as_bytes());
        let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        format!("{}.{}.", header, payload)
    }

    #[cfg(feature = "broker")]
    const TEST_TENANT_GUID: &str = "6973bb37-65f8-440e-b39e-dd57da64f6cf";
    /// `TEST_TENANT_GUID` in the little endian layout Entra uses for the
    /// device certificate tenant OID.
    #[cfg(feature = "broker")]
    const TEST_TENANT_BYTES_LE: [u8; 16] = [
        0x37, 0xbb, 0x73, 0x69, 0xf8, 0x65, 0x0e, 0x44, 0xb3, 0x9e, 0xdd, 0x57, 0xda, 0x64, 0xf6,
        0xcf,
    ];
    #[cfg(feature = "broker")]
    const TENANT_ID_OID: &str = "1.2.840.113556.1.5.284.5";

    #[cfg(feature = "broker")]
    fn test_tpm() -> (BoxedDynTpm, StorageKey) {
        let mut tpm = BoxedDynTpm::new(SoftTpm::new());
        let auth_str = AuthValue::generate().unwrap();
        let auth_value = AuthValue::from_str(&auth_str).unwrap();
        let loadable_machine_key = tpm.root_storage_key_create(&auth_value).unwrap();
        let machine_key = tpm
            .root_storage_key_load(&auth_value, &loadable_machine_key)
            .unwrap();

        (tpm, machine_key)
    }

    #[cfg(feature = "broker")]
    fn test_prt(refresh_token: &str) -> PrimaryRefreshToken {
        PrimaryRefreshToken {
            token_type: "Bearer".to_string(),
            expires_in: "3600".to_string(),
            ext_expires_in: "3600".to_string(),
            expires_on: "9999999999".to_string(),
            refresh_token: refresh_token.to_string(),
            refresh_token_expires_in: 3600,
            session_key_jwe: None,
            id_token: IdToken::default(),
            client_info: ClientInfo::default(),
            device_tenant_id: None,
            tgt_on_prem: OnPremTgt::Absent,
            tgt_cloud: StructuredTgt::default(),
            kerberos_top_level_names: None,
        }
    }

    #[cfg(feature = "broker")]
    fn self_signed_cert(pkey: &PKey<Private>, extensions: &[X509Extension]) -> Vec<u8> {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "p2p-test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(pkey).unwrap();
        builder
            .set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref())
            .unwrap();
        for extension in extensions {
            builder.append_extension2(extension).unwrap();
        }
        builder.sign(pkey, MessageDigest::sha256()).unwrap();

        builder.build().to_der().unwrap()
    }

    /// Build the device certificate tenant OID extension, holding `value` as
    /// the raw extnValue octets.
    #[cfg(feature = "broker")]
    fn tenant_oid_extension(value: &[u8]) -> X509Extension {
        let oid = Asn1Object::from_str(TENANT_ID_OID).unwrap();
        let value = Asn1OctetString::new_from_bytes(value).unwrap();

        X509Extension::new_from_der(&oid, false, &value).unwrap()
    }

    #[cfg(feature = "broker")]
    fn test_broker_app(authority: &str) -> BrokerClientApplication {
        BrokerClientApplication::new(
            Some(authority),
            None,
            None,
            None,
            #[cfg(feature = "set_timeout")]
            Duration::from_secs(30),
            #[cfg(feature = "ipvers")]
            &[],
        )
        .unwrap()
    }

    #[cfg(feature = "broker")]
    #[test]
    #[allow(deprecated)]
    fn unseal_user_prt_with_loaded_hello_key_reports_expiry() {
        let (mut tpm, machine_key) = test_tpm();
        let transport_key = tpm.msoapxbc_rsa_key_create(&machine_key).unwrap();
        let mut app = test_broker_app("https://login.microsoftonline.com/common");
        app.set_transport_key(Some(transport_key));

        let prt = test_prt("prt-refresh-token");
        let host_sealed_prt = app.seal_user_prt(&prt, &mut tpm, &machine_key).unwrap();
        let pin = PinValue::new("123456").unwrap();
        let hello_key = tpm.ms_hello_key_create(&machine_key, &pin).unwrap();
        let hello_sealed_prt = app
            .seal_user_prt_with_hello_key(
                &host_sealed_prt,
                &hello_key,
                "123456",
                &mut tpm,
                &machine_key,
            )
            .unwrap();
        let (_, hello_storage_key) = tpm
            .ms_hello_key_load(&machine_key, &hello_key, &pin)
            .unwrap();

        let (resealed_prt, expired) = app
            .unseal_user_prt_with_loaded_hello_key(
                &hello_sealed_prt,
                &hello_storage_key,
                &mut tpm,
                &machine_key,
            )
            .unwrap();

        assert!(!expired);
        assert!(!app
            .is_prt_expired(&resealed_prt, &mut tpm, &machine_key)
            .unwrap());
    }

    #[cfg(feature = "broker")]
    fn decode_jwt_header(jwt: &str) -> Value {
        let header = jwt.split('.').next().unwrap();
        let header = URL_SAFE_NO_PAD.decode(header).unwrap();
        json_from_slice(&header).unwrap()
    }

    #[cfg(feature = "broker")]
    fn decode_jwt_payload(jwt: &str) -> Value {
        let payload = jwt.split('.').nth(1).unwrap();
        let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
        json_from_slice(&payload).unwrap()
    }

    #[cfg(feature = "broker")]
    #[test]
    fn hello_for_business_assertion_is_signed_by_the_hello_key() {
        let (mut tpm, machine_key) = test_tpm();
        let pin = PinValue::new("123456").unwrap();
        let hello_key = tpm.ms_hello_key_create(&machine_key, &pin).unwrap();
        let (signing_key, _) = tpm
            .ms_hello_key_load(&machine_key, &hello_key, &pin)
            .unwrap();
        let other_hello_key = tpm.ms_hello_key_create(&machine_key, &pin).unwrap();
        let (other_signing_key, _) = tpm
            .ms_hello_key_load(&machine_key, &other_hello_key, &pin)
            .unwrap();

        let assertion = BrokerClientApplication::build_hello_for_business_assertion(
            "user@example.test",
            "synthetic-nonce",
            &mut tpm,
            &signing_key,
        )
        .unwrap();

        let header = decode_jwt_header(&assertion);
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["use"], "ngc");
        assert!(header["kid"].is_string());
        let payload = decode_jwt_payload(&assertion);
        assert_eq!(payload["iss"], "user@example.test");
        assert_eq!(payload["request_nonce"], "synthetic-nonce");
        assert_eq!(payload["scope"], "openid aza ugs");

        let (signing_input, signature) = assertion.rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        let mut verifies = |key: &RS256Key| {
            let public_key =
                PKey::public_key_from_der(&tpm.ms_hello_rsa_public_as_der(key).unwrap()).unwrap();
            let mut verifier = Verifier::new(MessageDigest::sha256(), &public_key).unwrap();
            verifier.update(signing_input.as_bytes()).unwrap();
            verifier.verify(&signature).unwrap()
        };
        assert!(verifies(&signing_key));
        assert!(!verifies(&other_signing_key));
    }

    #[cfg(feature = "broker")]
    fn test_loaded_hello_key(
        tpm: &mut BoxedDynTpm,
        machine_key: &StorageKey,
    ) -> (LoadableMsHelloKey, LoadedMsHelloKey) {
        let pin = PinValue::new("123456").unwrap();
        let hello_key = tpm.ms_hello_key_create(machine_key, &pin).unwrap();
        let loaded = LoadedMsHelloKey::load(&hello_key, "123456", tpm, machine_key).unwrap();
        (hello_key, loaded)
    }

    #[cfg(feature = "broker")]
    fn test_prt_refresh_token(
        app: &BrokerClientApplication,
        sealed_prt: &SealedData,
        tpm: &mut BoxedDynTpm,
        machine_key: &StorageKey,
    ) -> String {
        let transport_key = app.transport_key(tpm, machine_key).unwrap();
        let cek = tpm.rs256_yield_cek(&transport_key);
        let prt_storage_key = cek.as_ref().unwrap_or(machine_key);
        app.unseal_user_prt(sealed_prt, tpm, prt_storage_key)
            .unwrap()
            .refresh_token
            .clone()
    }

    #[cfg(feature = "broker")]
    #[test]
    fn loaded_ms_hello_key_requires_the_hello_pin() {
        let (mut tpm, machine_key) = test_tpm();
        let (hello_key, loaded) = test_loaded_hello_key(&mut tpm, &machine_key);

        // The exposed storage key is the one the Hello PIN unlocks.
        let sealed = tpm
            .seal_data(loaded.storage_key(), Zeroizing::new(b"synthetic".to_vec()))
            .unwrap();
        let pin = PinValue::new("123456").unwrap();
        let (_, hello_storage_key) = tpm
            .ms_hello_key_load(&machine_key, &hello_key, &pin)
            .unwrap();
        assert_eq!(
            tpm.unseal_data(&hello_storage_key, &sealed)
                .unwrap()
                .to_vec(),
            b"synthetic".to_vec()
        );

        for wrong_pin in ["654321", ""] {
            assert!(matches!(
                LoadedMsHelloKey::load(&hello_key, wrong_pin, &mut tpm, &machine_key),
                Err(MsalError::TPMFail(_))
            ));
        }
    }

    #[cfg(feature = "broker")]
    #[test]
    #[allow(deprecated)]
    fn prts_sealed_with_a_loaded_ms_hello_key_restore_through_every_unseal_api() {
        let (mut tpm, machine_key) = test_tpm();
        let transport_key = tpm.msoapxbc_rsa_key_create(&machine_key).unwrap();
        let mut app = test_broker_app("https://login.microsoftonline.com/common");
        app.set_transport_key(Some(transport_key));
        let host_sealed_prt = app
            .seal_user_prt(&test_prt("prt-refresh-token"), &mut tpm, &machine_key)
            .unwrap();
        let (hello_key, loaded) = test_loaded_hello_key(&mut tpm, &machine_key);

        let sealed = app
            .seal_user_prt_with_loaded_ms_hello_key(
                &host_sealed_prt,
                &loaded,
                &mut tpm,
                &machine_key,
            )
            .unwrap();

        let (restored, expired) = app
            .unseal_user_prt_with_loaded_ms_hello_key(&sealed, &loaded, &mut tpm, &machine_key)
            .unwrap();
        assert!(!expired);
        assert_eq!(
            test_prt_refresh_token(&app, &restored, &mut tpm, &machine_key),
            "prt-refresh-token"
        );
        let restored = app
            .unseal_user_prt_with_hello_key(&sealed, &hello_key, "123456", &mut tpm, &machine_key)
            .unwrap();
        assert_eq!(
            test_prt_refresh_token(&app, &restored, &mut tpm, &machine_key),
            "prt-refresh-token"
        );
        let (restored, _) = app
            .unseal_user_prt_with_loaded_hello_key(
                &sealed,
                loaded.storage_key(),
                &mut tpm,
                &machine_key,
            )
            .unwrap();
        assert_eq!(
            test_prt_refresh_token(&app, &restored, &mut tpm, &machine_key),
            "prt-refresh-token"
        );

        // PRTs sealed with the Hello PIN restore with the loaded key.
        let sealed = app
            .seal_user_prt_with_hello_key(
                &host_sealed_prt,
                &hello_key,
                "123456",
                &mut tpm,
                &machine_key,
            )
            .unwrap();
        let (restored, _) = app
            .unseal_user_prt_with_loaded_ms_hello_key(&sealed, &loaded, &mut tpm, &machine_key)
            .unwrap();
        assert_eq!(
            test_prt_refresh_token(&app, &restored, &mut tpm, &machine_key),
            "prt-refresh-token"
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn loaded_ms_hello_key_rejects_foreign_and_malformed_prts() {
        let (mut tpm, machine_key) = test_tpm();
        let transport_key = tpm.msoapxbc_rsa_key_create(&machine_key).unwrap();
        let mut app = test_broker_app("https://login.microsoftonline.com/common");
        app.set_transport_key(Some(transport_key));
        let host_sealed_prt = app
            .seal_user_prt(&test_prt("prt-refresh-token"), &mut tpm, &machine_key)
            .unwrap();
        let (_, loaded) = test_loaded_hello_key(&mut tpm, &machine_key);
        let (_, other) = test_loaded_hello_key(&mut tpm, &machine_key);
        let sealed = app
            .seal_user_prt_with_loaded_ms_hello_key(
                &host_sealed_prt,
                &loaded,
                &mut tpm,
                &machine_key,
            )
            .unwrap();

        assert!(matches!(
            app.unseal_user_prt_with_loaded_ms_hello_key(&sealed, &other, &mut tpm, &machine_key),
            Err(MsalError::TPMFail(_))
        ));

        let malformed = tpm
            .seal_data(loaded.storage_key(), Zeroizing::new(b"not a prt".to_vec()))
            .unwrap();
        assert!(matches!(
            app.unseal_user_prt_with_loaded_ms_hello_key(
                &malformed,
                &loaded,
                &mut tpm,
                &machine_key
            ),
            Err(MsalError::InvalidJson(_))
        ));
        assert!(app
            .seal_user_prt_with_loaded_ms_hello_key(&malformed, &loaded, &mut tpm, &machine_key)
            .is_err());
    }

    fn build_user_token(access_token: String) -> UserToken {
        UserToken {
            token_type: "Bearer".to_string(),
            scope: None,
            expires_in: 3600,
            ext_expires_in: 3600,
            access_token: Some(access_token),
            refresh_token: "refresh-token".to_string(),
            id_token: IdToken::default(),
            client_info: ClientInfo::default(),
            #[cfg(feature = "broker")]
            prt: None,
        }
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        assert_eq!(
            pkce_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn initiate_authorization_code_pkce_flow_builds_expected_url() {
        let app = PublicClientApplication::new(
            "client-id",
            Some("https://login.microsoftonline.com/tenant"),
            #[cfg(feature = "set_timeout")]
            Duration::from_secs(3),
            #[cfg(feature = "ipvers")]
            &[],
        )
        .unwrap();

        let flow = app
            .initiate_authorization_code_pkce_flow(
                vec!["https://graph.microsoft.com/User.Read"],
                "http://localhost/callback",
            )
            .unwrap();
        let url = Url::parse(&flow.auth_url).unwrap();
        let params: HashMap<String, String> = url.query_pairs().into_owned().collect();

        assert_eq!(
            url.as_str().split('?').next().unwrap(),
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize"
        );
        assert_eq!(params["client_id"], "client-id");
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["redirect_uri"], "http://localhost/callback");
        assert_eq!(params["response_mode"], "query");
        assert_eq!(
            params["scope"],
            "openid profile offline_access https://graph.microsoft.com/User.Read"
        );
        assert_eq!(params["state"], flow.state);
        assert_eq!(
            params["code_challenge"],
            pkce_code_challenge(&flow.code_verifier)
        );
        assert_eq!(params["code_challenge_method"], "S256");
        assert!(flow.code_verifier.len() >= 43);
    }

    #[tokio::test]
    async fn acquire_token_by_authorization_code_pkce_flow_rejects_wrong_state() {
        let app = PublicClientApplication::new(
            "client-id",
            Some("https://login.microsoftonline.com/tenant"),
            #[cfg(feature = "set_timeout")]
            Duration::from_secs(3),
            #[cfg(feature = "ipvers")]
            &[],
        )
        .unwrap();
        let flow = app
            .initiate_authorization_code_pkce_flow(vec!["User.Read"], "http://localhost/callback")
            .unwrap();

        let result = app
            .acquire_token_by_authorization_code_pkce_flow(
                &flow,
                "http://localhost/callback?code=abc&state=wrong",
            )
            .await;

        assert!(matches!(result, Err(MsalError::InvalidParse(_))));
    }

    #[tokio::test]
    async fn acquire_token_by_authorization_code_pkce_flow_maps_redirect_error() {
        let app = PublicClientApplication::new(
            "client-id",
            Some("https://login.microsoftonline.com/tenant"),
            #[cfg(feature = "set_timeout")]
            Duration::from_secs(3),
            #[cfg(feature = "ipvers")]
            &[],
        )
        .unwrap();
        let flow = app
            .initiate_authorization_code_pkce_flow(vec!["User.Read"], "http://localhost/callback")
            .unwrap();
        let redirect = format!(
            "http://localhost/callback?error=access_denied&error_description=nope&state={}",
            flow.state
        );

        let result = app
            .acquire_token_by_authorization_code_pkce_flow(&flow, &redirect)
            .await;

        assert!(matches!(result, Err(MsalError::AcquireTokenFailed(_))));
        if let Err(MsalError::AcquireTokenFailed(error)) = result {
            assert_eq!(error.error, "access_denied");
            assert_eq!(error.error_description, "nope");
        }
    }

    #[test]
    fn authorization_code_pkce_token_form_contains_expected_fields() {
        let app = PublicClientApplication::new(
            "client-id",
            Some("https://login.microsoftonline.com/tenant"),
            #[cfg(feature = "set_timeout")]
            Duration::from_secs(3),
            #[cfg(feature = "ipvers")]
            &[],
        )
        .unwrap();
        let flow = app
            .initiate_authorization_code_pkce_flow(vec!["User.Read"], "http://localhost/callback")
            .unwrap();
        let form: HashMap<&str, &str> = app
            .authorization_code_pkce_token_form(&flow, "auth-code")
            .into_iter()
            .collect();

        assert_eq!(form["client_id"], "client-id");
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "auth-code");
        assert_eq!(form["redirect_uri"], "http://localhost/callback");
        assert_eq!(form["scope"], "openid profile offline_access User.Read");
        assert_eq!(form["code_verifier"], flow.code_verifier);
        assert_eq!(form["client_info"], "1");
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_payload_serializes_expected_fields() {
        let payload = P2PDeviceCertificatePayload::new(
            "nonce",
            "csr",
            "host1",
            &["host1.example.com".to_string()],
        );
        let value: Value = serde_json::to_value(payload).unwrap();

        assert_eq!(value["client_id"], BROKER_CLIENT_IDENT);
        assert_eq!(value["request_nonce"], "nonce");
        assert_eq!(value["grant_type"], "device_auth");
        assert_eq!(value["cert_token_use"], "device_cert");
        assert_eq!(
            value["csr_type"],
            "http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10"
        );
        assert_eq!(value["csr"], "csr");
        assert_eq!(value["netbios_name"], "host1");
        assert_eq!(value["dns_names"][0], "host1.example.com");
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_jwt_header_matches_broker_shape() {
        let (mut tpm, machine_key) = test_tpm();
        let loadable_key = tpm.rs256_create(&machine_key).unwrap();
        let key = tpm.rs256_load(&machine_key, &loadable_key).unwrap();
        let cert_der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let payload =
            P2PDeviceCertificatePayload::new("nonce", "csr", "host1", &["host1".to_string()]);

        let jwt = BrokerClientApplication::sign_p2p_device_jwt(&payload, &cert_der, &mut tpm, &key)
            .unwrap();
        let header = decode_jwt_header(&jwt);
        let header = header.as_object().unwrap();

        assert_eq!(header.len(), 3);
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");
        // The broker sends x5c as a single string, not the RFC 7515 array.
        assert_eq!(header["x5c"], STANDARD.encode(cert_der));
        assert!(!header.contains_key("kid"));
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_jwt_signature_verifies() {
        let (mut tpm, machine_key) = test_tpm();
        let loadable_key = tpm.rs256_create(&machine_key).unwrap();
        let key = tpm.rs256_load(&machine_key, &loadable_key).unwrap();
        let payload =
            P2PDeviceCertificatePayload::new("nonce", "csr", "host1", &["host1".to_string()]);

        let jwt =
            BrokerClientApplication::sign_p2p_device_jwt(&payload, &[0x30, 0x00], &mut tpm, &key)
                .unwrap();
        let (signing_input, signature) = jwt.rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();

        let public_key = PKey::public_key_from_der(&tpm.rs256_public_der(&key).unwrap()).unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &public_key).unwrap();
        verifier.update(signing_input.as_bytes()).unwrap();

        assert!(verifier.verify(&signature).unwrap());
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_user_payload_serializes_expected_fields() {
        let prt = test_prt("prt-refresh-token");

        let payload = P2PUserCertificatePayload::new(&prt, "nonce", "csr");
        let value: Value = serde_json::to_value(payload).unwrap();

        assert_eq!(value["iss"], "aad:brokerplugin");
        assert_eq!(value["aud"], "login.microsoftonline.com");
        assert_eq!(value["grant_type"], "refresh_token");
        assert_eq!(value["scope"], "openid aza ugs");
        assert_eq!(value["refresh_token"], "prt-refresh-token");
        assert_eq!(value["client_id"], BROKER_CLIENT_IDENT);
        assert_eq!(value["cert_token_use"], "user_cert");
        assert_eq!(value["csr"], "csr");
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_user_payload_redacts_refresh_token() {
        let prt = test_prt("prt-refresh-token");
        let payload = P2PUserCertificatePayload::new(&prt, "nonce", "csr");

        let redacted = payload.redacted().unwrap();

        assert_eq!(redacted["refresh_token"], "**********");
        // Only the logged copy is redacted, the payload still carries the PRT.
        assert_eq!(redacted["csr"], "csr");
        assert_eq!(
            serde_json::to_value(&payload).unwrap()["refresh_token"],
            "prt-refresh-token"
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_user_jwt_header_matches_broker_shape() {
        let prt = test_prt("prt-refresh-token");
        let payload = P2PUserCertificatePayload::new(&prt, "nonce", "csr");
        let ctx = [0xA5; 24];
        let hmac_key = [0x5A; 32];

        let jwt =
            BrokerClientApplication::sign_p2p_user_jwt_with_key(&payload, &ctx, &hmac_key).unwrap();
        let header = decode_jwt_header(&jwt);
        let header = header.as_object().unwrap();

        assert_eq!(header.len(), 3);
        assert_eq!(header["alg"], "HS256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(
            STANDARD
                .decode(header["ctx"].as_str().unwrap())
                .unwrap()
                .len(),
            24
        );
        assert!(!header.contains_key("kid"));
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_tenant_oid_uses_little_endian_guid() {
        let raw = [
            0x04, 0x81, 0x10, 0x37, 0xbb, 0x73, 0x69, 0xf8, 0x65, 0x0e, 0x44, 0xb3, 0x9e, 0xdd,
            0x57, 0xda, 0x64, 0xf6, 0xcf,
        ];

        assert_eq!(
            BrokerClientApplication::tenant_id_from_device_certificate_oid(&raw).unwrap(),
            TEST_TENANT_GUID
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_tenant_oid_accepts_all_encodings() {
        // Long form length, short form length, and a bare GUID with no
        // OCTET STRING wrapper at all.
        let mut long_form = vec![0x04, 0x81, 0x10];
        long_form.extend_from_slice(&TEST_TENANT_BYTES_LE);
        let mut short_form = vec![0x04, 0x10];
        short_form.extend_from_slice(&TEST_TENANT_BYTES_LE);

        for raw in [long_form, short_form, TEST_TENANT_BYTES_LE.to_vec()] {
            assert_eq!(
                BrokerClientApplication::tenant_id_from_device_certificate_oid(&raw).unwrap(),
                TEST_TENANT_GUID
            );
        }
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_tenant_id_absent_extension() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let cert_der = self_signed_cert(&pkey, &[]);

        assert_eq!(
            BrokerClientApplication::device_certificate_tenant_id(&cert_der).unwrap(),
            None
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_tenant_id_extracts_from_extension() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let tenant_value = OctetString::new(TEST_TENANT_BYTES_LE)
            .unwrap()
            .to_der()
            .unwrap();
        let cert_der = self_signed_cert(&pkey, &[tenant_oid_extension(&tenant_value)]);

        assert_eq!(
            BrokerClientApplication::device_certificate_tenant_id(&cert_der).unwrap(),
            Some(TEST_TENANT_GUID.to_string())
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_device_tenant_id_ignores_malformed_oid() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        // Some devices carry a verified domain here rather than a GUID. That
        // must fall back to the caller supplied tenant id, not fail the flow.
        let cert_der = self_signed_cert(&pkey, &[tenant_oid_extension(b"contoso.onmicrosoft.com")]);

        assert_eq!(
            BrokerClientApplication::device_certificate_tenant_id(&cert_der).unwrap(),
            None
        );
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_tenant_endpoint_uses_current_authority_host() {
        let app = test_broker_app("https://login.microsoftonline.com/common");
        assert_eq!(
            app.tenant_token_endpoint("11111111-1111-1111-1111-111111111111")
                .unwrap(),
            "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/token"
        );

        let app = test_broker_app("https://login.microsoftonline.us/organizations");
        assert_eq!(
            app.tenant_token_endpoint("contoso.com").unwrap(),
            "https://login.microsoftonline.us/contoso.com/oauth2/token"
        );
        assert!(app.tenant_token_endpoint("../bad").is_err());
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_tenant_endpoint_rejects_empty_tenant() {
        let app = test_broker_app("https://login.microsoftonline.com/common");

        assert!(app.tenant_token_endpoint("").is_err());
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_csr_is_der_and_matches_key() {
        let (mut tpm, machine_key) = test_tpm();
        let loadable_key = tpm.rs256_create(&machine_key).unwrap();
        let key = tpm.rs256_load(&machine_key, &loadable_key).unwrap();
        let subject = Name::from_str("CN=test-device").unwrap();

        let (csr_der, public_key_der) =
            BrokerClientApplication::create_p2p_csr(&mut tpm, &key, subject).unwrap();

        assert!(!csr_der.is_empty());
        assert_eq!(public_key_der, tpm.rs256_public_der(&key).unwrap());
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_user_csr_accepts_blank_common_name() {
        let (mut tpm, machine_key) = test_tpm();
        let loadable_key = tpm.rs256_create(&machine_key).unwrap();
        let key = tpm.rs256_load(&machine_key, &loadable_key).unwrap();
        let subject = Name::from_str("CN=").unwrap();

        let (csr_der, public_key_der) =
            BrokerClientApplication::create_p2p_csr(&mut tpm, &key, subject).unwrap();

        assert!(!csr_der.is_empty());
        assert_eq!(public_key_der, tpm.rs256_public_der(&key).unwrap());
    }

    #[cfg(feature = "broker")]
    fn test_private_key() -> P2PPrivateKey {
        P2PPrivateKey::GeneratedUser(LoadableRS256Key::Soft2048V2 {
            key: vec![],
            tag: [0; 16],
            iv: [0; 16],
        })
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_response_parses_certificate_metadata() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let public_key_der = pkey.public_key_to_der().unwrap();
        let cert_der = self_signed_cert(&pkey, &[]);

        let cert = BrokerClientApplication::p2p_certificate_from_response(
            &P2PCertificateResponse {
                x5c: STANDARD.encode(&cert_der),
                x5c_ca: STANDARD.encode(&cert_der),
            },
            test_private_key(),
            &public_key_der,
        )
        .unwrap();

        assert_eq!(cert.certificate_der, cert_der);
        assert_eq!(cert.subject, "CN=p2p-test");
        assert_eq!(cert.issuer, "CN=p2p-test");
        assert_eq!(cert.thumbprint_sha1.len(), 40);
        // The certificate is valid for a day, so it expires in the future.
        assert!(cert.not_after_unix > 0);
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_response_parses_ca_certificate() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let public_key_der = pkey.public_key_to_der().unwrap();
        let cert_der = self_signed_cert(&pkey, &[]);
        let ca_der = self_signed_cert(&pkey, &[]);

        let cert = BrokerClientApplication::p2p_certificate_from_response(
            &P2PCertificateResponse {
                x5c: STANDARD.encode(&cert_der),
                x5c_ca: STANDARD.encode(&ca_der),
            },
            test_private_key(),
            &public_key_der,
        )
        .unwrap();

        assert_eq!(cert.ca_certificate_der, ca_der);
        assert_eq!(
            cert.ca_certificate_pem,
            Some(format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(&ca_der)
            ))
        );

        // A CA blob we can't parse is not fatal, but it must not be handed
        // back labelled as a certificate.
        let cert = BrokerClientApplication::p2p_certificate_from_response(
            &P2PCertificateResponse {
                x5c: STANDARD.encode(&cert_der),
                x5c_ca: "AQID".to_string(),
            },
            test_private_key(),
            &public_key_der,
        )
        .unwrap();

        assert_eq!(cert.ca_certificate_der, vec![0x01, 0x02, 0x03]);
        assert_eq!(cert.ca_certificate_pem, None);
    }

    #[cfg(feature = "broker")]
    #[test]
    fn p2p_response_rejects_public_key_mismatch() {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let other = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let cert_der = self_signed_cert(&pkey, &[]);

        // Entra returning a certificate bound to a key we don't hold means the
        // certificate is unusable, so this must not be accepted.
        assert!(BrokerClientApplication::p2p_certificate_from_response(
            &P2PCertificateResponse {
                x5c: STANDARD.encode(&cert_der),
                x5c_ca: STANDARD.encode(&cert_der),
            },
            test_private_key(),
            &other.public_key_to_der().unwrap(),
        )
        .is_err());
    }

    #[test]
    fn user_token_spn_uses_upn_when_present() {
        let access_token = build_access_token(
            r#"{"amr":["pwd"],"tid":"11111111-1111-1111-1111-111111111111","upn":"user@example.com"}"#,
        );
        let token = build_user_token(access_token);

        assert_eq!(token.spn().unwrap_or_default(), "user@example.com");
    }

    #[test]
    fn user_token_spn_falls_back_to_unique_name() {
        let access_token = build_access_token(
            r#"{"amr":["pwd"],"tid":"11111111-1111-1111-1111-111111111111","unique_name":"alias@example.com"}"#,
        );
        let token = build_user_token(access_token);

        assert_eq!(token.spn().unwrap_or_default(), "alias@example.com");
    }

    #[test]
    fn user_token_spn_prefers_upn_when_both_fields_present() {
        let access_token = build_access_token(
            r#"{"amr":["pwd"],"tid":"11111111-1111-1111-1111-111111111111","upn":"primary@example.com","unique_name":"alias@example.com"}"#,
        );
        let token = build_user_token(access_token);

        assert_eq!(token.spn().unwrap_or_default(), "primary@example.com");
    }

    fn build_mfa_auth_continue(
        methods: Vec<MfaMethodInfo>,
        skip_fido_for_mfa: bool,
    ) -> MFAAuthContinue {
        let mfa_methods = methods.iter().map(|m| m.auth_method_id.clone()).collect();
        MFAAuthContinue {
            mfa_method_details: methods,
            mfa_methods,
            skip_fido_for_mfa,
            ..Default::default()
        }
    }

    /// User has SMS as preferred MFA, plus a cross-device passkey (MS Authenticator
    /// QR scan) and PhoneAppNotification. No physical security key.
    /// Tenant enforces MFA. Expected: SMS is selected, FIDO is skipped.
    #[test]
    fn mfa_prefers_sms_when_default_and_fido_is_cross_device_passkey() {
        let methods = vec![
            MfaMethodInfo {
                auth_method_id: "OneWaySMS".to_string(),
                display: "+X XXXXXXXX90".to_string(),
                is_default: true,
            },
            MfaMethodInfo {
                auth_method_id: "FidoKey".to_string(),
                display: "MS Authenticator passkey".to_string(),
                is_default: false,
            },
            MfaMethodInfo {
                auth_method_id: "PhoneAppNotification".to_string(),
                display: "Microsoft Authenticator".to_string(),
                is_default: false,
            },
        ];

        let mfa = build_mfa_auth_continue(methods, true);

        assert_eq!(mfa.mfa_method(), "OneWaySMS");

        let default = mfa.get_default_mfa_method_details();
        assert!(default.is_some(), "default MFA method should exist");
        if let Some(default) = default {
            assert_eq!(default.auth_method_id, "OneWaySMS");
            assert!(default.is_default);
        }

        assert!(mfa.has_mfa_method("FidoKey"));
        let fido = mfa.get_mfa_method_by_id("FidoKey");
        assert!(fido.is_some(), "FidoKey method should exist");
        if let Some(fido) = fido {
            assert!(!native_mfa_method_is_eligible(
                &fido.auth_method_id,
                mfa.skip_fido_for_mfa
            ));
        }

        assert_eq!(mfa.mfa_method_count(), 3);
    }

    // User has only a cross-device passkey (MS Authenticator), no physical
    // security key. Legacy flag is set. Graph is unavailable.
    // Expected: security key flow should NOT be attempted.
    // Legacy flag enables security key when FIDO params present
    #[test]
    fn passwordless_fido_skipped_when_cross_device_passkey_and_sms_preferred() {
        let options = vec![AuthOption::PasswordlessFido, AuthOption::Fido];

        let result = should_attempt_passwordless_security_key(
            &options, true, // has_fido_params
        );

        assert!(
            result,
            "Should attempt security key when FIDO params present and legacy flag enabled"
        );
    }

    #[test]
    fn security_key_skipped_when_no_fido_params() {
        let options = vec![AuthOption::PasswordlessSecurityKey];
        let result = should_attempt_passwordless_security_key(&options, false);
        assert!(
            !result,
            "Should not attempt security key without FIDO params"
        );
    }

    #[test]
    fn security_key_skipped_when_not_enabled() {
        let options = vec![AuthOption::Fido];
        let result = should_attempt_passwordless_security_key(&options, true);
        assert!(
            !result,
            "Should not attempt security key when not enabled in config"
        );
    }

    #[test]
    fn qr_bluetooth_attempted_when_cross_device_passkey() {
        let options = vec![AuthOption::PasswordlessQrBluetooth];
        let result = should_attempt_passwordless_qr_bluetooth(&options, true, true);
        assert!(
            result,
            "Should attempt QR/Bluetooth when user has cross-device passkey"
        );
    }

    #[test]
    fn qr_bluetooth_skipped_when_no_cross_device_passkey() {
        let options = vec![AuthOption::PasswordlessQrBluetooth];
        let result = should_attempt_passwordless_qr_bluetooth(&options, true, false);
        assert!(
            !result,
            "Should not attempt QR/Bluetooth when user has no cross-device passkey"
        );
    }

    #[test]
    fn qr_bluetooth_skipped_when_not_enabled() {
        let options = vec![AuthOption::PasswordlessFido];
        let result = should_attempt_passwordless_qr_bluetooth(&options, true, true);
        assert!(
            !result,
            "Legacy PasswordlessFido should not enable QR/Bluetooth"
        );
    }

    #[test]
    fn both_flows_when_fido_params_and_cross_device() {
        let options = vec![
            AuthOption::PasswordlessSecurityKey,
            AuthOption::PasswordlessQrBluetooth,
        ];
        let security_key = should_attempt_passwordless_security_key(&options, true);
        let qr_bluetooth = should_attempt_passwordless_qr_bluetooth(&options, true, true);
        assert!(security_key, "Should attempt security key");
        assert!(qr_bluetooth, "Should attempt QR/Bluetooth");
    }

    #[test]
    fn prt_serialize_deserialize() {
        let prt = PrimaryRefreshToken {
            token_type: "Bearer".to_string(),
            expires_in: "3600".to_string(),
            ext_expires_in: "3600".to_string(),
            expires_on: "9999999999".to_string(),
            refresh_token: "refresh_token".to_string(),
            refresh_token_expires_in: 3600,
            session_key_jwe: None,
            id_token: IdToken::default(),
            client_info: ClientInfo::default(),
            device_tenant_id: None,
            tgt_on_prem: OnPremTgt::Absent {},
            tgt_cloud: StructuredTgt::default(),
            kerberos_top_level_names: None,
        };
        let prt_json = r#"
        {
            "token_type":"Bearer",
            "expires_in":"3600",
            "ext_expires_in":"3600",
            "expires_on":"9999999999",
            "refresh_token":"refresh_token",
            "refresh_token_expires_in":3600,
            "session_key_jwe":null,
            "id_token":{
                "name":"",
                "oid":"",
                "preferred_username":null,
                "puid":null,
                "tenant_region_scope":null,
                "tid":""
            },
            "client_info":{
                "uid":null,
                "utid":null
            },
            "device_tenant_id":null,
            "tgt_cloud":{
                "clientKey":null,
                "keyType":0,
                "error":null,
                "messageBuffer":null,
                "realm":null,
                "sn":null,
                "cn":null,
                "sessionKeyType":0,
                "accountType":0
            },
            "kerberos_top_level_names":null
        }
        "#
        .to_string()
        .replace("\n", "")
        .replace(" ", "");
        let se = serde_json::to_string(&prt).expect("Failed to serialize");
        assert_eq!(prt_json, se);

        let de: PrimaryRefreshToken = serde_json::from_str(&se).expect("Falied to deserialize");
        assert_eq!(prt, de);
    }

    #[test]
    fn prt_serialize_deserialize_tgt_ad() {
        let prt = PrimaryRefreshToken {
            token_type: "Bearer".to_string(),
            expires_in: "3600".to_string(),
            ext_expires_in: "3600".to_string(),
            expires_on: "9999999999".to_string(),
            refresh_token: "refresh_token".to_string(),
            refresh_token_expires_in: 3600,
            session_key_jwe: None,
            id_token: IdToken::default(),
            client_info: ClientInfo::default(),
            device_tenant_id: None,
            tgt_on_prem: OnPremTgt::Structured {
                tgt_ad: StructuredTgt {
                    client_key: Some("a".to_string()),
                    key_type: 18,
                    error: None,
                    message_buffer: Some("b".to_string()),
                    realm: Some("c".to_string()),
                    sn: Some("d".to_string()),
                    cn: Some("e".to_string()),
                    session_key_type: 18,
                    account_type: 1,
                },
            },
            tgt_cloud: StructuredTgt::default(),
            kerberos_top_level_names: None,
        };
        let prt_json = r#"
        {
            "token_type":"Bearer",
            "expires_in":"3600",
            "ext_expires_in":"3600",
            "expires_on":"9999999999",
            "refresh_token":"refresh_token",
            "refresh_token_expires_in":3600,
            "session_key_jwe":null,
            "id_token":{
                "name":"",
                "oid":"",
                "preferred_username":null,
                "puid":null,
                "tenant_region_scope":null,
                "tid":""
            },
            "client_info":{
                "uid":null,
                "utid":null
            },
            "device_tenant_id":null,
            "tgt_ad":{
                "clientKey":"a",
                "keyType":18,
                "error":null,
                "messageBuffer":"b",
                "realm":"c",
                "sn":"d",
                "cn":"e",
                "sessionKeyType":18,
                "accountType":1
            },
            "tgt_cloud":{
                "clientKey":null,
                "keyType":0,
                "error":null,
                "messageBuffer":null,
                "realm":null,
                "sn":null,
                "cn":null,
                "sessionKeyType":0,
                "accountType":0
            },
            "kerberos_top_level_names":null
        }
        "#
        .to_string()
        .replace("\n", "")
        .replace(" ", "");
        let se = serde_json::to_string(&prt).expect("Failed to serialize");
        assert_eq!(prt_json, se);

        let de: PrimaryRefreshToken = serde_json::from_str(&se).expect("Falied to deserialize");
        assert_eq!(prt, de);

        let mut object_encoded: Value = serde_json::from_str(&prt_json).unwrap();
        object_encoded["tgt_cloud"] = object_encoded["tgt_ad"].clone();
        let object_de: PrimaryRefreshToken = serde_json::from_value(object_encoded.clone())
            .expect("Failed to deserialize object-encoded TGTs");

        let mut string_encoded = object_encoded;
        for field in ["tgt_ad", "tgt_cloud"] {
            string_encoded[field] = Value::String(string_encoded[field].to_string());
        }
        let string_de: PrimaryRefreshToken = serde_json::from_value(string_encoded)
            .expect("Failed to deserialize string-encoded TGTs");
        assert_eq!(object_de, string_de);
        let canonical = serde_json::to_value(string_de).unwrap();
        assert!(canonical["tgt_ad"].is_object());
        assert!(canonical["tgt_cloud"].is_object());

        let mut object_encoded: Value = serde_json::from_str(&prt_json).unwrap();
        let missing_on_prem = json!({
            "keyType": 0,
            "error": "On-prem configuration is missing",
            "sessionKeyType": 0,
            "accountType": 1
        });
        object_encoded["tgt_ad"] = missing_on_prem.clone();
        let object_de: PrimaryRefreshToken = serde_json::from_value(object_encoded.clone())
            .expect("Failed to deserialize object tgt_ad");

        object_encoded["tgt_ad"] = Value::String(missing_on_prem.to_string());
        let string_de: PrimaryRefreshToken =
            serde_json::from_value(object_encoded).expect("Failed to deserialize string tgt_ad");
        assert_eq!(object_de, string_de);
        assert!(serde_json::to_value(string_de).unwrap()["tgt_ad"].is_object());
    }

    #[test]
    fn prt_serialize_deserialize_tgt_message_buffer() {
        let prt = PrimaryRefreshToken {
            token_type: "Bearer".to_string(),
            expires_in: "3600".to_string(),
            ext_expires_in: "3600".to_string(),
            expires_on: "9999999999".to_string(),
            refresh_token: "refresh_token".to_string(),
            refresh_token_expires_in: 3600,
            session_key_jwe: None,
            id_token: IdToken::default(),
            client_info: ClientInfo::default(),
            device_tenant_id: None,
            tgt_on_prem: OnPremTgt::Raw(RawTgt {
                tgt_message_buffer: "a".to_string(),
                tgt_client_key: "b".to_string(),
                tgt_key_type: 18,
            }),
            tgt_cloud: StructuredTgt::default(),
            kerberos_top_level_names: None,
        };
        let prt_json = r#"
        {
            "token_type":"Bearer",
            "expires_in":"3600",
            "ext_expires_in":"3600",
            "expires_on":"9999999999",
            "refresh_token":"refresh_token",
            "refresh_token_expires_in":3600,
            "session_key_jwe":null,
            "id_token":{
                "name":"",
                "oid":"",
                "preferred_username":null,
                "puid":null,
                "tenant_region_scope":null,
                "tid":""
            },
            "client_info":{
                "uid":null,
                "utid":null
            },
            "device_tenant_id":null,
            "tgt_message_buffer":"a",
            "tgt_client_key":"b",
            "tgt_key_type":18,
            "tgt_cloud":{
                "clientKey":null,
                "keyType":0,
                "error":null,
                "messageBuffer":null,
                "realm":null,
                "sn":null,
                "cn":null,
                "sessionKeyType":0,
                "accountType":0
            },
            "kerberos_top_level_names":null
        }
        "#
        .to_string()
        .replace("\n", "")
        .replace(" ", "");
        let se = serde_json::to_string(&prt).expect("Failed to serialize");
        assert_eq!(prt_json, se);

        let de: PrimaryRefreshToken = serde_json::from_str(&se).expect("Falied to deserialize");
        assert_eq!(prt, de);
    }

    #[test]
    fn prt_deserialize_invalid() {
        let se = r#"
        {
            "token_type":"Bearer",
            "expires_in":"3600",
            "ext_expires_in":"3600",
            "expires_on":"9999999999",
            "refresh_token":"refresh_token",
            "refresh_token_expires_in":3600,
            "session_key_jwe":null,
            "id_token":{
                "name":"",
                "oid":"",
                "preferred_username":null,
                "puid":null,
                "tenant_region_scope":null,
                "tid":""
            },
            "client_info":{
                "uid":null,
                "utid":null
            },
            "device_tenant_id":null,
            "tgt_message_buffer":"a",
            "tgt_client_key":"b",
            "tgt_key_type":18,
            "tgt_ad":{
                "clientKey":"a",
                "keyType":18,
                "error":null,
                "messageBuffer":"b",
                "realm":"c",
                "sn":"d",
                "cn":"e",
                "sessionKeyType":18,
                "accountType":1
            },
            "tgt_cloud":{
                "clientKey":null,
                "keyType":0,
                "error":null,
                "messageBuffer":null,
                "realm":null,
                "sn":null,
                "cn":null,
                "sessionKeyType":0,
                "accountType":0
            },
            "kerberos_top_level_names":null
        }
        "#
        .to_string()
        .replace("\n", "")
        .replace(" ", "");
        let de = serde_json::from_str::<PrimaryRefreshToken>(&se);
        assert!(de.is_err());
        //Error("on-prem TGT is a mix of raw and structured, or is incomplete", line: 1, column: 729)
    }
}

#[cfg(test)]
#[path = "mfa_tests.rs"]
pub(crate) mod mfa_tests;

#[cfg(test)]
#[path = "test_server.rs"]
pub(crate) mod test_server;

#[cfg(all(test, feature = "broker"))]
#[path = "hello_tests.rs"]
mod hello_tests;

