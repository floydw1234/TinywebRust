//! `/neighborhood/invite` and `/frontdoor/*`.

use serde_json::json;

use crate::sync::{hex_decode, hex_decode_32};
use crate::enroll::routes::{enroll_kind_byte, enroll_role_byte, is_valid_invite_id};
use crate::api::{ApiState, json_body, json_hex_32};
use crate::api::http::{Request, Response};
use crate::store::{now_epoch, PUBKEY_SIZE};
use crate::api::auth::{authenticate_enrolled, enforce, load_person};
use crate::api::datasets::{dataset_founder_pubkey, DatasetRouter};
use crate::neighborhood::routes::founding_reject;
use crate::boxpairing::routes::{family_box_from_json, own_box_json};
use crate::boxpairing::tables::FamilyBox;
use crate::neighborhood::tables::NeighborhoodIdentity;
use crate::hex_encode;
use crate::remoteinvites::routes::{REMOTE_INVITE_MAX_FAILED_ATTEMPTS, REMOTE_INVITE_TTL_SECONDS};

fn founding_invite_json(invite: &crate::frontdoor::tables::FoundingInvite) -> serde_json::Value {
    json!({
        "invite_id": invite.invite_id,
        "direction": invite.direction,
        "neighborhood_name": invite.neighborhood_name,
        "neighborhood_dataset": invite.neighborhood_dataset,
        "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
        "neighborhood_household_id": invite.neighborhood_household_id,
        "founding_box_url": invite.founding_box_url,
        "founding_tls_cert_sha256": invite.founding_tls_cert_sha256,
        "invited_household_founder_pubkey": invite.invited_household_founder_pubkey.map(|k| hex_encode(&k)),
        "invited_household_name": invite.invited_household_name,
        "member_families": serde_json::from_str::<serde_json::Value>(&invite.member_families_json).unwrap_or(json!([])),
        "target_box_url": invite.target_box_url,
        "transport": invite.transport,
        "status": invite.status,
        "sealed_payload": invite.sealed_payload,
        "failed_attempts": invite.failed_attempts,
        "failed_attempts_max": REMOTE_INVITE_MAX_FAILED_ATTEMPTS,
        "signature": hex_encode(&invite.signature),
        "created_at": invite.created_at,
        "expires_at": invite.expires_at,
        "resolved_at": invite.resolved_at,
    })
}

/// Verify a founding invite's issuer signature, reusing the
/// remote-intro digest (`sponsor` = neighborhood founder,
/// role byte `user`, kind byte `resident`, `household_id` =
/// founding household id).
fn verify_founding_invite(invite: &crate::frontdoor::tables::FoundingInvite) -> bool {
    let Some(invite_bytes) = hex_decode(&invite.invite_id)
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
    else {
        return false;
    };
    crate::identity::verify_remote_invite(
        &invite.neighborhood_founder_pubkey,
        &invite_bytes,
        enroll_role_byte(crate::family::tables::HouseholdMemberRole::User),
        &invite.neighborhood_founder_pubkey,
        enroll_kind_byte(crate::family::tables::MembershipKind::Resident),
        &invite.neighborhood_household_id,
        invite.expires_at,
        &invite.verifier_hash,
        &invite.signature,
    )
    .is_ok()
}

/// Parse the shared founding-invitation payload carried by
/// issue/deliver/redeem bodies into an invite template
/// (direction/status filled by the caller).
fn parse_founding_payload(
    body: &serde_json::Value,
) -> Option<crate::frontdoor::tables::FoundingInvite> {
    let invite_id = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))?
        .to_string();
    let neighborhood_founder = json_hex_32(body, "neighborhood_founder_pubkey")?;
    let verifier_hash = body
        .get("verifier_hash")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())?;
    let signature = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)?;
    let member_families_json = match body.get("member_families") {
        Some(v) if v.is_array() => v.to_string(),
        _ => "[]".to_string(),
    };
    Some(crate::frontdoor::tables::FoundingInvite {
        invite_id,
        direction: String::new(),
        neighborhood_name: body
            .get("neighborhood_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        neighborhood_dataset: body
            .get("neighborhood_dataset")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        neighborhood_founder_pubkey: neighborhood_founder,
        neighborhood_household_id: body
            .get("neighborhood_household_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?,
        founding_box_url: body
            .get("founding_box_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string(),
        founding_tls_cert_sha256: body
            .get("founding_tls_cert_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        invited_household_founder_pubkey: match body.get("invited_household_founder_pubkey") {
            None | Some(serde_json::Value::Null) => None,
            Some(_) => Some(json_hex_32(body, "invited_household_founder_pubkey")?),
        },
        invited_household_name: body
            .get("invited_household_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        member_families_json,
        target_box_url: body
            .get("target_box_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            .to_string(),
        transport: body
            .get("transport")
            .and_then(|v| v.as_str())
            .unwrap_or("words")
            .to_string(),
        status: "pending".to_string(),
        verifier_hash,
        sealed_payload: body
            .get("sealed_payload")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.len() <= 8192)?
            .to_string(),
        failed_attempts: 0,
        signature,
        created_at: 0,
        expires_at: body.get("expires_at").and_then(|v| v.as_u64())?,
        resolved_at: None,
    })
}

/// Host of an `https://` (or `http://`) URL, without port or
/// brackets; `None` when the URL carries no usable authority.
fn url_host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    if let Some(bracketed) = hostport.strip_prefix('[') {
        return bracketed
            .split(']')
            .next()
            .filter(|h| !h.is_empty())
            .map(|h| h.to_string());
    }
    hostport
        .split(':')
        .next()
        .filter(|h| !h.is_empty())
        .map(|h| h.to_string())
}

/// The one address-kind test for the founding transport: `url`
/// names a public hostname when its host is a DNS name a public
/// CA can issue for — two or more labels, and not an IP literal,
/// not single-label, and not under a special-use suffix
/// (`localhost`, `.local`) no public CA issues for. Every other
/// shape — IP literal, `host:port` pairing-style address, local
/// name — is a direct route. An unparseable URL is never public
/// (fail closed: callers then need a pin, and the dial fails).
fn is_public_hostname_url(url: &str) -> bool {
    let Some(host) = url_host(url) else {
        return false;
    };
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|label| !label.is_empty())
}

/// The founding transport's single verifier decision, shared by
/// every founding post. A public hostname is trusted the normal
/// web way (CA roots; a passed pin is not consulted — box identity
/// there is proven by the box key in the setup code). A direct
/// route verifies the caller's stored pin. A direct route with no
/// valid pin fails plainly: never accept-any, never a discarded
/// observed fingerprint.
fn founding_agent(url: &str, pin: Option<&str>) -> std::result::Result<ureq::Agent, String> {
    let builder = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10));
    if is_public_hostname_url(url) {
        return Ok(builder
            .tls_config(crate::tls_ureq::ca_client_config())
            .build());
    }
    match pin.filter(|p| crate::tls::is_tls_pin_hex(p)) {
        Some(p) => Ok(builder
            .tls_config(crate::tls_ureq::pinned_client_config(&p.to_ascii_lowercase()))
            .build()),
        None => Err(
            "no stored certificate pin for this direct founding address; \
             refusing to send without verification"
                .to_string(),
        ),
    }
}

pub(crate) fn founding_post_json(
    url: &str,
    body: &serde_json::Value,
    pin: Option<&str>,
) -> std::result::Result<(u16, serde_json::Value), String> {
    founding_reply(founding_agent(url, pin)?.post(url).send_json(body.clone()))
}

/// [`founding_post_json`], signed with this box's node key over `path`:
/// the part of `url` the other box's handler sees.
fn founding_post_signed(
    url: &str,
    path: &str,
    body: &serde_json::Value,
    pin: Option<&str>,
    node: &([u8; 32], ed25519_dalek::SigningKey),
) -> std::result::Result<(u16, serde_json::Value), String> {
    let bytes = body.to_string().into_bytes();
    let now = now_epoch();
    let signature = crate::sync::node_auth_sign(&node.1, "POST", path, "", now, &bytes);
    founding_reply(
        founding_agent(url, pin)?
            .post(url)
            .set("Content-Type", "application/json")
            .set("X-Node-Pubkey", &hex_encode(&node.0))
            .set("X-Node-Signature", &hex_encode(&signature))
            .set("X-Node-Timestamp", &now.to_string())
            .send_bytes(&bytes),
    )
}

fn founding_reply(
    reply: std::result::Result<ureq::Response, ureq::Error>,
) -> std::result::Result<(u16, serde_json::Value), String> {
    match reply {
        Ok(resp) => {
            let status = resp.status();
            Ok((status, resp.into_json().unwrap_or(serde_json::Value::Null)))
        }
        Err(ureq::Error::Status(code, resp)) => {
            Ok((code, resp.into_json().unwrap_or(serde_json::Value::Null)))
        }
        Err(e) => Err(format!("{e}")),
    }
}

/// Validate that `base_url` resolves to a tinyweb box (`GET
/// /node/info` service + `GET /datasets`); returns the primary
/// founder pubkey hex (when founded) and the observed TLS pin.
/// A public-name target has no pin to learn (that kind of route
/// is CA-trusted), so the observed fingerprint is dropped there;
/// direct-route targets keep the observed pin for delivery.
fn founding_validate_box(
    base_url: &str,
) -> std::result::Result<(Option<String>, Option<String>), String> {
    let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .tls_config(crate::tls_ureq::observed_client_config(std::sync::Arc::clone(&observed)))
        .build();
    let base = base_url.trim().trim_end_matches('/');
    let info: serde_json::Value = agent
        .get(&format!("{base}/node/info"))
        .call()
        .map_err(|e| format!("target /node/info: {e}"))?
        .into_json()
        .map_err(|e| format!("target /node/info bad JSON: {e}"))?;
    if info.get("service").and_then(|v| v.as_str()) != Some("tinyweb") {
        return Err("target /node/info is not a tinyweb box".to_string());
    }
    let datasets: serde_json::Value = agent
        .get(&format!("{base}/datasets"))
        .call()
        .map_err(|e| format!("target /datasets: {e}"))?
        .into_json()
        .map_err(|e| format!("target /datasets bad JSON: {e}"))?;
    let founder = datasets
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("founder_pubkey"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let pin = if is_public_hostname_url(base) {
        None
    } else {
        observed.lock().ok().and_then(|slot| slot.clone())
    };
    Ok((founder, pin))
}

/// Host and port of a box URL that other boxes can dial. `None` for one
/// with a path: boxes sync at the root of a host and port.
pub(crate) fn box_url_endpoint(url: &str) -> Option<(String, u16)> {
    let rest = url.trim().trim_end_matches('/').strip_prefix("https://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let bracket = rest.rfind(']').unwrap_or(0);
    match rest[bracket..].rfind(':') {
        Some(at) => {
            let (host, port) = rest.split_at(bracket + at);
            Some((host.to_string(), port[1..].parse().ok().filter(|p| *p != 0)?))
                .filter(|(host, _)| !host.is_empty())
        }
        None => Some((rest.to_string(), 443)),
    }
}

fn frontdoor_refuse_neighborhood(state: &ApiState) -> Option<Response> {
    if state.is_neighborhood {
        return Some(Response::json_error(404, "Not Found in the neighborhood"));
    }
    None
}

/// The Front Door, both ways: only the family's founder speaks for it
/// in a neighborhood. Whether an invited family is let in is decided
/// on the neighborhood itself (`/neighborhood/admit`).
fn require_family_representative(
    state: &ApiState,
    request: &Request,
    context: &str,
) -> std::result::Result<[u8; PUBKEY_SIZE], Response> {
    let requester = authenticate_enrolled(state, request, context)?;
    let person = load_person(&crate::store::lock_store(&state.store), &requester)?;
    enforce(context, &requester, crate::policy::family::represent_in_neighborhoods(&person))?;
    Ok(requester)
}

/// `POST /neighborhood/invite` — the neighborhood founder
/// (Front Door, primary dataset) issues a family invitation,
/// reusing the remote-intro machinery (single-use, 24h,
/// sealed, word-key verifier, founder signature over
/// `identity::remote_invite_digest`). Body: `invite_id`,
/// `neighborhood_name`, `neighborhood_dataset`,
/// `neighborhood_household_id`, `founding_box_url`,
/// `target_box_url` (optional), `invited_household_founder_pubkey`
/// (optional; learned from the target box when omitted),
/// `invited_household_name`, `member_families`,
/// `expires_at`, `verifier_hash`, `sealed_payload`,
/// `signature`. With a target URL the box validates it
/// resolves to a tinyweb box and delivers box-to-box into
/// that box's founder inbox (`transport: "direct"`); without
/// one (or when delivery fails) the link + 3 words remain
/// the transport (`transport: "words"`).
///
/// The invite operation may also carry the founder's admission of
/// the invited household — `admitted_at` and `admit_signature`
/// (the neighborhood founder's member signature over
/// `identity::neighborhood_admit_digest`, the same proof
/// `POST /neighborhood/admit` takes). Creating the invite IS the
/// founder's approval of that household, so the founding box
/// records the pending admission in the neighborhood dataset as
/// part of this one signed operation; there is no separate admit
/// step for the founder to take. An invite that names no household
/// (box-URL-only) carries no admission, exactly as before.
///
/// Only the founder of the neighborhood the invite names may send it,
/// by that neighborhood's own record on this box.
pub(crate) fn handle_neighborhood_invite(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "neighborhood invite") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("invite body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    if let Some(claimed) = body.get("neighborhood_founder_pubkey") {
        if json_hex_32(&body, "neighborhood_founder_pubkey") != Some(requester) {
            founding_reject("invite neighborhood founder is not the requester");
            return Response::json_error(403, "Only the neighborhood founder may issue a founding invite");
        }
        let _ = claimed;
    }
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("invite payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let founder = match on_box.map(|b| b.neighborhood_founder(&invite.neighborhood_dataset)) {
        Some(Ok(founder)) => founder,
        None => None,
        Some(Err(e)) => {
            founding_reject(&format!("invite: store error reading the neighborhood's founder: {e}"));
            return Response::json_error(500, "Store error");
        }
    };
    let verdict = crate::policy::neighborhood::invite_family(&requester, founder.as_ref());
    if let Err(r) = enforce("neighborhood invite", &requester, verdict) {
        return r;
    }
    invite.neighborhood_founder_pubkey = requester;
    // A neighborhood is identified by its founder's household.
    if invite.neighborhood_household_id != hex_encode(&requester) {
        founding_reject("invite names another neighborhood's household id");
        return Response::json_error(400, "neighborhood_household_id is not this neighborhood's");
    }
    let now = now_epoch();
    if invite.expires_at <= now || invite.expires_at > now + REMOTE_INVITE_TTL_SECONDS + 60 {
        founding_reject("invite expires_at outside the 24 hour lifetime");
        return Response::json_error(400, "Invite expiry must be within 24 hours");
    }
    if !verify_founding_invite(&invite) {
        founding_reject("invite signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    // Box-URL addressing: validate the target resolves to a
    // tinyweb box and learn the invited founder when unknown.
    let mut target_pin: Option<String> = None;
    if !invite.target_box_url.is_empty() {
        match founding_validate_box(&invite.target_box_url) {
            Ok((founder_hex, pin)) => {
                target_pin = pin;
                if invite.invited_household_founder_pubkey.is_none() {
                    invite.invited_household_founder_pubkey =
                        founder_hex.and_then(|h| hex_decode_32(&h));
                }
            }
            Err(e) => {
                founding_reject(&format!("invite target validation failed: {e}"));
                return Response::json_error(400, "target_box_url does not resolve to a tinyweb box");
            }
        }
    }
    // The founder's admission, when this operation carries one:
    // both proof fields or neither, and the operation must name
    // the household it admits (by body, or learned from the target
    // box above). Verified here, before anything is stored, so a
    // bad proof issues no invite.
    let admission = match (body.get("admitted_at"), body.get("admit_signature")) {
        (None, None) => None,
        (Some(at), Some(sig)) => {
            let (Some(admitted_at), Some(signature)) = (
                at.as_u64(),
                sig.as_str()
                    .and_then(hex_decode)
                    .filter(|b| b.len() == 64),
            ) else {
                founding_reject("invite admission proof malformed");
                return Response::json_error(400, "Missing or invalid admitted_at/admit_signature");
            };
            let (Some(household), name) = (
                invite.invited_household_founder_pubkey,
                invite.invited_household_name.trim(),
            ) else {
                founding_reject("invite carries an admission for a household it does not name");
                return Response::json_error(
                    400,
                    "Invite does not name the household it admits",
                );
            };
            if name.is_empty() {
                founding_reject("invite carries an admission for a household it does not name");
                return Response::json_error(
                    400,
                    "Invite does not name the household it admits",
                );
            }
            if crate::identity::verify_neighborhood_admit(
                &requester,
                &household,
                name,
                admitted_at,
                &signature,
            )
            .is_err()
            {
                founding_reject("invite admit signature rejected");
                return Response::json_error(401, "Invalid admit signature");
            }
            Some((household, name.to_string(), admitted_at, signature))
        }
        _ => {
            founding_reject("invite admission proof is incomplete");
            return Response::json_error(400, "Missing or invalid admitted_at/admit_signature");
        }
    };
    invite.direction = "outgoing".to_string();
    invite.status = "pending".to_string();
    invite.transport = "words".to_string();
    invite.created_at = now;
    invite.founding_tls_cert_sha256 = state.tls_cert_sha256.clone();
    {
        let store = crate::store::lock_store(&state.store);
        if store.founding_invite_get(&invite.invite_id).ok().flatten().is_some() {
            founding_reject("invite invite_id already exists");
            return Response::json_error(409, "Invite already exists");
        }
        if store.founding_invite_create(&mut invite).is_err() {
            return Response::json_error(500, "Store error");
        }
    }
    // Record the admission in the neighborhood dataset that owns
    // it (its one writer, `neighborhood_member_admit`), as part of
    // this same operation and before delivery is attempted: a
    // delivered invite then always has its pending admission on
    // the founding box. A store failure cancels the just-created
    // invite rather than leaving an invite whose acceptance the
    // founding box would refuse.
    if let Some((household, household_name, admitted_at, signature)) = &admission {
        let hood = on_box.and_then(|router| router.dataset_state(&invite.neighborhood_dataset));
        let recorded = match hood.filter(|s| s.is_neighborhood) {
            Some(hood) => crate::store::lock_store(&hood.store).neighborhood_member_admit(
                household,
                household_name,
                &requester,
                *admitted_at,
                signature,
            ),
            None => Err(crate::store::Error::InvalidArgument(
                "neighborhood dataset is not served on this box".to_string(),
            )),
        };
        if let Err(e) = recorded {
            founding_reject(&format!("invite admission record failed: {e}"));
            let store = crate::store::lock_store(&state.store);
            let _ = store.founding_invite_set_status(&invite.invite_id, "cancelled", Some(now));
            return Response::json_error(500, "Store error");
        }
    }
    // Direct box-to-box delivery into the target founder inbox.
    let mut delivered = false;
    if !invite.target_box_url.is_empty() {
        let mut payload = founding_invite_json(&invite);
        payload["verifier_hash"] = json!(hex_encode(&invite.verifier_hash));
        payload["transport"] = json!("direct");
        let url = format!("{}/frontdoor/inbox/deliver", invite.target_box_url);
        match founding_post_json(&url, &payload, target_pin.as_deref()) {
            Ok((200, _)) => {
                delivered = true;
                let store = crate::store::lock_store(&state.store);
                let _ = store.founding_invite_mark_delivered(&invite.invite_id);
                invite.transport = "direct".to_string();
                invite.status = "delivered".to_string();
            }
            Ok((code, resp)) => {
                founding_reject(&format!("invite direct delivery refused {code}: {resp}"));
            }
            Err(e) => {
                founding_reject(&format!("invite direct delivery failed: {e}"));
            }
        }
    }
    let mut out = founding_invite_json(&invite);
    out["delivered"] = json!(delivered);
    Response::json(200, out.to_string())
}

/// The home dataset an incoming invite belongs to on this box.
/// Root delivery/redeem is addressed to the box, not to a dataset
/// (dataset names are box-local, so a sending box cannot name
/// one), so the invite itself names its home: the invited
/// household founder's dataset when that family lives here, else
/// the one home whose household name the invite carries, else
/// this box's sole founded home. No positive identification keeps
/// the addressed dataset, exactly as a single-dataset box behaves;
/// a request already addressed to a dataset under `/d/<name>/`
/// is never rerouted.
fn frontdoor_home_state(
    state: &ApiState,
    on_box: Option<&DatasetRouter>,
    invite: &crate::frontdoor::tables::FoundingInvite,
) -> ApiState {
    let Some(router) = on_box else {
        return state.clone();
    };
    if !router.is_primary_state(state) {
        return state.clone();
    }
    let homes = router.home_dataset_states();
    if homes.len() <= 1 {
        return state.clone();
    }
    if let Some(invited) = invite.invited_household_founder_pubkey {
        let invited_hex = hex_encode(&invited);
        if let Some(home) = homes
            .iter()
            .find(|home| dataset_founder_pubkey(home).as_deref() == Some(invited_hex.as_str()))
        {
            return home.clone();
        }
    }
    let invited_name = invite.invited_household_name.trim();
    if !invited_name.is_empty() {
        let named: Vec<&ApiState> = homes
            .iter()
            .filter(|home| {
                crate::store::lock_store(&home.store)
                    .household_name()
                    .map(|name| name.trim() == invited_name)
                    .unwrap_or(false)
            })
            .collect();
        if named.len() == 1 {
            return named[0].clone();
        }
    }
    let founded: Vec<&ApiState> = homes
        .iter()
        .filter(|home| dataset_founder_pubkey(home).is_some())
        .collect();
    if founded.len() == 1 {
        return founded[0].clone();
    }
    state.clone()
}

/// `POST /frontdoor/inbox/deliver` — box-to-box delivery of a
/// founding invitation into this box's founder inbox.
/// Unauthenticated: the payload is self-verifying (issuer
/// signature over the remote-intro digest). Body is the full
/// invitation payload (see `parse_founding_payload`). The
/// invitation lands in the inbox of the family it names on this
/// box (see [`frontdoor_home_state`]), which may live in a
/// non-primary dataset.
pub(crate) fn handle_frontdoor_deliver(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("deliver body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("deliver payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let now = now_epoch();
    if invite.expires_at <= now {
        founding_reject("deliver of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    if !verify_founding_invite(&invite) {
        founding_reject("deliver signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    invite.direction = "incoming".to_string();
    invite.status = "delivered".to_string();
    if invite.transport != "direct" {
        invite.transport = "direct".to_string();
    }
    invite.created_at = now;
    let target = frontdoor_home_state(state, on_box, &invite);
    let store = crate::store::lock_store(&target.store);
    match store.founding_invite_get(&invite.invite_id) {
        Ok(Some(existing)) => {
            if existing.direction == "incoming"
                && (existing.status == "pending" || existing.status == "delivered")
            {
                return Response::json(200, founding_invite_json(&existing).to_string());
            }
            founding_reject("deliver over a resolved invite");
            Response::json_error(409, "Invite already resolved")
        }
        Ok(None) => match store.founding_invite_create(&mut invite) {
            Ok(()) => {
                let body = founding_invite_json(&invite).to_string();
                drop(store);
                notify_frontdoor_arrival(&target, &invite.neighborhood_founder_pubkey);
                Response::json(200, body)
            }
            Err(_) => Response::json_error(500, "Store error"),
        },
        Err(_) => Response::json_error(500, "Store error"),
    }
}

/// A neighborhood invite just landed in this family's Front
/// Door inbox: wake the family's founders/super users through
/// the push decision point (a founder-aimed invite buzzes like
/// a knock at the door, Dec 21 #2). Runs on the home dataset
/// the invite was delivered into; never fails the delivery.
fn notify_frontdoor_arrival(target: &ApiState, neighborhood_founder: &[u8; PUBKEY_SIZE]) {
    let admins: Vec<[u8; PUBKEY_SIZE]> = {
        let store = crate::store::lock_store(&target.store);
        store
            .active_users_list(true)
            .unwrap_or_default()
            .iter()
            .filter(|user| {
                store
                    .member_role_get(&user.pubkey)
                    .map(|role| role.is_admin())
                    .unwrap_or(false)
            })
            .map(|user| user.pubkey)
            .collect()
    };
    crate::push::notify_members(
        target.wake_service.as_ref(),
        &target.store,
        Some(&target.hood_homes),
        false,
        crate::push::Category::NeighborhoodInvite,
        neighborhood_founder,
        &admins,
        true,
        crate::push::local_minute_of_day(),
    );
}

/// `POST /frontdoor/inbox/redeem` — the link + 3 words
/// fallback: redeeming delivers the invitation INTO this
/// box's founder inbox. Body is the invitation payload plus
/// `word_key` (64 hex, from `identity::remote_invite_word_key`).
/// Wrong words count toward burning after
/// `REMOTE_INVITE_MAX_FAILED_ATTEMPTS`, as in remote-intro.
pub(crate) fn handle_frontdoor_redeem(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("redeem body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(mut invite) = parse_founding_payload(&body) else {
        founding_reject("redeem payload malformed");
        return Response::json_error(400, "Missing or invalid invite fields");
    };
    let Some(word_key) = body
        .get("word_key")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        founding_reject("redeem missing word_key");
        return Response::json_error(400, "Missing or invalid word_key");
    };
    if !verify_founding_invite(&invite) {
        founding_reject("redeem signature rejected");
        return Response::json_error(401, "Invalid invite signature");
    }
    let now = now_epoch();
    if invite.expires_at <= now {
        founding_reject("redeem of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    let target = frontdoor_home_state(state, on_box, &invite);
    let store = crate::store::lock_store(&target.store);
    let existing = store.founding_invite_get(&invite.invite_id).ok().flatten();
    if let Some(row) = &existing {
        if row.direction != "incoming" {
            founding_reject("redeem of a non-incoming invite");
            return Response::json_error(400, "Invite is not redeemable here");
        }
        match row.status.as_str() {
            "burned" => {
                founding_reject("redeem of a burned invite");
                return Response::json_error(400, "Invite burned after too many failed attempts; ask the founder to reissue");
            }
            "accepted" | "declined" | "expired" | "cancelled" => {
                founding_reject("redeem of a resolved invite");
                return Response::json_error(400, "Invite already resolved");
            }
            _ => {}
        }
        if row.verifier_hash != invite.verifier_hash {
            founding_reject("redeem verifier does not match the delivered invite");
            return Response::json_error(400, "Invite payload does not match the delivered invite");
        }
        invite = row.clone();
    }
    if crate::identity::remote_invite_verifier_hash(&word_key) != invite.verifier_hash {
        if existing.is_none() {
            // First sight of this invite on this box: keep only
            // the husk needed to count (and burn) attempts.
            invite.direction = "incoming".to_string();
            invite.status = "pending".to_string();
            invite.transport = "words".to_string();
            invite.created_at = now;
            if store.founding_invite_create(&mut invite).is_err() {
                return Response::json_error(500, "Store error");
            }
        }
        return match store.founding_invite_record_failed_attempt(&invite.invite_id, REMOTE_INVITE_MAX_FAILED_ATTEMPTS) {
            Ok((_count, true)) => {
                founding_reject("redeem wrong words: invite burned");
                Response::json_error(401, "Wrong invite words. This invite has been burned after 5 failed attempts; ask the founder to reissue.")
            }
            Ok((count, false)) => {
                founding_reject(&format!("redeem wrong words (attempt {count})"));
                Response::json_error(401, &format!("Wrong invite words (failed attempt {count} of {REMOTE_INVITE_MAX_FAILED_ATTEMPTS})."))
            }
            Err(_) => Response::json_error(500, "Internal error"),
        };
    }
    if existing.is_none() {
        invite.direction = "incoming".to_string();
        invite.status = "pending".to_string();
        invite.transport = "words".to_string();
        invite.created_at = now;
        if store.founding_invite_create(&mut invite).is_err() {
            return Response::json_error(500, "Store error");
        }
        let founder = invite.neighborhood_founder_pubkey;
        drop(store);
        notify_frontdoor_arrival(&target, &founder);
        let mut out = founding_invite_json(&invite);
        out["in_inbox"] = json!(true);
        return Response::json(200, out.to_string());
    } else if let Some(row) = store.founding_invite_get(&invite.invite_id).ok().flatten() {
        invite = row;
    }
    let mut out = founding_invite_json(&invite);
    out["in_inbox"] = json!(true);
    Response::json(200, out.to_string())
}

/// `GET /frontdoor/inbox` — the Front Door requests inbox:
/// incoming invitations and the state of invitations this
/// founder has sent. Founders only.
pub(crate) fn handle_frontdoor_inbox(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    if let Err(r) = require_family_representative(state, request, "frontdoor inbox") {
        return r;
    }
    let now = now_epoch();
    let store = crate::store::lock_store(&state.store);
    let rows = match store.founding_invites_list() {
        Ok(rows) => rows,
        Err(_) => return Response::json_error(500, "Store error"),
    };
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    for row in &rows {
        let mut row = row.clone();
        if (row.status == "pending" || row.status == "delivered") && now >= row.expires_at {
            let _ = store.founding_invite_set_status(&row.invite_id, "expired", Some(now));
            row.status = "expired".to_string();
            row.resolved_at = Some(now);
        }
        if row.direction == "incoming" {
            incoming.push(founding_invite_json(&row));
        } else {
            outgoing.push(founding_invite_json(&row));
        }
    }
    Response::json(
        200,
        json!({ "incoming": incoming, "outgoing": outgoing }).to_string(),
    )
}

/// `POST /frontdoor/inbox/accept` — the invited household's
/// founder buys in from the inbox. Body: `invite_id`,
/// `accepted_at`, `accept_signature` (household founder over
/// `identity::neighborhood_accept_digest`). The box forwards
/// the acceptance to the founding box's hood
/// (`POST /d/<dataset>/neighborhood/accept`, the P2/P3
/// precedent) and marks the invite accepted only when the
/// founding box records it.
///
/// Accepting also brings the neighborhood here: a dataset of its own on
/// this box, and the two boxes paired for that dataset only (William,
/// Dec 20, 2026). The reply's `neighborhood_dataset` is its name here,
/// and `synced` whether its records have arrived yet.
pub(crate) fn handle_frontdoor_accept(
    state: &ApiState,
    request: &Request,
    on_box: Option<&DatasetRouter>,
) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "frontdoor accept") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("accept body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("accept missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(accepted_at) = body.get("accepted_at").and_then(|v| v.as_u64()) else {
        founding_reject("accept missing accepted_at");
        return Response::json_error(400, "Missing or invalid accepted_at");
    };
    let Some(accept_signature) = body
        .get("accept_signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("accept missing accept_signature");
        return Response::json_error(400, "Missing or invalid accept_signature");
    };
    let invite = {
        let store = crate::store::lock_store(&state.store);
        match store.founding_invite_get(&invite_id) {
            Ok(Some(row)) if row.direction == "incoming" => row,
            Ok(_) => {
                founding_reject("accept of an unknown or non-incoming invite");
                return Response::json_error(404, "No incoming invite with that id");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    let joining = NeighborhoodIdentity {
        founder_pubkey: invite.neighborhood_founder_pubkey,
        name: invite.neighborhood_name.clone(),
        household_id: invite.neighborhood_household_id.clone(),
    };
    // Accepted already, but the app never heard where it is.
    if invite.status == "accepted"
        && invite.invited_household_founder_pubkey.is_none_or(|invited| invited == requester)
    {
        if let Some((name, hood)) = on_box.and_then(|router| router.held_neighborhood(&joining)) {
            let synced = crate::store::lock_store(&hood.store).clan_config_get().is_some();
            return Response::json(
                200,
                json!({
                    "status": "accepted",
                    "invite_id": invite_id,
                    "neighborhood_dataset": name,
                    "synced": synced,
                })
                .to_string(),
            );
        }
    }
    if invite.status != "pending" && invite.status != "delivered" {
        founding_reject("accept of a resolved invite");
        return Response::json_error(409, "Invite is not pending");
    }
    if now_epoch() >= invite.expires_at {
        founding_reject("accept of an expired invite");
        return Response::json_error(400, "Invite expired");
    }
    if let Some(invited) = invite.invited_household_founder_pubkey {
        if invited != requester {
            founding_reject("accept by a founder the invite does not name");
            return Response::json_error(403, "This invitation names a different household");
        }
    }
    if invite.invited_household_name.is_empty() {
        founding_reject("accept of an invite that names no household");
        return Response::json_error(400, "Invite does not name this household");
    }
    // A name that is not this box's own household names a
    // different household: refused here, like a founder-key
    // mismatch, rather than forwarded under a foreign name. When
    // this box has no household name on record there is nothing
    // to compare against, and the checks below decide as before.
    {
        let store = crate::store::lock_store(&state.store);
        match store.household_name() {
            Ok(own) if !own.trim().is_empty() && invite.invited_household_name.trim() != own.trim() => {
                founding_reject("accept of an invite naming a different household");
                return Response::json_error(403, "This invitation names a different household");
            }
            Ok(_) => {}
            Err(_) => return Response::json_error(500, "Store error"),
        }
    }
    if crate::identity::verify_neighborhood_accept(
        &invite.neighborhood_founder_pubkey,
        &requester,
        &invite.invited_household_name,
        accepted_at,
        &accept_signature,
    )
    .is_err()
    {
        founding_reject("accept signature rejected");
        return Response::json_error(401, "Invalid accept signature");
    }
    if invite.founding_box_url.is_empty() {
        founding_reject("accept without a founding box URL");
        return Response::json_error(502, "Founding box unreachable (no founding_box_url); submit the accept signature to the founding box directly");
    }
    let Some(router) = on_box else {
        founding_reject("accept on a box that serves no neighborhoods");
        return Response::json_error(500, "Neighborhoods are unavailable on this box");
    };
    let Some(node) = crate::sync::own_node_key() else {
        founding_reject("accept: this box has no node key to pair with");
        return Response::json_error(500, "Node key unavailable");
    };
    let joined = match router.join_neighborhood(&joining, &invite.neighborhood_dataset) {
        Ok(joined) => joined,
        Err(r) => return r,
    };
    let mut accept_body = json!({
        "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
        "household_founder_pubkey": hex_encode(&requester),
        "household_name": invite.invited_household_name,
        "accepted_at": accepted_at,
        "accept_signature": hex_encode(&accept_signature),
    });
    // How the founding box reaches this one: the address it was invited
    // at, else this box's own.
    let (address, port) = box_url_endpoint(&invite.target_box_url)
        .unwrap_or_else(|| (state.node_address.clone(), state.node_api_port));
    accept_body["box"] = own_box_json(state, &address, port);
    accept_body["box"]["node_pubkey"] = json!(hex_encode(&node.0));
    // Forward a founder-signed family roster when the client
    // supplied one, so the founding hood records the family's
    // HOME (its member roster), not a hood user.
    if let Some(roster) = body.get("family_roster") {
        accept_body["family_roster"] = roster.clone();
    }
    let url = format!(
        "{}/d/{}/neighborhood/accept",
        invite.founding_box_url, invite.neighborhood_dataset
    );
    let pin = invite.founding_tls_cert_sha256.as_deref();
    let sent = founding_post_signed(&url, "/neighborhood/accept", &accept_body, pin, &node);
    let member = match sent {
        Ok((200, member)) => member,
        Ok((code, resp)) => {
            founding_reject(&format!("accept forwarding refused {code}: {resp}"));
            router.undo_join(&joined);
            return Response::json_error(502, "Founding box refused the acceptance");
        }
        Err(e) => {
            founding_reject(&format!("accept forwarding failed: {e}"));
            router.undo_join(&joined);
            return Response::json_error(502, "Founding box unreachable; try again when it is reachable");
        }
    };
    // The founding box has the family now, so nothing below undoes the
    // join; a retry of the acceptance finishes what failed.
    let Some(hood) = router.dataset_state(&joined.name) else {
        return Response::json_error(500, "Internal error");
    };
    match founding_box(&invite, &member) {
        Some(founding) if founding.node_pubkey == node.0 => {}
        Some(founding) => {
            let paired = crate::store::lock_store(&hood.store).box_pair_for_family(
                &invite.neighborhood_founder_pubkey,
                &founding,
                now_epoch(),
            );
            if let Err(e) = paired {
                founding_reject(&format!("accept: pairing the founding box failed: {e}"));
                return Response::json_error(500, "Store error");
            }
            hood.request_sync(0);
        }
        None => {
            founding_reject("accept: the founding box did not say how to reach it");
            return Response::json_error(502, "Founding box did not connect; update it and try again");
        }
    }
    {
        let store = crate::store::lock_store(&state.store);
        let _ = store.founding_invite_set_status(&invite_id, "accepted", Some(accepted_at));
    }
    Response::json(
        200,
        json!({
            "status": "accepted",
            "invite_id": invite_id,
            "member": member,
            "neighborhood_dataset": joined.name,
            "synced": wait_for_neighborhood(router, &hood),
        })
        .to_string(),
    )
}

/// The founding box as this one will dial it: at the address the invite
/// came from, else the one it gives for itself.
fn founding_box(
    invite: &crate::frontdoor::tables::FoundingInvite,
    reply: &serde_json::Value,
) -> Option<FamilyBox> {
    let mut founding = family_box_from_json(reply.get("box")?)?;
    if let Some((address, port)) = box_url_endpoint(&invite.founding_box_url) {
        if port != founding.api_port {
            founding.tls_cert_sha256 = invite.founding_tls_cert_sha256.clone();
        }
        founding.address = address;
        founding.api_port = port;
    }
    Some(founding)
}

/// Give the first sync a few seconds, so the app opens a neighborhood
/// that is there. Says whether its record arrived. Kept short: apps give
/// up on a reply after 15 seconds, and reaching the other box may take 10.
fn wait_for_neighborhood(router: &DatasetRouter, hood: &ApiState) -> bool {
    let arrived = || crate::store::lock_store(&hood.store).clan_config_get().is_some();
    if router.syncs_datasets() {
        for _ in 0..8 {
            if arrived() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    arrived()
}

/// `POST /frontdoor/inbox/decline` — the invited household's
/// founder declines from the inbox: the invite is burned
/// locally and the founding box is told to delete the pending
/// admission and mark its outgoing invite declined (both
/// best-effort and logged; the local decline always stands).
/// Body: `invite_id`, `declined_at`, `signature` (household
/// founder over `identity::neighborhood_decline_digest`).
pub(crate) fn handle_frontdoor_decline(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let requester = match require_family_representative(state, request, "frontdoor decline") {
        Ok(k) => k,
        Err(r) => return r,
    };
    let Some(body) = json_body(request) else {
        founding_reject("decline body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("decline missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(declined_at) = body.get("declined_at").and_then(|v| v.as_u64()) else {
        founding_reject("decline missing declined_at");
        return Response::json_error(400, "Missing or invalid declined_at");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("decline missing signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let invite = {
        let store = crate::store::lock_store(&state.store);
        match store.founding_invite_get(&invite_id) {
            Ok(Some(row)) if row.direction == "incoming" => row,
            Ok(_) => {
                founding_reject("decline of an unknown or non-incoming invite");
                return Response::json_error(404, "No incoming invite with that id");
            }
            Err(_) => return Response::json_error(500, "Store error"),
        }
    };
    if invite.status != "pending" && invite.status != "delivered" {
        founding_reject("decline of a resolved invite");
        return Response::json_error(409, "Invite is not pending");
    }
    if crate::identity::verify_neighborhood_decline(
        &invite.neighborhood_founder_pubkey,
        &requester,
        &invite_id,
        declined_at,
        &signature,
    )
    .is_err()
    {
        founding_reject("decline signature rejected");
        return Response::json_error(401, "Invalid decline signature");
    }
    {
        let store = crate::store::lock_store(&state.store);
        let _ = store.founding_invite_set_status(&invite_id, "declined", Some(declined_at));
    }
    // Best-effort founding-box cleanup (hood pending admission
    // + the founder's outgoing sent-state).
    let mut hood_cleaned: Option<bool> = None;
    let mut inbox_marked: Option<bool> = None;
    if !invite.founding_box_url.is_empty() {
        let hood_body = json!({
            "invite_id": invite_id,
            "neighborhood_founder_pubkey": hex_encode(&invite.neighborhood_founder_pubkey),
            "household_founder_pubkey": hex_encode(&requester),
            "declined_at": declined_at,
            "signature": hex_encode(&signature),
        });
        let hood_url = format!(
            "{}/d/{}/neighborhood/decline",
            invite.founding_box_url, invite.neighborhood_dataset
        );
        match founding_post_json(&hood_url, &hood_body, invite.founding_tls_cert_sha256.as_deref()) {
            Ok((200, resp)) => {
                hood_cleaned = resp.get("cleaned").and_then(|v| v.as_bool());
            }
            Ok((code, resp)) => {
                founding_reject(&format!("decline hood cleanup refused {code}: {resp}"));
            }
            Err(e) => {
                founding_reject(&format!("decline hood cleanup failed: {e}"));
            }
        }
        let inbox_url = format!("{}/frontdoor/inbox/declined", invite.founding_box_url);
        match founding_post_json(&inbox_url, &hood_body, invite.founding_tls_cert_sha256.as_deref()) {
            Ok((200, _)) => inbox_marked = Some(true),
            Ok((code, resp)) => {
                founding_reject(&format!("decline inbox marking refused {code}: {resp}"));
                inbox_marked = Some(false);
            }
            Err(e) => {
                founding_reject(&format!("decline inbox marking failed: {e}"));
                inbox_marked = Some(false);
            }
        }
    }
    Response::json(
        200,
        json!({
            "status": "declined",
            "invite_id": invite_id,
            "cleanup": { "hood_pending_deleted": hood_cleaned, "founder_inbox_marked": inbox_marked },
        })
        .to_string(),
    )
}

/// `POST /frontdoor/inbox/declined` — the founding box learns
/// (signature-verified) that an invited founder declined, and
/// marks its outgoing invite declined. Body: `invite_id`,
/// `neighborhood_founder_pubkey`, `household_founder_pubkey`,
/// `declined_at`, `signature`.
pub(crate) fn handle_frontdoor_declined(state: &ApiState, request: &Request) -> Response {
    if let Some(r) = frontdoor_refuse_neighborhood(state) {
        return r;
    }
    let Some(body) = json_body(request) else {
        founding_reject("declined body is not valid JSON");
        return Response::json_error(400, "Invalid JSON body");
    };
    let Some(invite_id) = body
        .get("invite_id")
        .and_then(|v| v.as_str())
        .filter(|s| is_valid_invite_id(s))
    else {
        founding_reject("declined missing invite_id");
        return Response::json_error(400, "Missing or invalid invite_id");
    };
    let invite_id = invite_id.to_string();
    let Some(neighborhood_founder) = json_hex_32(&body, "neighborhood_founder_pubkey") else {
        founding_reject("declined missing neighborhood_founder_pubkey");
        return Response::json_error(400, "Missing or invalid neighborhood_founder_pubkey");
    };
    let Some(household_founder) = json_hex_32(&body, "household_founder_pubkey") else {
        founding_reject("declined missing household_founder_pubkey");
        return Response::json_error(400, "Missing or invalid household_founder_pubkey");
    };
    let Some(declined_at) = body.get("declined_at").and_then(|v| v.as_u64()) else {
        founding_reject("declined missing declined_at");
        return Response::json_error(400, "Missing or invalid declined_at");
    };
    let Some(signature) = body
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(hex_decode)
        .filter(|b| b.len() == 64)
    else {
        founding_reject("declined missing signature");
        return Response::json_error(400, "Missing or invalid signature");
    };
    let store = crate::store::lock_store(&state.store);
    let row = match store.founding_invite_get(&invite_id) {
        Ok(Some(row)) if row.direction == "outgoing" => row,
        Ok(_) => {
            founding_reject("declined for an unknown or non-outgoing invite");
            return Response::json_error(404, "No outgoing invite with that id");
        }
        Err(_) => return Response::json_error(500, "Store error"),
    };
    if row.neighborhood_founder_pubkey != neighborhood_founder {
        founding_reject("declined neighborhood founder mismatch");
        return Response::json_error(400, "neighborhood_founder_pubkey does not match the invite");
    }
    if let Some(invited) = row.invited_household_founder_pubkey {
        if invited != household_founder {
            founding_reject("declined household founder mismatch");
            return Response::json_error(400, "household_founder_pubkey does not match the invite");
        }
    }
    if crate::identity::verify_neighborhood_decline(&neighborhood_founder, &household_founder, &invite_id, declined_at, &signature).is_err() {
        founding_reject("declined signature rejected");
        return Response::json_error(401, "Invalid decline signature");
    }
    match store.founding_invite_set_status(&invite_id, "declined", Some(declined_at)) {
        Ok(_) => Response::json(
            200,
            json!({ "status": "declined", "invite_id": invite_id }).to_string(),
        ),
        Err(_) => Response::json_error(500, "Store error"),
    }
}

#[cfg(test)]
mod tests {
    use super::{box_url_endpoint, founding_agent, founding_post_json, founding_validate_box, is_public_hostname_url};
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A loopback HTTPS box with a self-signed cert: counts TCP
    /// connections and completed HTTP requests, answers
    /// `/node/info` and `/datasets`, and replies `{}` to posts.
    struct TestBox {
        base_url: String,
        pin: String,
        connections: Arc<AtomicUsize>,
        requests: Arc<AtomicUsize>,
    }

    fn start_test_box() -> TestBox {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "tinyweb-founding-test-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let identity = crate::tls::ensure_node_tls_identity(&dir).unwrap();
        let pin = identity.cert_sha256.clone();
        let config = identity.server_config();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        {
            let connections = Arc::clone(&connections);
            let requests = Arc::clone(&requests);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let Ok(mut tls) = crate::tls::accept_tls_connection(&config, stream) else {
                        continue;
                    };
                    let mut buf = vec![0u8; 16384];
                    let got = tls.read(&mut buf).unwrap_or(0);
                    if got == 0 {
                        continue;
                    }
                    requests.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..got]).into_owned();
                    let body = if req.contains("/node/info") {
                        "{\"service\":\"tinyweb\"}".to_string()
                    } else if req.contains("/datasets") {
                        format!("[{{\"founder_pubkey\":\"{}\"}}]", "ab".repeat(32))
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes());
                }
            });
        }
        TestBox {
            base_url: format!("https://127.0.0.1:{port}"),
            pin,
            connections,
            requests,
        }
    }

    #[test]
    fn a_box_url_gives_the_host_and_port_to_sync_with() {
        let at = |host: &str, port| Some((host.to_string(), port));
        assert_eq!(box_url_endpoint("https://10.0.0.2:8000"), at("10.0.0.2", 8000));
        assert_eq!(box_url_endpoint(" https://box.example/ "), at("box.example", 443));
        assert_eq!(box_url_endpoint("https://[fd00::1]:8000"), at("[fd00::1]", 8000));
        assert_eq!(box_url_endpoint("https://[fd00::1]"), at("[fd00::1]", 443));
        for not_dialable in [
            "", "box.example:8000", "http://box.example", "https://box.example/api",
            "https://user@box.example", "https://box.example:0", "https://box.example:99999", "https://:8000",
        ] {
            assert_eq!(box_url_endpoint(not_dialable), None, "{not_dialable}");
        }
    }

    #[test]
    fn the_address_kind_test_separates_public_names_from_direct_routes() {
        // Public hostnames: DNS names a public CA can issue for,
        // with or without an explicit port or a path. A pin passed
        // for one of these is never consulted (S7/S6).
        for public in [
            "https://founding.example.org/d/hood/neighborhood/accept",
            "https://box.example/frontdoor/inbox/deliver",
            "https://BOX.Example.COM:8443/frontdoor/inbox/declined",
            "https://tunnel.trycloudflare.com/",
        ] {
            assert!(is_public_hostname_url(public), "{public}");
        }
        // Direct routes: IP literals and host:port pairing-style
        // addresses, local and single-label names, and anything
        // unparseable (fail closed).
        for direct in [
            "https://10.0.0.2:8000/neighborhood/remove",
            "https://192.168.1.20:8016/d/hood/neighborhood/remove",
            "https://[fd00::1]:8000/neighborhood/remove",
            "https://box2.local:8000/neighborhood/remove",
            "https://myserver/neighborhood/remove",
            "https://localhost:8000/node/info",
            "not a url",
            "",
        ] {
            assert!(!is_public_hostname_url(direct), "{direct}");
        }
    }

    /// S7/S6: on a public hostname the stored/observed pin is not
    /// consulted at all, so a CA-trusted edge cert that cannot
    /// match the founding box's own pin still carries the post;
    /// with no pin the CA-trusting agent is still built.
    #[test]
    fn a_public_hostname_never_consults_the_pin() {
        let url = "https://founding.example.org/d/hood/neighborhood/accept";
        let bogus_pin = "00".repeat(32);
        assert!(founding_agent(url, Some(&bogus_pin)).is_ok());
        assert!(founding_agent(url, Some("not-a-pin")).is_ok());
        assert!(founding_agent(url, None).is_ok());
    }

    /// S4: a direct route with no valid pin fails plainly at the
    /// one owner, before any agent exists to send with.
    #[test]
    fn a_direct_route_without_a_valid_pin_fails_plainly() {
        let url = "https://10.0.0.2:8000/neighborhood/remove";
        let err = founding_agent(url, None).unwrap_err();
        assert!(err.contains("pin"), "{err}");
        assert!(founding_agent(url, Some("not-a-pin")).is_err());
        let pin = "ab".repeat(32);
        assert!(founding_agent(url, Some(&pin)).is_ok());
        assert!(founding_agent(url, Some(&pin.to_uppercase())).is_ok());
    }

    /// S4 over the wire: no-pin and bad-pin founding posts to a
    /// direct route send nothing at all.
    #[test]
    fn a_direct_route_post_without_a_pin_sends_nothing() {
        let server = start_test_box();
        let url = format!("{}/neighborhood/remove", server.base_url);
        let body = serde_json::json!({"removed": true});
        for pin in [None, Some("not-a-pin")] {
            let err = founding_post_json(&url, &body, pin).unwrap_err();
            assert!(err.contains("pin"), "{err}");
        }
        assert_eq!(server.connections.load(Ordering::SeqCst), 0);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }

    /// Direct routes (the S11 removal-notice shape included) keep
    /// verifying the stored pin: the stored pin delivers, any
    /// other certificate is refused before a request is read.
    #[test]
    fn a_direct_route_post_verifies_the_stored_pin() {
        let server = start_test_box();
        let url = format!("{}/neighborhood/remove", server.base_url);
        let body = serde_json::json!({"removed": true});
        let (status, _) = founding_post_json(&url, &body, Some(&server.pin)).unwrap();
        assert_eq!(status, 200);
        assert_eq!(server.requests.load(Ordering::SeqCst), 1);

        let mut wrong = server.pin.clone().into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        let wrong = String::from_utf8(wrong).unwrap();
        let before = server.requests.load(Ordering::SeqCst);
        assert!(founding_post_json(&url, &body, Some(&wrong)).is_err());
        assert_eq!(server.requests.load(Ordering::SeqCst), before);
    }

    /// S5, direct half: validation still learns the observed pin
    /// for a direct-route target, alongside the invited founder.
    /// (The public half is the same `is_public_hostname_url` gate
    /// returning no pin; it needs public DNS, so it is covered by
    /// `the_address_kind_test_separates_public_names_from_direct_routes`.)
    #[test]
    fn validation_of_a_direct_route_learns_the_observed_pin() {
        let server = start_test_box();
        let (founder, pin) = founding_validate_box(&server.base_url).unwrap();
        assert_eq!(founder.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(pin.as_deref(), Some(server.pin.as_str()));
    }
}
