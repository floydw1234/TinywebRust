//! Invite links that open the app (Will, Dec 26: "clicking the link should
//! open the iphone and android apps to the right screen with the right url
//! prefilled and ready to enter the words").
//!
//! A new invite link is `https://<box>/join#<invite id>`. The invite id stays
//! in the `#` part, so it never reaches the box from a browser. Each box
//! serves:
//!
//! - `/.well-known/apple-app-site-association`, so the iPhone app opens
//!   `/join` links on this box;
//! - `/.well-known/assetlinks.json`, so the Android app does;
//! - `/join`, a page for a phone that opens the link in the browser instead:
//!   it says what the link is, offers "Open in Tinyweb" (a `tinyweb://` link
//!   carrying this box's address and the invite id) and, for someone without
//!   the app, says to ask the person who invited them. It shows nothing about
//!   the family and never asks for the words.
//!
//! All three open without sign-in or the developer key, and without a
//! redirect (Apple fetches the association file and refuses one).

use super::http::{Request, Response};

/// The iPhone app: team id and bundle id.
pub(crate) const IOS_APP_ID: &str = "RC44X9237L.win.tinyweb.tinyweb";

/// The Android app's package.
pub(crate) const ANDROID_PACKAGE: &str = "win.tinyweb.tinyweb";

/// SHA-256 of each certificate that signs an Android build allowed to open
/// these links. Public by design (Android reads it from every app's
/// signature); no key is here. The build on the family's Pixel is signed
/// with this one.
pub(crate) const ANDROID_CERT_SHA256: &[&str] = &[
    "F1:D0:AB:A7:C5:8D:45:35:4E:91:2D:9E:2C:FF:83:6A:9D:99:50:3A:BF:50:7A:EA:8E:27:7D:A2:3A:CE:23:24",
];

/// The only path either app opens: the web app's other pages stay in the browser.
pub(crate) const JOIN_PATH: &str = "/join";

pub(crate) const APPLE_ASSOCIATION_PATH: &str = "/.well-known/apple-app-site-association";
pub(crate) const ASSET_LINKS_PATH: &str = "/.well-known/assetlinks.json";

const JOIN_PAGE: &str = include_str!("join.html");

pub(crate) fn apple_app_site_association() -> String {
    serde_json::json!({
        "applinks": {
            // `apps`, `appID` and `paths` for iOS 12 and older; `appIDs` and
            // `components` for iOS 13 on.
            "apps": [],
            "details": [{
                "appID": IOS_APP_ID,
                "paths": [JOIN_PATH],
                "appIDs": [IOS_APP_ID],
                "components": [{ "/": JOIN_PATH, "comment": "Invite links" }],
            }],
        },
    })
    .to_string()
}

pub(crate) fn asset_links() -> String {
    serde_json::json!([{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": ANDROID_PACKAGE,
            "sha256_cert_fingerprints": ANDROID_CERT_SHA256,
        },
    }])
    .to_string()
}

/// The answer for one of these paths, or `None` for any other request.
/// `path` is the request path without its query.
pub(crate) fn app_link_response(request: &Request) -> Option<Response> {
    if request.method != "GET" && request.method != "HEAD" {
        return None;
    }
    let (content_type, body) = match request.path.as_str() {
        APPLE_ASSOCIATION_PATH => ("application/json", apple_app_site_association()),
        ASSET_LINKS_PATH => ("application/json", asset_links()),
        JOIN_PATH | "/join/" => ("text/html; charset=utf-8", JOIN_PAGE.to_string()),
        _ => return None,
    };
    Some(Response {
        status: 200,
        content_type: Some(content_type.to_string()),
        body: body.into_bytes(),
        extra_headers: vec![
            ("Cache-Control".to_string(), "no-cache".to_string()),
            // The page names nothing outside this box, and nothing
            // outside it may show the page as its own.
            ("Referrer-Policy".to_string(), "no-referrer".to_string()),
            (
                "Content-Security-Policy".to_string(),
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
                 base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                    .to_string(),
            ),
        ],
        suppress_body: request.method == "HEAD",
        file_body: None,
    })
}
