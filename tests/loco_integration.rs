//! Integration test: rustbasic-passport di dalam router loco.rs (feature `loco`).
//!
//! Meniru boot flow loco: `Hooks::routes` -> `AppRoutes::to_router` ->
//! `Initializer::after_routes`, lalu menguji endpoint OAuth end-to-end.

#![cfg(feature = "loco-testing")]

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::Router;
use loco_rs::app::{AppContext, Hooks, Initializer};
use loco_rs::bgworker::Queue;
use loco_rs::boot::StartMode;
use loco_rs::config::Config;
use loco_rs::controller::AppRoutes;
use loco_rs::environment::Environment;
use loco_rs::task::Tasks;
use rustbasic_passport::entity::{AccessToken, AuthCode, Client, DeviceCode, RefreshToken};
use rustbasic_passport::error::Error;
use rustbasic_passport::jwt::SigningKey;
use rustbasic_passport::server::{Config as PassportConfig, PassportServer, TokenRequest};
use rustbasic_passport::store::{
    AccessTokenStore, AuthCodeStore, ClientStore, DeviceCodeStore, RefreshTokenStore, StoreBundle,
    UserProvider,
};
use tower::util::ServiceExt;

struct MemClients(Mutex<Vec<Client>>);
struct MemTokens(Mutex<Vec<AccessToken>>);
struct MemAuthCodes(Mutex<Vec<AuthCode>>);
struct MemRefreshTokens(Mutex<Vec<RefreshToken>>);
struct MemDeviceCodes(Mutex<Vec<DeviceCode>>);
struct MemUsers(Mutex<HashMap<String, String>>);

#[async_trait]
impl ClientStore for MemClients {
    async fn find_by_id(&self, id: &str) -> Result<Option<Client>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|c| c.id == id).cloned())
    }
    async fn find_personal_access_client(&self) -> Result<Option<Client>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|c| !c.revoked && c.has_grant_type("personal_access"))
            .cloned())
    }
    async fn save(&self, client: &Client) -> Result<(), Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|c| c.id == client.id) {
            *existing = client.clone();
        } else {
            list.push(client.clone());
        }
        Ok(())
    }
}

#[async_trait]
impl AccessTokenStore for MemTokens {
    async fn find_by_id(&self, id: &str) -> Result<Option<AccessToken>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|t| t.id == id).cloned())
    }
    async fn save(&self, token: &AccessToken) -> Result<(), Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|t| t.id == token.id) {
            *existing = token.clone();
        } else {
            list.push(token.clone());
        }
        Ok(())
    }
}

#[async_trait]
impl AuthCodeStore for MemAuthCodes {
    async fn find_by_id(&self, id: &str) -> Result<Option<AuthCode>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|c| c.id == id).cloned())
    }
    async fn save(&self, code: &AuthCode) -> Result<(), Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|c| c.id == code.id) {
            *existing = code.clone();
        } else {
            list.push(code.clone());
        }
        Ok(())
    }
    async fn revoke_if_unrevoked(&self, id: &str) -> Result<bool, Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|c| c.id == id) {
            if existing.revoked {
                return Ok(false);
            }
            existing.revoked = true;
            return Ok(true);
        }
        Ok(false)
    }
}

#[async_trait]
impl RefreshTokenStore for MemRefreshTokens {
    async fn find_by_id(&self, id: &str) -> Result<Option<RefreshToken>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|t| t.id == id).cloned())
    }
    async fn save(&self, token: &RefreshToken) -> Result<(), Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|t| t.id == token.id) {
            *existing = token.clone();
        } else {
            list.push(token.clone());
        }
        Ok(())
    }
    async fn revoke_if_unrevoked(&self, id: &str) -> Result<bool, Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|t| t.id == id) {
            if existing.revoked {
                return Ok(false);
            }
            existing.revoked = true;
            return Ok(true);
        }
        Ok(false)
    }
}

#[async_trait]
impl DeviceCodeStore for MemDeviceCodes {
    async fn find_by_device_code(&self, id: &str) -> Result<Option<DeviceCode>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|c| c.id == id).cloned())
    }
    async fn find_by_user_code(&self, user_code: &str) -> Result<Option<DeviceCode>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.user_code == user_code)
            .cloned())
    }
    async fn save(&self, code: &DeviceCode) -> Result<(), Error> {
        let mut list = self.0.lock().unwrap();
        if let Some(existing) = list.iter_mut().find(|c| c.id == code.id) {
            *existing = code.clone();
        } else {
            list.push(code.clone());
        }
        Ok(())
    }
}

#[async_trait]
impl UserProvider for MemUsers {
    async fn find_by_credentials(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<String>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(identifier)
            .filter(|p| p.as_str() == password)
            .map(|_| identifier.to_string()))
    }
}

type MyStores =
    StoreBundle<MemClients, MemTokens, MemAuthCodes, MemRefreshTokens, MemDeviceCodes, MemUsers>;

fn build_stores() -> MyStores {
    let clients = MemClients(Mutex::new(vec![
        Client {
            id: "web".into(),
            owner_type: None,
            owner_id: None,
            name: "Web App".into(),
            secret: Some("secret-web".into()),
            provider: None,
            redirect_uris: vec!["https://app.example/callback".into()],
            grant_types: vec![
                "authorization_code".into(),
                "password".into(),
                "refresh_token".into(),
            ],
            revoked: false,
        },
        Client {
            id: "tv".into(),
            owner_type: None,
            owner_id: None,
            name: "Smart TV".into(),
            secret: Some("secret-tv".into()),
            provider: None,
            redirect_uris: vec![],
            grant_types: vec![
                "urn:ietf:params:oauth:grant-type:device_code".into(),
                "refresh_token".into(),
            ],
            revoked: false,
        },
    ]));
    let mut users = HashMap::new();
    users.insert("user-1".to_string(), "password-1".to_string());
    StoreBundle::new(
        clients,
        MemTokens(Mutex::new(vec![])),
        MemAuthCodes(Mutex::new(vec![])),
        MemRefreshTokens(Mutex::new(vec![])),
        MemDeviceCodes(Mutex::new(vec![])),
        MemUsers(Mutex::new(users)),
    )
}

struct App;

#[async_trait]
impl Hooks for App {
    fn app_name() -> &'static str {
        "rustbasic-passport-loco-test"
    }

    async fn boot(
        _mode: StartMode,
        _environment: &Environment,
        _config: Config,
    ) -> loco_rs::Result<loco_rs::boot::BootResult> {
        unreachable!("boot is not used in this test")
    }

    fn routes(_ctx: &AppContext) -> AppRoutes {
        AppRoutes::with_default_routes().add_route(rustbasic_passport::loco::routes::<MyStores>())
    }

    async fn connect_workers(_ctx: &AppContext, _queue: &Queue) -> loco_rs::Result<()> {
        Ok(())
    }

    fn register_tasks(_tasks: &mut Tasks) {}
}

fn post_form(uri: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn response_json(resp: axum::response::Response) -> serde_json::Value {
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn oauth_routes_mount_inside_loco_router_and_issue_tokens() {
    let server = PassportServer::new(
        build_stores(),
        SigningKey::generate("test").unwrap(),
        PassportConfig::default(),
    );
    let ctx = loco_rs::tests_cfg::app::get_app_context().await;

    // Flow boot loco: AppRoutes -> to_router -> initializer.after_routes
    let router = App::routes(&ctx)
        .to_router::<App>(ctx.clone(), Router::new())
        .expect("locо to_router");
    let router = server.after_routes(router, &ctx).await.expect("initializer");

    // 1. Password grant lewat /oauth/token (handler mengambil server via Extension)
    let resp = router
        .clone()
        .oneshot(post_form(
            "/oauth/token",
            "grant_type=password&client_id=web&client_secret=secret-web&\
             username=user-1&password=password-1&scope=read",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = response_json(resp).await;
    let token = json["access_token"].as_str().expect("access_token");
    assert_eq!(json["token_type"], "Bearer");

    // 2. Token yang dikeluarkan valid & scope benar
    let validated = server.validate_access_token(token).await.unwrap();
    assert_eq!(validated.claims.sub, "user-1");
    assert_eq!(validated.claims.scopes, vec!["read"]);

    // 3. Grant lain (device code) juga jalan
    let resp = router
        .clone()
        .oneshot(post_form(
            "/oauth/device",
            "client_id=tv&client_secret=secret-tv&scope=read",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = response_json(resp).await;
    assert!(json["user_code"].as_str().is_some());
    assert!(json["device_code"].as_str().is_some());

    // 4. Grant error tetap mengikuti format OAuth (dari dalam router loco)
    let resp = router
        .clone()
        .oneshot(post_form(
            "/oauth/token",
            "grant_type=password&client_id=web&client_secret=wrong&username=user-1&password=x",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let json = response_json(resp).await;
    assert_eq!(json["error"], "invalid_client");

    // 5. Route non-OAuth bawaan loco masih hidup
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/_ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

#[tokio::test]
async fn passport_server_supplies_config_via_loco_initializer_name() {
    let server = PassportServer::new(
        build_stores(),
        SigningKey::generate("test").unwrap(),
        PassportConfig::default(),
    );
    assert_eq!(server.name(), "rustbasic-passport");
    let _ = TokenRequest::default();
}