use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use axum::extract::Extension;
use axum::http::StatusCode;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use rustbasic_passport::axum as passport_axum;
use rustbasic_passport::axum::{AuthContext, ScopePolicy};
use rustbasic_passport::entity::{AccessToken, AuthCode, Client, DeviceCode, RefreshToken};
use rustbasic_passport::error::Error;
use rustbasic_passport::jwt::SigningKey;
use rustbasic_passport::server::{Config, DEVICE_CODE_GRANT_TYPE, PassportServer};
use rustbasic_passport::store::{
    AccessTokenStore, AuthCodeStore, ClientStore, DeviceCodeStore, RefreshTokenStore, StoreBundle,
    UserProvider,
};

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

fn stores()
-> StoreBundle<MemClients, MemTokens, MemAuthCodes, MemRefreshTokens, MemDeviceCodes, MemUsers> {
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
            grant_types: vec![DEVICE_CODE_GRANT_TYPE.into(), "refresh_token".into()],
            revoked: false,
        },
        Client {
            id: "pat".into(),
            owner_type: None,
            owner_id: None,
            name: "Personal Access".into(),
            secret: Some("secret-pat".into()),
            provider: None,
            redirect_uris: vec![],
            grant_types: vec!["personal_access".into()],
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

async fn user_info(Extension(ctx): Extension<AuthContext>) -> impl IntoResponse {
    Json(serde_json::json!({
        "user_id": ctx.user_id,
        "client_id": ctx.client_id,
        "scopes": ctx.scopes,
    }))
}

#[tokio::main]
async fn main() {
    type MyStores =
        StoreBundle<MemClients, MemTokens, MemAuthCodes, MemRefreshTokens, MemDeviceCodes, MemUsers>;

    let server = PassportServer::new(
        stores(),
        SigningKey::generate("default").unwrap(),
        Config::default(),
    );

    let api = Router::new()
        .route("/api/user", get(user_info))
        .route(
            "/api/admin",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({"ok": true}))) }),
        )
        .route_layer(middleware::from_fn_with_state(
            ScopePolicy::any(["read"]),
            passport_axum::check_scopes,
        ))
        .route_layer(middleware::from_fn_with_state(
            server.clone(),
            passport_axum::require_auth,
        ));

    let app = Router::new()
        .merge(passport_axum::router::<MyStores>())
        .merge(api)
        .layer(Extension(server));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8081")
        .await
        .unwrap();
    println!("listening on http://127.0.0.1:8081");
    println!(
        "  POST /oauth/token  (password / client_credentials / authorization_code / refresh_token / device_code)"
    );
    println!(
        "  POST /oauth/device            -> issue device authorization (client_credentials style)"
    );
    println!(
        "  POST /oauth/device/verify     -> approve device (form: user_code, user_id, approve)"
    );
    println!("  GET  /api/user      -> requires Bearer token with scope `read`");
    axum::serve(listener, app).await.unwrap();
}
