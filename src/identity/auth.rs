// Copyright Istio Authors
// Modifications Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io;
use std::path::PathBuf;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use itertools::Itertools;

use crate::strng::Strng;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthSource {
    // Bearer token file path and cluster ID.
    Token(PathBuf, String),
    // Static bearer token and cluster ID.
    // Note that this token is not refreshed, so its lifetime ought to be longer than ztunnel's
    StaticToken(String, String),
    None,
}

impl AuthSource {
    /// Read the token once so ADS sends the same credential used for cache invalidation.
    pub(crate) async fn snapshot(&self) -> anyhow::Result<(Self, Option<Strng>)> {
        let Self::Token(path, cluster_id) = self else {
            return Ok((self.clone(), None));
        };
        let token = String::from_utf8(load_token(path).await?)?;
        let uid = workload_uid(&token);
        Ok((Self::StaticToken(token, cluster_id.clone()), uid))
    }

    pub async fn insert_headers(&self, request: &mut http::HeaderMap) -> anyhow::Result<()> {
        const AUTHORIZATION: &str = "authorization";
        const CLUSTER: &str = "clusterid";
        match self {
            AuthSource::Token(path, cluster_id) => {
                let token = load_token(path).await.map(|mut t| {
                    let mut bearer: Vec<u8> = b"Bearer ".to_vec();
                    bearer.append(&mut t);
                    bearer
                })?;
                request.insert(AUTHORIZATION, token.try_into()?);
                request.insert(CLUSTER, cluster_id.try_into()?);
            }
            AuthSource::StaticToken(token, cluster_id) => {
                let token = {
                    let mut bearer: Vec<u8> = b"Bearer ".to_vec();
                    bearer.extend_from_slice(token.as_bytes());
                    bearer
                };
                request.insert(AUTHORIZATION, token.try_into()?);
                request.insert(CLUSTER, cluster_id.try_into()?);
            }
            AuthSource::None => {}
        }
        Ok(())
    }
}

/// The UID is an optional cache key. The control plane authenticates the token.
fn workload_uid(token: &str) -> Option<Strng> {
    let (_, payload, _) = token.split('.').collect_tuple()?;
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims
        .pointer("/kubernetes.io/pod/uid")?
        .as_str()
        .map(Strng::from)
}

async fn load_token(path: &PathBuf) -> io::Result<Vec<u8>> {
    let t = tokio::fs::read(path).await?;

    if t.is_empty() {
        return Err(io::Error::other("token file exists, but was empty"));
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn static_credentials_are_passed_through() {
        let auth = AuthSource::StaticToken("opaque.v2.key".into(), "cluster".into());
        assert_eq!(auth.snapshot().await.unwrap(), (auth, None));
    }

    #[test]
    fn tokens_without_a_workload_uid() {
        assert_eq!(workload_uid("opaque-token"), None);
        assert_eq!(workload_uid("opaque.v2.key"), None);
        assert_eq!(workload_uid("header.eA.signature"), None);
        assert_eq!(workload_uid("header.e30.signature"), None);
    }
}
