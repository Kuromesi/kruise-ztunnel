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

use bytes::Bytes;
use std::sync::Mutex;
use std::{net::SocketAddr, sync::Arc};

use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response};
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;

use crate::config::Config;
use crate::drain::DrainWatcher;
use crate::{hyper_util, probe};

pub struct Server {
    s: hyper_util::Server<Mutex<Registry>>,

    probe_server: Option<Arc<probe::Server>>,
}

impl Server {
    pub async fn new(
        config: Arc<Config>,
        drain_rx: DrainWatcher,
        registry: Registry,
    ) -> anyhow::Result<Self> {
        let probe_server = if config.sidecar_mode {
            config
                .kube_app_probes
                .as_ref()
                .map(|_| {
                    probe::Server::new(config.clone())
                        .map(Arc::new)
                        .map_err(|e| anyhow::anyhow!("failed to initialize probe server: {e}"))
                })
                .transpose()?
        } else {
            None
        };

        hyper_util::Server::<Mutex<Registry>>::bind(
            "stats",
            config.stats_addr,
            drain_rx,
            Mutex::new(registry),
        )
        .await
        .map(|s| Server { s, probe_server })
    }

    pub fn address(&self) -> SocketAddr {
        self.s.address()
    }

    pub fn spawn(self) {
        let probe_server = self.probe_server;

        self.s.spawn(move |registry, req| {
            let probe_server = probe_server.clone();

            async move {
                let path = req.uri().path();

                if path == "/metrics" || path == "/stats/prometheus" {
                    return Ok(handle_metrics(registry, req).await);
                }

                if path.starts_with("/app-health/") || path.starts_with("/app-lifecycle/") {
                    return match probe_server {
                        Some(ps) => match ps.handle_app_probe(req).await {
                            Ok(response) => Ok(response),
                            Err(_) => Ok(hyper_util::empty_response(
                                hyper::StatusCode::INTERNAL_SERVER_ERROR,
                            )),
                        },
                        None => Ok(hyper_util::empty_response(hyper::StatusCode::NOT_FOUND)),
                    };
                }

                Ok(hyper_util::empty_response(hyper::StatusCode::NOT_FOUND))
            }
        })
    }
}

async fn handle_metrics(
    reg: Arc<Mutex<Registry>>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let mut buf = String::new();
    let reg = reg.lock().expect("mutex");
    if let Err(err) = encode(&mut buf, &reg) {
        return Response::builder()
            .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
            .body(err.to_string().into())
            .expect("builder with known status code should not fail");
    }

    let response_content_type = content_type(&req);

    Response::builder()
        .status(hyper::StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, response_content_type)
        .body(buf.into())
        .expect("builder with known status code should not fail")
}

#[derive(Default)]
enum ContentType {
    #[default]
    PlainText,
    OpenMetrics,
}

impl From<ContentType> for &str {
    fn from(c: ContentType) -> Self {
        match c {
            ContentType::PlainText => "text/plain; charset=utf-8",
            ContentType::OpenMetrics => "application/openmetrics-text;charset=utf-8;version=1.0.0",
        }
    }
}

#[inline(always)]
fn content_type<T>(req: &Request<T>) -> &str {
    req.headers()
        .get_all(http::header::ACCEPT)
        .iter()
        .flat_map(|entry| entry.to_str().ok())
        // get_all can return multiple in one line still
        .flat_map(|entry| entry.split(",").map(|entry| entry.to_lowercase()))
        .find_map(|v| match v.split(";").collect::<Vec<_>>().first() {
            Some(&"application/openmetrics-text") => Some(ContentType::OpenMetrics),
            _ => None,
        })
        .unwrap_or_default()
        .into()
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{config::Address, drain, test_helpers::test_config};

    #[tokio::test]
    async fn sidecar_forwards_lifecycle_hooks_and_health_probes() -> anyhow::Result<()> {
        let (_trigger, watcher) = drain::new();
        let app =
            hyper_util::Server::bind("app", Address::Localhost(false, 0), watcher.clone(), ())
                .await?;
        let port = app.address().port();
        app.spawn(|_, req| async move {
            if matches!(req.uri().path(), "/start" | "/live") {
                return Ok(hyper_util::plaintext_response(
                    hyper::StatusCode::CREATED,
                    "x".repeat(10 * 1024) + "tail",
                ));
            }
            if req.uri().path() == "/redirect" {
                return Ok(hyper_util::plaintext_response(
                    hyper::StatusCode::FOUND,
                    "redirect".into(),
                ));
            }
            if req.uri().path() == "/stop" {
                // Kubernetes lifecycle hooks omit timeoutSeconds and can take longer than one second.
                tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
            }
            Ok(hyper_util::plaintext_response(
                hyper::StatusCode::OK,
                req.uri().to_string(),
            ))
        });

        let mut config = test_config();
        config.sidecar_mode = true;
        config.pod_ip = "127.0.0.1".into();
        config.kube_app_probes = Some(serde_json::from_value(serde_json::json!({
            "/app-lifecycle/web/poststartz": {"httpGet": {"port": port, "path": "/start"}},
            "/app-lifecycle/web/prestopz": {"httpGet": {"port": port, "path": "/stop"}},
            "/app-health/web/livez": {"httpGet": {"port": port, "path": "/live"}},
            "/app-health/web/startupz": {"httpGet": {"port": port, "path": "/redirect"}},
            "/app-health/web/readyz": {"httpGet": {"port": port, "path": "/ready"}, "timeoutSeconds": 1}
        }))?);
        let server = Server::new(Arc::new(config), watcher, Registry::default()).await?;
        let addr = server.address();
        server.spawn();

        for path in ["/app-lifecycle/web/poststartz", "/app-health/web/livez"] {
            let response = reqwest::get(format!("http://{addr}{path}")).await?;
            assert_eq!(response.status(), hyper::StatusCode::CREATED, "{path}");
            assert_eq!(response.bytes().await?, "x".repeat(10 * 1024), "{path}");
        }
        for (path, expected) in [
            ("/app-lifecycle/web/prestopz", "/stop"),
            ("/app-health/web/startupz", ""),
            ("/app-health/web/readyz", "/ready"),
        ] {
            let response = reqwest::get(format!("http://{addr}{path}")).await?;
            assert_eq!(response.status(), hyper::StatusCode::OK, "{path}");
            assert_eq!(response.text().await?, expected);
        }
        Ok(())
    }

    #[test]
    fn test_content_type() {
        let plain_text_req = http::Request::new("I want some plain text");
        assert_eq!(
            super::content_type(&plain_text_req),
            "text/plain; charset=utf-8"
        );

        let openmetrics_req = http::Request::builder()
            .header("X-Custom-Beep", "boop")
            .header("Accept", "application/json")
            .header("Accept", "application/openmetrics-text; other stuff")
            .body("I would like openmetrics")
            .unwrap();
        assert_eq!(
            super::content_type(&openmetrics_req),
            "application/openmetrics-text;charset=utf-8;version=1.0.0"
        );

        let mixed_req = http::Request::builder()
          .header("X-Custom-Beep", "boop")
          .header("Accept", "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.6,application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.5,application/openmetrics-text;version=0.0.1;q=0.4,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.3,text/plain;version=0.0.4;q=0.2,*/*;q=0.1")
          .body("I would like openmetrics")
          .unwrap();
        assert_eq!(
            super::content_type(&mixed_req),
            "application/openmetrics-text;charset=utf-8;version=1.0.0"
        );

        let unsupported_req_accept = http::Request::builder()
            .header("Accept", "application/json")
            .body("I would like some json")
            .unwrap();
        // asking for something we don't support, fall back to plaintext
        assert_eq!(
            super::content_type(&unsupported_req_accept),
            "text/plain; charset=utf-8"
        )
    }
}
