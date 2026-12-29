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

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Method, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::time;
use tokio::time::timeout;

use ztunnel::config;
use ztunnel::identity::mock::new_secret_manager;
use ztunnel::test_helpers::app::{self as testapp, ParsedMetrics};
use ztunnel::test_helpers::app::{DestinationAddr, TestApp};
use ztunnel::test_helpers::assert_eventually;
use ztunnel::test_helpers::helpers::initialize_telemetry;
use ztunnel::test_helpers::*;

#[tokio::test]
async fn test_shutdown_lifecycle() {
    helpers::initialize_telemetry();

    let app = ztunnel::app::build(Arc::new(test_config())).await.unwrap();

    let shutdown = app.shutdown.trigger().clone();
    let (app, _shutdown) = tokio::join!(
        time::timeout(Duration::from_secs(5), app.wait_termination()),
        shutdown.shutdown_now()
    );
    app.expect("app shuts down")
        .expect("app exits without error")
}

// Check that port conflicts on any address results in the app failing instead of silently failing
async fn test_bind_conflict<F: FnOnce(&mut ztunnel::config::Config) -> &mut SocketAddr>(f: F) {
    helpers::initialize_telemetry();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = test_config();
    let sa = f(&mut cfg);
    *sa = l.local_addr().unwrap();

    assert!(ztunnel::app::build(Arc::new(cfg)).await.is_err());
}

// Check that port conflicts on any address results in the app failing instead of silently failing
async fn test_bind_conflict_address<
    F: FnOnce(&mut ztunnel::config::Config) -> &mut config::Address,
>(
    f: F,
) {
    helpers::initialize_telemetry();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = test_config();
    let sa = f(&mut cfg);
    *sa = config::Address::SocketAddr(l.local_addr().unwrap());

    assert!(ztunnel::app::build(Arc::new(cfg)).await.is_err());
}

#[tokio::test]
async fn test_conflicting_bind_error_inbound() {
    test_bind_conflict(|c| &mut c.inbound_addr).await;
}

#[tokio::test]
async fn test_conflicting_bind_error_inbound_plaintext() {
    test_bind_conflict(|c| &mut c.inbound_plaintext_addr).await;
}

#[tokio::test]
async fn test_conflicting_bind_error_outbound() {
    test_bind_conflict(|c| &mut c.outbound_addr).await;
}

#[tokio::test]
async fn test_conflicting_bind_error_admin() {
    test_bind_conflict_address(|c| &mut c.admin_addr).await;
}

#[tokio::test]
async fn test_shutdown_drain() {
    helpers::initialize_telemetry();

    let cert_manager = new_secret_manager(Duration::from_secs(10));
    let app = ztunnel::app::build_with_cert(Arc::new(test_config()), cert_manager.clone())
        .await
        .unwrap();
    let ta = TestApp::from((&app, cert_manager));
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let echo_addr = echo.address();
    tokio::spawn(echo.run());
    let shutdown = app.shutdown.trigger().clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        app.wait_termination().await.unwrap();
        // Notify we shut down
        shutdown_tx.send(()).unwrap();
    });
    // we shouldn't be shutdown yet
    assert!(shutdown_rx.try_recv().is_err());
    let dst = helpers::with_ip(echo_addr, TEST_WORKLOAD_HBONE.parse().unwrap());
    let mut stream = ta
        .socks5_connect(
            DestinationAddr::Ip(dst),
            TEST_WORKLOAD_SOURCE.parse().unwrap(),
        )
        .await;
    read_write_stream(&mut stream).await;
    // Since we are connected, the app shouldn't shutdown
    shutdown.shutdown_now().await;
    assert!(shutdown_rx.try_recv().is_err());
    // Give it some time, make sure we still aren't shut down
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(shutdown_rx.try_recv().is_err());

    // Now close the stream, we should shutdown
    drop(stream);
    timeout(Duration::from_secs(1), shutdown_rx)
        .await
        .expect("app should shutdown")
        .unwrap();
}

#[tokio::test]
async fn test_shutdown_forced_drain() {
    helpers::initialize_telemetry();

    let cfg = config::Config {
        self_termination_deadline: Duration::from_millis(100),
        ..test_config()
    };

    let cert_manager = new_secret_manager(Duration::from_secs(10));
    let app = ztunnel::app::build_with_cert(Arc::new(cfg), cert_manager.clone())
        .await
        .unwrap();
    let ta = TestApp::from((&app, cert_manager));
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let echo_addr = echo.address();
    tokio::spawn(echo.run());
    let shutdown = app.shutdown.trigger().clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        app.wait_termination().await.unwrap();
        // Notify we shut down
        shutdown_tx.send(()).unwrap();
    });
    // we shouldn't be shutdown yet
    assert!(shutdown_rx.try_recv().is_err());
    let dst = helpers::with_ip(echo_addr, TEST_WORKLOAD_HBONE.parse().unwrap());
    let mut stream = ta
        .socks5_connect(
            DestinationAddr::Ip(dst),
            TEST_WORKLOAD_SOURCE.parse().unwrap(),
        )
        .await;
    const BODY: &[u8] = "hello world".as_bytes();
    stream.write_all(BODY).await.unwrap();

    // Since we are connected, the app shouldn't shutdown... but it will hit the max time and forcefully exit
    shutdown.shutdown_now().await;
    // It shouldn't shut down immediately, but checking that will cause flakes. Just make sure it exits within 1s.
    timeout(Duration::from_secs(1), shutdown_rx)
        .await
        .expect("app should shutdown")
        .unwrap();
}

#[tokio::test]
async fn test_quit_lifecycle() {
    helpers::initialize_telemetry();

    let app = ztunnel::app::build(Arc::new(test_config())).await.unwrap();
    let addr = app.admin_address.expect("test uses TCP admin");

    let (app, _shutdown) = tokio::join!(
        time::timeout(Duration::from_secs(5), app.wait_termination()),
        admin_shutdown(addr)
    );
    app.expect("app shuts down")
        .expect("app exits without error");
}

fn process_metrics_assertions(metrics: &ParsedMetrics) {
    for metric in ["process_open_fds", "process_max_fds"] {
        let metric = &(metric);
        let m = metrics.query(metric, &Default::default());
        assert!(m.is_some(), "expected metric {metric}");
        assert!(
            m.to_owned().unwrap().len() == 1,
            "expected metric {metric} to have len(1)"
        );
        let value = m.unwrap()[0].value.clone();
        match value {
            prometheus_parse::Value::Gauge(v) => {
                assert!(
                    v > 0.0,
                    "expected metric {metric} to be positive, was {value:?}",
                );
            }
            _ => {
                panic!("unexpected metric type");
            }
        }
    }
}

#[tokio::test]
async fn fake_ip_dns_to_hbone_connect() -> anyhow::Result<()> {
    use futures::StreamExt;
    use prost::Message;
    use ztunnel::proxyfactory::ProxyFactory;
    use ztunnel::tls::mock::{MockServerCertProvider, generate_test_certs};
    use ztunnel::xds::agentio::extensions::{
        EgressPolicies, EgressPolicy, EgressPolicyAction, GatewayAddress, PolicyReference,
    };
    use ztunnel::xds::istio::workload::{Extension, Workload};

    initialize_telemetry();
    let dir = tempfile::tempdir()?;
    let cfg = config::Config {
        proxy: true,
        dns_fake_ip_domains: vec!["db.example.com".to_string()],
        sandbox_state_dir: dir.path().to_path_buf(),
        ..test_config()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway = Workload {
        uid: "gateway".into(),
        name: "gateway".into(),
        namespace: "default".into(),
        hostname: "gateway.default.svc.cluster.local".into(),
        addresses: vec![Bytes::from_static(&[127, 0, 0, 1])],
        ..Default::default()
    };
    let policy = EgressPolicies {
        egress_policies: vec![EgressPolicy {
            policy: EgressPolicyAction::Gateway.into(),
            gateway: Some(GatewayAddress {
                service: gateway.hostname.clone(),
                port: listener.local_addr()?.port().into(),
            }),
            ..Default::default()
        }],
    };
    let workload = cfg.proxy_workload_information.clone().unwrap();
    let source = Workload {
        uid: "client".into(),
        name: workload.name.clone(),
        namespace: workload.namespace.clone(),
        addresses: vec![Bytes::from_static(&[127, 0, 0, 2])],
        extensions: vec![
            Extension {
                name: "egress-policies".into(),
                config: Some(prost_types::Any {
                    type_url: "type.googleapis.com/agentio.extensions.EgressPolicies".into(),
                    value: policy.encode_to_vec(),
                }),
            },
            Extension {
                name: "traffic-policy-reference".into(),
                config: Some(prost_types::Any {
                    type_url: "type.googleapis.com/agentio.extensions.PolicyReference".into(),
                    value: PolicyReference {
                        type_url: ztunnel::xds::TRAFFIC_POLICY_TYPE.to_string(),
                        resources: vec![],
                    }
                    .encode_to_vec(),
                }),
            },
        ],
        ..Default::default()
    };
    let state = new_proxy_state(&[source, gateway], &[], &[]);
    let gateway = state.read().workloads.find_uid(&"gateway".into()).unwrap();
    let (_shutdown, drain) = ztunnel::drain::new();
    let proxies = ProxyFactory::new(
        Arc::new(cfg),
        state,
        new_secret_manager(Duration::from_secs(10)),
        helpers::test_proxy_metrics(),
        Some(ztunnel::dns::Metrics::new(&mut Default::default())),
        drain,
        None,
    )?
    .new_proxies_for_dedicated(workload)
    .await?;
    let dns = proxies.dns_proxy.unwrap();
    let proxy = proxies.proxy.unwrap();
    let dns_addr = dns.udp_address();
    let socks_addr = proxy.addresses().socks5.unwrap();
    tokio::spawn(dns.run());
    tokio::spawn(proxy.run());

    let cert = generate_test_certs(
        &gateway.identity().into(),
        Duration::ZERO,
        Duration::from_secs(60),
    );
    let mut tls = ztunnel::hyper_util::tls_server(MockServerCertProvider::new(cert), listener);
    timeout(Duration::from_secs(5), async {
        let response = testapp::dns_request(dns_addr, "db.example.com.", true, false).await;
        assert_eq!(response.answers.len(), 1);
        let ip = response.answers[0].data.ip_addr().unwrap();
        assert_eq!(ip, dns::ip("198.18.0.1"));
        // Pass only the numeric destination, just as an intercepted TCP socket would.
        let mut stream = testapp::socks5_connect(
            TcpStream::connect(socks_addr).await?,
            DestinationAddr::Ip(SocketAddr::new(ip, 6379)),
        )
        .await?;
        let mut conn = h2::server::handshake(tls.next().await.unwrap()).await?;
        let (req, mut respond) = conn.accept().await.unwrap()?;
        assert_eq!(req.method(), Method::CONNECT);
        assert_eq!(
            req.uri().authority().unwrap().as_str(),
            "db.example.com:6379"
        );
        let mut tx = respond.send_response(http::Response::new(()), false)?;
        tx.send_data(Bytes::from_static(b"hello"), false)?;
        let mut greeting = [0; 5];
        tokio::select! {
            _ = conn.accept() => panic!("unexpected gateway connection event"),
            result = stream.read_exact(&mut greeting) => result?,
        };
        assert_eq!(&greeting, b"hello");
        Ok(())
    })
    .await?
}

async fn run_request_test(target: &str, node: &str) {
    initialize_telemetry();
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let echo_addr = echo.address();
    let cfg = config::Config {
        local_node: (!node.is_empty()).then(|| node.to_string()),
        ..test_config_with_port(echo_addr.port())
    };
    tokio::spawn(echo.run());
    testapp::with_app(cfg, async move |app| {
        let dst = DestinationAddr::Ip(helpers::with_ip(echo_addr, target.parse().unwrap()));
        let mut stream = app
            .socks5_connect(dst, TEST_WORKLOAD_SOURCE.parse().unwrap())
            .await;
        read_write_stream(&mut stream).await;
        process_metrics_assertions(&app.metrics().await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn test_hbone_capable_destination_uses_tcp() {
    run_request_test(TEST_WORKLOAD_HBONE, "").await;
}

#[tokio::test]
async fn test_socks5_passthrough() {
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let source = std::net::Ipv4Addr::LOCALHOST.into();
    let target = helpers::with_ip(echo.address(), source);
    tokio::spawn(echo.run());

    testapp::with_app(test_config(), async move |app| {
        timeout(Duration::from_secs(5), async {
            let mut stream = app
                .socks5_connect(DestinationAddr::Ip(target), source)
                .await;
            read_write_stream(&mut stream).await;
        })
        .await
        .expect("SOCKS5 test listener forwards traffic");
    })
    .await;
}

#[tokio::test]
async fn test_tcp_request() {
    run_request_test(TEST_WORKLOAD_TCP, "").await;
}

#[tokio::test]
async fn test_local_hbone_capable_destination_uses_tcp() {
    run_request_test(TEST_WORKLOAD_HBONE, "local").await;
}

#[tokio::test]
async fn test_tcp_request_local() {
    run_request_test(TEST_WORKLOAD_TCP, "local").await;
}

#[tokio::test]
async fn test_stats_exist() {
    testapp::with_app(test_config(), async move |app| {
        let metrics = app.metrics().await.unwrap();
        // Only check metrics that are always populated at startup.
        // prometheus-client 0.24.1+ omits empty metric families from output,
        // so counter families with no samples (traffic, xds, dns) won't appear
        // until they are incremented. Those are covered by dedicated tests
        // (test_tcp_connections_metrics, test_dns_metrics, etc).
        assert!(
            metrics.query("istio_build", &Default::default()).is_some(),
            "expected metric istio_build"
        );
        let metric_info = metrics.metric_info();
        // Note: this is referring to the HELP doc line
        // This does NOT have the _total suffix
        // See https://github.com/OpenObservability/OpenMetrics/blob/main/specification/OpenMetrics.md#counter-1
        let stable_metrics = HashSet::from([
            "istio_build",
            "istio_tcp_connections_opened",
            "istio_tcp_connections_closed",
            "istio_tcp_received_bytes",
            "istio_tcp_sent_bytes",
            "process_max_fds",
            "process_open_fds",
        ]);
        {
            for (name, doc) in metric_info {
                if stable_metrics.contains(&*name) {
                    assert!(!doc.contains("unstable"), "{name}: {doc}");
                } else {
                    assert!(doc.contains("unstable"), "{name}: {doc}");
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_dns_metrics() {
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    tokio::spawn(echo.run());
    testapp::with_app(test_config(), async move |app| {
        // Make a valid request that will be forwarded to the upstream resolver.
        _ = app.dns_request("www.google.com.", true, false).await;

        let metrics = app.metrics().await.unwrap();
        assert_eq!(
            metrics.query_sum("istio_dns_requests_total", &Default::default()),
            1,
            "metrics: {}",
            metrics.dump()
        );

        // TODO(nmittler): Remaining require adding a workload for this client (127.0.0.1).
        /*assert_eq!(
            metrics.query_sum("istio_dns_upstream_requests_total", &Default::default()),
            1,
            "metrics: {}",
            metrics.dump()
        );
        assert_eq!(
            metrics.query_sum("istio_dns_upstream_failures_total", &Default::default()),
            0,
            "metrics: {}",
            metrics.dump()
        );
        assert!(
            !metrics.query("istio_dns_upstream_request_duration_seconds", &Default::default()).unwrap().is_empty(),
            "metrics: {}",
            metrics.dump()
        );*/
    })
    .await;
}

#[tokio::test]
async fn test_tcp_connections_metrics() {
    // Test a round trip outbound call (via socks5)
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let echo_addr = echo.address();
    tokio::spawn(echo.run());
    testapp::with_app(test_config(), async move |app| {
        let dst = helpers::with_ip(echo_addr, TEST_WORKLOAD_TCP.parse().unwrap());
        let mut stream = app
            .socks5_connect(
                DestinationAddr::Ip(dst),
                TEST_WORKLOAD_SOURCE.parse().unwrap(),
            )
            .await;
        read_write_stream(&mut stream).await;

        // We should have 1 open connection but 0 closed connections
        let metrics = app.metrics().await.unwrap();
        assert_eq!(
            metrics.query_sum("istio_tcp_connections_opened_total", &Default::default()),
            1,
            "metrics: {}",
            metrics.dump()
        );
        assert_eq!(
            metrics.query_sum("istio_tcp_connections_closed_total", &Default::default()),
            0,
            "metrics: {}",
            metrics.dump()
        );

        // Drop the connection...
        drop(stream);

        // Eventually we should also have 1 closed connection
        assert_eventually(
            Duration::from_secs(2),
            || async {
                app.metrics()
                    .await
                    .unwrap()
                    .query_sum("istio_tcp_connections_opened_total", &Default::default())
            },
            1,
        )
        .await;
        assert_eventually(
            Duration::from_secs(2),
            || async {
                app.metrics()
                    .await
                    .unwrap()
                    .query_sum("istio_tcp_connections_closed_total", &Default::default())
            },
            1,
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn test_tcp_bytes_metrics() {
    let echo = tcp::TestServer::new(tcp::Mode::ReadWrite, 0).await;
    let echo_addr = echo.address();
    tokio::spawn(echo.run());
    let cfg = test_config();
    testapp::with_app(cfg, async move |app| {
        let dst = helpers::with_ip(echo_addr, TEST_WORKLOAD_TCP.parse().unwrap());
        let mut stream = app
            .socks5_connect(
                DestinationAddr::Ip(dst),
                TEST_WORKLOAD_SOURCE.parse().unwrap(),
            )
            .await;
        let size = read_write_stream(&mut stream).await as u64;
        drop(stream);

        // Verify the bytes sent and received counters are correct
        assert_eventually(
            Duration::from_secs(2),
            || async {
                app.metrics()
                    .await
                    .unwrap()
                    .query_sum("istio_tcp_received_bytes_total", &Default::default())
            },
            size,
        )
        .await;
        assert_eventually(
            Duration::from_secs(2),
            || async {
                app.metrics()
                    .await
                    .unwrap()
                    .query_sum("istio_tcp_sent_bytes_total", &Default::default())
            },
            size,
        )
        .await;
    })
    .await;
}

async fn read_write_stream(stream: &mut TcpStream) -> usize {
    const BODY: &[u8] = b"hello world";
    stream.write_all(BODY).await.unwrap();
    let mut buf: [u8; BODY.len()] = [0; BODY.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(BODY, buf);
    BODY.len()
}

/// admin_shutdown triggers a shutdown - from the admin server
async fn admin_shutdown(addr: SocketAddr) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost:{}/quitquitquit", addr.port()))
        .header("content-type", "application/json")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let client =
        ::hyper_util::client::legacy::Client::builder(::hyper_util::rt::TokioExecutor::new())
            .build_http();
    let resp = client.request(req).await.expect("admin shutdown request");
    assert_eq!(resp.status(), hyper::StatusCode::OK);
}
