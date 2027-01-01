//! The node server over mutual TLS (`serving_tls`): a client certificate of
//! the group `system:masters` is served; no certificate, a user's, a node's,
//! a certificate of another CA and plaintext are refused.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use rusternetes_kubelet::serving_tls::ServingTls;

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    Ca {
        cert: p.self_signed(&key).unwrap(),
        key,
    }
}

fn leaf(ca: &Ca, cn: &str, group: &str, server: bool) -> (String, String) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.distinguished_name.push(DnType::OrganizationName, group);
    if server {
        p.subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    }
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    (
        p.signed_by(&key, &ca.cert, &ca.key).unwrap().pem(),
        key.serialize_pem(),
    )
}

async fn serve(cluster: &Ca, dir: &std::path::Path) -> std::net::SocketAddr {
    let (c, k) = leaf(cluster, "system:node:worker", "system:nodes", true);
    std::fs::write(dir.join("node.crt"), c).unwrap();
    std::fs::write(dir.join("node.key"), k).unwrap();
    std::fs::write(dir.join("ca.crt"), cluster.cert.pem()).unwrap();
    let t = ServingTls {
        cert_file: dir.join("node.crt").display().to_string(),
        key_file: dir.join("node.key").display().to_string(),
        client_ca_file: dir.join("ca.crt").display().to_string(),
    };
    let cfg = t.server_config().unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(l, axum_server::tls_rustls::RustlsConfig::from_config(cfg))
            .serve(app.into_make_service())
            .await
            .unwrap()
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    addr
}

fn client(cluster: &Ca, id: Option<(String, String)>) -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut b = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(
            reqwest::Certificate::from_pem(cluster.cert.pem().as_bytes()).unwrap(),
        )
        .timeout(std::time::Duration::from_secs(3));
    if let Some((c, k)) = id {
        b = b.identity(reqwest::Identity::from_pem(format!("{c}{k}").as_bytes()).unwrap());
    }
    b.build().unwrap()
}

#[tokio::test]
async fn only_an_admin_certificate_reaches_the_node_server() {
    let cluster = ca("cluster CA");
    let other = ca("another CA");
    let dir = tempfile::tempdir().unwrap();
    let addr = serve(&cluster, dir.path()).await;
    let url = format!("https://{addr}/healthz");

    let admin = leaf(&cluster, "rusternetes-apiserver", "system:masters", false);
    let answer = client(&cluster, Some(admin)).get(&url).send().await;
    assert_eq!(answer.unwrap().text().await.unwrap(), "ok");

    let refused = [
        ("no certificate", None),
        (
            "a user",
            Some(leaf(&cluster, "system:masters", "developers", false)),
        ),
        (
            "a node",
            Some(leaf(&cluster, "system:node:other", "system:nodes", false)),
        ),
        (
            "an admin of another CA",
            Some(leaf(
                &other,
                "rusternetes-apiserver",
                "system:masters",
                false,
            )),
        ),
    ];
    for (who, id) in refused {
        let answer = client(&cluster, id).get(&url).send().await;
        assert!(answer.is_err(), "{who}");
    }
    let plain = reqwest::get(format!("http://{addr}/healthz")).await;
    assert!(!plain.is_ok_and(|r| r.status().is_success()), "plain HTTP");
}
