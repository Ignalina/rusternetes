//! **Per-node limits on the served store** (feature `authz`): the
//! Kubernetes NodeRestriction admission plugin and Node authorizer, enforced
//! where a Rusternetes kubelet writes — the store itself.
//!
//! A worker's kubelet talks to the control plane's store directly (etcd v3
//! over mutual TLS), not through an API server, so the API server's
//! authorization never sees its writes. With [`NodeAuthz`] set in
//! [`super::ServeOptions::node_authz`], every request is checked against the
//! identity in the client certificate the TLS layer already verified:
//!
//! * `CN=system:node:<node>` is **that node**, and gets only what a kubelet
//!   needs (below);
//! * a certificate of the group `O=system:masters` is the **control plane**
//!   (API server, the operator's admin) and keeps full access;
//! * any other certificate from the cluster CA is refused.
//!
//! A node certificate is also refused when it has expired (an open HTTP/2
//! connection outlives the handshake's validity check, so it is checked on
//! every request), and when the node was **revoked**: the ConfigMap
//! [`NodeAuthz::revoked_key`] (`kube-system/tunnr-revoked-nodes`) maps a node
//! name to a Unix time, and a certificate for that node issued (`notBefore`)
//! before that time is refused. It lives in the store, so it holds on every
//! replica that serves the store.
//!
//! What a node may **write** — the keys the Rusternetes kubelet writes,
//! traced from its source (crates/kubelet: kubelet.rs, runtime.rs,
//! csi/plugins.rs):
//!
//! | key | how | rule |
//! |---|---|---|
//! | `/registry/nodes/<self>` | create, update (status, heartbeat) | own only; labels under `node-restriction.kubernetes.io/` and `node-role.kubernetes.io/` may not be added or changed |
//! | `/registry/leases/kube-node-lease/<self>` | create, update | own only |
//! | `/registry/csinodes/<self>` | create, update | own only |
//! | `/registry/metrics.k8s.io/nodes/<self>` | create, update | own only |
//! | `/registry/pods/<ns>/<name>` | update (status), delete (after termination) | the stored pod and the new one both bound to `<self>` (`spec.nodeName`); no create |
//!
//! | `/tunnr-disk/nodes/<self>/…` | create, update, delete | own only: the disks and NVMe pools its scan sees |
//! | `/tunnr-disk/disks/<disk>` | create, update, delete | the record names `<self>` as the disk's node; taking a disk another node held (a drive moved into this box) needs a HIGHER generation; delete only its own |
//! | `/tunnr-disk/volumes/<volume>` | update, delete | the control plane creates it; a node may set `owner` to itself (ownership before mount), `state`, `disk`, `halves`, `generation` (never lower) while the volume's `node` is `<self>` or the volume's disk is reported by `<self>`; `volume`, `bytes`, `fs`, `mode` and `encrypted` never change; delete only in state `deleting` |
//! | `/tunnr-disk-keys/<volume>` | never | an encrypted volume's data key, wrapped by the cluster key and sealed to ONE node: written by the control plane only |
//! | `/registry/disks_tunnr_io_tunnrdisks/…`, `…_tunnrvolumes/…` | never | tunnr-disk's read-only Kubernetes views: a node writes them only through the API server (its Node authorizer: TunnrDisks named `<node>.<…>`, the status of TunnrVolumes labelled for it); nothing here grants them, so they stay refused like every key not in this table |
//!
//! Nothing else: no other node's objects, no pods bound elsewhere or not
//! bound, no range deletes, no leases (etcd leases: the kubelet uses none),
//! no compaction. The kubelet also creates the `kube-node-lease` namespace
//! when it is missing; the control plane makes it at start, so that create
//! is refused (the kubelet ignores a failed create).
//!
//! What a node may **read** — again the kubelet's own list:
//!
//! * lists and watches (a range) only inside `/registry/pods/`,
//!   `/registry/services/`, `/registry/nodes/`, `/registry/volumeattachments/`,
//!   `/registry/persistentvolumes/`, `/registry/persistentvolumeclaims/`,
//!   `/registry/csidrivers/`, `/registry/csinodes/`, `/registry/runtimeclasses/`, and tunnr-disk's
//!   records under `/tunnr-disk/` (which never reaches `/tunnr-disk-keys/`:
//!   `-` sorts before `/`); a paginated list that
//!   runs past its prefix (etcd's "from key", range end `\0`) is clamped to it;
//! * single keys in those, plus `/registry/serviceaccounts/`,
//!   `/registry/namespaces/`, its own Lease and node metrics, and the
//!   revision probes (`/`, `/registry/`);
//! * a **Secret or ConfigMap** only when a pod bound to the node refers to it
//!   (volumes incl. projected and CSI secret refs, env, envFrom,
//!   imagePullSecrets, and the `<serviceaccount>-token` Secret of the pod's
//!   service account) — the Node authorizer's graph, looked up in the store
//!   at read time;
//! * a **volume key** `/tunnr-disk-keys/<volume>` only when the stored record
//!   names the node in its `node` field (the control plane sealed it to that
//!   node); never as a list, never a missing one.
//!
//! Pods, Services and Nodes stay readable cluster-wide, as with the Node
//! authorizer: the kubelet watches every pod and keeps its own (by
//! `spec.nodeName`), resolves Service names for env and DNS, and reads other
//! nodes for pod tokens. Everything else (RBAC, Deployments, other leases,
//! other ConfigMaps and Secrets, …) is refused.
//!
//! Every check happens on the replica that answers the request, before the
//! write, against that replica's view of the store; a transaction is checked
//! op by op in both branches. A pod's binding (`spec.nodeName`) never changes
//! once set, so the read-then-write window cannot rebind a pod in between.

/// Node limits on the served store. See the module docs.
#[derive(Clone, Debug)]
pub struct NodeAuthz {
    /// The deny list: a ConfigMap's store key whose `data` maps a node name
    /// to a Unix time; that node's certificates issued before it are refused.
    pub revoked_key: String,
}

/// The default deny list: ConfigMap `kube-system/tunnr-revoked-nodes`.
pub const REVOKED_KEY: &str = "/registry/configmaps/kube-system/tunnr-revoked-nodes";

impl Default for NodeAuthz {
    fn default() -> Self {
        NodeAuthz {
            revoked_key: REVOKED_KEY.into(),
        }
    }
}

/// Who a client certificate is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// The control plane (`O=system:masters`): full access. Its CN.
    ControlPlane(String),
    /// A node (`CN=system:node:<name>`).
    Node(NodeCert),
}

/// A node certificate's name and validity (Unix seconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCert {
    pub name: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// One request, as far as the check needs it.
#[derive(Clone, Copy, Debug)]
pub enum Access<'a> {
    /// A range read or a watch: `key`, etcd `range_end` (empty: one key).
    Read { key: &'a [u8], range_end: &'a [u8] },
    /// A put of `value` at `key`.
    Put { key: &'a [u8], value: &'a [u8] },
    /// A delete of `key` .. `range_end`.
    Delete { key: &'a [u8], range_end: &'a [u8] },
    /// Lease grant, revoke or keepalive.
    LeaseWrite,
    /// Compaction.
    Compact,
}

#[cfg(feature = "authz")]
pub use imp::*;

#[cfg(feature = "authz")]
mod imp {
    use super::*;
    use crate::Store;
    use serde_json::Value;
    use std::sync::Mutex;

    /// Lists and watches a node may make (a range inside one of these).
    const LIST_PREFIXES: &[&str] = &[
        "/registry/pods/",
        "/registry/services/",
        "/registry/nodes/",
        "/registry/volumeattachments/",
        "/registry/persistentvolumes/",
        "/registry/persistentvolumeclaims/",
        "/registry/csidrivers/",
        "/registry/csinodes/",
        "/registry/runtimeclasses/",
        "/tunnr-disk/",
    ];
    /// Single keys a node may read besides those (secrets and configmaps by
    /// reference, its own lease and metrics: see `read_one`).
    const GET_PREFIXES: &[&str] = &["/registry/serviceaccounts/", "/registry/namespaces/"];
    /// tunnr-disk's volume keys: one key, read only by the node it is sealed to.
    const KEYS_PREFIX: &str = "/tunnr-disk-keys/";
    /// Labels a node may not set or change on its own Node.
    const RESTRICTED_LABELS: &[&str] = &["node-restriction.kubernetes.io/", "node-role.kubernetes.io/"];

    /// The group that may do everything in a cluster.
    const ADMIN_GROUP: &str = "system:masters";

    /// The identity in a client certificate (DER).
    pub fn identity(der: &[u8]) -> Result<Identity, String> {
        let (_, c) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("client certificate: {e}"))?;
        let cn = c
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("")
            .to_string();
        match cn.strip_prefix("system:node:") {
            Some(name) if !name.is_empty() => Ok(Identity::Node(NodeCert {
                name: name.to_string(),
                not_before: c.validity().not_before.timestamp(),
                not_after: c.validity().not_after.timestamp(),
            })),
            Some(_) => Err("a node certificate without a node name".into()),
            None if c.subject().iter_organization().any(|o| o.as_str() == Ok(ADMIN_GROUP)) => Ok(Identity::ControlPlane(cn)),
            None => Err(format!("{cn:?} is neither a node nor of the group {ADMIN_GROUP}")),
        }
    }

    /// The checker: the rules plus a cache of the parsed deny list.
    #[derive(Debug)]
    pub struct Checker {
        cfg: NodeAuthz,
        /// (mod revision of the deny list, node → revoked at).
        revoked: Mutex<(i64, Vec<(String, i64)>)>,
    }

    fn prefix_end(p: &[u8]) -> Vec<u8> {
        let mut e = p.to_vec();
        while let Some(last) = e.pop() {
            if last < 0xff {
                e.push(last + 1);
                return e;
            }
        }
        vec![0]
    }

    fn json(v: &[u8]) -> Option<Value> {
        serde_json::from_slice(v).ok()
    }

    fn node_name_of(pod: &Value) -> Option<&str> {
        pod.pointer("/spec/nodeName").and_then(Value::as_str)
    }

    /// Secrets and ConfigMaps a pod spec refers to.
    fn refs(v: &Value, secrets: &mut Vec<String>, cms: &mut Vec<String>) {
        let name = |o: &Value| o.get("name").and_then(Value::as_str).map(str::to_string);
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    match k.as_str() {
                        "secretName" => secrets.extend(x.as_str().map(str::to_string)),
                        "secretKeyRef" | "secretRef" | "nodePublishSecretRef" | "secret" => secrets.extend(name(x)),
                        "configMapKeyRef" | "configMapRef" | "configMap" => cms.extend(name(x)),
                        "imagePullSecrets" => {
                            if let Some(a) = x.as_array() {
                                secrets.extend(a.iter().filter_map(name));
                            }
                        }
                        _ => {}
                    }
                    refs(x, secrets, cms);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| refs(x, secrets, cms)),
            _ => {}
        }
    }

    fn deny(why: impl std::fmt::Display) -> Result<Option<Vec<u8>>, String> {
        Err(why.to_string())
    }

    impl Checker {
        pub fn new(cfg: NodeAuthz) -> Self {
            Checker {
                cfg,
                revoked: Mutex::new((-1, Vec::new())),
            }
        }

        /// When `node` was revoked (Unix seconds), if it was.
        fn revoked_at(&self, store: &Store, node: &str) -> Option<i64> {
            let kv = store.get(self.cfg.revoked_key.as_bytes())?;
            let mut c = self.revoked.lock().unwrap_or_else(|p| p.into_inner());
            if c.0 != kv.mod_rev {
                let list = json(&kv.value)
                    .and_then(|v| v.get("data").cloned())
                    .and_then(|d| d.as_object().cloned())
                    .map(|m| {
                        m.into_iter()
                            .filter_map(|(k, v)| Some((k, v.as_str()?.trim().parse::<i64>().ok()?)))
                            .collect()
                    })
                    .unwrap_or_default();
                *c = (kv.mod_rev, list);
            }
            c.1.iter().find(|(n, _)| n == node).map(|(_, t)| *t)
        }

        /// The certificate itself: not expired, not revoked.
        pub fn admit(&self, store: &Store, node: &NodeCert, now: i64) -> Result<(), String> {
            if now > node.not_after {
                return Err(format!("the certificate of node {} expired {} s ago", node.name, now - node.not_after));
            }
            if let Some(t) = self.revoked_at(store, &node.name) {
                if node.not_before < t {
                    return Err(format!("node {} was revoked (certificates issued before {t})", node.name));
                }
            }
            Ok(())
        }

        /// May `node` do `access`? `Ok(Some(end))`: yes, a read clamped to
        /// the range end `end`; `Ok(None)`: yes, as asked.
        pub fn check(&self, store: &Store, node: &NodeCert, access: Access<'_>) -> Result<Option<Vec<u8>>, String> {
            let n = node.name.as_str();
            match access {
                Access::Read { key, range_end: [] } => self.read_one(store, n, key),
                Access::Read { key, range_end } => {
                    for p in LIST_PREFIXES {
                        let p = p.as_bytes();
                        if !key.starts_with(p) {
                            continue;
                        }
                        let end = prefix_end(p);
                        if range_end == [0] || range_end > &end[..] {
                            return Ok(Some(end));
                        }
                        return Ok(None);
                    }
                    deny(format_args!("node {n} may not list {}", String::from_utf8_lossy(key)))
                }
                Access::Put { key, value } => self.write(store, n, key, Some(value)),
                Access::Delete { key, range_end: [] } => self.write(store, n, key, None),
                Access::Delete { key, .. } => deny(format_args!("node {n} may not delete a range at {}", String::from_utf8_lossy(key))),
                Access::LeaseWrite => deny(format_args!("node {n} may not grant, revoke or keep alive leases")),
                Access::Compact => deny(format_args!("node {n} may not compact")),
            }
        }

        fn read_one(&self, store: &Store, n: &str, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
            let k = String::from_utf8_lossy(key);
            if k == "/" || k == "/registry/" {
                return Ok(None);
            }
            if LIST_PREFIXES.iter().chain(GET_PREFIXES).any(|p| k.starts_with(p)) {
                return Ok(None);
            }
            if k == format!("/registry/leases/kube-node-lease/{n}") || k == format!("/registry/metrics.k8s.io/nodes/{n}") {
                return Ok(None);
            }
            if let Some(vol) = k.strip_prefix(KEYS_PREFIX) {
                let sealed_to = store.get(key).and_then(|kv| json(&kv.value)).and_then(|v| str_of(&v, "node").map(str::to_string));
                if !vol.is_empty() && !vol.contains('/') && sealed_to.as_deref() == Some(n) {
                    return Ok(None);
                }
                return deny(format_args!("node {n} may not read the key of volume {vol}: it is sealed to {}", sealed_to.as_deref().unwrap_or("no node")));
            }
            for (kind, plural) in [("secret", "secrets"), ("configmap", "configmaps")] {
                let Some(rest) = k.strip_prefix(&format!("/registry/{plural}/")) else { continue };
                let Some((ns, name)) = rest.split_once('/') else { break };
                if self.referenced(store, n, ns, name, kind == "secret") {
                    return Ok(None);
                }
                return deny(format_args!("node {n} may not read {kind} {ns}/{name}: no pod bound to it refers to it"));
            }
            deny(format_args!("node {n} may not read {k}"))
        }

        /// Does a pod bound to `n` in `ns` refer to that Secret (or ConfigMap)?
        fn referenced(&self, store: &Store, n: &str, ns: &str, name: &str, secret: bool) -> bool {
            store.list(format!("/registry/pods/{ns}/")).iter().any(|(_, kv)| {
                let Some(pod) = json(&kv.value) else { return false };
                if node_name_of(&pod) != Some(n) {
                    return false;
                }
                let (mut s, mut c) = (Vec::new(), Vec::new());
                if let Some(spec) = pod.get("spec") {
                    refs(spec, &mut s, &mut c);
                    let sa = spec
                        .get("serviceAccountName")
                        .or_else(|| spec.get("serviceAccount"))
                        .and_then(Value::as_str)
                        .unwrap_or("default");
                    s.push(format!("{sa}-token"));
                }
                if secret { s.iter().any(|x| x == name) } else { c.iter().any(|x| x == name) }
            })
        }

        /// A put (`Some(value)`) or a single-key delete (`None`) at `key`.
        fn write(&self, store: &Store, n: &str, key: &[u8], value: Option<&[u8]>) -> Result<Option<Vec<u8>>, String> {
            let k = String::from_utf8_lossy(key);
            let own = [
                format!("/registry/leases/kube-node-lease/{n}"),
                format!("/registry/csinodes/{n}"),
                format!("/registry/metrics.k8s.io/nodes/{n}"),
            ];
            if value.is_some() && own.iter().any(|o| *o == k) {
                return Ok(None);
            }
            if k == format!("/registry/nodes/{n}") {
                let Some(value) = value else {
                    return deny(format_args!("node {n} may not delete its Node"));
                };
                let new = json(value).ok_or("the Node is not JSON")?;
                let old = store.get(key).and_then(|kv| json(&kv.value));
                let restricted = |v: Option<&Value>| -> Vec<(String, Value)> {
                    v.and_then(|v| v.pointer("/metadata/labels"))
                        .and_then(Value::as_object)
                        .map(|m| {
                            m.iter()
                                .filter(|(l, _)| RESTRICTED_LABELS.iter().any(|p| l.starts_with(p)))
                                .map(|(l, v)| (l.clone(), v.clone()))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                // Adding or changing one is refused; dropping one is not (the
                // kubelet re-registers with a fresh object, and losing a
                // label only keeps workloads away).
                let had = restricted(old.as_ref());
                if restricted(Some(&new)).iter().any(|l| !had.contains(l)) {
                    return deny(format_args!("node {n} may not set labels under {}", RESTRICTED_LABELS.join(" or ")));
                }
                return Ok(None);
            }
            if let Some(rest) = k.strip_prefix("/registry/pods/") {
                if rest.split('/').count() != 2 {
                    return deny(format_args!("node {n} may not write {k}"));
                }
                let Some(old) = store.get(key) else {
                    return deny(format_args!("node {n} may not create pods ({k})"));
                };
                let bound = json(&old.value).as_ref().and_then(node_name_of).map(str::to_string);
                if bound.as_deref() != Some(n) {
                    return deny(format_args!("node {n} may not write pod {rest}: it is bound to {}", bound.as_deref().unwrap_or("no node")));
                }
                if let Some(value) = value {
                    let new = json(value).ok_or("the pod is not JSON")?;
                    if node_name_of(&new) != Some(n) {
                        return deny(format_args!("node {n} may not rebind pod {rest}"));
                    }
                }
                return Ok(None);
            }
            if let Some(rest) = k.strip_prefix("/tunnr-disk/") {
                return disk_write(store, n, key, rest, value);
            }
            deny(format_args!("node {n} may not write {k}"))
        }
    }

    fn str_of<'a>(v: &'a Value, f: &str) -> Option<&'a str> {
        v.get(f).and_then(Value::as_str)
    }

    fn gen_of(v: &Value) -> u64 {
        v.get("generation").and_then(Value::as_u64).unwrap_or(0)
    }

    /// tunnr-disk's records (the table in the module doc).
    fn disk_write(store: &Store, n: &str, key: &[u8], rest: &str, value: Option<&[u8]>) -> Result<Option<Vec<u8>>, String> {
        let old = store.get(key).and_then(|kv| json(&kv.value));
        let new = match value {
            Some(v) => Some(json(v).ok_or("a tunnr-disk record is not JSON")?),
            None => None,
        };
        if let Some(own) = rest.strip_prefix("nodes/") {
            if own.split('/').next() == Some(n) {
                return Ok(None);
            }
            return deny(format_args!("node {n} may not write another node's tunnr-disk report {rest}"));
        }
        if let Some(id) = rest.strip_prefix("disks/") {
            if id.is_empty() || id.contains('/') {
                return deny(format_args!("node {n} may not write {rest}"));
            }
            let old_node = old.as_ref().and_then(|o| str_of(o, "node"));
            return match new {
                None if old_node == Some(n) || old.is_none() => Ok(None),
                None => deny(format_args!("node {n} may not delete disk {id}: it is on {}", old_node.unwrap_or("?"))),
                Some(v) => {
                    if str_of(&v, "node") != Some(n) {
                        return deny(format_args!("node {n} may only record disk {id} as its own"));
                    }
                    match &old {
                        Some(o) if old_node != Some(n) && gen_of(&v) <= gen_of(o) => {
                            deny(format_args!("node {n} may take disk {id} from {} only with a higher generation (has {}, needs > {})", old_node.unwrap_or("?"), gen_of(&v), gen_of(o)))
                        }
                        Some(o) if gen_of(&v) < gen_of(o) => deny(format_args!("node {n} may not lower disk {id}'s generation")),
                        _ => Ok(None),
                    }
                }
            };
        }
        if let Some(vol) = rest.strip_prefix("volumes/") {
            let Some(o) = old else {
                return deny(format_args!("node {n} may not create volume {vol}: the control plane does"));
            };
            let here = |v: &Value| -> bool {
                if str_of(v, "node") == Some(n) {
                    return true;
                }
                let disks: Vec<&str> = str_of(v, "disk").into_iter().chain(v.get("halves").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)).collect();
                !disks.is_empty() && disks.iter().all(|d| store.get(format!("/tunnr-disk/disks/{d}").as_bytes()).and_then(|kv| json(&kv.value)).as_ref().and_then(|r| str_of(r, "node")) == Some(n))
            };
            if !here(&o) {
                return deny(format_args!("node {n} may not write volume {vol}: it lives on {}", str_of(&o, "node").unwrap_or("?")));
            }
            let Some(v) = new else {
                if str_of(&o, "state") == Some("deleting") {
                    return Ok(None);
                }
                return deny(format_args!("node {n} may delete volume {vol} only once it is deleting"));
            };
            for f in ["volume", "bytes", "fs", "mode", "encrypted"] {
                // `encrypted` absent = false (records from before volume keys).
                let get = |x: &Value| x.get(f).cloned().or_else(|| (f == "encrypted").then_some(Value::Bool(false)));
                if get(&o) != get(&v) {
                    return deny(format_args!("node {n} may not change volume {vol}'s {f}"));
                }
            }
            if gen_of(&v) < gen_of(&o) {
                return deny(format_args!("node {n} may not lower volume {vol}'s generation"));
            }
            if let Some(owner) = str_of(&v, "owner") {
                if owner != n {
                    return deny(format_args!("node {n} may write volume {vol} only as its owner (owner {owner})"));
                }
            }
            if str_of(&v, "node") != Some(n) && str_of(&v, "node") != str_of(&o, "node") {
                return deny(format_args!("node {n} may move volume {vol} only to itself"));
            }
            return Ok(None);
        }
        deny(format_args!("node {n} may not write /tunnr-disk/{rest}"))
    }
}
