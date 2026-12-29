// Copyright 2026 The Kruise Authors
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

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::strng::Strng;

// Reserve the benchmarking prefix 198.18.0.0/15, excluding both endpoints.
const BASE: u32 = Ipv4Addr::new(198, 18, 0, 0).to_bits();
const LIMIT: u32 = (1 << 17) - 1;

/// Immutable after startup. DNS and TCP use the same mapping for this Pod.
pub(crate) struct FakeIpTable {
    by_name: HashMap<Strng, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, Strng>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Snapshot {
    // Never give an address to a second name, even after a name is removed.
    next: u32,
    addresses: HashMap<Strng, Ipv4Addr>,
}

impl FakeIpTable {
    pub(crate) fn contains(ip: IpAddr) -> bool {
        matches!(ip.to_canonical(), IpAddr::V4(v4) if v4.to_bits() & !LIMIT == BASE)
    }

    // Hickory supplies a LowerName for incoming questions.
    pub(crate) fn lookup(&self, name: &str) -> Option<Ipv4Addr> {
        self.by_name
            .get(name.strip_suffix('.').unwrap_or(name))
            .copied()
    }

    pub(crate) fn hostname(&self, ip: IpAddr) -> Option<Strng> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.by_ip.get(&v4).cloned(),
            IpAddr::V6(_) => None,
        }
    }

    pub(crate) fn load(dir: &Path, domains: &[String], cluster_domain: &str) -> io::Result<Self> {
        let path = dir.join("fake-ip.json");
        let saved: Snapshot = match fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == ErrorKind::NotFound => Snapshot {
                next: 1,
                addresses: HashMap::new(),
            },
            Err(e) => return Err(e),
        };
        if !(1..=LIMIT).contains(&saved.next) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid fake IP cursor",
            ));
        }

        let mut by_ip = HashMap::with_capacity(domains.len());
        for (name, &addr) in &saved.addresses {
            if !(BASE + 1..BASE + saved.next).contains(&addr.to_bits())
                || by_ip.insert(addr, name.clone()).is_some()
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "inconsistent fake IP mapping",
                ));
            }
        }

        let cluster = cluster_domain.trim_end_matches('.').to_ascii_lowercase();
        let suffix = format!(".{cluster}");
        let mut current = Snapshot {
            next: saved.next,
            addresses: HashMap::with_capacity(domains.len()),
        };
        for raw in domains {
            let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
            if !name.contains('.')
                || name.ends_with('.')
                || name.contains('_')
                || rustls::pki_types::DnsName::try_from(name.as_str()).is_err()
                || name == cluster
                || name.ends_with(&suffix)
                || name.ends_with(".svc")
                || name.ends_with(".localhost")
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("expected an exact external hostname, got {raw:?}"),
                ));
            }
            let name = Strng::from(name);
            if current.addresses.contains_key(&name) {
                continue;
            }
            let addr = if let Some(&addr) = saved.addresses.get(&name) {
                addr
            } else {
                if current.next == LIMIT {
                    return Err(io::Error::other("fake IP pool exhausted"));
                }
                let addr = Ipv4Addr::from_bits(BASE + current.next);
                current.next += 1;
                by_ip.insert(addr, name.clone());
                addr
            };
            current.addresses.insert(name, addr);
        }

        if saved.addresses != current.addresses {
            by_ip.retain(|_, name| current.addresses.contains_key(name));
            fs::create_dir_all(dir)?;
            let temp = dir.join("fake-ip.json.tmp");
            let mut file = File::create(&temp)?;
            file.write_all(&serde_json::to_vec(&current)?)?;
            file.sync_all()?;
            fs::rename(temp, path)?;
            File::open(dir)?.sync_all()?;
        }
        Ok(Self {
            by_name: current.addresses,
            by_ip,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(domains: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let names = domains.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Self::load(dir.path(), &names, "cluster.local").unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_assignments_without_recycling_removed_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let load = |names: &[&str]| {
            let names = names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            FakeIpTable::load(dir.path(), &names, "cluster.local").unwrap()
        };
        let first = load(&["DB.EXAMPLE.com.", "redis.example.com", "db.example.com"]);
        let db = first.lookup("db.example.com.").unwrap();
        let redis = first.lookup("redis.example.com").unwrap();
        assert_ne!(db, redis);
        assert_eq!(first.hostname(db.into()).as_deref(), Some("db.example.com"));
        assert_eq!(
            first.hostname(db.to_ipv6_mapped().into()),
            first.hostname(db.into())
        );
        assert!(FakeIpTable::contains(db.to_ipv6_mapped().into()));
        assert!(!FakeIpTable::contains("198.20.0.1".parse().unwrap()));
        assert!(first.lookup("db.example.com.evil").is_none());

        let reopened = load(&["redis.example.com", "db.example.com"]);
        assert_eq!(reopened.lookup("db.example.com"), Some(db));
        assert_eq!(reopened.lookup("redis.example.com"), Some(redis));
        let after_delete = load(&["db.example.com"]);
        assert!(after_delete.hostname(redis.into()).is_none());
        let after_restart = load(&["queue.example.com", "db.example.com"]);
        assert_eq!(after_restart.lookup("db.example.com"), Some(db));
        assert_ne!(after_restart.lookup("queue.example.com").unwrap(), redis);
        assert!(after_restart.hostname(redis.into()).is_none());
    }

    #[test]
    fn rejects_invalid_or_cluster_names_and_damaged_state() {
        let dir = tempfile::tempdir().unwrap();
        let load = |name: &str| FakeIpTable::load(dir.path(), &[name.into()], "cluster.local");
        for bad in [
            "",
            "db",
            "*",
            "*.example.com",
            "db..net",
            "db.example.com..",
            "-x.test",
            "db_host.example",
            "db.example:8080",
            "db/host.net",
            "127.0.0.1",
            "::1",
            "svc.cluster.local.",
            "CLUSTER.LOCAL",
            "db.ns.svc",
            "x.localhost",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        let path = dir.path().join("fake-ip.json");
        assert!(!path.exists());
        fs::write(&path, b"{").unwrap();
        assert!(load("ok.test").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{");
        for invalid in [
            r#"{"next":1,"addresses":{"removed.test":"198.18.0.1"}}"#,
            r#"{"next":2,"addresses":{"a.test":"198.18.0.1","b.test":"198.18.0.1"}}"#,
            r#"{"next":131071,"addresses":{}}"#,
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(load("ok.test").is_err(), "{invalid}");
            assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
        }
    }
}
