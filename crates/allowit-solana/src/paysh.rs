//! Read-only source of pay.sh listings for the marketplace. The registry's production x402
//! listings are for Solana Mainnet. Use the seller's live challenge to verify payment terms.
use allowit_core::{
    transport::{
        http::{HttpClient, Method, Request},
        rpc::Options,
    },
    vendor::{
        error::{Error, Result},
        paid_service::{
            AccessKind, CatalogAccess, CatalogEntry, CatalogSource, MAX_QUERY_BYTES, resource_url,
        },
    },
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const ID: &str = "pay.sh";
const INDEX: &str = "https://pay.sh/api/catalog";
// Use the published detail origin instead of trusting the index's base_url.
const DETAILS: &str = "https://storage.googleapis.com/pay-skills/v1/providers";
pub(crate) const MAINNET: &str = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const MAX_DOCUMENT_BYTES: usize = 8 << 20;
const MAX_PROVIDERS: usize = 256;
const MAX_ENDPOINTS: usize = 512;
const MAX_ENTRIES: usize = 4096;
const READ_TIMEOUT: Duration = Duration::from_secs(120);

/// A provider found in the public index. The caller chooses which details to load.
#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Provider {
    fqn: String,
    title: String,
    description: String,
    #[serde(default)]
    use_case: String,
    category: String,
    service_url: String,
}

impl Provider {
    pub fn id(&self) -> &str {
        &self.fqn
    }

    fn matches(&self, query: &str) -> bool {
        let text = format!(
            "{} {} {} {} {}",
            self.fqn, self.title, self.description, self.use_case, self.category
        )
        .to_lowercase();
        query.split_whitespace().all(|word| text.contains(word))
    }
}

#[derive(Deserialize)]
struct Index {
    version: u64,
    providers: Vec<Value>,
}

#[derive(Deserialize)]
struct Detail {
    fqn: String,
    service_url: String,
    endpoints: Vec<Value>,
}

#[derive(Deserialize)]
struct Endpoint {
    method: String,
    path: String,
    description: String,
    #[serde(default)]
    protocol: Vec<String>,
    #[serde(default)]
    probe_status: String,
}

/// The rail's pay.sh catalog source. Fetches only the public index and provider documents.
pub struct Source(HttpClient);

impl Source {
    pub fn new() -> Result<Self> {
        HttpClient::new(Options {
            timeout: Duration::from_secs(10),
            max_response_bytes: MAX_DOCUMENT_BYTES,
            no_proxy: true,
            connect_timeout: Some(Duration::from_secs(5)),
        })
        .map(Self)
        .map_err(|_| Error::config("Cannot initialize the pay.sh catalog transport"))
    }

    /// Search provider names, descriptions, use cases and categories. An empty query lists all.
    pub fn providers(&self, query: &str) -> Result<Vec<Provider>> {
        if query.len() > MAX_QUERY_BYTES || query.chars().any(char::is_control) {
            return Err(Error::usage("The pay.sh catalog search text is invalid"));
        }
        let index: Index = decode(&self.get(INDEX, None)?)?;
        Ok(index.search(query)?.0)
    }

    /// Read a provider's endpoint listings and convert its x402 offers to Core marketplace entries.
    pub fn offers(&self, provider: &Provider) -> Result<Vec<CatalogEntry>> {
        if !valid_fqn(provider.id()) {
            return Err(Error::usage("The pay.sh provider ID is invalid"));
        }
        let url = detail_url(provider);
        provider.offers(decode(&self.get(&url, None)?)?, &url)
    }

    fn get(&self, url: &str, deadline: Option<Instant>) -> Result<Vec<u8>> {
        // Core's transport disables redirects and retries. No credentials or request body
        // accompany either of the two catalog URLs.
        let response = self
            .0
            .send_success_body(
                Request {
                    method: Method::Get,
                    url,
                    headers: &[],
                    body: None,
                },
                deadline,
            )
            .map_err(|_| Error::uncertain("The pay.sh catalog request failed"))?;
        if response.status != 200 {
            return Err(Error::uncertain(format!(
                "The pay.sh catalog returned HTTP {}",
                response.status
            )));
        }
        Ok(response.body)
    }
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::uncertain(
            "The pay.sh catalog document exceeds its size limit",
        ));
    }
    serde_json::from_slice(body)
        .map_err(|_| Error::uncertain("The pay.sh catalog returned an invalid document"))
}

fn detail_url(provider: &Provider) -> String {
    format!("{DETAILS}/{}.json", provider.id())
}

/// Read the public catalog for a build. Returns the entries and the count of skipped
/// or truncated providers. A failed detail leaves the other providers available.
pub fn read() -> Result<(Vec<CatalogEntry>, usize)> {
    let source = Source::new()?;
    let deadline = Instant::now() + READ_TIMEOUT;
    read_with(|url| source.get(url, Some(deadline)))
}

fn read_with(mut get: impl FnMut(&str) -> Result<Vec<u8>>) -> Result<(Vec<CatalogEntry>, usize)> {
    let index: Index = decode(&get(INDEX)?)?;
    let (providers, mut skipped) = index.search("")?;
    let mut entries = Vec::new();
    for provider in providers {
        if entries.len() == MAX_ENTRIES {
            skipped += 1;
            continue;
        }
        let url = detail_url(&provider);
        match get(&url).and_then(|body| provider.offers(decode(&body)?, &url)) {
            Ok(offers) => {
                let remaining = MAX_ENTRIES - entries.len();
                skipped += usize::from(offers.len() > remaining);
                entries.extend(offers.into_iter().take(remaining));
            }
            Err(_) => skipped += 1,
        }
    }
    entries.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok((entries, skipped))
}

impl Index {
    fn search(self, query: &str) -> Result<(Vec<Provider>, usize)> {
        if self.version != 2 {
            return Err(Error::uncertain(
                "The pay.sh catalog version is unsupported",
            ));
        }
        let count = self.providers.len();
        if count > MAX_PROVIDERS {
            return Err(Error::uncertain(
                "The pay.sh catalog lists too many providers",
            ));
        }
        let mut providers: Vec<Provider> = self
            .providers
            .into_iter()
            .filter_map(|row| serde_json::from_value::<Provider>(row).ok())
            .filter(|provider| valid_fqn(provider.id()))
            .collect();
        // Pick the same row for a repeated id regardless of index order.
        providers.sort_unstable();
        providers.dedup_by(|a, b| a.fqn == b.fqn);
        let skipped = count - providers.len();
        let query = query.to_lowercase();
        providers.retain(|provider| provider.matches(&query));
        Ok((providers, skipped))
    }
}

fn valid_fqn(fqn: &str) -> bool {
    (2..=3).contains(&fqn.split('/').count())
        && fqn.len() <= 128
        && fqn.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

impl Provider {
    fn offers(&self, detail: Detail, captured: &str) -> Result<Vec<CatalogEntry>> {
        if detail.fqn != self.fqn || detail.service_url != self.service_url {
            return Err(Error::uncertain(
                "The pay.sh provider detail differs from its index",
            ));
        }
        let base = self.service_url.trim_end_matches('/');
        if base
            .strip_prefix("https://")
            .is_none_or(|rest| rest.is_empty() || rest.starts_with('/') || !concrete_path(rest))
        {
            return Err(Error::uncertain("The pay.sh provider URL is invalid"));
        }
        resource_url(base).map_err(|_| Error::uncertain("The pay.sh provider URL is invalid"))?;
        if detail.endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::uncertain(
                "The pay.sh provider lists too many endpoints",
            ));
        }
        let mut entries: BTreeMap<String, CatalogEntry> = BTreeMap::new();
        for endpoint in detail
            .endpoints
            .into_iter()
            .filter_map(|row| serde_json::from_value::<Endpoint>(row).ok())
        {
            if let Some(entry) = self.entry(endpoint, base, captured)
                && entries
                    .get(&entry.id)
                    .is_none_or(|selected| entry.description < selected.description)
            {
                entries.insert(entry.id.clone(), entry);
            }
        }
        Ok(entries.into_values().collect())
    }

    fn entry(&self, endpoint: Endpoint, base: &str, captured: &str) -> Option<CatalogEntry> {
        // pay.sh's production probe records x402 only when it sees a Solana payment option.
        if endpoint.probe_status != "ok"
            || !endpoint.protocol.iter().any(|protocol| protocol == "x402")
        {
            return None;
        }
        let method = endpoint.method.to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            return None;
        }
        let path = endpoint.path.strip_prefix('/').unwrap_or(&endpoint.path);
        // A marketplace entry carries a concrete resource. Templated routes need caller input.
        if path.starts_with('/') || !concrete_path(path) {
            return None;
        }
        let resource = if path.is_empty() {
            base.to_owned()
        } else {
            format!("{base}/{path}")
        };
        resource_url(&resource).ok()?;
        let name = listing_text(&self.title, 200);
        if name.is_empty() {
            return None;
        }
        let category = listing_text(&self.category, 64);
        let digest = Sha256::digest(format!("{method} {resource}").as_bytes());
        let id = format!("paysh:{}:{digest:x}", self.fqn);
        Some(CatalogEntry {
            id,
            name,
            description: listing_text(&endpoint.description, 2000),
            provider: self.fqn.clone(),
            resource,
            methods: vec![method],
            terms: None,
            networks: vec![MAINNET.into()],
            assets: Vec::new(),
            tags: Some(category)
                .filter(|value| !value.is_empty())
                .into_iter()
                .collect(),
            source: Some(CatalogSource {
                listing: None,
                captured: Some(captured.into()),
            }),
            operation: None,
            access: vec![CatalogAccess {
                kind: AccessKind::Payment,
                protocol: Some("x402".into()),
                scheme: None,
                network: Some(MAINNET.into()),
                asset: None,
                detail: None,
            }],
            observed: Vec::new(),
            reputation: None,
            rank: None,
        })
    }
}

fn concrete_path(path: &str) -> bool {
    !path.contains(['{', '}', '#', '?', '\\'])
        && !path.split('/').any(|segment| {
            matches!(
                segment.to_ascii_lowercase().as_str(),
                "." | ".." | "%2e" | ".%2e" | "%2e." | "%2e%2e"
            )
        })
}

fn listing_text(text: &str, max: usize) -> String {
    let mut text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text.retain(|character| !character.is_control());
    text.truncate(text.floor_char_boundary(max));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reduced captures from allowit-project's pay-skills-catalog.json (SRC-251)
    // and provider-detail-agentmail.json (163-paysh-mvp-alignment).
    const INDEX_FIXTURE: &[u8] = include_bytes!("../tests/fixtures/paysh-index.json");
    const DETAIL_FIXTURE: &[u8] = include_bytes!("../tests/fixtures/paysh-agentmail.json");

    const PROVIDER: &str = r#"{
        "fqn": "example/team/search",
        "title": "Search API",
        "description": "Find data",
        "use_case": "Look up venues",
        "category": "data",
        "service_url": "https://search.example.com/v1/"
    }"#;

    #[test]
    fn provider_search_uses_catalog_metadata_and_valid_ids() {
        let body = format!(
            r#"{{"version":2,"providers":[{PROVIDER},{PROVIDER},{}]}}"#,
            PROVIDER.replace("example/team/search", "example/../search")
        );
        let (found, skipped) = serde_json::from_str::<Index>(&body)
            .unwrap()
            .search("VENUES data")
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(skipped, 2);
        assert_eq!(found[0].id(), "example/team/search");
        assert!(!valid_fqn("example/%2e%2e/search"));
    }

    #[test]
    fn offers_carry_the_production_network_and_a_concrete_resource() {
        let provider: Provider = serde_json::from_str(PROVIDER).unwrap();
        let detail: Detail = serde_json::from_str(
            r#"{
                "fqn":"example/team/search",
                "service_url":"https://search.example.com/v1/",
                "endpoints":[
                    {"method":"post","path":"/search","description":"Find\nvenues","probe_status":"ok","protocol":["x402"]},
                    {"method":"GET","path":"free","description":"Free","probe_status":"free"},
                    {"method":"POST","path":"mpp","description":"MPP","probe_status":"ok","protocol":["mpp"]},
                    {"method":"GET","path":"items/{id}","description":"Templated","probe_status":"ok","protocol":["x402"]},
                    {"method":"GET","path":"%2e%2E/private","description":"Outside base","probe_status":"ok","protocol":["x402"]},
                    {"method":"GET","path":false}
                ]
            }"#,
        )
        .unwrap();
        let entries = provider.offers(detail, INDEX).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.resource, "https://search.example.com/v1/search");
        assert_eq!(entry.description, "Find venues");
        assert_eq!(entry.methods, ["POST"]);
        assert_eq!(entry.networks, [MAINNET]);
        assert_eq!(entry.access[0].network.as_deref(), Some(MAINNET));
        assert_eq!(entry.access[0].protocol.as_deref(), Some("x402"));
    }

    #[test]
    fn recorded_catalog_keeps_good_details_and_is_ordered() {
        let collect = |index: &[u8], detail: &[u8]| {
            let mut urls = Vec::new();
            let result = read_with(|url| {
                urls.push(url.to_owned());
                match url {
                    INDEX => Ok(index.to_vec()),
                    "https://storage.googleapis.com/pay-skills/v1/providers/agentmail/email.json" => {
                        Ok(detail.to_vec())
                    }
                    "https://storage.googleapis.com/pay-skills/v1/providers/agentres/reservations.json" => {
                        Err(Error::uncertain("Unavailable fixture"))
                    }
                    _ => panic!("Unexpected catalog request: {url}"),
                }
            })
            .unwrap();
            assert_eq!(urls.len(), 3);
            result
        };
        let (entries, skipped) = collect(INDEX_FIXTURE, DETAIL_FIXTURE);
        assert_eq!(skipped, 1);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].id < entries[1].id);
        for entry in &entries {
            assert_eq!(entry.networks, [MAINNET]);
            assert_eq!(entry.resource, "https://x402.api.agentmail.to/v0/domains");
            assert_eq!(
                entry.source.as_ref().unwrap().captured.as_deref(),
                Some("https://storage.googleapis.com/pay-skills/v1/providers/agentmail/email.json")
            );
        }
        let reversed = |body: &[u8], key: &str| {
            let mut value: Value = decode(body).unwrap();
            value[key].as_array_mut().unwrap().reverse();
            serde_json::to_vec(&value).unwrap()
        };
        assert_eq!(
            (entries, skipped),
            collect(
                &reversed(INDEX_FIXTURE, "providers"),
                &reversed(DETAIL_FIXTURE, "endpoints")
            )
        );
    }

    #[test]
    fn bounds_and_detail_identity_are_checked() {
        assert!(decode::<Index>(&vec![b' '; MAX_DOCUMENT_BYTES + 1]).is_err());
        assert!(
            Index {
                version: 2,
                providers: vec![Value::Null; MAX_PROVIDERS + 1]
            }
            .search("")
            .is_err()
        );
        let (providers, _) = decode::<Index>(INDEX_FIXTURE).unwrap().search("").unwrap();
        let provider = &providers[0];
        let mut detail: Detail = decode(DETAIL_FIXTURE).unwrap();
        detail.endpoints.resize(MAX_ENDPOINTS + 1, Value::Null);
        assert!(provider.offers(detail, INDEX).is_err());
        let mut detail: Detail = decode(DETAIL_FIXTURE).unwrap();
        detail.service_url = "https://another.example".into();
        assert!(provider.offers(detail, INDEX).is_err());
    }

    #[test]
    #[ignore = "reads the public pay.sh index once"]
    fn live_index_matches_a_recorded_provider_detail() {
        let source = Source::new().unwrap();
        let provider = source
            .providers("agentmail")
            .unwrap()
            .into_iter()
            .find(|provider| provider.id() == "agentmail/email")
            .unwrap();
        let entries = provider
            .offers(decode(DETAIL_FIXTURE).unwrap(), &detail_url(&provider))
            .unwrap();
        assert!(!entries.is_empty());
        assert!(entries.iter().all(|entry| entry.networks == [MAINNET]));
        println!(
            "Converted {} offers from the live index and recorded detail.",
            entries.len()
        );
    }
}
