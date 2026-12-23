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
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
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
const MAX_TITLE_BYTES: usize = 200;
const MAX_DESCRIPTION_BYTES: usize = 2000;
const MAX_CATEGORY_BYTES: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(120);

/// A provider found in the public index. The caller chooses which details to load.
#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Provider {
    fqn: String,
    #[serde(deserialize_with = "deserialize_listing::<_, MAX_TITLE_BYTES>")]
    title: String,
    #[serde(deserialize_with = "deserialize_listing::<_, MAX_DESCRIPTION_BYTES>")]
    description: String,
    #[serde(
        default,
        deserialize_with = "deserialize_listing::<_, MAX_DESCRIPTION_BYTES>"
    )]
    use_case: String,
    #[serde(deserialize_with = "deserialize_listing::<_, MAX_CATEGORY_BYTES>")]
    category: String,
    service_url: String,
    endpoint_count: Option<usize>,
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
    /// How many providers the publisher says it lists.
    #[serde(default)]
    provider_count: usize,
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
        provider
            .offers(decode(&self.get(&url, None)?)?, &url)
            .map(|(entries, _)| entries)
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

/// Read the public catalog for a snapshot. Returns the entries and the count of dropped
/// providers, malformed or missing endpoint rows, and offers cut by the entry limit.
/// A failed detail counts as one dropped provider. Listed endpoints ineligible for import
/// (no x402, probe not ok, templated path or unsupported method) do not count as skips.
/// A catalog that yields no readable provider detail is an error, not an empty catalog.
pub fn read() -> Result<(Vec<CatalogEntry>, usize)> {
    let source = Source::new()?;
    let deadline = Instant::now() + READ_TIMEOUT;
    read_with(|url| source.get(url, Some(deadline)))
}

fn read_with(mut get: impl FnMut(&str) -> Result<Vec<u8>>) -> Result<(Vec<CatalogEntry>, usize)> {
    let index: Index = decode(&get(INDEX)?)?;
    let (providers, mut skipped) = index.search("")?;
    let mut entries = Vec::new();
    let (listed, mut failed) = (providers.len(), 0);
    for provider in providers {
        if entries.len() == MAX_ENTRIES {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let url = detail_url(&provider);
        match get(&url).and_then(|body| provider.offers(decode(&body)?, &url)) {
            Ok((offers, dropped)) => {
                let remaining = MAX_ENTRIES - entries.len();
                skipped = skipped
                    .saturating_add(dropped)
                    .saturating_add(offers.len().saturating_sub(remaining));
                entries.extend(offers.into_iter().take(remaining));
            }
            Err(_) => {
                failed += 1;
                skipped = skipped.saturating_add(1);
            }
        }
    }
    // Also true when the index lists no usable provider at all.
    if failed == listed {
        return Err(Error::uncertain(
            "The pay.sh catalog returned no provider detail",
        ));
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
        let skipped = count.max(self.provider_count) - providers.len();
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
    fn offers(&self, detail: Detail, captured: &str) -> Result<(Vec<CatalogEntry>, usize)> {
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
        let mut skipped = self
            .endpoint_count
            .unwrap_or_default()
            .saturating_sub(detail.endpoints.len());
        let mut entries: BTreeMap<String, CatalogEntry> = BTreeMap::new();
        for row in detail.endpoints {
            let Ok(endpoint) = serde_json::from_value::<Endpoint>(row) else {
                skipped += 1;
                continue;
            };
            let Ok(entry) = self.entry(endpoint, base, captured) else {
                skipped += 1;
                continue;
            };
            if let Some(entry) = entry
                && entries
                    .get(&entry.id)
                    .is_none_or(|selected| entry.description < selected.description)
            {
                entries.insert(entry.id.clone(), entry);
            }
        }
        Ok((entries.into_values().collect(), skipped))
    }

    /// The marketplace entry of an eligible endpoint, `None` for an ineligible one, or an error for an
    /// eligible endpoint whose listing is malformed.
    fn entry(
        &self,
        endpoint: Endpoint,
        base: &str,
        captured: &str,
    ) -> std::result::Result<Option<CatalogEntry>, ()> {
        // pay.sh's production probe records x402 only when it sees a Solana payment option.
        if endpoint.probe_status != "ok"
            || !endpoint.protocol.iter().any(|protocol| protocol == "x402")
        {
            return Ok(None);
        }
        let method = endpoint.method.to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            return Ok(None);
        }
        let path = endpoint.path.strip_prefix('/').unwrap_or(&endpoint.path);
        // The path must be sound with a plain word in place of each `{name}`.
        let (filled, templated) = fill_template(path).ok_or(())?;
        if filled.starts_with('/') || !concrete_path(&filled) {
            return Err(());
        }
        let resource = if filled.is_empty() {
            base.to_owned()
        } else {
            format!("{base}/{filled}")
        };
        resource_url(&resource).map_err(|_| ())?;
        // A marketplace entry carries a concrete resource. Templated routes need caller input.
        if templated {
            return Ok(None);
        }
        if self.title.is_empty() {
            return Err(());
        }
        let digest = Sha256::digest(format!("{method} {resource}").as_bytes());
        let id = format!("paysh:{}:{digest:x}", self.fqn);
        Ok(Some(CatalogEntry {
            id,
            name: self.title.clone(),
            description: listing_text(&endpoint.description, MAX_DESCRIPTION_BYTES),
            provider: self.fqn.clone(),
            resource,
            methods: vec![method],
            terms: None,
            networks: vec![MAINNET.into()],
            assets: Vec::new(),
            tags: (!self.category.is_empty())
                .then(|| self.category.clone())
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
        }))
    }
}

/// The path with a plain word in place of each `{name}`, and whether it had one. `None` when a brace
/// does not belong to a name.
fn fill_template(path: &str) -> Option<(String, bool)> {
    let mut filled = String::new();
    let mut rest = path;
    while let Some(brace) = rest.find(['{', '}']) {
        filled.push_str(&rest[..brace]);
        let (name, after) = rest[brace..].strip_prefix('{')?.split_once('}')?;
        let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        if name.is_empty() || !name.chars().all(word) {
            return None;
        }
        filled.push_str("value");
        rest = after;
    }
    let templated = rest.len() < path.len();
    filled.push_str(rest);
    Some((filled, templated))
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

fn deserialize_listing<'de, D: Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    String::deserialize(deserializer).map(|raw| listing_text(&raw, MAX))
}

fn listing_text(text: &str, max: usize) -> String {
    let mut cleaned = String::new();
    let mut space = false;
    for character in text.chars() {
        if character.is_whitespace() {
            space = !cleaned.is_empty();
            continue;
        }
        // Unicode general category Cf (including bidi marks, overrides and isolates).
        if character.is_control()
            || matches!(character,
                '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' |
                '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}' |
                '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' |
                '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' |
                '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' |
                '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
            )
        {
            continue;
        }
        if cleaned.len() + usize::from(space) + character.len_utf8() > max {
            break;
        }
        if space {
            cleaned.push(' ');
            space = false;
        }
        cleaned.push(character);
    }
    cleaned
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
        let (entries, skipped) = provider.offers(detail, INDEX).unwrap();
        // The path that leaves the base and the row that does not decode.
        assert_eq!(skipped, 2);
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
    fn missing_rows_count_separately_from_malformed_rows() {
        let mut index: Value = decode(INDEX_FIXTURE).unwrap();
        // The original index declares 51 endpoints for this provider. The reduced
        // index fixture omits that field so it can also exercise older index rows.
        index["providers"][0]["endpoint_count"] = Value::from(51);
        let mut detail: Value = decode(DETAIL_FIXTURE).unwrap();
        let rows = detail["endpoints"].as_array_mut().unwrap();
        rows.truncate(1);
        rows.push(Value::Null);
        let (entries, skipped) = read_with(|url| {
            if url == INDEX {
                Ok(serde_json::to_vec(&index).unwrap())
            } else if url.ends_with("/agentmail/email.json") {
                Ok(serde_json::to_vec(&detail).unwrap())
            } else {
                Err(Error::uncertain("Unavailable fixture"))
            }
        })
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(skipped, (51 - 2) + 1 + 1);
    }

    #[test]
    fn a_malformed_eligible_listing_counts_and_an_index_without_details_fails() {
        let detail: Value = decode(DETAIL_FIXTURE).unwrap();
        let (providers, _) = decode::<Index>(INDEX_FIXTURE).unwrap().search("").unwrap();
        let provider = providers
            .iter()
            .find(|provider| provider.id() == "agentmail/email")
            .unwrap();
        let read = |detail: &Value| {
            provider
                .offers(serde_json::from_value(detail.clone()).unwrap(), INDEX)
                .unwrap()
        };
        let (entries, skipped) = read(&detail);
        for (path, dropped) in [
            ("v0/two words", 1),
            ("v0/report#fragment", 1),
            ("v0/report{", 1),
            ("v0/{}", 1),
            ("v0/{i\0d}", 1),
            ("v0/{id}#fragment", 1),
            ("v0/{id}/items/{item}", 0),
        ] {
            let mut changed = detail.clone();
            changed["endpoints"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "method": "GET", "path": path, "description": "One more row",
                    "protocol": ["x402"], "probe_status": "ok",
                }));
            // One more row than before: a declared shortfall shrinks by one.
            let (after, counted) = read(&changed);
            assert_eq!(after.len(), entries.len());
            assert_eq!(counted, skipped.saturating_sub(1) + dropped, "{path}");
        }

        let failed = read_with(|url| {
            if url == INDEX {
                Ok(INDEX_FIXTURE.to_vec())
            } else {
                Err(Error::uncertain("Unavailable fixture"))
            }
        });
        assert!(failed.is_err());
        for unusable in [
            serde_json::json!({"version": 2, "providers": [null]}),
            serde_json::json!({"version": 2, "provider_count": 75, "providers": []}),
            serde_json::json!({"version": 2, "providers": []}),
        ] {
            assert!(read_with(|_| Ok(serde_json::to_vec(&unusable).unwrap())).is_err());
        }
    }

    #[test]
    fn listing_fields_are_cleaned_and_bounded_before_conversion() {
        let mut row: Value = serde_json::from_str(PROVIDER).unwrap();
        let text = format!(
            " \u{61c}Caf\u{202e}é\u{2067}\u{200b}\u{feff}\n{}",
            "é".repeat(5000)
        );
        for key in ["title", "description", "use_case", "category"] {
            row[key] = Value::String(text.clone());
        }
        let provider: Provider = serde_json::from_value(row).unwrap();
        for (field, limit) in [
            (&provider.title, MAX_TITLE_BYTES),
            (&provider.description, MAX_DESCRIPTION_BYTES),
            (&provider.use_case, MAX_DESCRIPTION_BYTES),
            (&provider.category, MAX_CATEGORY_BYTES),
        ] {
            let tail = field.strip_prefix("Café ").unwrap();
            assert!(tail.chars().all(|c| c == 'é'));
            assert!((limit - 1..=limit).contains(&field.len()));
        }
        assert_eq!(listing_text(" in \u{200b} \0 stock ", 20), "in stock");
    }

    #[test]
    fn bounds_and_detail_identity_are_checked() {
        assert!(decode::<Index>(&vec![b' '; MAX_DOCUMENT_BYTES + 1]).is_err());
        assert!(
            Index {
                version: 2,
                provider_count: 0,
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
        let (entries, _) = provider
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
