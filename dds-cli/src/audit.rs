//! `dds audit …`: list, follow, check and export the node's audit log.
//!
//! The node keeps the log as a chain: every entry is signed and carries the
//! hash of the entry before it. The decisions (what is new, is the chain
//! intact) are pure functions here so they are tested without a node.

use crate::audit_format::{self, AuditFormat, AuditLine, format_iso8601_utc};
use crate::client::{ClientError, Node, fail, or_exit, try_get, usage};
use dds_core::audit::AuditLogEntry;
use dds_domain::local_node::one_line;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::io::Write as _;
use std::path::Path;

/// What `audit_log_enabled = false` does. The node writes its log whatever
/// the setting says.
const KEPT_FOREVER: &str = "Old entries are never removed on this node: audit_log_enabled is \
     false under [domain] in dds.toml, so audit_log_max_entries and audit_log_retention_days \
     have no effect. New events are recorded all the same.";

#[derive(Debug, Clone, Deserialize)]
pub struct AuditEntry {
    pub action: String,
    pub node_urn: String,
    pub timestamp: u64,
    pub token_cbor_b64: String,
    /// The complete signed entry. Missing on old nodes.
    #[serde(default)]
    pub entry_cbor_b64: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub chain_hash_hex: Option<String>,
    #[serde(default)]
    pub prev_hash_hex: Option<String>,
}

impl AuditEntry {
    fn decode(&self) -> Option<AuditLogEntry> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.entry_cbor_b64.as_deref()?)
            .ok()?;
        ciborium::from_reader(&bytes[..]).ok()
    }

    /// Names the entry across requests. Old nodes send no hash.
    fn key(&self) -> String {
        self.chain_hash_hex.clone().unwrap_or_else(|| {
            format!("{}|{}|{}", self.timestamp, self.action, self.token_cbor_b64)
        })
    }

    /// Who or what the event was about, when the recorded token can be read.
    fn about(&self) -> Option<String> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&self.token_cbor_b64)
            .ok()?;
        let token = dds_core::token::Token::from_cbor(&bytes).ok()?.payload;
        let about = token.revokes.unwrap_or(token.sub);
        Some(match token.purpose {
            Some(purpose) => format!("{about} ({purpose})"),
            None => about,
        })
    }

    /// Format for a log collector. The signature is checked first; a line
    /// that fails is still sent, marked `sig_ok=false`, so tampering is seen.
    fn render(&self, fmt: AuditFormat, hostname: &str) -> String {
        let line = AuditLine {
            ts: self.timestamp,
            action: &self.action,
            reason: self.reason.as_deref(),
            node_urn: &self.node_urn,
            chain_hash: self.chain_hash_hex.as_deref(),
            prev_hash: self.prev_hash_hex.as_deref(),
            sig_ok: self.decode().is_some_and(|e| e.verify().is_ok()),
            token_cbor_b64: &self.token_cbor_b64,
        };
        match fmt {
            AuditFormat::Jsonl => audit_format::render_jsonl(&line),
            AuditFormat::Cef => audit_format::render_cef(&line, env!("DDS_VERSION")),
            AuditFormat::Syslog => audit_format::render_syslog(&line, hostname),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditEntriesResponse {
    pub entries: Vec<AuditEntry>,
    pub total: usize,
    /// Both are missing on nodes up to 1.8.4.
    #[serde(default)]
    pub audit_log_enabled: Option<bool>,
    #[serde(default)]
    pub chain_length: Option<usize>,
}

pub fn parse_format(format: &str) -> AuditFormat {
    AuditFormat::parse(format).unwrap_or_else(|e| usage(&e))
}

/// One request, entries oldest first whatever order the node used.
/// The flag says whether the node sent them newest first.
async fn fetch_page(
    node: &Node,
    since: Option<u64>,
    after: Option<&str>,
    action: Option<&str>,
    limit: Option<usize>,
) -> Result<(AuditEntriesResponse, bool), ClientError> {
    let since = since.map(|s| s.to_string());
    let limit = limit.map(|l| l.to_string());
    let query: Vec<(&str, &str)> = [
        ("since", since.as_deref()),
        ("after", after),
        ("action", action),
        ("limit", limit.as_deref()),
    ]
    .into_iter()
    .filter_map(|(k, v)| Some((k, v?)))
    .collect();
    let mut r: AuditEntriesResponse = try_get(node, "/v1/audit/entries", &query).await?;
    let newest_first = is_newest_first(&r.entries);
    if newest_first {
        r.entries.reverse();
    }
    Ok((r, newest_first))
}

/// The hashes decide, because several entries often share a second and a
/// corrected clock can make times run backwards.
fn is_newest_first(entries: &[AuditEntry]) -> bool {
    let follows = |later: &AuditEntry, earlier: &AuditEntry| {
        earlier.chain_hash_hex.is_some() && later.prev_hash_hex == earlier.chain_hash_hex
    };
    for pair in entries.windows(2) {
        if follows(&pair[1], &pair[0]) {
            return false;
        }
        if follows(&pair[0], &pair[1]) {
            return true;
        }
    }
    match entries {
        [first, .., last] => first.timestamp > last.timestamp,
        _ => false,
    }
}

/// Everything the node has from a point in time on, oldest first.
#[derive(Debug)]
struct Range {
    entries: Vec<AuditEntry>,
    audit_log_enabled: Option<bool>,
    chain_length: Option<usize>,
    /// The node cut the answer and there is no way to ask for the rest.
    incomplete: bool,
}

/// Read a range of the log, in several requests when the node limits one
/// answer: each request continues after the last entry received. `after` is
/// the entry to start behind; empty is the start of the log. Nodes up to
/// 1.8.4 do not know it.
async fn fetch_range(
    node: &Node,
    since: Option<u64>,
    after: &str,
    action: Option<&str>,
) -> Result<Range, ClientError> {
    let mut known: HashSet<String> = HashSet::new();
    let mut range = Range {
        entries: Vec::new(),
        audit_log_enabled: None,
        chain_length: None,
        incomplete: false,
    };
    let mut after = after.to_string();
    loop {
        let (page, newest_first) = fetch_page(node, since, Some(&after), action, None).await?;
        range.audit_log_enabled = page.audit_log_enabled;
        range.chain_length = page.chain_length;
        let size = page.entries.len();
        let before = range.entries.len();
        for e in page.entries {
            if known.insert(e.key()) {
                range.entries.push(e);
            }
        }
        // Without `chain_length` this is a node up to 1.8.4, which always
        // sends everything.
        if size == 0 || page.chain_length.is_none() {
            break;
        }
        // Newest first, or the same entries again: this node cannot be read
        // to the end, and it is not known whether that was all.
        if newest_first || range.entries.len() == before {
            range.incomplete = true;
            break;
        }
        after = range
            .entries
            .last()
            .and_then(|e| e.chain_hash_hex.clone())
            .unwrap_or_default();
    }
    Ok(range)
}

// ---------------------------------------------------------------- list

pub async fn list(node: &Node, action: Option<&str>, limit: usize) {
    let r = or_exit(node, fetch_newest(node, action, limit).await);
    if r.entries.is_empty() {
        println!("{}", nothing_found(action, None));
        return;
    }
    // An old node applies no filter-independent count, so only a node that
    // sends `chain_length` can tell how many more there are.
    let shown = r.entries.len();
    for e in r.entries.iter().rev() {
        println!("{}", list_line(e));
    }
    println!();
    println!(
        "{}",
        list_footer(shown, limit, r.chain_length.filter(|_| action.is_none()))
    );
    if r.audit_log_enabled == Some(false) {
        println!("{KEPT_FOREVER}");
    }
}

/// The newest `limit` entries, oldest first. The node refuses to send more
/// than one page of them at once, so for more the log is read from the start.
async fn fetch_newest(
    node: &Node,
    action: Option<&str>,
    limit: usize,
) -> Result<AuditEntriesResponse, ClientError> {
    if limit <= dds_node::service::AUDIT_PAGE_MAX {
        return Ok(fetch_page(node, None, None, action, Some(limit)).await?.0);
    }
    let mut range = fetch_range(node, Some(0), "", action).await?;
    let entries = range
        .entries
        .split_off(range.entries.len().saturating_sub(limit));
    Ok(AuditEntriesResponse {
        total: entries.len(),
        entries,
        audit_log_enabled: range.audit_log_enabled,
        chain_length: range.chain_length,
    })
}

fn list_line(e: &AuditEntry) -> String {
    let mut line = format!("{}  {:<22}", format_iso8601_utc(e.timestamp), e.action);
    if let Some(about) = e.about() {
        line.push_str(&format!("  {about}"));
    }
    if let Some(reason) = &e.reason {
        line.push_str(&format!("  reason: {reason}"));
    }
    // A refused token is recorded as it came, whatever its sender wrote in it.
    one_line(line.trim_end())
}

fn list_footer(shown: usize, limit: usize, chain_length: Option<usize>) -> String {
    match chain_length {
        Some(all) if all > shown => {
            format!("Showing the newest {shown} of {all} entries. Use --limit to see more.")
        }
        None if shown >= limit => {
            format!("Showing the newest {shown} entries. Use --limit to see more.")
        }
        _ if shown == 1 => "1 entry.".to_string(),
        _ => format!("{shown} entries, newest first."),
    }
}

/// Why there is nothing to show, so silence is never mistaken for "nothing
/// happened".
fn nothing_found(action: Option<&str>, since: Option<u64>) -> String {
    match (action, since.filter(|s| *s > 0)) {
        (Some(a), None) => format!("No audit entries match action '{a}'."),
        (Some(a), Some(s)) => format!(
            "No audit entries match action '{a}' since {}.",
            format_iso8601_utc(s)
        ),
        (None, Some(s)) => format!("No audit entries since {}.", format_iso8601_utc(s)),
        (None, None) => "The audit log is empty.".to_string(),
    }
}

// ---------------------------------------------------------------- tail

/// Position in the log: what has already been printed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct TailPosition {
    /// Time of the newest printed entry. The next request asks from this
    /// second on again, because more entries can still arrive within it.
    timestamp: u64,
    /// Entries of that second which are already printed.
    chain_hashes: BTreeSet<String>,
    /// Newest printed entry. A current node continues right after it, which
    /// also finds entries whose time is earlier because the clock of the
    /// machine was set back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<String>,
}

impl TailPosition {
    /// What the node has recorded since, and whether that is exactly the part
    /// of the log after `last`.
    async fn fetch(&self, node: &Node, action: Option<&str>) -> Result<(Range, bool), ClientError> {
        if let Some(last) = &self.last {
            match fetch_range(node, None, last, action).await {
                Ok(range) if range.chain_length.is_some() => return Ok((range, true)),
                // Now an older node, or the entry is no longer in the log.
                Ok(_) => {}
                Err(ClientError::Http(e)) if e.status == 400 => {}
                Err(e) => return Err(e),
            }
        }
        let range = fetch_range(node, Some(self.timestamp), "", action).await?;
        Ok((range, false))
    }

    /// Keep the entries that were not printed yet and move on. Hashes of
    /// earlier seconds are dropped, so the position stays small.
    fn take_new(&mut self, range: Range, all_new: bool) -> Vec<AuditEntry> {
        let fresh: Vec<AuditEntry> = range
            .entries
            .into_iter()
            .filter(|e| {
                all_new || (e.timestamp >= self.timestamp && !self.chain_hashes.contains(&e.key()))
            })
            .collect();
        if range.chain_length.is_none() {
            self.last = None;
        } else if let Some(e) = fresh.last() {
            self.last = e.chain_hash_hex.clone();
        }
        if let Some(newest) = fresh.iter().map(|e| e.timestamp).max() {
            if newest > self.timestamp {
                self.timestamp = newest;
                self.chain_hashes.clear();
            }
            self.chain_hashes.extend(
                fresh
                    .iter()
                    .filter(|e| e.timestamp == newest)
                    .map(AuditEntry::key),
            );
        }
        fresh
    }

    fn load(path: &Path) -> Result<Option<Self>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Cannot read {}: {e}", path.display())),
        };
        serde_json::from_str(&text).map(Some).map_err(|_| {
            format!(
                "The state file {} is damaged. Delete it to send the whole log again, or delete \
                 it and pass --since to start later.",
                path.display()
            )
        })
    }

    /// Replace the file in one step, so a crash never leaves half of it.
    fn save(&self, path: &Path) -> Result<(), String> {
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        serde_json::to_vec(self)
            .map_err(std::io::Error::from)
            .and_then(|json| std::fs::write(&tmp, json))
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| format!("Cannot save the position to {}: {e}", path.display()))
    }
}

pub struct TailOptions<'a> {
    pub since: u64,
    pub format: AuditFormat,
    pub follow_interval: u64,
    pub action: Option<&'a str>,
    pub state_file: Option<&'a Path>,
}

pub async fn tail(node: &Node, opts: TailOptions<'_>) {
    let hostname = audit_format::current_hostname();
    let mut position = opts
        .state_file
        .and_then(|p| TailPosition::load(p).unwrap_or_else(|e| fail(&e)))
        .unwrap_or(TailPosition {
            timestamp: opts.since,
            ..Default::default()
        });
    let follow = opts.follow_interval > 0;
    let mut unreachable = false;
    loop {
        match position.fetch(node, opts.action).await {
            Ok((range, all_new)) => {
                if unreachable {
                    eprintln!("The DDS node answers again. Continuing.");
                    unreachable = false;
                }
                if range.incomplete {
                    eprintln!(
                        "Warning: the node sent only part of the log. Older entries are missing \
                         from this output."
                    );
                }
                let fresh = position.take_new(range, all_new);
                print_lines(fresh.iter().map(|e| e.render(opts.format, &hostname)));
                if let Some(path) = opts.state_file
                    && !fresh.is_empty()
                {
                    position.save(path).unwrap_or_else(|e| fail(&e));
                }
            }
            // The node restarts for updates; a collector must not lose its
            // place or start over because of that.
            Err(e) if follow && e.is_temporary() => {
                if !unreachable {
                    eprintln!(
                        "Warning: {} Trying again every {} seconds.",
                        e.text(node),
                        opts.follow_interval
                    );
                    unreachable = true;
                }
            }
            Err(e) => fail(&e.text(node)),
        }
        if !follow {
            // Exit so a collector can take end-of-file as the end of a batch.
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(opts.follow_interval)).await;
    }
}

/// Print to stdout and end quietly when the reader has gone (`| head`).
fn print_lines(lines: impl Iterator<Item = String>) {
    let mut out = std::io::stdout().lock();
    for line in lines {
        if let Err(e) = writeln!(out, "{line}") {
            stop_writing(&e);
        }
    }
    if let Err(e) = out.flush() {
        stop_writing(&e);
    }
}

fn stop_writing(e: &std::io::Error) -> ! {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        std::process::exit(0);
    }
    fail(&format!("Cannot write the output: {e}"));
}

// -------------------------------------------------------------- verify

#[derive(Debug, PartialEq, Eq)]
enum ChainFault {
    /// Old node: the signed form of the entry is missing.
    NotSent,
    BadSignature,
    Broken {
        expected: String,
        actual: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct ChainReport {
    /// The first entry refers to one that is no longer on the node.
    starts_later: bool,
    /// Hash of the newest entry.
    head: String,
}

/// Check every signature and that each entry follows the one before it.
/// The first entry may refer to a removed one, because the retention
/// settings delete the oldest entries.
fn verify_chain(entries: &[AuditEntry]) -> Result<ChainReport, (usize, ChainFault)> {
    let mut starts_later = false;
    let mut head: Option<String> = None;
    for (i, raw) in entries.iter().enumerate() {
        let entry = raw.decode().ok_or((i, ChainFault::NotSent))?;
        entry.verify().map_err(|_| (i, ChainFault::BadSignature))?;
        let actual = hex::encode(&entry.prev_hash);
        match head {
            None => starts_later = !actual.is_empty(),
            Some(expected) if expected != actual => {
                return Err((i, ChainFault::Broken { expected, actual }));
            }
            Some(_) => {}
        }
        head = Some(
            entry
                .chain_hash()
                .map(hex::encode)
                .map_err(|_| (i, ChainFault::BadSignature))?,
        );
    }
    Ok(ChainReport {
        starts_later,
        head: head.unwrap_or_default(),
    })
}

fn fault_text(entries: &[AuditEntry], index: usize, fault: &ChainFault) -> String {
    let e = &entries[index];
    let place = format!(
        "entry {} of {} ({}, {})",
        index + 1,
        entries.len(),
        e.action,
        format_iso8601_utc(e.timestamp)
    );
    match fault {
        ChainFault::NotSent => format!(
            "{place} cannot be checked: the node is too old to send signed entries. Update the \
             DDS node and run this again."
        ),
        ChainFault::BadSignature => format!(
            "The audit log was changed: {place} does not match its signature. Keep a copy of the \
             node's data folder and find out who had access to it."
        ),
        ChainFault::Broken { expected, actual } => format!(
            "The audit log was changed: {place} does not follow the entry before it, so an entry \
             was altered or removed there. Keep a copy of the node's data folder and find out who \
             had access to it.\n  expected previous hash: {expected}\n  actual previous hash:   \
             {actual}"
        ),
    }
}

pub async fn verify(node: &Node, action: Option<&str>) {
    // The action never goes to the node here: links can only be checked on
    // the complete log, and a filter must not look like tampering.
    let range = or_exit(node, fetch_range(node, Some(0), "", None).await);
    if range.entries.is_empty() {
        println!("{} There is nothing to check.", nothing_found(None, None));
        return;
    }
    let count = range.entries.len();
    let missing = range.chain_length.is_some_and(|all| all > count) || range.incomplete;
    match verify_chain(&range.entries) {
        // The gap explains the fault, so do not raise a false alarm.
        Err((_, ChainFault::Broken { .. })) | Ok(_) if missing => fail(&format!(
            "The check is not complete: the node sent only {count} of {} entries, so it is not \
             known whether the log is intact. Run the command again.",
            range
                .chain_length
                .map_or("its".to_string(), |all| all.to_string())
        )),
        Err((i, fault)) => fail(&fault_text(&range.entries, i, &fault)),
        Ok(report) => {
            let first = &range.entries[0];
            let last = &range.entries[count - 1];
            println!("Audit chain verify: OK ({count} entries, signatures and links intact).");
            if let Some(a) = action {
                let n = range.entries.iter().filter(|e| e.action == a).count();
                println!("  With action '{a}': {n}");
            }
            if report.starts_later {
                println!(
                    "  The log starts at {}. Older entries are not on this node: the retention \
                     settings removed them, or somebody did.",
                    format_iso8601_utc(first.timestamp)
                );
            }
            println!(
                "  Newest entry: {}  hash {}",
                format_iso8601_utc(last.timestamp),
                report.head
            );
        }
    }
}

// -------------------------------------------------------------- export

pub struct ExportOptions<'a> {
    pub since: u64,
    pub until: Option<u64>,
    pub format: AuditFormat,
    pub action: Option<&'a str>,
    pub out: Option<&'a Path>,
}

pub async fn export(node: &Node, opts: ExportOptions<'_>) {
    let hostname = audit_format::current_hostname();
    let range = or_exit(
        node,
        fetch_range(node, Some(opts.since), "", opts.action).await,
    );
    if range.incomplete {
        fail(
            "The node sent only part of the log, so nothing was exported. Use a later --since \
             to export a shorter period.",
        );
    }
    // Render everything first, so the file is either complete or not there.
    let lines: Vec<String> = range
        .entries
        .iter()
        .filter(|e| opts.until.is_none_or(|u| e.timestamp <= u))
        .map(|e| e.render(opts.format, &hostname))
        .collect();
    let nothing = lines.is_empty().then(|| match opts.until {
        Some(u) => format!("No audit entries up to {}.", format_iso8601_utc(u)),
        None => nothing_found(opts.action, Some(opts.since)),
    });
    let Some(path) = opts.out else {
        if let Some(text) = nothing {
            eprintln!("Note: {text}");
        }
        print_lines(lines.into_iter());
        return;
    };
    let mut payload = lines.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }
    std::fs::write(path, payload)
        .unwrap_or_else(|e| fail(&format!("Cannot write {}: {e}", path.display())));
    // L-5 / M-4: the export holds node URNs, signed tokens and the hashes
    // that anchor the log, and `--out` usually points outside the protected
    // DDS folder, so only the owner may read it (all platforms).
    dds_node::file_acl::restrict_to_owner(path);
    println!(
        "Exported {} audit entr{} to {}",
        lines.len(),
        if lines.len() == 1 { "y" } else { "ies" },
        path.display()
    );
    if let Some(text) = nothing {
        println!("{text}");
    }
}

// --------------------------------------------------------------- stats

/// The audit part of `dds stats`.
#[derive(Debug, Default)]
pub struct AuditSummary {
    pub enabled: Option<bool>,
    pub chain_length: Option<usize>,
    pub newest: Option<AuditEntry>,
}

/// Ask only for the newest entry. The complete log can be larger than the
/// node may send in one answer, and `dds stats` must keep working then: the
/// Windows watchdog depends on it.
pub async fn summary(node: &Node) -> Result<AuditSummary, ClientError> {
    let (mut r, _) = fetch_page(node, None, None, None, Some(1)).await?;
    if r.chain_length.is_none() && !r.entries.is_empty() {
        // Old node: the length is only known from the complete log.
        (r, _) = fetch_page(node, None, None, None, None).await?;
    }
    Ok(AuditSummary {
        enabled: r.audit_log_enabled,
        chain_length: Some(r.chain_length.unwrap_or(r.total)),
        newest: r.entries.pop(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use dds_core::identity::Identity;

    /// A log signed the way the node signs it.
    fn chain(events: &[(&str, u64)]) -> Vec<AuditEntry> {
        let node = Identity::generate("node", &mut rand::rngs::OsRng);
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut prev = Vec::new();
        events
            .iter()
            .map(|(action, ts)| {
                let e = AuditLogEntry::sign_ed25519_chained(
                    *action,
                    b"token".to_vec(),
                    node.id.to_urn(),
                    &node.signing_key,
                    *ts,
                    std::mem::take(&mut prev),
                )
                .unwrap();
                prev = e.chain_hash().unwrap();
                let mut cbor = Vec::new();
                ciborium::into_writer(&e, &mut cbor).unwrap();
                AuditEntry {
                    action: e.action.clone(),
                    node_urn: e.node_urn.clone(),
                    timestamp: e.timestamp,
                    token_cbor_b64: b64.encode(&e.token_bytes),
                    entry_cbor_b64: Some(b64.encode(&cbor)),
                    reason: None,
                    chain_hash_hex: Some(hex::encode(&prev)),
                    prev_hash_hex: Some(hex::encode(&e.prev_hash)),
                }
            })
            .collect()
    }

    fn range(entries: &[AuditEntry], chain_length: Option<usize>) -> Range {
        Range {
            entries: entries.to_vec(),
            audit_log_enabled: None,
            chain_length,
            incomplete: false,
        }
    }

    #[test]
    fn tail_position_keeps_late_entries_of_the_same_second() {
        let log = chain(&[("a", 100), ("b", 100), ("c", 100), ("d", 101)]);
        let mut pos = TailPosition::default();
        assert_eq!(pos.take_new(range(&log[..1], None), false).len(), 1);
        assert_eq!(pos.timestamp, 100, "the second must be asked for again");
        // Two more entries of second 100 arrive after the first request.
        let fresh = pos.take_new(range(&log[..3], None), false);
        let names: Vec<&str> = fresh.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(names, ["b", "c"]);
        assert!(pos.take_new(range(&log[..3], None), false).is_empty());
        assert_eq!(pos.chain_hashes.len(), 3);
        // Moving on forgets the old second.
        assert_eq!(pos.take_new(range(&log, None), false).len(), 1);
        assert_eq!((pos.timestamp, pos.chain_hashes.len()), (101, 1));
        assert_eq!(pos.last, None, "an old node cannot continue by hash");
    }

    #[test]
    fn a_name_in_a_recorded_token_cannot_fake_a_line() {
        let mut e = chain(&[("attest.rejected", 1)]).remove(0);
        e.reason = Some("bad\n2026-01-01T00:00:00Z  attest\u{1b}[2K".into());
        let line = list_line(&e);
        assert!(line.ends_with("reason: bad?2026-01-01T00:00:00Z  attest?[2K"));
        assert_eq!(line.lines().count(), 1);
    }

    #[test]
    fn tail_position_survives_a_round_trip_and_reports_damage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.state");
        assert_eq!(TailPosition::load(&path).unwrap(), None);
        let mut pos = TailPosition::default();
        pos.take_new(range(&chain(&[("a", 7)]), Some(1)), false);
        assert!(pos.last.is_some());
        pos.save(&path).unwrap();
        assert_eq!(TailPosition::load(&path).unwrap(), Some(pos));
        std::fs::write(&path, "{").unwrap();
        assert!(TailPosition::load(&path).unwrap_err().contains("damaged"));
    }

    #[test]
    fn a_pruned_log_is_fine_but_a_hole_is_not() {
        let log = chain(&[("a", 1), ("b", 2), ("c", 3), ("d", 4), ("e", 5)]);
        let whole = verify_chain(&log).unwrap();
        assert!(!whole.starts_later);
        assert_eq!(Some(&whole.head), log[4].chain_hash_hex.as_ref());
        assert!(verify_chain(&log[2..]).unwrap().starts_later);

        let mut hole = log.clone();
        hole.remove(2);
        let (at, fault) = verify_chain(&hole).unwrap_err();
        assert_eq!(at, 2);
        assert!(matches!(fault, ChainFault::Broken { .. }));
        assert!(fault_text(&hole, at, &fault).contains("altered or removed"));
    }

    #[test]
    fn a_changed_entry_is_found() {
        let mut log = chain(&[("a", 1), ("b", 2)]);
        let mut entry = log[1].decode().unwrap();
        entry.action = "nothing".into();
        let mut cbor = Vec::new();
        ciborium::into_writer(&entry, &mut cbor).unwrap();
        log[1].entry_cbor_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&cbor));
        assert_eq!(verify_chain(&log), Err((1, ChainFault::BadSignature)));

        log[1].entry_cbor_b64 = None;
        assert_eq!(verify_chain(&log), Err((1, ChainFault::NotSent)));
        let text = fault_text(&log, 1, &ChainFault::NotSent);
        assert!(!text.contains("was changed") && text.contains("Update the"));
    }

    #[test]
    fn order_is_read_from_the_links_not_only_from_the_times() {
        let log = chain(&[("a", 5), ("b", 5), ("c", 4)]);
        assert!(!is_newest_first(&log));
        let back: Vec<_> = log.iter().rev().cloned().collect();
        assert!(is_newest_first(&back));
        // Filtered entries are not linked to each other.
        let some = chain(&[("a", 1), ("b", 2), ("c", 3)]);
        assert!(is_newest_first(&[some[2].clone(), some[0].clone()]));
        assert!(!is_newest_first(&some[..1]));
    }

    #[test]
    fn an_empty_answer_is_explained() {
        assert_eq!(
            nothing_found(Some("burn"), None),
            "No audit entries match action 'burn'."
        );
        assert_eq!(nothing_found(None, Some(0)), "The audit log is empty.");
    }

    #[test]
    fn the_footer_says_how_much_is_not_shown() {
        assert_eq!(
            list_footer(50, 50, Some(1204)),
            "Showing the newest 50 of 1204 entries. Use --limit to see more."
        );
        assert!(list_footer(50, 50, None).starts_with("Showing the newest 50 entries."));
        assert_eq!(list_footer(3, 50, Some(3)), "3 entries, newest first.");
        assert_eq!(list_footer(1, 50, Some(1)), "1 entry.");
    }
}
