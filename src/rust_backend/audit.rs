//! Coraza-compatible serial audit records, emitted once at transaction retirement.
mod config;
mod rules;

use chrono::{DateTime, Local};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Instant,
};
use zentinel_modsec::{Transaction, engine::control::AuditEngineMode};

pub(crate) use self::{config::AuditConfig, rules::RuleSources};
use self::{config::Sink, rules::AuditRules};

pub(crate) struct AuditWriter {
    config: AuditConfig,
    sink: Sink,
    rules: AuditRules,
}

// Generations and policies may share a file or stdout. Hold this lock only
// for the append, after the complete record and its newline are serialized.
static WRITE_LOCK: Mutex<()> = Mutex::new(());

pub(super) struct AuditSession {
    writer: Arc<AuditWriter>,
    start: DateTime<Local>,
    timer: Instant,
    phases: [u64; 5],
    response_status: Option<u16>,
    exchange: Exchange,
}

/// What the connector passed in, kept for the record: the engine does not
/// hand request or response metadata back.
#[derive(Default)]
pub(super) struct Exchange {
    pub(super) client_ip: String,
    pub(super) client_port: u16,
    pub(super) host_ip: String,
    pub(super) host_port: u16,
    pub(super) method: String,
    pub(super) protocol: String,
    pub(super) uri: String,
    pub(super) request_headers: Headers,
    pub(super) response_headers: Headers,
}

pub(super) type Headers = BTreeMap<String, Vec<String>>;

/// Header values grouped by lowercased name, in arrival order.
pub(super) fn headers<'a>(pairs: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Headers {
    let mut headers = Headers::new();
    for (key, value) in pairs {
        headers
            .entry(String::from_utf8_lossy(key).to_lowercase())
            .or_default()
            .push(String::from_utf8_lossy(value).into_owned());
    }
    headers
}

impl AuditSession {
    pub(super) fn start(writer: &Arc<AuditWriter>) -> Box<Self> {
        Box::new(Self {
            writer: Arc::clone(writer),
            start: Local::now(),
            timer: Instant::now(),
            phases: [0; 5],
            response_status: None,
            exchange: Exchange::default(),
        })
    }
    pub(super) fn finish(&self, tx: &Transaction) -> io::Result<()> {
        self.writer.finish(tx, self)
    }
    pub(super) fn request(&mut self, exchange: Exchange) {
        self.exchange = exchange;
    }
    pub(super) fn response(&mut self, status: u16, headers: Headers) {
        self.response_status = Some(status);
        self.exchange.response_headers = headers;
    }
    fn stopwatch(&self) -> String {
        let [p1, p2, p3, p4, p5] = self.phases;
        format!(
            "{} {}; combined={}, p1={p1}, p2={p2}, p3={p3}, p4={p4}, p5={p5}",
            self.start.timestamp_nanos_opt().unwrap_or_default(),
            self.timer.elapsed().as_nanos(),
            self.phases.iter().sum::<u64>()
        )
    }
}

pub(super) fn timed<T>(
    audit: &mut Option<Box<AuditSession>>,
    phase: usize,
    run: impl FnOnce() -> T,
) -> T {
    if let Some(t) = audit {
        let start = Instant::now();
        let result = run();
        t.phases[phase - 1] = start.elapsed().as_nanos().try_into().unwrap_or(u64::MAX);
        result
    } else {
        run()
    }
}

impl AuditWriter {
    fn relevant(&self, tx: &Transaction, time: &AuditSession) -> bool {
        match tx.audit_engine_override().unwrap_or(self.config.mode) {
            AuditEngineMode::Off => false,
            AuditEngineMode::On => true,
            // A relevant status, or any message for the audit log, keeps the
            // transaction, as v3's `AuditLog::saveIfRelevant`.
            AuditEngineMode::RelevantOnly => {
                tx.messages().iter().any(|message| !message.no_audit_log)
                    || self.config.relevant_status.as_ref().is_some_and(|expr| {
                        let status = tx
                            .intervention()
                            .map(|interruption| interruption.status)
                            .or(time.response_status);
                        expr.is_match(&status.map(|n| n.to_string()).unwrap_or_default())
                    })
            }
        }
    }

    pub(super) fn finish(&self, tx: &Transaction, time: &AuditSession) -> io::Result<()> {
        if !self.relevant(tx, time) {
            return Ok(());
        }
        let parts = tx.audit_log_parts(&self.config.parts);
        let request = &time.exchange;
        let mut transaction = json!({
            "timestamp":time.start.format("%Y/%m/%d %H:%M:%S").to_string(),
            "unix_timestamp":time.start.timestamp_nanos_opt().unwrap_or_default(), "id":tx.unique_id(),
            "client_ip":request.client_ip, "client_port":request.client_port,
            "host_ip":request.host_ip, "host_port":request.host_port, "server_id":"",
            "highest_severity":"", "is_interrupted":tx.has_intervention(),
            "request":{"method":request.method,"protocol":request.protocol,"uri":request.uri,
                "http_version":"","headers":parts.contains('B').then_some(&request.request_headers),
                "body":"","files":null,"args":{},"length":0}
        });
        if parts.contains('F') {
            transaction["response"] = json!({"protocol":"","status":time.response_status.unwrap_or(0),
                "headers":request.response_headers,"body":""});
        }
        if parts.contains('H') {
            transaction["producer"] = json!({"connector":"","version":"","server":"",
                "rule_engine":format!("{:?}",tx.engine_mode()),"stopwatch":time.stopwatch(),
                "rulesets":(!self.rules.components.is_empty()).then_some(&self.rules.components)});
        }
        let mut record = json!({"transaction":transaction});
        let messages = self.rules.messages(tx, request, &parts);
        if !messages.is_empty() {
            record["messages"] = Value::Array(messages);
        }
        let mut bytes = serde_json::to_vec(&record)?;
        bytes.push(b'\n');
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match &self.sink {
            Sink::Stdout => io::stdout().lock().write_all(&bytes),
            Sink::Stderr => io::stderr().lock().write_all(&bytes),
            Sink::File(file) => (&*file).write_all(&bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::config::PluginConfig;
    use crate::rust_backend::config::{create_waf, validate_directives};

    #[test]
    fn admission_checks_parts_and_format_without_opening_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("audit.log");
        let policy = format!(
            "SecAuditLog {}\nSecAuditLogFormat JSON\nSecAuditLogParts ABFHKZ",
            target.display()
        );
        let included = serde_json::json!({"/staged/audit.conf": policy}).to_string();
        assert!(validate_directives("Include /staged/audit.conf", &included).is_empty());
        assert!(!target.exists());
        for invalid in [
            "SecAuditLogType concurrent",
            "SecAuditLogFormat native",
            "SecAuditLogParts ACZ",
            "SecAuditLogParts BFHK",
            "SecAuditLogParts",
            "SecAuditLogParts A",
            "SecAuditLogParts Z",
            "SecAuditLogParts AéZ",
            "SecAuditLogRelevantStatus (",
            "SecAuditLogFileMode 99",
            "SecAuditEngine sometimes",
            r#"SecAction "id:501,phase:1,pass,ctl:auditLogParts=+E""#,
        ] {
            assert!(
                !validate_directives(&format!("{policy}\n{invalid}"), "").is_empty(),
                "{invalid}"
            );
        }
        assert!(!target.exists());
    }

    #[test]
    fn new_generations_append_complete_records_and_keep_existing_permissions() {
        let _lock = crate::plugin::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("audit.log");
        let policy = format!(
            "SecAuditLog {}\nSecAuditEngine On\nSecAuditLogParts AZ\nSecAuditLogFormat JSON",
            target.display()
        );
        let create = || create_waf(&policy, None, 0, 0, 0, &PluginConfig::default()).unwrap();
        let first = create();
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&target, "existing\n").unwrap();
        let second = create();
        std::thread::scope(|scope| {
            for (id, waf) in [("old", &first), ("new", &second)] {
                scope.spawn(move || {
                    let mut tx = waf.engine.new_transaction();
                    tx.set_unique_id(id);
                    let session = AuditSession::start(waf.audit.as_ref().unwrap());
                    session.finish(&tx).unwrap();
                });
            }
        });
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o640
        );
        let log = fs::read_to_string(target).unwrap();
        let mut lines = log.lines();
        assert_eq!(lines.next(), Some("existing"));
        let mut ids: Vec<_> = lines
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["transaction"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        ids.sort();
        assert_eq!(ids, ["new", "old"]);
    }

    /// ModSecurity v3 keeps a transaction in a RelevantOnly audit log when its
    /// status is relevant or any of its messages is for the audit log, and
    /// writes all of its messages (`AuditLog::saveIfRelevant`,
    /// `Transaction::toJSON`). `noauditlog` leaves no message, as `nolog`.
    #[test]
    fn relevant_only_keeps_transactions_with_messages_for_the_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("audit.log");
        let policy = format!(
            r#"SecAuditLog {}
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^409$"
SecAuditLogParts AHKZ
SecAuditLogFormat JSON
SecRuleEngine DetectionOnly
SecRule ARGS:a "@streq 1" "id:1,phase:1,pass,nolog,auditlog"
SecRule ARGS:b "@streq 1" "id:2,phase:1,pass,log,noauditlog"
SecRule ARGS:c "@streq 1" "id:3,phase:1,deny,status:409,log"
SecRule ARGS:d "@streq 1" "id:4,phase:1,pass,noauditlog,log"
SecRule ARGS:e "@streq 1" "id:5,phase:1,pass,nolog""#,
            target.display()
        );
        let waf = create_waf(&policy, None, 0, 0, 0, &PluginConfig::default()).unwrap();
        for (id, query, status) in [
            ("audit", "a=1", 200),
            ("quiet", "b=1", 200),
            ("detected", "c=1", 200),
            ("not-for-audit", "d=1", 200),
            ("not-for-audit-relevant", "d=1", 409),
            ("silent", "e=1", 200),
        ] {
            let mut tx = waf.engine.new_transaction();
            tx.set_unique_id(id);
            tx.process_uri(&format!("/?{query}"), "GET", "HTTP/1.1")
                .unwrap();
            tx.process_request_headers().unwrap();
            let mut session = AuditSession::start(waf.audit.as_ref().unwrap());
            session.response(status, Headers::new());
            session.finish(&tx).unwrap();
        }
        let records: Vec<(String, Vec<i64>)> = fs::read_to_string(target)
            .unwrap()
            .lines()
            .map(|line| {
                let record = serde_json::from_str::<Value>(line).unwrap();
                let ids = record["messages"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|m| m["data"]["id"].as_i64().unwrap())
                    .collect();
                (
                    record["transaction"]["id"].as_str().unwrap().to_owned(),
                    ids,
                )
            })
            .collect();
        assert_eq!(
            records,
            [
                ("audit".to_owned(), vec![1]),
                ("detected".to_owned(), vec![3]),
                ("not-for-audit-relevant".to_owned(), vec![4]),
            ]
        );
    }
}
