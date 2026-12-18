//! Offline CP2 syntax spike for CP0.3. Test-only; never an admission or trust API.
//! See docs/REV009_R2_CP0_SPECIFICATION.md §2 and §9.
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAGIC: &[u8] = b"YRL-ACTIVATION-3";
const MAX_RECORD: usize = 4200;
const MAX_PAYLOAD: usize = 4096;
const KEYS: &[&str] = &[
    "ack",
    "allowed_start",
    "audit_floor_seq",
    "audit_floor_sha256",
    "data_format",
    "epoch",
    "ledger_sha256",
    "max_release",
    "metadata_expiry",
    "outcome",
    "phase",
    "resume_phase",
    "rollback_closed_seq",
    "rollback_sha256",
    "seq",
    "serving",
    "source",
    "target",
    "time_floor",
    "transaction_id",
    "trust_sha256",
];
const PHASES: &[&str] = &[
    "SERVING",
    "PREPARED",
    "CLOSED",
    "OLD_STOPPED",
    "AUDIT_H",
    "STARTING",
    "READY",
    "COMMITTING",
    "RECOVERY_REQUIRED",
];

#[derive(Debug, PartialEq, Eq)]
enum SyntaxError {
    Envelope,
    Length,
    Checksum,
    Json,
    NonCanonical,
    Shape,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedState {
    seq: u64,
    epoch: u64,
    phase: String,
}

fn lower_hex(bytes: &[u8], width: usize) -> bool {
    bytes.len() == width
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn fields(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == names.len() && names.iter().all(|k| o.contains_key(*k)))
}

fn positive(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n > 0)
}
fn hash(v: &Value) -> bool {
    v.as_str().is_some_and(|s| lower_hex(s.as_bytes(), 64))
}
fn tx(v: &Value) -> bool {
    v.as_str().is_some_and(|s| lower_hex(s.as_bytes(), 32))
}

fn generation(v: &Value) -> bool {
    fields(v, &["manifest_sha256", "number"])
        && hash(&v["manifest_sha256"])
        && positive(&v["number"])
}

fn ack(v: &Value) -> bool {
    fields(
        v,
        &[
            "audit_seq",
            "digest",
            "epoch",
            "generation",
            "kind",
            "state_seq",
            "state_sha256",
            "transaction_id",
        ],
    ) && ["audit_seq", "epoch", "state_seq"]
        .iter()
        .all(|k| positive(&v[*k]))
        && hash(&v["digest"])
        && hash(&v["state_sha256"])
        && v["kind"] == "audit_ready"
        && generation(&v["generation"])
        && tx(&v["transaction_id"])
}

fn choice(v: &Value, allowed: &[&str]) -> bool {
    v.as_str().is_some_and(|s| allowed.contains(&s))
}

// The proven shape only contains objects, ASCII protocol tokens, u64s and nulls.
// Explicit sorting keeps this independent of serde_json feature unification across the workspace.
fn canonical(v: &Value, out: &mut Vec<u8>) -> Result<(), SyntaxError> {
    if let Some(obj) = v.as_object() {
        out.push(b'{');
        let mut keys: Vec<_> = obj.keys().collect();
        keys.sort_unstable();
        for (i, key) in keys.into_iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            serde_json::to_writer(&mut *out, key).map_err(|_| SyntaxError::Json)?;
            out.push(b':');
            canonical(&obj[key], out)?;
        }
        out.push(b'}');
        Ok(())
    } else {
        serde_json::to_writer(out, v).map_err(|_| SyntaxError::Json)
    }
}

fn parse_state(blob: &[u8]) -> Result<ParsedState, SyntaxError> {
    if blob.len() > MAX_RECORD {
        return Err(SyntaxError::Envelope);
    }
    let mut parts = blob.splitn(4, |b| *b == b'\n');
    if parts.next() != Some(MAGIC) {
        return Err(SyntaxError::Envelope);
    }
    let length = parts.next().ok_or(SyntaxError::Envelope)?;
    let checksum = parts.next().ok_or(SyntaxError::Envelope)?;
    let rest = parts.next().ok_or(SyntaxError::Envelope)?;
    if length.is_empty()
        || length.len() > 4
        || (length.len() > 1 && length[0] == b'0')
        || !length.iter().all(u8::is_ascii_digit)
    {
        return Err(SyntaxError::Length);
    }
    let n = length
        .iter()
        .fold(0usize, |n, b| n * 10 + usize::from(*b - b'0'));
    if n > MAX_PAYLOAD || rest.len() != n + 1 || rest[n] != b'\n' {
        return Err(SyntaxError::Length);
    }
    let body = &rest[..n];
    if !lower_hex(checksum, 64) || hex::encode(Sha256::digest(body)).as_bytes() != checksum {
        return Err(SyntaxError::Checksum);
    }
    if !body.is_ascii() {
        return Err(SyntaxError::Json);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| SyntaxError::Json)?;
    if !fields(&value, KEYS)
        || !["seq", "epoch", "data_format", "max_release"]
            .iter()
            .all(|k| positive(&value[*k]))
        || !["time_floor", "metadata_expiry", "audit_floor_seq"]
            .iter()
            .all(|k| value[*k].as_u64().is_some())
        || !["ledger_sha256", "trust_sha256"]
            .iter()
            .all(|k| hash(&value[*k]))
        || !["audit_floor_sha256", "rollback_sha256"]
            .iter()
            .all(|k| value[*k].is_null() || hash(&value[*k]))
        || !["allowed_start", "serving", "source", "target"]
            .iter()
            .all(|k| value[*k].is_null() || generation(&value[*k]))
        || !(value["ack"].is_null() || ack(&value["ack"]))
        || !(value["transaction_id"].is_null() || tx(&value["transaction_id"]))
        || !(value["rollback_closed_seq"].is_null() || positive(&value["rollback_closed_seq"]))
        || !choice(&value["phase"], PHASES)
        || !(value["resume_phase"].is_null() || choice(&value["resume_phase"], PHASES))
        || !choice(
            &value["outcome"],
            &["bootstrap", "pending", "forward", "rollback"],
        )
    {
        return Err(SyntaxError::Shape);
    }
    let mut rebuilt = Vec::with_capacity(n);
    canonical(&value, &mut rebuilt)?;
    if rebuilt != body {
        return Err(SyntaxError::NonCanonical);
    }
    Ok(ParsedState {
        seq: value["seq"].as_u64().ok_or(SyntaxError::Shape)?,
        epoch: value["epoch"].as_u64().ok_or(SyntaxError::Shape)?,
        phase: value["phase"]
            .as_str()
            .ok_or(SyntaxError::Shape)?
            .to_owned(),
    })
}

fn bootstrap() -> Value {
    let g = serde_json::json!({"manifest_sha256": "a".repeat(64), "number": 1});
    serde_json::json!({"ack":null,"allowed_start":g,"audit_floor_seq":0,"audit_floor_sha256":null,
        "data_format":1,"epoch":1,"ledger_sha256":"b".repeat(64),"max_release":1,"metadata_expiry":0,
        "outcome":"bootstrap","phase":"SERVING","resume_phase":null,"rollback_closed_seq":null,
        "rollback_sha256":null,"seq":1,"serving":g,"source":null,"target":null,"time_floor":0,
        "transaction_id":null,"trust_sha256":"c".repeat(64)})
}

fn envelope(payload: &[u8]) -> Vec<u8> {
    let mut record = format!(
        "YRL-ACTIVATION-3\n{}\n{}\n",
        payload.len(),
        hex::encode(Sha256::digest(payload))
    )
    .into_bytes();
    record.extend_from_slice(payload);
    record.push(b'\n');
    record
}

fn bytes(v: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    canonical(v, &mut b).unwrap();
    b
}

#[test]
fn accepts_cp03_bootstrap_and_unsigned_integer_boundary() {
    let mut v = bootstrap();
    v["seq"] = Value::from(u64::MAX);
    assert_eq!(
        parse_state(&envelope(&bytes(&v))),
        Ok(ParsedState {
            seq: u64::MAX,
            epoch: 1,
            phase: "SERVING".into()
        })
    );
}

#[test]
fn rejects_other_schema_checksum_trailing_data_or_unbounded_payload() {
    let record = envelope(&bytes(&bootstrap()));
    let mut wrong_schema = record.clone();
    wrong_schema[MAGIC.len() - 1] = b'2';
    assert_eq!(parse_state(&wrong_schema), Err(SyntaxError::Envelope));
    let mut wrong_hash = record.clone();
    let idx = wrong_hash
        .splitn(3, |b| *b == b'\n')
        .take(2)
        .map(|p| p.len() + 1)
        .sum::<usize>();
    wrong_hash[idx] = if wrong_hash[idx] == b'0' { b'1' } else { b'0' };
    assert_eq!(parse_state(&wrong_hash), Err(SyntaxError::Checksum));
    let mut trailing = record;
    trailing.push(b'\n');
    assert_eq!(parse_state(&trailing), Err(SyntaxError::Length));
    assert_eq!(
        parse_state(&envelope(&vec![b'x'; MAX_PAYLOAD + 1])),
        Err(SyntaxError::Length)
    );
    assert_eq!(
        parse_state(&vec![0; MAX_RECORD + 1]),
        Err(SyntaxError::Envelope)
    );
}

#[test]
fn rechecks_canonical_bytes_even_with_a_matching_payload_checksum() {
    let src = String::from_utf8(bytes(&bootstrap())).unwrap();
    for noncanonical in [
        src.replacen('{', "{ ", 1),
        src.replacen("\"seq\":1", "\"seq\":1,\"seq\":1", 1),
        src.replace("\"seq\":1,", "")
            .replacen('{', "{\"seq\":1,", 1),
        src.replacen("\"SERVING\"", "\"\\u0053ERVING\"", 1),
    ] {
        assert_eq!(
            parse_state(&envelope(noncanonical.as_bytes())),
            Err(SyntaxError::NonCanonical)
        );
    }
}

#[test]
fn rejects_extra_missing_and_wrong_typed_fields_even_if_canonical() {
    let mut extra = bootstrap();
    extra["foreign"] = Value::Null;
    let mut missing = bootstrap();
    missing.as_object_mut().unwrap().remove("ack");
    let mut zero = bootstrap();
    zero["epoch"] = Value::from(0);
    let mut nested = bootstrap();
    nested["serving"]["extra"] = Value::Null;
    let mut float = bootstrap();
    float["seq"] = serde_json::json!(1.0);
    for v in [extra, missing, zero, nested, float] {
        assert_eq!(parse_state(&envelope(&bytes(&v))), Err(SyntaxError::Shape));
    }
}

#[test]
fn accepts_golden_python_model_fixture() {
    // Produced by state_model.enc(STATE, test_model.bootstrap()) from CP0.3.
    let golden = include_bytes!("fixtures/rev009_cp03_bootstrap.txt");
    assert_eq!(
        hex::encode(Sha256::digest(golden)),
        "f9cb0b36b837bd403add71d4d974aaebcc2d42126d9cec577cdaaf9e3db61e2a"
    );
    assert_eq!(
        parse_state(golden),
        Ok(ParsedState {
            seq: 1,
            epoch: 1,
            phase: "SERVING".into()
        })
    );
}
