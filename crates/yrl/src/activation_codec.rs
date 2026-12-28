//! CP0.3 structural parsing. A checksum is not authentication.
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const MAX_RECORD: usize = 4200;
pub(crate) const MAX_PAYLOAD: usize = 4096;
const FENCE_MAGIC: &[u8] = b"YRL-ADMISSION-FENCE-1";

#[derive(Debug, PartialEq, Eq)]
pub enum SyntaxError {
    Envelope,
    Length,
    Checksum,
    Json,
    NonCanonical,
    Shape,
}

pub(crate) fn lower_hex(bytes: &[u8], width: usize) -> bool {
    bytes.len() == width
        && bytes
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

// The proven shape only contains objects, ASCII protocol tokens, u64s and nulls.
// Explicit sorting keeps this independent of serde_json feature unification across the workspace.
pub(crate) fn canonical(v: &Value, out: &mut Vec<u8>) -> Result<(), SyntaxError> {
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

pub(crate) fn parse_envelope(
    blob: &[u8],
    magic: &[u8],
    shape: fn(&Value) -> bool,
) -> Result<Value, SyntaxError> {
    if blob.len() > MAX_RECORD {
        return Err(SyntaxError::Envelope);
    }
    let mut parts = blob.splitn(4, |b| *b == b'\n');
    if parts.next() != Some(magic) {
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
    if !shape(&value) {
        return Err(SyntaxError::Shape);
    }
    let mut rebuilt = Vec::with_capacity(n);
    canonical(&value, &mut rebuilt)?;
    if rebuilt != body {
        return Err(SyntaxError::NonCanonical);
    }
    Ok(value)
}

pub(crate) fn decode<const N: usize>(v: &Value) -> Result<[u8; N], SyntaxError> {
    let mut array = [0; N];
    let encoded = v.as_str().ok_or(SyntaxError::Shape)?;
    hex::decode_to_slice(encoded, &mut array).map_err(|_| SyntaxError::Shape)?;
    Ok(array)
}

/// The tuple printed in an OPEN marker is only a claim. This parser does
/// not validate slots, peers, freshness, ledger or Audit and grants no permit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedServingTuple {
    pub base_seq: u64,
    pub epoch: u64,
    pub generation: u64,
    pub manifest_sha256: [u8; 32],
    pub transaction_id: Option<[u8; 16]>,
}

/// Fields persisted in CLOSED. These are claims, not independently
/// verified recovery evidence, and must never be treated as an OPEN tuple.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosingFenceClaim {
    pub base_seq: u64,
    pub source_epoch: u64,
    pub source_generation: u64,
    pub source_manifest_sha256: [u8; 32],
    pub transaction_id: [u8; 16],
}

impl ClosingFenceClaim {
    pub fn from_open_claim(source: &ClaimedServingTuple, transaction_id: [u8; 16]) -> Self {
        Self {
            base_seq: source.base_seq,
            source_epoch: source.epoch,
            source_generation: source.generation,
            source_manifest_sha256: source.manifest_sha256,
            transaction_id,
        }
    }
}

/// CLOSED is a declaration to refuse admission, not proof of a transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FenceMarker {
    Closed(ClosingFenceClaim),
    OpenClaim(ClaimedServingTuple),
}

impl FenceMarker {
    pub fn parse(bytes: &[u8]) -> Result<Self, SyntaxError> {
        fn exact_fields(value: &Value, fields: &[&str]) -> bool {
            value.as_object().is_some_and(|object| {
                object.len() == fields.len() && fields.iter().all(|key| object.contains_key(*key))
            })
        }
        let v = parse_envelope(bytes, FENCE_MAGIC, |v| {
            exact_fields(
                v,
                &["base_seq", "epoch", "generation", "mode", "transaction_id"],
            ) && ["base_seq", "epoch"]
                .iter()
                .all(|k| v[k].as_u64().is_some_and(|n| n > 0))
                && matches!(v["mode"].as_str(), Some("OPEN" | "CLOSED"))
                && (v["transaction_id"]
                    .as_str()
                    .is_some_and(|s| lower_hex(s.as_bytes(), 32))
                    || (v["mode"] == "OPEN" && v["transaction_id"].is_null()))
                && exact_fields(&v["generation"], &["manifest_sha256", "number"])
                && v["generation"]["number"].as_u64().is_some_and(|n| n > 0)
                && v["generation"]["manifest_sha256"]
                    .as_str()
                    .is_some_and(|s| lower_hex(s.as_bytes(), 64))
        })?;
        let tuple = ClaimedServingTuple {
            base_seq: v["base_seq"].as_u64().ok_or(SyntaxError::Shape)?,
            epoch: v["epoch"].as_u64().ok_or(SyntaxError::Shape)?,
            generation: v["generation"]["number"]
                .as_u64()
                .ok_or(SyntaxError::Shape)?,
            manifest_sha256: decode(&v["generation"]["manifest_sha256"])?,
            transaction_id: (!v["transaction_id"].is_null())
                .then(|| decode(&v["transaction_id"]))
                .transpose()?,
        };
        if v["mode"] == "CLOSED" {
            let tx = tuple
                .transaction_id
                .filter(|tx| *tx != [0; 16])
                .ok_or(SyntaxError::Shape)?;
            Ok(Self::Closed(ClosingFenceClaim::from_open_claim(&tuple, tx)))
        } else {
            Ok(Self::OpenClaim(tuple))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn open() -> Value {
        json!({"base_seq":2, "epoch":1, "generation":{"manifest_sha256":"a1".repeat(32),"number":7},
            "mode":"OPEN", "transaction_id":null})
    }

    fn envelope(magic: &str, body: &[u8]) -> Vec<u8> {
        let mut bytes = format!(
            "{magic}\n{}\n{}\n",
            body.len(),
            hex::encode(Sha256::digest(body))
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        bytes.push(b'\n');
        bytes
    }

    fn encode(value: &Value) -> Vec<u8> {
        let mut body = Vec::new();
        canonical(value, &mut body).unwrap();
        envelope("YRL-ADMISSION-FENCE-1", &body)
    }

    #[test]
    fn open_is_only_a_claim_and_closed_requires_a_transaction() {
        let mut v = open();
        assert_eq!(
            FenceMarker::parse(&encode(&v)),
            Ok(FenceMarker::OpenClaim(ClaimedServingTuple {
                base_seq: 2,
                epoch: 1,
                generation: 7,
                manifest_sha256: [0xa1; 32],
                transaction_id: None
            }))
        );
        v["mode"] = json!("CLOSED");
        assert_eq!(FenceMarker::parse(&encode(&v)), Err(SyntaxError::Shape));
        v["transaction_id"] = json!("02".repeat(16));
        assert_eq!(
            FenceMarker::parse(&encode(&v)),
            Ok(FenceMarker::Closed(ClosingFenceClaim {
                base_seq: 2,
                source_epoch: 1,
                source_generation: 7,
                source_manifest_sha256: [0xa1; 32],
                transaction_id: [2; 16],
            }))
        );
        v["transaction_id"] = json!("00".repeat(16));
        assert_eq!(FenceMarker::parse(&encode(&v)), Err(SyntaxError::Shape));
        v["transaction_id"] = json!("02".repeat(16));
        v["mode"] = json!("OPEN");
        let Ok(FenceMarker::OpenClaim(claim)) = FenceMarker::parse(&encode(&v)) else {
            panic!("expected claim")
        };
        assert_eq!(claim.transaction_id, Some([2; 16]));
    }

    #[test]
    fn rejects_noncanonical_duplicate_and_ambiguous_shape() {
        let v = open();
        for (field, invalid) in [
            ("base_seq", json!(0)),
            ("epoch", json!(true)),
            ("mode", json!("open")),
            ("transaction_id", json!("AB".repeat(16))),
            ("generation", json!({"number":7})),
        ] {
            let mut wrong = v.clone();
            wrong[field] = invalid;
            assert_eq!(
                FenceMarker::parse(&encode(&wrong)),
                Err(SyntaxError::Shape),
                "{field}"
            );
        }
        let mut unknown = v.clone();
        unknown["extra"] = json!(0);
        assert_eq!(
            FenceMarker::parse(&encode(&unknown)),
            Err(SyntaxError::Shape)
        );
        let mut canonical_body = Vec::new();
        canonical(&v, &mut canonical_body).unwrap();
        let body = String::from_utf8(canonical_body).unwrap();
        for body in [
            format!(" {body}"),
            body.replacen("\"base_seq\":2", "\"base_seq\":2,\"base_seq\":2", 1),
        ] {
            assert_eq!(
                FenceMarker::parse(&envelope("YRL-ADMISSION-FENCE-1", body.as_bytes())),
                Err(SyntaxError::NonCanonical)
            );
        }
    }

    #[test]
    fn rejects_other_magic_trailing_bytes_corruption_and_overflow() {
        let mut bytes = encode(&open());
        assert_eq!(
            FenceMarker::parse(&envelope("YRL-ACTIVATION-3", b"{}")),
            Err(SyntaxError::Envelope)
        );
        assert_eq!(
            FenceMarker::parse(&vec![0; MAX_RECORD + 1]),
            Err(SyntaxError::Envelope)
        );
        assert_eq!(
            FenceMarker::parse(&envelope(
                "YRL-ADMISSION-FENCE-1",
                &vec![b'x'; MAX_PAYLOAD + 1]
            )),
            Err(SyntaxError::Length)
        );
        bytes.push(b'\n');
        assert_eq!(FenceMarker::parse(&bytes), Err(SyntaxError::Length));
        bytes.pop();
        let last = bytes.len() - 2;
        bytes[last] ^= 1;
        assert_eq!(FenceMarker::parse(&bytes), Err(SyntaxError::Checksum));
    }
}
