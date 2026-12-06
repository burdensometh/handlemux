//! Human-readable migration manifest.
//!
//! The checkpoint is the machine-readable resumability state; the manifest is
//! the operator-facing record of *what the migration could and could not
//! reconstruct*.  It is deterministic (no wall clock) so repeated runs produce
//! the same text.

use super::projection::{
    LegacyConnectionKey, MigrationPlan, ASSIGNED_FIELD, MIGRATION_BOOT_NONCE, UNKNOWN_FIELDS,
};
use crate::{digest64, Result};
use std::fs;
use std::path::Path;

/// Render the manifest text for a completed (or planned) migration.
pub fn render_manifest(plan: &MigrationPlan, source_display: &str) -> String {
    let mut out = String::new();
    out.push_str("# HandleMux v1 -> v2 migration manifest\n");
    out.push_str(
        "# This file is derived deterministically from the v1 source and the migration plan.\n",
    );
    out.push_str(&format!("manifest_version=1\n"));
    out.push_str(&format!("source={source_display}\n"));
    out.push_str(&format!("source_bytes={}\n", plan.source_len));
    out.push_str(&format!("source_digest={:016x}\n", plan.source_digest));
    out.push_str(&format!(
        "namespace_boot_nonce=0x{:016x} (reserved migration namespace; not a historical boot)\n",
        plan.namespace
    ));
    out.push_str(&format!(
        "migration_boot_nonce_constant=0x{MIGRATION_BOOT_NONCE:016x}\n"
    ));
    out.push_str(&format!("v1_records={}\n", plan.records.len()));
    out.push_str(&format!("v2_receipt_lines={}\n", plan.receipts.len()));
    out.push_str(&format!("unknown_fields={}\n", UNKNOWN_FIELDS.join(",")));
    out.push_str(&format!("assigned_fields={ASSIGNED_FIELD}\n"));
    out.push_str("# Semantics: same socket cookie under different accept generations is a\n");
    out.push_str("# different ConnectionId.  Unknown fields are NOT reconstructed: the v2 wire\n");
    out.push_str("# receipts carry a u64::MAX lease placeholder and zero timestamps; the views\n");
    out.push_str("# and this manifest keep the explicit unknown/assigned markers.\n");
    out.push_str("\n[connections]\n");
    for key in &plan.group_order {
        let view = &plan.connections[key];
        write_connection(&mut out, key, view);
    }
    let body_digest = digest64(out.as_bytes());
    out.push_str(&format!("\n# manifest_body_digest={body_digest:016x}\n"));
    out
}

fn write_connection(
    out: &mut String,
    key: &LegacyConnectionKey,
    view: &super::projection::LegacyConnectionView,
) {
    out.push_str(&format!(
        "connection key={} generation={} cookie={:016x}\n",
        key.display(),
        key.generation,
        key.socket_cookie
    ));
    out.push_str(&format!("  identity={}\n", view.identity));
    out.push_str(&format!(
        "  assigned_sequence={} (migration-assigned per generation)\n",
        view.assigned_sequence
    ));
    out.push_str(&format!(
        "  source_lines={}\n",
        view.source_lines
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    ));
    out.push_str(&format!(
        "  source_sequences={}\n",
        view.source_sequences
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    ));
    out.push_str(&format!(
        "  workers={}\n",
        view.workers.iter().cloned().collect::<Vec<_>>().join(",")
    ));
    out.push_str(&format!(
        "  claim_workers={}\n",
        if view.claim_workers.is_empty() {
            "<none>".into()
        } else {
            view.claim_workers.join(",")
        }
    ));
    out.push_str(&format!(
        "  delivered_watermark={}\n",
        view.delivered_watermark
    ));
    out.push_str(&format!("  terminal={}\n", view.terminal));
    out.push_str("  facts:\n");
    for (field, explanation) in view.unknown_semantics() {
        out.push_str(&format!("    - {field}: {explanation}\n"));
    }
}

/// Write the manifest atomically (temp file + rename).
pub fn write_manifest(path: &Path, plan: &MigrationPlan, source_display: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = render_manifest(plan, source_display);
    let temp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manifest".into())
    ));
    fs::write(&temp, text)?;
    fs::rename(&temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::source::LegacyRecord;

    #[test]
    fn manifest_names_unknowns_and_separates_generations() {
        let records = vec![
            LegacyRecord {
                physical_line: 2,
                sequence: 1,
                generation: 7,
                socket_cookie: 0xabc,
                worker: "w".into(),
                outcome: "claimed".into(),
            },
            LegacyRecord {
                physical_line: 3,
                sequence: 2,
                generation: 9,
                socket_cookie: 0xabc,
                worker: "w2".into(),
                outcome: "closed".into(),
            },
        ];
        let plan =
            MigrationPlan::build(records, 40, 7, MIGRATION_BOOT_NONCE, "v1.tsv".into()).unwrap();
        let text = render_manifest(&plan, "fixtures/legacy/receipts-v1.tsv");
        assert!(text.contains("unknown_fields=boot_nonce,lease_epoch,unix_nanos,endpoints"));
        assert!(text.contains("g7-cookie-0000000000000abc"));
        assert!(text.contains("g9-cookie-0000000000000abc"));
        assert!(text.contains("identity_sequence"));
        // Two distinct identity lines for the same cookie.
        assert_eq!(text.matches("identity=hmx2_").count(), 2);
    }
}
