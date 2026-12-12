use crate::net::{json_escape, unescape_json_string, OutputFormat};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRecord {
    pub path: String,
    pub url: String,
    pub status: u16,
    pub size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffReport {
    pub added: Vec<ScanRecord>,
    pub removed: Vec<ScanRecord>,
    pub changed: Vec<(ScanRecord, ScanRecord)>,
}

fn extract_json_str_field(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(unescape_json_string(&rest[..i]));
        }
        i += 1;
    }
    None
}

fn extract_json_num_field(obj: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

pub fn parse_scan_json(content: &str) -> Vec<ScanRecord> {
    let mut records = Vec::new();
    let mut depth = 0usize;
    let mut obj_start = None;
    let mut in_str = false;
    let mut escape = false;

    for (idx, ch) in content.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    obj_start = Some(idx);
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(start) = obj_start.take() {
                        let obj = &content[start..=idx];
                        if let (Some(url), Some(status), Some(size)) = (
                            extract_json_str_field(obj, "url"),
                            extract_json_num_field(obj, "status"),
                            extract_json_num_field(obj, "size"),
                        ) {
                            let path = extract_json_str_field(obj, "path")
                                .unwrap_or_else(|| url.clone());
                            records.push(ScanRecord {
                                path,
                                url,
                                status: status as u16,
                                size,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    records
}

pub fn compute_diff(old: &[ScanRecord], new: &[ScanRecord]) -> DiffReport {
    let old_map: BTreeMap<&str, &ScanRecord> =
        old.iter().map(|r| (r.path.as_str(), r)).collect();
    let new_map: BTreeMap<&str, &ScanRecord> =
        new.iter().map(|r| (r.path.as_str(), r)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (path, new_rec) in &new_map {
        match old_map.get(path) {
            None => added.push((*new_rec).clone()),
            Some(old_rec) => {
                if old_rec.status != new_rec.status || old_rec.size != new_rec.size {
                    changed.push(((*old_rec).clone(), (*new_rec).clone()));
                }
            }
        }
    }
    for (path, old_rec) in &old_map {
        if !new_map.contains_key(path) {
            removed.push((*old_rec).clone());
        }
    }

    DiffReport {
        added,
        removed,
        changed,
    }
}

pub fn render_diff(report: &DiffReport, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => {
            let rec_json = |r: &ScanRecord| {
                format!(
                    "{{\"path\": {}, \"url\": {}, \"status\": {}, \"size\": {}}}",
                    json_escape(&r.path),
                    json_escape(&r.url),
                    r.status,
                    r.size
                )
            };
            let added_s = report
                .added
                .iter()
                .map(rec_json)
                .collect::<Vec<_>>()
                .join(", ");
            let removed_s = report
                .removed
                .iter()
                .map(rec_json)
                .collect::<Vec<_>>()
                .join(", ");
            let changed_s = report
                .changed
                .iter()
                .map(|(o, n)| {
                    format!(
                        "{{\"path\": {}, \"old_status\": {}, \"new_status\": {}, \"old_size\": {}, \"new_size\": {}}}",
                        json_escape(&n.path),
                        o.status,
                        n.status,
                        o.size,
                        n.size
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{{\n  \"added\": [{added_s}],\n  \"removed\": [{removed_s}],\n  \"changed\": [{changed_s}]\n}}\n"
            )
        }
        _ => {
            if report.added.is_empty() && report.removed.is_empty() && report.changed.is_empty() {
                return "Tidak ada perubahan antara kedua hasil scan.\n".to_string();
            }
            let mut out = String::new();
            for r in &report.added {
                out.push_str(&format!("[BARU]    [{}] {} ({} bytes)\n", r.status, r.path, r.size));
            }
            for r in &report.removed {
                out.push_str(&format!(
                    "[HILANG]  [{}] {} ({} bytes)\n",
                    r.status, r.path, r.size
                ));
            }
            for (o, n) in &report.changed {
                out.push_str(&format!(
                    "[BERUBAH] {} : {} ({} B) -> {} ({} B)\n",
                    n.path, o.status, o.size, n.status, n.size
                ));
            }
            out
        }
    }
}

pub fn run_diff(
    old_path: &Path,
    new_path: &Path,
    output: Option<&Path>,
    format: Option<OutputFormat>,
) -> Result<(), Box<dyn std::error::Error>> {
    let old_raw = std::fs::read_to_string(old_path)?;
    let new_raw = std::fs::read_to_string(new_path)?;
    let old_recs = parse_scan_json(&old_raw);
    let new_recs = parse_scan_json(&new_raw);
    let report = compute_diff(&old_recs, &new_recs);

    let stdout_fmt = format.unwrap_or(OutputFormat::Text);
    print!("{}", render_diff(&report, stdout_fmt));
    eprintln!(
        "ringkasan diff: +{} baru, -{} hilang, ~{} berubah",
        report.added.len(),
        report.removed.len(),
        report.changed.len()
    );

    if let Some(out) = output {
        let file_fmt = format.unwrap_or_else(|| OutputFormat::from_output_path(out));
        std::fs::write(out, render_diff(&report, file_fmt))?;
        eprintln!("diff disimpan ke {}", out.display());
    }
    Ok(())
}
