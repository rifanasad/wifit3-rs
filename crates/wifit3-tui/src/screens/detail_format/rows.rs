use super::*;

type HashlineGroupKey = (Option<i64>, String, String, Vec<u8>, bool);

pub fn hashline_groups(hashlines: &[DatedHashline]) -> Vec<Vec<DatedHashline>> {
    let mut groups: Vec<Vec<DatedHashline>> = Vec::new();
    let mut last_key: Option<HashlineGroupKey> = None;
    for hashline in hashlines {
        let key = (
            hashline.first_captured().map(|epoch| epoch.div_euclid(60)),
            hashline.pair_label.clone(),
            hashline.mac_sta.clone(),
            hashline.essid.clone(),
            hashline.authorized,
        );
        if last_key.as_ref() == Some(&key) {
            if let Some(group) = groups.last_mut() {
                group.push(hashline.clone());
            }
        } else {
            groups.push(vec![hashline.clone()]);
            last_key = Some(key);
        }
    }
    groups
}

fn wordlists_text(count: usize) -> String {
    format!("{count} wordlist{}", if count == 1 { "" } else { "s" })
}

pub fn exhausted_count_text(
    group: &[DatedHashline],
    exhausted: &BTreeMap<String, Vec<ExhaustedWordlist>>,
) -> String {
    let per_line: Vec<std::collections::BTreeSet<String>> = group
        .iter()
        .map(|hashline| {
            exhausted
                .get(&hashline.id)
                .map(|items| items.iter().map(|item| item.identity.clone()).collect())
                .unwrap_or_default()
        })
        .collect();
    let on_any: std::collections::BTreeSet<String> =
        per_line.iter().flat_map(|set| set.iter().cloned()).collect();
    if on_any.is_empty() {
        return String::new();
    }
    let all_lines =
        per_line.iter().fold(on_any.clone(), |acc, set| acc.intersection(set).cloned().collect());
    let on_some = on_any.len().saturating_sub(all_lines.len());
    format!(
        "{} exhausted{}",
        wordlists_text(on_any.len()),
        if on_some > 0 { format!(" ({on_some} on some lines)") } else { String::new() }
    )
}

pub fn hashline_prompt(
    group: &[DatedHashline],
    now: i64,
    show_client: bool,
    show_ssid: bool,
    exhausted_count: &str,
    exhausted_width: usize,
) -> String {
    let first = &group[0];
    let verdict = verdict_column(first.authorized);
    let mut trailing: Vec<(String, String)> = vec![(
        ljust(&if group.len() > 1 { format!("×{}", group.len()) } else { String::new() }, 3),
        "$foreground-muted".to_string(),
    )];
    if exhausted_width > 0 {
        trailing.push((ljust(exhausted_count, exhausted_width), "italic $text-accent".to_string()));
    }
    if show_ssid {
        trailing.push((displayable_ssid(&first.essid), String::new()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    row_content(
        first.first_captured(),
        now,
        &first.pair_label,
        &first.client_text(),
        verdict,
        show_client,
        &trailing_refs,
    )
}

pub fn hashline_tooltip(_group: &[DatedHashline], authorized: bool) -> String {
    verdict_tooltip(authorized).to_string()
}

pub fn handshake_prompt(
    handshake: &HandshakeRow,
    now: i64,
    show_client: bool,
    show_ssid: bool,
    label_width: usize,
) -> String {
    let mut trailing: Vec<(String, String)> = Vec::new();
    if show_ssid {
        let ssid = match &handshake.hashline_essid {
            Some(bytes) => displayable_ssid(bytes),
            None => handshake.ssid.clone(),
        };
        trailing.push((ssid, String::new()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    let client = format!("…{}", last_five(&handshake.client_mac));
    row_content(
        Some(handshake.first_seen),
        now,
        &ljust(&handshake.messages_label, label_width),
        &client,
        verdict_column(handshake.authorized),
        show_client,
        &trailing_refs,
    )
}

pub fn pwe_column(commit: &SaeCommitRow) -> (&'static str, &'static str) {
    if commit.has_target {
        ("crackable", "$text-success")
    } else if commit.state_search_failed {
        ("uncrackable", "$text-error")
    } else {
        ("maybe crackable?", "$text-warning")
    }
}

pub fn pwe_tooltip(commit: &SaeCommitRow) -> &'static str {
    if commit.has_target {
        CRACKABLE_TOOLTIP
    } else if commit.state_search_failed {
        UNCRACKABLE_TOOLTIP
    } else {
        MAYBE_CRACKABLE_TOOLTIP
    }
}

pub fn sae_prompt(
    commit: &SaeCommitRow,
    now: i64,
    show_client: bool,
    exhausted_count: &str,
    exhausted_width: usize,
) -> String {
    let mut trailing: Vec<(String, String)> = Vec::new();
    if exhausted_width > 0 {
        trailing.push((ljust(exhausted_count, exhausted_width), "italic $text-accent".to_string()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    row_content(
        Some(commit.timestamp),
        now,
        commit.method.label(),
        &format!("…{}", last_five(&commit.client_mac)),
        pwe_column(commit),
        show_client,
        &trailing_refs,
    )
}
