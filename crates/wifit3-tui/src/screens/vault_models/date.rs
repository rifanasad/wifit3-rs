//! UTC civil date helpers for the Vault models.

pub fn epoch_sort_key(epoch: Option<i64>) -> (bool, i64) {
    (epoch.is_some(), epoch.unwrap_or(0))
}

pub const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Days since 1970-01-01 to `(year, month, day)` (Howard Hinnant's civil calendar).
pub fn civil_date(epoch: i64) -> (i64, u32, u32) {
    let days = epoch.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

pub fn year_day(epoch: i64) -> i64 {
    let (year, _, day) = civil_date(epoch);
    let start = days_from_civil(year, 1, 1);
    epoch.div_euclid(86_400) - start + day as i64 - 1
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month as i64 - 3 } else { month as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn clock_hhmm(epoch: i64) -> String {
    let secs = epoch.rem_euclid(86_400);
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

/// `today  19:37`, `Oct 22 19:37`, `Oct 22 2025`; `no date` for None (UTC civil).
pub fn date_text_at(epoch: Option<i64>, now: i64) -> String {
    let Some(epoch) = epoch else {
        return "no date".to_string();
    };
    let (year, month, day) = civil_date(epoch);
    let (now_year, _, _) = civil_date(now);
    if year != now_year {
        return format!("{} {day:02} {year}", MONTHS[month as usize - 1]);
    }
    if year_day(epoch) == year_day(now) {
        return format!("today  {}", clock_hhmm(epoch));
    }
    format!("{} {day:02} {}", MONTHS[month as usize - 1], clock_hhmm(epoch))
}

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub fn date_text(epoch: Option<i64>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    date_text_at(epoch, now)
}
