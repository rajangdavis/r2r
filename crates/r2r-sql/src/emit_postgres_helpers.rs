/// PostgreSQL wire-level row decoding helpers embedded into emitted `db.rs`.
pub(crate) const PG_DECODE_HELPERS: &str = r#"#[allow(dead_code)]
enum BorrowedStr<'r> {
    Borrowed(&'r str),
    Owned(String),
}

impl<'r> BorrowedStr<'r> {
    #[inline]
    #[allow(dead_code)]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

#[allow(dead_code)]
fn pg_col_ordinal(cols: &[::sqlx::postgres::PgColumn], name: &str) -> Result<usize, String> {
    cols.iter()
        .find(|c| ::sqlx::Column::name(*c) == name)
        .map(::sqlx::Column::ordinal)
        .ok_or_else(|| format!("missing PostgreSQL result column {name}"))
}

#[allow(dead_code)]
fn pg_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

#[allow(dead_code)]
fn pg_format_timestamp(micros: i64) -> String {
    let total_secs = micros.div_euclid(1_000_000) + 946_684_800;
    let days = total_secs.div_euclid(86_400);
    let secs = total_secs.rem_euclid(86_400);
    let (y, m, d) = pg_civil_from_days(days);
    let hh = secs / 3_600;
    let mm = (secs % 3_600) / 60;
    let ss = secs % 60;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, hh, mm, ss)
}

#[allow(dead_code)]
fn pg_decode_timestamp(raw: ::sqlx::postgres::PgValueRef<'_>) -> Option<String> {
    let micros: i64 = <i64 as ::sqlx::Decode<'_, ::sqlx::Postgres>>::decode(raw).ok()?;
    Some(pg_format_timestamp(micros))
}

#[allow(dead_code)]
fn pg_decode_date(raw: ::sqlx::postgres::PgValueRef<'_>) -> Option<String> {
    let days: i32 = <i32 as ::sqlx::Decode<'_, ::sqlx::Postgres>>::decode(raw).ok()?;
    let (y, m, d) = pg_civil_from_days(days as i64 + 10_957);
    Some(format!("{:04}-{:02}-{:02}", y, m, d))
}

#[allow(dead_code)]
fn pg_decode_time(raw: ::sqlx::postgres::PgValueRef<'_>) -> Option<String> {
    let micros: i64 = <i64 as ::sqlx::Decode<'_, ::sqlx::Postgres>>::decode(raw).ok()?;
    let total_secs = micros.div_euclid(1_000_000).rem_euclid(86_400);
    let hh = total_secs / 3_600;
    let mm = (total_secs % 3_600) / 60;
    let ss = total_secs % 60;
    Some(format!("{:02}:{:02}:{:02}", hh, mm, ss))
}

#[allow(dead_code)]
fn pg_decode_uuid(raw: ::sqlx::postgres::PgValueRef<'_>) -> Option<String> {
    let b: &[u8] = <&[u8] as ::sqlx::Decode<'_, ::sqlx::Postgres>>::decode(raw).ok()?;
    if b.len() == 16 {
        Some(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        ))
    } else if b.len() == 36 {
        std::str::from_utf8(b).ok().map(str::to_string)
    } else {
        None
    }
}

#[allow(dead_code)]
fn pg_decode_temporal_or_uuid(raw: ::sqlx::postgres::PgValueRef<'_>) -> Option<String> {
    let kind = {
        let ti = ::sqlx::ValueRef::type_info(&raw);
        match ::sqlx::TypeInfo::name(&*ti) {
            "TIMESTAMP" | "TIMESTAMPTZ" => 1u8,
            "DATE" => 2u8,
            "TIME" => 3u8,
            "UUID" => 4u8,
            _ => 0u8,
        }
    };
    match kind {
        1 => pg_decode_timestamp(raw),
        2 => pg_decode_date(raw),
        3 => pg_decode_time(raw),
        4 => pg_decode_uuid(raw),
        _ => None,
    }
}

#[allow(dead_code)]
fn pg_get_borrowed_str<'r>(row: &'r ::sqlx::postgres::PgRow, idx: usize) -> Result<BorrowedStr<'r>, ::sqlx::Error> {
    if let Ok(s) = ::sqlx::Row::try_get::<&'r str, usize>(row, idx) {
        return Ok(BorrowedStr::Borrowed(s));
    }
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, idx) {
        if !::sqlx::ValueRef::is_null(&raw) {
            if let Some(s) = pg_decode_temporal_or_uuid(raw) {
                return Ok(BorrowedStr::Owned(s));
            }
        }
    }
    pg_get_string(row, idx).map(BorrowedStr::Owned)
}

#[allow(dead_code)]
fn pg_get_opt_borrowed_str<'r>(row: &'r ::sqlx::postgres::PgRow, idx: usize) -> Result<Option<BorrowedStr<'r>>, ::sqlx::Error> {
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, idx) {
        if ::sqlx::ValueRef::is_null(&raw) {
            return Ok(None);
        }
        if let Some(s) = pg_decode_temporal_or_uuid(raw) {
            return Ok(Some(BorrowedStr::Owned(s)));
        }
    }
    if let Ok(opt) = ::sqlx::Row::try_get::<Option<&'r str>, usize>(row, idx) {
        return Ok(opt.map(BorrowedStr::Borrowed));
    }
    pg_get_opt_string(row, idx).map(|o| o.map(BorrowedStr::Owned))
}

#[allow(dead_code)]
fn pg_get_string<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<String, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, col) {
        if !::sqlx::ValueRef::is_null(&raw) {
            if let Some(s) = pg_decode_temporal_or_uuid(raw) {
                return Ok(s);
            }
        }
    }
    ::sqlx::Row::try_get::<String, _>(row, col)
}

#[allow(dead_code)]
fn pg_get_opt_string<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<Option<String>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, col) {
        if ::sqlx::ValueRef::is_null(&raw) {
            return Ok(None);
        }
        if let Some(s) = pg_decode_temporal_or_uuid(raw) {
            return Ok(Some(s));
        }
    }
    ::sqlx::Row::try_get::<Option<String>, _>(row, col)
}

#[allow(dead_code)]
fn pg_get_bool<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<bool, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    ::sqlx::Row::try_get::<bool, _>(row, col)
}

#[allow(dead_code)]
fn pg_get_opt_bool<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<Option<bool>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    ::sqlx::Row::try_get::<Option<bool>, _>(row, col)
}

#[allow(dead_code)]
fn pg_get_f64<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<f64, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    ::sqlx::Row::try_get::<f64, _>(row, col)
}

#[allow(dead_code)]
fn pg_get_opt_f64<'r, I>(row: &'r ::sqlx::postgres::PgRow, col: I) -> Result<Option<f64>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::postgres::PgRow> + Copy,
{
    ::sqlx::Row::try_get::<Option<f64>, _>(row, col)
}
"#;
