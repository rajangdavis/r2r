pub(crate) const SPLIT_SQL_HELPER: &str = r#"fn split_sql_statements(script: &str) -> Vec<&str> {
    let bytes = script.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            while i < len {
                if bytes[i] == q {
                    if i + 1 < len && bytes[i + 1] == q { i += 2; } else { i += 1; break; }
                } else { i += 1; }
            }
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' { i += 1; }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') { i += 1; }
            i = (i + 2).min(len);
            continue;
        }
        if b == b';' {
            let chunk = script[start..i].trim();
            if !chunk.is_empty() { out.push(chunk); }
            start = i + 1;
        }
        i += 1;
    }
    let tail = script[start..].trim();
    if !tail.is_empty() { out.push(tail); }
    out
}
"#;

pub(crate) const MYSQL_DECODE_HELPERS: &str = r#"#[allow(dead_code)]
fn db_decode_mysql_datetime_buf(raw: ::sqlx::mysql::MySqlValueRef<'_>, is_date: bool) -> Option<([u8; 23], u8)> {
    let bytes: &[u8] = <&[u8] as ::sqlx::Decode<'_, ::sqlx::MySql>>::decode(raw).ok()?;
    let mut buf = [0u8; 23];
    if bytes.len() >= 10 && bytes.len() <= 23 && bytes.is_ascii() && bytes[4] == b'-' && bytes[7] == b'-' {
        buf[..bytes.len()].copy_from_slice(bytes);
        return Some((buf, bytes.len() as u8));
    }
    if bytes.is_empty() {
        let z: &[u8] = if is_date { b"0000-00-00" } else { b"0000-00-00 00:00:00" };
        buf[..z.len()].copy_from_slice(z);
        return Some((buf, z.len() as u8));
    }
    if bytes.len() < 4 {
        return None;
    }
    let year = u16::from_le_bytes([bytes[0], bytes[1]]);
    let month = bytes[2];
    let day = bytes[3];
    buf[0] = b'0' + ((year / 1000) % 10) as u8;
    buf[1] = b'0' + ((year / 100) % 10) as u8;
    buf[2] = b'0' + ((year / 10) % 10) as u8;
    buf[3] = b'0' + (year % 10) as u8;
    buf[4] = b'-';
    buf[5] = b'0' + (month / 10) % 10;
    buf[6] = b'0' + (month % 10);
    buf[7] = b'-';
    buf[8] = b'0' + (day / 10) % 10;
    buf[9] = b'0' + (day % 10);
    if bytes.len() == 4 || is_date {
        return Some((buf, 10));
    }
    if bytes.len() < 7 {
        return None;
    }
    let hour = bytes[4];
    let min = bytes[5];
    let sec = bytes[6];
    buf[10] = b' ';
    buf[11] = b'0' + (hour / 10) % 10;
    buf[12] = b'0' + (hour % 10);
    buf[13] = b':';
    buf[14] = b'0' + (min / 10) % 10;
    buf[15] = b'0' + (min % 10);
    buf[16] = b':';
    buf[17] = b'0' + (sec / 10) % 10;
    buf[18] = b'0' + (sec % 10);
    if bytes.len() >= 11 {
        let micros = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        if micros > 0 {
            let ms = micros / 1000;
            buf[19] = b'.';
            buf[20] = b'0' + ((ms / 100) % 10) as u8;
            buf[21] = b'0' + ((ms / 10) % 10) as u8;
            buf[22] = b'0' + (ms % 10) as u8;
            return Some((buf, 23));
        }
    }
    Some((buf, 19))
}

#[allow(dead_code)]
fn db_decode_mysql_datetime(raw: ::sqlx::mysql::MySqlValueRef<'_>, is_date: bool) -> Option<String> {
    let (buf, len) = db_decode_mysql_datetime_buf(raw, is_date)?;
    std::str::from_utf8(&buf[..len as usize]).ok().map(|s| s.to_string())
}

#[allow(dead_code)]
enum BorrowedStr<'r> {
    Borrowed(&'r str),
    Inline { buf: [u8; 23], len: u8 },
    Owned(String),
}

impl<'r> BorrowedStr<'r> {
    #[inline]
    #[allow(dead_code)]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Inline { buf, len } => std::str::from_utf8(&buf[..*len as usize]).unwrap_or(""),
            Self::Owned(s) => s.as_str(),
        }
    }
}

#[allow(dead_code)]
fn db_col_ordinal(cols: &[::sqlx::mysql::MySqlColumn], name: &str) -> Result<usize, String> {
    cols.iter()
        .find(|c| ::sqlx::Column::name(*c) == name)
        .map(::sqlx::Column::ordinal)
        .ok_or_else(|| format!("missing MySQL result column `{name}`"))
}

#[allow(dead_code)]
fn db_get_borrowed_str<'r>(row: &'r ::sqlx::mysql::MySqlRow, idx: usize) -> Result<BorrowedStr<'r>, ::sqlx::Error> {
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, idx) {
        if !::sqlx::ValueRef::is_null(&raw) {
            let kind: u8 = {
                let ti = ::sqlx::ValueRef::type_info(&raw);
                match ::sqlx::TypeInfo::name(&*ti) {
                    "DATE" => 1,
                    "DATETIME" | "TIMESTAMP" => 2,
                    "VARCHAR" | "CHAR" | "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => 3,
                    _ => 0,
                }
            };
            match kind {
                1 => {
                    if let Some((buf, len)) = db_decode_mysql_datetime_buf(raw, true) {
                        return Ok(BorrowedStr::Inline { buf, len });
                    }
                }
                2 => {
                    if let Some((buf, len)) = db_decode_mysql_datetime_buf(raw, false) {
                        return Ok(BorrowedStr::Inline { buf, len });
                    }
                }
                3 => {
                    if let Ok(s) = <&'r str as ::sqlx::Decode<'r, ::sqlx::MySql>>::decode(raw) {
                        return Ok(BorrowedStr::Borrowed(s));
                    }
                }
                _ => {}
            }
        }
    }
    if let Ok(s) = ::sqlx::Row::try_get::<&'r str, usize>(row, idx) {
        return Ok(BorrowedStr::Borrowed(s));
    }
    db_get_string(row, idx).map(BorrowedStr::Owned)
}

#[allow(dead_code)]
fn db_get_opt_borrowed_str<'r>(row: &'r ::sqlx::mysql::MySqlRow, idx: usize) -> Result<Option<BorrowedStr<'r>>, ::sqlx::Error> {
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, idx) {
        if ::sqlx::ValueRef::is_null(&raw) {
            return Ok(None);
        }
        let kind: u8 = {
            let ti = ::sqlx::ValueRef::type_info(&raw);
            match ::sqlx::TypeInfo::name(&*ti) {
                "DATE" => 1,
                "DATETIME" | "TIMESTAMP" => 2,
                "VARCHAR" | "CHAR" | "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => 3,
                _ => 0,
            }
        };
        match kind {
            1 => {
                if let Some((buf, len)) = db_decode_mysql_datetime_buf(raw, true) {
                    return Ok(Some(BorrowedStr::Inline { buf, len }));
                }
            }
            2 => {
                if let Some((buf, len)) = db_decode_mysql_datetime_buf(raw, false) {
                    return Ok(Some(BorrowedStr::Inline { buf, len }));
                }
            }
            3 => {
                if let Ok(s) = <&'r str as ::sqlx::Decode<'r, ::sqlx::MySql>>::decode(raw) {
                    return Ok(Some(BorrowedStr::Borrowed(s)));
                }
            }
            _ => {}
        }
    }
    if let Ok(opt) = ::sqlx::Row::try_get::<Option<&'r str>, usize>(row, idx) {
        return Ok(opt.map(BorrowedStr::Borrowed));
    }
    db_get_opt_string(row, idx).map(|o| o.map(BorrowedStr::Owned))
}

#[allow(dead_code)]
fn db_get_string<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<String, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, col) {
        if !::sqlx::ValueRef::is_null(&raw) {
            let kind: u8 = {
                let ti = ::sqlx::ValueRef::type_info(&raw);
                match ::sqlx::TypeInfo::name(&*ti) {
                    "DATE" => 1,
                    "DATETIME" | "TIMESTAMP" => 2,
                    _ if <String as ::sqlx::Type<::sqlx::MySql>>::compatible(&*ti) => 3,
                    _ => 0,
                }
            };
            match kind {
                1 => { if let Some(s) = db_decode_mysql_datetime(raw, true) { return Ok(s); } }
                2 => { if let Some(s) = db_decode_mysql_datetime(raw, false) { return Ok(s); } }
                3 => { if let Ok(s) = <String as ::sqlx::Decode<'_, ::sqlx::MySql>>::decode(raw) { return Ok(s); } }
                _ => {}
            }
        }
    }
    ::sqlx::Row::try_get::<String, _>(row, col)
}

#[allow(dead_code)]
fn db_get_opt_string<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<Option<String>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    if let Ok(raw) = ::sqlx::Row::try_get_raw(row, col) {
        if ::sqlx::ValueRef::is_null(&raw) {
            return Ok(None);
        }
        let kind: u8 = {
            let ti = ::sqlx::ValueRef::type_info(&raw);
            match ::sqlx::TypeInfo::name(&*ti) {
                "DATE" => 1,
                "DATETIME" | "TIMESTAMP" => 2,
                _ if <String as ::sqlx::Type<::sqlx::MySql>>::compatible(&*ti) => 3,
                _ => 0,
            }
        };
        match kind {
            1 => { if let Some(s) = db_decode_mysql_datetime(raw, true) { return Ok(Some(s)); } }
            2 => { if let Some(s) = db_decode_mysql_datetime(raw, false) { return Ok(Some(s)); } }
            3 => { if let Ok(s) = <String as ::sqlx::Decode<'_, ::sqlx::MySql>>::decode(raw) { return Ok(Some(s)); } }
            _ => {}
        }
    }
    ::sqlx::Row::try_get::<Option<String>, _>(row, col)
}

#[allow(dead_code)]
fn db_get_bool<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<bool, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    match ::sqlx::Row::try_get::<bool, _>(row, col) {
        Ok(v) => Ok(v),
        Err(_) => ::sqlx::Row::try_get::<i64, _>(row, col).map(|n| n != 0),
    }
}

#[allow(dead_code)]
fn db_get_opt_bool<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<Option<bool>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    match ::sqlx::Row::try_get::<Option<bool>, _>(row, col) {
        Ok(v) => Ok(v),
        Err(_) => ::sqlx::Row::try_get::<Option<i64>, _>(row, col).map(|o| o.map(|n| n != 0)),
    }
}

#[allow(dead_code)]
fn db_get_f64<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<f64, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    match ::sqlx::Row::try_get::<f64, _>(row, col) {
        Ok(v) => Ok(v),
        Err(_) => ::sqlx::Row::try_get::<i64, _>(row, col).map(|n| n as f64),
    }
}

#[allow(dead_code)]
fn db_get_opt_f64<'r, I>(row: &'r ::sqlx::mysql::MySqlRow, col: I) -> Result<Option<f64>, ::sqlx::Error>
where
    I: ::sqlx::ColumnIndex<::sqlx::mysql::MySqlRow> + Copy,
{
    match ::sqlx::Row::try_get::<Option<f64>, _>(row, col) {
        Ok(v) => Ok(v),
        Err(_) => ::sqlx::Row::try_get::<Option<i64>, _>(row, col).map(|o| o.map(|n| n as f64)),
    }
}
"#;
