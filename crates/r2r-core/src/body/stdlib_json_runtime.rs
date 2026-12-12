//! Pure-std RFC 8259 JSON parser & query runtime emitted on demand for `JSON.parse` / `JSON.valid?`.

pub(super) const JSON_READ_RUNTIME: &str = r#"
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
enum R2rJsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<R2rJsonVal>),
    Object(Vec<(String, R2rJsonVal)>),
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct R2rJson {
    value: R2rJsonVal,
    valid: bool,
}

#[allow(dead_code)]
const R2R_JSON_MAX_DEPTH: usize = 128;

#[allow(dead_code)]
struct R2rJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

#[allow(dead_code)]
impl<'a> R2rJsonParser<'a> {
    fn parse_root(src: &'a str) -> Result<R2rJsonVal, ()> {
        let mut p = Self { src, bytes: src.as_bytes(), pos: 0 };
        p.skip_ws();
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(());
        }
        Ok(val)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        match self.peek().ok_or(())? {
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(R2rJsonVal::Null)
                } else {
                    Err(())
                }
            }
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(R2rJsonVal::Bool(true))
                } else {
                    Err(())
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(R2rJsonVal::Bool(false))
                } else {
                    Err(())
                }
            }
            b'"' => self.parse_string().map(R2rJsonVal::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        if self.pos + 4 > self.bytes.len() {
            return Err(());
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(()),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(());
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or(())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(());
                            }
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err(());
                            }
                            let cp = 0x10000
                                + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or(())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err(());
                        } else {
                            let ch = char::from_u32(u1 as u32).ok_or(())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(()),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let ch = self.src[self.pos..].chars().next().ok_or(())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<R2rJsonVal, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek().ok_or(())? {
            b'0' => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let tok = &self.src[start..self.pos];
        if !is_float {
            if let Ok(n) = tok.parse::<i64>() {
                return Ok(R2rJsonVal::Int(n));
            }
        }
        let f = tok.parse::<f64>().map_err(|_| ())?;
        if !f.is_finite() {
            return Err(());
        }
        Ok(R2rJsonVal::Float(f))
    }

    fn parse_array(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        if depth >= R2R_JSON_MAX_DEPTH {
            return Err(());
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(R2rJsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(R2rJsonVal::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<R2rJsonVal, ()> {
        if depth >= R2R_JSON_MAX_DEPTH {
            return Err(());
        }
        self.pos += 1;
        self.skip_ws();
        let mut pairs: Vec<(String, R2rJsonVal)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(R2rJsonVal::Object(pairs));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let k = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            self.skip_ws();
            let v = self.parse_value(depth + 1)?;
            if let Some(slot) = pairs.iter_mut().find(|(ek, _)| ek == &k) {
                slot.1 = v;
            } else {
                pairs.push((k, v));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(R2rJsonVal::Object(pairs));
                }
                _ => return Err(()),
            }
        }
    }
}

#[allow(dead_code)]
fn r2r_json_read_escape_into(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[allow(dead_code)]
fn r2r_json_val_write(v: &R2rJsonVal, out: &mut String) {
    match v {
        R2rJsonVal::Null => out.push_str("null"),
        R2rJsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        R2rJsonVal::Int(n) => out.push_str(&n.to_string()),
        R2rJsonVal::Float(f) => {
            if f.is_finite() {
                let s = f.to_string();
                out.push_str(&s);
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    out.push_str(".0");
                }
            } else {
                out.push_str("null");
            }
        }
        R2rJsonVal::Str(s) => r2r_json_read_escape_into(s, out),
        R2rJsonVal::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                r2r_json_val_write(item, out);
            }
            out.push(']');
        }
        R2rJsonVal::Object(pairs) => {
            out.push('{');
            for (i, (k, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                r2r_json_read_escape_into(k, out);
                out.push(':');
                r2r_json_val_write(val, out);
            }
            out.push('}');
        }
    }
}

#[allow(dead_code)]
fn r2r_json_valid(raw: &str) -> bool {
    R2rJsonParser::parse_root(raw).is_ok()
}

#[allow(dead_code)]
impl R2rJson {
    pub(crate) fn parse(raw: &str) -> Self {
        match R2rJsonParser::parse_root(raw) {
            Ok(value) => Self { value, valid: true },
            Err(()) => Self { value: R2rJsonVal::Null, valid: false },
        }
    }

    pub(crate) fn get(&self, key: &str) -> Self {
        if !self.valid {
            return Self { value: R2rJsonVal::Null, valid: false };
        }
        if let R2rJsonVal::Object(pairs) = &self.value {
            if let Some((_, v)) = pairs.iter().find(|(k, _)| k == key) {
                return Self { value: v.clone(), valid: self.valid };
            }
        }
        Self { value: R2rJsonVal::Null, valid: false }
    }

    pub(crate) fn at(&self, idx: i64) -> Self {
        if !self.valid || idx < 0 {
            return Self { value: R2rJsonVal::Null, valid: false };
        }
        if let R2rJsonVal::Array(items) = &self.value {
            if let Some(v) = usize::try_from(idx).ok().and_then(|u| items.get(u)) {
                return Self { value: v.clone(), valid: self.valid };
            }
        }
        Self { value: R2rJsonVal::Null, valid: false }
    }

    pub(crate) fn str_field(&self, key: &str) -> String {
        self.get(key).as_str_val()
    }

    pub(crate) fn as_str_val(&self) -> String {
        match &self.value {
            R2rJsonVal::Str(s) => s.clone(),
            _ => String::new(),
        }
    }

    pub(crate) fn int_field(&self, key: &str) -> i64 {
        self.get(key).as_i64_val()
    }

    pub(crate) fn as_i64_val(&self) -> i64 {
        match self.value {
            R2rJsonVal::Int(n) => n,
            _ => 0,
        }
    }

    pub(crate) fn bool_field(&self, key: &str) -> bool {
        self.get(key).as_bool_val()
    }

    pub(crate) fn as_bool_val(&self) -> bool {
        match self.value {
            R2rJsonVal::Bool(b) => b,
            _ => false,
        }
    }

    pub(crate) fn array(&self) -> Vec<R2rJson> {
        if !self.valid {
            return Vec::new();
        }
        match &self.value {
            R2rJsonVal::Array(items) => items
                .iter()
                .cloned()
                .map(|value| Self { value, valid: true })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn keys(&self) -> Vec<String> {
        if !self.valid {
            return Vec::new();
        }
        match &self.value {
            R2rJsonVal::Object(pairs) => pairs.iter().map(|(k, _)| k.clone()).collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn is_present(&self) -> bool {
        self.valid && !matches!(self.value, R2rJsonVal::Null)
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.valid
    }

    pub(crate) fn is_empty(&self) -> bool {
        match &self.value {
            R2rJsonVal::Null => true,
            R2rJsonVal::Str(s) => s.is_empty(),
            R2rJsonVal::Array(a) => a.is_empty(),
            R2rJsonVal::Object(o) => o.is_empty(),
            _ => false,
        }
    }

    pub(crate) fn to_json_string(&self) -> String {
        match &self.value {
            R2rJsonVal::Str(s) => s.clone(),
            other => {
                let mut out = String::new();
                r2r_json_val_write(other, &mut out);
                out
            }
        }
    }
}
"#;

