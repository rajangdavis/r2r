#![allow(dead_code)]
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

static PROC_SEQ: AtomicU64 = AtomicU64::new(0);

pub const RUSQLITE_STUB: &str = r#"
use std::fmt;
use std::ops::BitOr;

#[derive(Debug)]
pub enum Error {
    QueryReturnedNoRows,
    Other(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::QueryReturnedNoRows => write!(f, "no rows"),
            Error::Other(s) => write!(f, "{s}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub mod types {
    use super::Error;
    pub type FromSqlResult<T> = std::result::Result<T, Error>;

    #[derive(Debug, Clone, Copy)]
    pub enum ValueRef<'a> {
        Null,
        Integer(i64),
        Real(f64),
        Text(&'a [u8]),
        Blob(&'a [u8]),
    }

    impl<'a> ValueRef<'a> {
        pub fn as_str(&self) -> FromSqlResult<&'a str> {
            match self {
                ValueRef::Text(b) => std::str::from_utf8(b).map_err(|e| Error::Other(e.to_string())),
                _ => Ok(""),
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OpenFlags(pub u32);

impl OpenFlags {
    pub const SQLITE_OPEN_READ_ONLY: Self = Self(1);
    pub const SQLITE_OPEN_READ_WRITE: Self = Self(2);
    pub const SQLITE_OPEN_CREATE: Self = Self(4);
    pub const SQLITE_OPEN_NO_MUTEX: Self = Self(8);
}

impl BitOr for OpenFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}

pub trait ToSql {}
impl ToSql for i64 {}
impl ToSql for i32 {}
impl ToSql for f64 {}
impl ToSql for bool {}
impl ToSql for String {}
impl ToSql for &str {}
impl<T: ToSql + ?Sized> ToSql for &T {}
impl<T: ToSql> ToSql for Option<T> {}

pub trait FromSql: Sized {
    fn stub_val() -> Self;
}
impl FromSql for i64 { fn stub_val() -> Self { 0 } }
impl FromSql for i32 { fn stub_val() -> Self { 0 } }
impl FromSql for f64 { fn stub_val() -> Self { 0.0 } }
impl FromSql for bool { fn stub_val() -> Self { false } }
impl FromSql for String { fn stub_val() -> Self { String::new() } }
impl<T: FromSql> FromSql for Option<T> { fn stub_val() -> Self { None } }

pub trait RowIndex {}
impl RowIndex for usize {}
impl RowIndex for &str {}

pub struct Row<'stmt>(std::marker::PhantomData<&'stmt ()>);
impl<'stmt> Row<'stmt> {
    pub fn get<I: RowIndex, T: FromSql>(&self, _idx: I) -> Result<T> {
        Ok(T::stub_val())
    }
    pub fn get_ref<I: RowIndex>(&self, _idx: I) -> Result<types::ValueRef<'_>> {
        Ok(types::ValueRef::Text(b""))
    }
}

pub trait Params {}
impl Params for () {}
impl Params for &[(&str, &dyn ToSql)] {}
impl Params for &[&dyn ToSql] {}
pub struct ParamsFromIter<I>(pub I);
impl<I> Params for ParamsFromIter<I> {}
pub fn params_from_iter<I>(iter: I) -> ParamsFromIter<I>
where
    I: IntoIterator,
    I::Item: ToSql,
{
    ParamsFromIter(iter)
}
impl<const N: usize> Params for [&str; N] {}
macro_rules! impl_tuple_params {
    ($($T:ident),+) => {
        impl<$($T: ToSql),+> Params for ($($T,)+) {}
    };
}
impl_tuple_params!(T1);
impl_tuple_params!(T1, T2);
impl_tuple_params!(T1, T2, T3);
impl_tuple_params!(T1, T2, T3, T4);
impl_tuple_params!(T1, T2, T3, T4, T5);
impl_tuple_params!(T1, T2, T3, T4, T5, T6);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15);
impl_tuple_params!(T1, T2, T3, T4, T5, T6, T7, T8, T9, T10, T11, T12, T13, T14, T15, T16);

pub struct Rows<'stmt>(std::marker::PhantomData<&'stmt ()>);
impl<'stmt> Rows<'stmt> {
    pub fn next(&mut self) -> Result<Option<&Row<'stmt>>> { Ok(None) }
}

pub struct MappedRows<'stmt, F>(std::marker::PhantomData<(&'stmt (), F)>);
impl<'stmt, T, F: FnMut(&Row<'_>) -> Result<T>> Iterator for MappedRows<'stmt, F> {
    type Item = Result<T>;
    fn next(&mut self) -> Option<Self::Item> { None }
}

pub struct Statement<'conn>(std::marker::PhantomData<&'conn ()>);
impl<'conn> Statement<'conn> {
    pub fn column_names(&self) -> std::vec::IntoIter<&'static str> { Vec::new().into_iter() }
    pub fn column_index(&self, _name: &str) -> Result<usize> { Ok(0) }
    pub fn query<P: Params>(&mut self, _p: P) -> Result<Rows<'_>> { Ok(Rows(std::marker::PhantomData)) }
    pub fn query_row<T, P: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&mut self, _p: P, f: F) -> Result<T> {
        let r = Row(std::marker::PhantomData);
        f(&r)
    }
    pub fn query_map<T, P: Params, F: FnMut(&Row<'_>) -> Result<T>>(&mut self, _p: P, _f: F) -> Result<MappedRows<'_, F>> {
        Ok(MappedRows(std::marker::PhantomData))
    }
    pub fn execute<P: Params>(&mut self, _p: P) -> Result<usize> { Ok(1) }
}

pub struct CachedStatement<'conn>(std::marker::PhantomData<&'conn ()>);
impl<'conn> std::ops::Deref for CachedStatement<'conn> {
    type Target = Statement<'conn>;
    fn deref(&self) -> &Self::Target { unimplemented!() }
}
impl<'conn> std::ops::DerefMut for CachedStatement<'conn> {
    fn deref_mut(&mut self) -> &mut Self::Target { unimplemented!() }
}

#[derive(Debug, Clone, Copy)]
pub enum TransactionBehavior {
    Deferred,
    Immediate,
    Exclusive,
}

pub struct Transaction<'conn>(&'conn Connection);
impl<'conn> std::ops::Deref for Transaction<'conn> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target { self.0 }
}
impl<'conn> Transaction<'conn> {
    pub fn commit(self) -> Result<()> { Ok(()) }
}

pub mod hooks {
    pub struct Wal;
}

pub struct Connection;
impl Connection {
    pub fn wal_hook(&mut self, _hook: Option<fn(&mut hooks::Wal, std::os::raw::c_int) -> Result<()>>) -> Result<()> { Ok(()) }
    pub fn open_in_memory() -> Result<Self> { Ok(Self) }
    pub fn open<P: AsRef<std::path::Path>>(_p: P) -> Result<Self> { Ok(Self) }
    pub fn open_with_flags<P: AsRef<std::path::Path>>(_p: P, _f: OpenFlags) -> Result<Self> { Ok(Self) }
    pub fn execute_batch(&self, _sql: &str) -> Result<()> { Ok(()) }
    pub fn execute<P: Params>(&self, _sql: &str, _p: P) -> Result<usize> { Ok(1) }
    pub fn last_insert_rowid(&self) -> i64 { 1 }
    pub fn query_row<T, P: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&self, _sql: &str, _p: P, f: F) -> Result<T> {
        let r = Row(std::marker::PhantomData);
        f(&r)
    }
    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>> { Ok(Statement(std::marker::PhantomData)) }
    pub fn set_prepared_statement_cache_capacity(&self, _cap: usize) {}
    pub fn prepare_cached(&self, _sql: &str) -> Result<CachedStatement<'_>> { Ok(CachedStatement(std::marker::PhantomData)) }
    pub fn transaction(&mut self) -> Result<Transaction<'_>> { Ok(Transaction(self)) }
    pub fn transaction_with_behavior(&mut self, _behavior: TransactionBehavior) -> Result<Transaction<'_>> { Ok(Transaction(self)) }
}
"#;

pub const SQLX_STUB: &str = r#"
use std::borrow::Cow;
use std::fmt;
use std::future::{ready, Ready};

#[derive(Debug)]
pub struct Error(pub String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}

pub trait ConnectOptions: Sized {
    fn disable_statement_logging(self) -> Self { self }
}

pub trait Database: Sized {
    type Connection;
    type Row: Row<Database = Self>;
    type QueryResult;
    type Column: Column;
    type Statement: Statement<Database = Self>;
    type TypeInfo: TypeInfo + Clone;
    type ValueRef<'r>: ValueRef<'r, TypeInfo = Self::TypeInfo>;
}

pub struct MySql;
impl Database for MySql {
    type Connection = mysql::MySqlConnection;
    type Row = mysql::MySqlRow;
    type QueryResult = mysql::MySqlQueryResult;
    type Column = mysql::MySqlColumn;
    type Statement = mysql::MySqlStatement;
    type TypeInfo = mysql::MySqlTypeInfo;
    type ValueRef<'r> = mysql::MySqlValueRef<'r>;
}

pub struct Postgres;
impl Database for Postgres {
    type Connection = postgres::PgConnection;
    type Row = postgres::PgRow;
    type QueryResult = postgres::PgQueryResult;
    type Column = postgres::PgColumn;
    type Statement = postgres::PgStatement;
    type TypeInfo = postgres::PgTypeInfo;
    type ValueRef<'r> = postgres::PgValueRef<'r>;
}

pub struct SqlStr(pub &'static str);
impl SqlStr {
    pub fn from_static(s: &'static str) -> Self { Self(s) }
}

pub struct AssertSqlSafe<T>(pub T);

pub trait TypeInfo {
    fn name(&self) -> &str;
}

pub trait Type<DB: Database> {
    fn compatible(_ty: &DB::TypeInfo) -> bool { true }
}
impl Type<MySql> for String {}
impl Type<MySql> for &str {}
impl Type<MySql> for i64 {}
impl Type<MySql> for i32 {}
impl Type<MySql> for f64 {}
impl Type<MySql> for bool {}
impl Type<Postgres> for String {}
impl Type<Postgres> for &str {}
impl Type<Postgres> for i64 {}
impl Type<Postgres> for i32 {}
impl Type<Postgres> for f64 {}
impl Type<Postgres> for bool {}
impl<T: Type<DB>, DB: Database> Type<DB> for Option<T> {}

pub trait ValueRef<'r> {
    type TypeInfo: TypeInfo + Clone;
    fn is_null(&self) -> bool;
    fn type_info(&self) -> Cow<'_, Self::TypeInfo>;
}

pub trait Decode<'r, DB: Database>: Sized {
    fn decode(_v: DB::ValueRef<'r>) -> Result<Self, Error>;
}
impl<'r> Decode<'r, MySql> for &'r [u8] {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(&[]) }
}
impl<'r> Decode<'r, MySql> for &'r str {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok("") }
}
impl<'r> Decode<'r, MySql> for String {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(String::new()) }
}
impl<'r> Decode<'r, MySql> for i64 {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(0) }
}
impl<'r> Decode<'r, MySql> for i32 {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(0) }
}
impl<'r> Decode<'r, MySql> for f64 {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(0.0) }
}
impl<'r> Decode<'r, MySql> for bool {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(false) }
}
impl<'r, T: Decode<'r, MySql>> Decode<'r, MySql> for Option<T> {
    fn decode(_v: mysql::MySqlValueRef<'r>) -> Result<Self, Error> { Ok(None) }
}
impl<'r> Decode<'r, Postgres> for &'r [u8] {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(&[]) }
}
impl<'r> Decode<'r, Postgres> for &'r str {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok("") }
}
impl<'r> Decode<'r, Postgres> for String {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(String::new()) }
}
impl<'r> Decode<'r, Postgres> for i64 {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(0) }
}
impl<'r> Decode<'r, Postgres> for i32 {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(0) }
}
impl<'r> Decode<'r, Postgres> for f64 {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(0.0) }
}
impl<'r> Decode<'r, Postgres> for bool {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(false) }
}
impl<'r, T: Decode<'r, Postgres>> Decode<'r, Postgres> for Option<T> {
    fn decode(_v: postgres::PgValueRef<'r>) -> Result<Self, Error> { Ok(None) }
}

pub trait Column {
    fn name(&self) -> &str;
    fn ordinal(&self) -> usize;
}

pub trait ColumnIndex<R> {}
impl ColumnIndex<mysql::MySqlRow> for &str {}
impl ColumnIndex<mysql::MySqlRow> for usize {}
impl ColumnIndex<postgres::PgRow> for &str {}
impl ColumnIndex<postgres::PgRow> for usize {}

pub trait Row: Sized {
    type Database: Database;
    fn columns(&self) -> &[<Self::Database as Database>::Column];
    fn try_get_raw<'r, I: ColumnIndex<Self>>(&'r self, _idx: I) -> Result<<Self::Database as Database>::ValueRef<'r>, Error>;
    fn try_get<'r, T, I>(&'r self, idx: I) -> Result<T, Error>
    where
        T: Decode<'r, Self::Database> + Type<Self::Database>,
        I: ColumnIndex<Self>,
    {
        let raw = self.try_get_raw(idx)?;
        T::decode(raw)
    }
}

pub trait Statement {
    type Database: Database;
    fn columns(&self) -> &[<Self::Database as Database>::Column];
}

pub trait Executor<'c> {
    type Database: Database;
    fn prepare(self, _sql: SqlStr) -> Ready<Result<<Self::Database as Database>::Statement, Error>>;
}

pub struct Transaction<'c, DB: Database>(pub DB::Connection, pub std::marker::PhantomData<&'c ()>);
impl<'c, DB: Database> std::ops::Deref for Transaction<'c, DB> {
    type Target = DB::Connection;
    fn deref(&self) -> &Self::Target { &self.0 }
}
impl<'c, DB: Database> std::ops::DerefMut for Transaction<'c, DB> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
}
impl<'c, DB: Database> Transaction<'c, DB> {
    pub fn commit(self) -> Ready<Result<(), Error>> { ready(Ok(())) }
}

pub struct MySqlPool;
impl MySqlPool {
    pub fn acquire(&self) -> Ready<Result<mysql::MySqlPoolConn, Error>> {
        ready(Ok(mysql::MySqlPoolConn(mysql::MySqlConnection)))
    }
    pub fn begin(&self) -> Ready<Result<Transaction<'static, MySql>, Error>> {
        ready(Ok(Transaction(mysql::MySqlConnection, std::marker::PhantomData)))
    }
}
impl<'c> Executor<'c> for &'c MySqlPool {
    type Database = MySql;
    fn prepare(self, _sql: SqlStr) -> Ready<Result<mysql::MySqlStatement, Error>> { ready(Ok(mysql::MySqlStatement)) }
}

pub struct PgPool;
impl PgPool {
    pub fn acquire(&self) -> Ready<Result<postgres::PgPoolConn, Error>> {
        ready(Ok(postgres::PgPoolConn(postgres::PgConnection)))
    }
    pub fn begin(&self) -> Ready<Result<Transaction<'static, Postgres>, Error>> {
        ready(Ok(Transaction(postgres::PgConnection, std::marker::PhantomData)))
    }
}
impl<'c> Executor<'c> for &'c PgPool {
    type Database = Postgres;
    fn prepare(self, _sql: SqlStr) -> Ready<Result<postgres::PgStatement, Error>> { ready(Ok(postgres::PgStatement)) }
}

pub struct Query<'q, DB: Database>(std::marker::PhantomData<(&'q str, DB)>);
impl<'q, DB: Database> Query<'q, DB> {
    pub fn bind<T>(self, _v: T) -> Self { self }
    pub fn fetch_one<'e, E: Executor<'e, Database = DB>>(self, _e: E) -> Ready<Result<DB::Row, Error>> { ready(Err(Error("stub".to_string()))) }
    pub fn fetch_optional<'e, E: Executor<'e, Database = DB>>(self, _e: E) -> Ready<Result<Option<DB::Row>, Error>> { ready(Err(Error("stub".to_string()))) }
    pub fn fetch_all<'e, E: Executor<'e, Database = DB>>(self, _e: E) -> Ready<Result<Vec<DB::Row>, Error>> { ready(Err(Error("stub".to_string()))) }
    pub fn execute<'e, E: Executor<'e, Database = DB>>(self, _e: E) -> Ready<Result<DB::QueryResult, Error>> { ready(Err(Error("stub".to_string()))) }
}

pub fn query<S, DB: Database>(_sql: S) -> Query<'static, DB> { Query(std::marker::PhantomData) }

pub mod mysql {
    use super::*;

    #[derive(Clone)]
    pub struct MySqlTypeInfo;
    impl TypeInfo for MySqlTypeInfo {
        fn name(&self) -> &str { "VARCHAR" }
    }

    pub struct MySqlValueRef<'r>(pub std::marker::PhantomData<&'r ()>);
    impl<'r> ValueRef<'r> for MySqlValueRef<'r> {
        type TypeInfo = MySqlTypeInfo;
        fn is_null(&self) -> bool { false }
        fn type_info(&self) -> Cow<'_, MySqlTypeInfo> { Cow::Owned(MySqlTypeInfo) }
    }

    pub struct MySqlRow;
    impl Row for MySqlRow {
        type Database = MySql;
        fn columns(&self) -> &[MySqlColumn] { &[] }
        fn try_get_raw<'r, I: ColumnIndex<Self>>(&'r self, _idx: I) -> Result<MySqlValueRef<'r>, Error> {
            Ok(MySqlValueRef(std::marker::PhantomData))
        }
    }

    pub struct MySqlColumn;
    impl Column for MySqlColumn {
        fn name(&self) -> &str { "" }
        fn ordinal(&self) -> usize { 0 }
    }

    pub struct MySqlStatement;
    impl Statement for MySqlStatement {
        type Database = MySql;
        fn columns(&self) -> &[MySqlColumn] { &[] }
    }

    pub struct MySqlQueryResult;
    impl MySqlQueryResult {
        pub fn rows_affected(&self) -> u64 {
            1
        }
        pub fn last_insert_id(&self) -> u64 { 1 }
    }

    pub struct MySqlConnection;
    impl<'c> Executor<'c> for &'c mut MySqlConnection {
        type Database = MySql;
        fn prepare(self, _sql: SqlStr) -> Ready<Result<MySqlStatement, Error>> { ready(Ok(MySqlStatement)) }
    }

    pub struct MySqlPoolConn(pub MySqlConnection);
    impl std::ops::Deref for MySqlPoolConn {
        type Target = MySqlConnection;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl std::ops::DerefMut for MySqlPoolConn {
        fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
    }

    pub struct MySqlTransaction(pub MySqlConnection);
    impl std::ops::Deref for MySqlTransaction {
        type Target = MySqlConnection;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl std::ops::DerefMut for MySqlTransaction {
        fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
    }
    impl MySqlTransaction {
        pub fn commit(self) -> Ready<Result<(), Error>> { ready(Ok(())) }
    }

    pub struct MySqlConnectOptions;
    impl std::str::FromStr for MySqlConnectOptions {
        type Err = Error;
        fn from_str(_s: &str) -> Result<Self, Self::Err> { Ok(Self) }
    }
    impl ConnectOptions for MySqlConnectOptions {}

    pub struct MySqlPoolOptions;
    impl MySqlPoolOptions {
        pub fn new() -> Self { Self }
        pub fn max_connections(self, _n: u32) -> Self { self }
        pub fn test_before_acquire(self, _v: bool) -> Self { self }
        pub fn idle_timeout(self, _d: Option<std::time::Duration>) -> Self { self }
        pub fn max_lifetime(self, _d: Option<std::time::Duration>) -> Self { self }
        pub fn connect(self, _url: &str) -> Ready<Result<MySqlPool, Error>> { ready(Ok(MySqlPool)) }
        pub fn connect_with(self, _opts: MySqlConnectOptions) -> Ready<Result<MySqlPool, Error>> { ready(Ok(MySqlPool)) }
    }
}

pub mod postgres {
    use super::*;

    #[derive(Clone)]
    pub struct PgTypeInfo;
    impl TypeInfo for PgTypeInfo {
        fn name(&self) -> &str { "VARCHAR" }
    }

    pub struct PgValueRef<'r>(pub std::marker::PhantomData<&'r ()>);
    impl<'r> ValueRef<'r> for PgValueRef<'r> {
        type TypeInfo = PgTypeInfo;
        fn is_null(&self) -> bool { false }
        fn type_info(&self) -> Cow<'_, PgTypeInfo> { Cow::Owned(PgTypeInfo) }
    }

    pub struct PgRow;
    impl Row for PgRow {
        type Database = Postgres;
        fn columns(&self) -> &[PgColumn] { &[] }
        fn try_get_raw<'r, I: ColumnIndex<Self>>(&'r self, _idx: I) -> Result<PgValueRef<'r>, Error> {
            Ok(PgValueRef(std::marker::PhantomData))
        }
    }

    pub struct PgColumn;
    impl Column for PgColumn {
        fn name(&self) -> &str { "" }
        fn ordinal(&self) -> usize { 0 }
    }

    pub struct PgStatement;
    impl Statement for PgStatement {
        type Database = Postgres;
        fn columns(&self) -> &[PgColumn] { &[] }
    }

    pub struct PgQueryResult;
    impl PgQueryResult {
        pub fn rows_affected(&self) -> u64 { 1 }
    }

    pub struct PgConnection;
    impl<'c> Executor<'c> for &'c mut PgConnection {
        type Database = Postgres;
        fn prepare(self, _sql: SqlStr) -> Ready<Result<PgStatement, Error>> { ready(Ok(PgStatement)) }
    }

    pub struct PgPoolConn(pub PgConnection);
    impl std::ops::Deref for PgPoolConn {
        type Target = PgConnection;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl std::ops::DerefMut for PgPoolConn {
        fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
    }

    pub struct PgTransaction(pub PgConnection);
    impl std::ops::Deref for PgTransaction {
        type Target = PgConnection;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl std::ops::DerefMut for PgTransaction {
        fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
    }
    impl PgTransaction {
        pub fn commit(self) -> Ready<Result<(), Error>> { ready(Ok(())) }
    }

    pub struct PgConnectOptions;
    impl std::str::FromStr for PgConnectOptions {
        type Err = Error;
        fn from_str(_s: &str) -> Result<Self, Self::Err> { Ok(Self) }
    }
    impl ConnectOptions for PgConnectOptions {}

    pub struct PgPoolOptions;
    impl PgPoolOptions {
        pub fn new() -> Self { Self }
        pub fn max_connections(self, _n: u32) -> Self { self }
        pub fn test_before_acquire(self, _v: bool) -> Self { self }
        pub fn idle_timeout(self, _d: Option<std::time::Duration>) -> Self { self }
        pub fn max_lifetime(self, _d: Option<std::time::Duration>) -> Self { self }
        pub fn connect(self, _url: &str) -> Ready<Result<PgPool, Error>> { ready(Ok(PgPool)) }
        pub fn connect_with(self, _opts: PgConnectOptions) -> Ready<Result<PgPool, Error>> { ready(Ok(PgPool)) }
    }
}
"#;

pub const TOKIO_STUB: &str = r#"
#[macro_export]
macro_rules! try_join {
    ($a:expr, $b:expr $(,)?) => {
        async {
            match ($a).await {
                ::core::result::Result::Ok(__a) => match ($b).await {
                    ::core::result::Result::Ok(__b) => ::core::result::Result::Ok((__a, __b)),
                    ::core::result::Result::Err(__e) => ::core::result::Result::Err(__e),
                },
                ::core::result::Result::Err(__e) => ::core::result::Result::Err(__e),
            }
        }
        .await
    };
}
"#;

static TOKIO_RLIB: OnceLock<PathBuf> = OnceLock::new();

fn tokio_stub_rlib() -> &'static PathBuf {
    TOKIO_RLIB.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("r2r_sql_tokio_stub_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let rs = dir.join("tokio.rs");
        fs::write(&rs, TOKIO_STUB).unwrap();
        let st = Command::new("rustc")
            .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "tokio", "-A", "warnings", "--out-dir", dir.to_str().unwrap(), rs.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(st.status.success(), "tokio stub failed: {}", String::from_utf8_lossy(&st.stderr));
        dir.join("libtokio.rlib")
    })
}

pub const SERDE_PROC_MACRO_STUB: &str = r#"
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_derive(Serialize, attributes(serde))]
pub fn derive_serialize(_input: TokenStream) -> TokenStream { TokenStream::new() }

#[proc_macro_derive(Deserialize, attributes(serde))]
pub fn derive_deserialize(_input: TokenStream) -> TokenStream { TokenStream::new() }
"#;

pub fn strip_serde_for_rlib_check(src: &str) -> String {
    src.replace("use serde::{Deserialize, Serialize};\n", "")
        .replace(", Serialize, Deserialize", "")
}

/// Compile 100% unmodified emitted `src/db.rs` against a tiny proc-macro `serde` stub
/// plus the adapter stub `.rlib` under `rustc --edition 2021 -D warnings` (both lib and bin).
pub fn check_unmodified_db_with_serde_proc_macro(
    tag: &str,
    db_rs: &str,
    adapter_crate: &str,
    adapter_stub: &str,
    extra_main_body: Option<&str>,
) {
    let seq = PROC_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("r2r_sql_unmod_{tag}_{}_{seq}", std::process::id()));
    let out = root.join("out");
    fs::create_dir_all(&out).unwrap();

    let serde_rs = root.join("serde.rs");
    let adapter_rs = root.join(format!("{adapter_crate}.rs"));
    let target_rs = root.join("db.rs");
    fs::write(&serde_rs, SERDE_PROC_MACRO_STUB).unwrap();
    fs::write(&adapter_rs, adapter_stub).unwrap();
    fs::write(&target_rs, db_rs).unwrap();

    let st_serde = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "proc-macro", "--crate-name", "serde", "-A", "warnings", "--out-dir", out.to_str().unwrap(), serde_rs.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(st_serde.status.success(), "serde proc-macro stub failed: {}", String::from_utf8_lossy(&st_serde.stderr));

    let st_adapter = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", adapter_crate, "-A", "warnings", "--out-dir", out.to_str().unwrap(), adapter_rs.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(st_adapter.status.success(), "{adapter_crate} stub failed: {}", String::from_utf8_lossy(&st_adapter.stderr));

    let serde_so = fs::read_dir(&out).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("libserde")).unwrap();
    let adapter_rlib = out.join(format!("lib{adapter_crate}.rlib"));
    let tokio_rlib = tokio_stub_rlib();
    let target_rlib = out.join(format!("lib{tag}.rlib"));

    let st_target = Command::new("rustc")
        .args([
            "--edition", "2021", "--crate-type", "lib", "--crate-name", tag, "-D", "warnings",
            "-L", &format!("dependency={}", out.display()),
            "--extern", &format!("serde={}", serde_so.display()),
            "--extern", &format!("{adapter_crate}={}", adapter_rlib.display()),
            "--extern", &format!("tokio={}", tokio_rlib.display()),
            "-o", target_rlib.to_str().unwrap(),
            target_rs.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let main_src = match extra_main_body {
        Some(body) => format!("mod db;\nfn main() {{\n{body}\n}}\n"),
        None => "mod db;\nfn main() {}\n".to_string(),
    };
    let main_rs = root.join("main.rs");
    fs::write(&main_rs, main_src).unwrap();
    let target_bin = out.join(format!("{tag}_bin"));
    let st_bin = Command::new("rustc")
        .args([
            "--edition", "2021", "--crate-type", "bin", "--crate-name", &format!("{tag}_bin"), "-D", "warnings",
            "-L", &format!("dependency={}", out.display()),
            "--extern", &format!("serde={}", serde_so.display()),
            "--extern", &format!("{adapter_crate}={}", adapter_rlib.display()),
            "--extern", &format!("tokio={}", tokio_rlib.display()),
            "-o", target_bin.to_str().unwrap(),
            main_rs.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st_target.status.success(),
        "unmodified {tag} src/db.rs failed rustc -D warnings:\n{}",
        String::from_utf8_lossy(&st_target.stderr)
    );
    assert!(
        st_bin.status.success(),
        "unmodified {tag} binary crate failed rustc -D warnings:\n{}",
        String::from_utf8_lossy(&st_bin.stderr)
    );
    if extra_main_body.is_some() {
        let run = Command::new(&target_bin).output().unwrap();
        let _ = fs::remove_dir_all(&root);
        assert!(
            run.status.success(),
            "generated {tag}_bin runtime assertions failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    } else {
        let _ = fs::remove_dir_all(&root);
    }
}
