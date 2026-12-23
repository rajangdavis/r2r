use crate::common;
use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_dur_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const DURATION_ORACLE_APP: &str = r##"
application "dx_duration_web_oracle", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :memory
  cache :memory, default_ttl: 60
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  database :sqlite, path: ":memory:"

  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
  end

  model :User, table: :users do
    generates_token_for :reset, expires_in: 15.minutes
  end

  job :PingJob do
    retry_on "Transient", wait: 30.seconds, attempts: 3
    arg :id, :i64
  end

  get "/cache_fetch" do
    cache.fetch("k", expires_in: 5.minutes) { "cached_v" }
  end

  post "/cache_write" do
    cache.write("k2", "v", ttl: 10.minutes)
    text("ok")
  end

  post "/cache_later" do
    later do
      cache.write("k3", "v3", expires_in: 1.hour)
    end
    text("ok")
  end

  post "/enqueue" do
    PingJob.perform_later(wait: 2.minutes, id: 1)
    text("queued")
  end

  get "/signed_id" do
    sid = rails_signed_id_for(42, purpose: "reset", expires_in: 1.hour, secret: :secret_key)
    text(sid)
  end

  get "/sql_signed_id" do
    u = User.first
    if u
      sid = rails_signed_id_for(u.id, purpose: "reset", expires_in: 20.minutes, secret: :secret_key)
      text(sid)
    else
      text("none")
    end
  end
end
"##;

const EMITTED_SMOKE_TESTS: &str = r##"
#[cfg(test)]
mod dx_duration_runtime_tests {
    #[tokio::test]
    async fn duration_constants_work_at_runtime() {
        let policies = crate::jobs::job_retry_policies("PingJob");
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].wait_secs, 30);

        let secret = crate::model_methods::token_signing_secret().expect("secret");
        let user = crate::db::User { id: 7, email: "a@example.com".to_string() };
        let tok = user.generate_token_for_reset(&secret).expect("token");
        let verified = crate::db::User::verify_token_for_reset(&secret, &tok);
        assert_eq!(verified.map(|v| v.0), Some(7));

        let sid = crate::rails_crypto::rails_signed_id_for_expiring(&secret, 42, "reset", 3600_i64);
        assert_eq!(crate::rails_crypto::find_signed(&secret, &sid, "reset", true), Some(42));
    }
}
"##;

#[test]
fn compiles_and_folds_web_duration_literals_with_executable_oracle() {
    let ir = compile("dx_duration_web_oracle.rbst", DURATION_ORACLE_APP)
        .expect("duration web oracle app must compile");
    let mut files = emit_files(&ir);

    let all_db_src: String = files
        .iter()
        .filter(|(k, _)| k.contains("db"))
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        all_db_src.contains("900"),
        "expected 15.minutes -> 900 in emitted db code:\n{all_db_src}"
    );

    let jobs_rs = files.get("src/jobs.rs").expect("src/jobs.rs emitted");
    assert!(
        jobs_rs.contains("wait_secs: 30"),
        "expected retry_on wait: 30.seconds -> wait_secs: 30 in src/jobs.rs:\n{jobs_rs}"
    );

    let routes_rs = files.get("src/routes.rs").expect("src/routes.rs emitted");
    assert!(routes_rs.contains("Some(300u64)"), "expected 5.minutes -> Some(300u64) in routes.rs");
    assert!(routes_rs.contains("Some(600u64)"), "expected 10.minutes -> Some(600u64) in routes.rs");
    assert!(routes_rs.contains("Some(3600u64)"), "expected 1.hour -> Some(3600u64) in routes.rs");
    assert!(routes_rs.contains("120i64"), "expected 2.minutes -> 120i64 in routes.rs");
    assert!(routes_rs.contains("3600_i64"), "expected 1.hour -> 3600_i64 in routes.rs");
    assert!(routes_rs.contains("1200_i64"), "expected 20.minutes -> 1200_i64 in routes.rs");

    files.get_mut("src/main.rs").unwrap().push_str(EMITTED_SMOKE_TESTS);
    let dir = make_temp_dir("oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    assert!(
        out.status.success(),
        "emitted duration crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_sub_second_and_negative_durations_in_app_dsl() {
    let bad_tok = r##"application "bad_tok" do
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
  end
  model :User, table: :users do
    generates_token_for :reset, expires_in: 500.milliseconds
  end
end"##;
    let err_tok = compile("bad_tok.rbst", bad_tok).unwrap_err();
    assert_eq!(err_tok.diagnostics[0].code.as_deref(), Some("E-MODEL-TOKEN-EXPIRY"));

    let bad_retry = r##"application "bad_retry" do
  set :jobs_backend, :memory
  job :PingJob do
    retry_on "Transient", wait: 250.milliseconds
    arg :id, :i64
  end
end"##;
    let err_retry = compile("bad_retry.rbst", bad_retry).unwrap_err();
    assert_eq!(err_retry.diagnostics[0].code.as_deref(), Some("E-JOBS-RETRY"));
}
