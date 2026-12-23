//! CT-4c `E-SECRET-LEAK` job argument tests for `r2r-jobs`.

use r2r_core::Domain;
use r2r_jobs::JobsDomain;

fn assert_code(label: &str, src: &str, expected: &str) {
    let err = JobsDomain.check("jobs.rbst", src).expect_err(label);
    let has_code = err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected));
    assert!(has_code, "{label}: expected {expected} diagnostic, got: {err}");
}

#[test]
fn secret_job_args_emit_structured_secret_leak_diagnostic() {
    assert_code(
        "arg_secret_string",
        r#"jobs "j", version: "0.1.0" do
  job :LeakJob do
    arg :tok, :secret_string
  end
end"#,
        "E-SECRET-LEAK",
    );

    assert_code(
        "arg_secret_bytes",
        r#"jobs "j", version: "0.1.0" do
  job :LeakJob do
    arg :key, :secret_bytes
  end
end"#,
        "E-SECRET-LEAK",
    );

    assert_code(
        "arg_pascal_secret_string",
        r#"jobs "j", version: "0.1.0" do
  job :LeakJob do
    arg :tok, :SecretString
  end
end"#,
        "E-SECRET-LEAK",
    );

    assert_code(
        "args_hash_secret_bytes",
        r#"jobs "j", version: "0.1.0" do
  job :LeakJob, args: { k: :secret_bytes } do |k|
    puts k
  end
end"#,
        "E-SECRET-LEAK",
    );

    assert_code(
        "clause_args_hash_secret_string",
        r#"jobs "j", version: "0.1.0" do
  job :LeakJob, args: { k: :secret_string } do
    queue_as :default
  end
end"#,
        "E-SECRET-LEAK",
    );

    assert_code(
        "non_secret_bad_type_keeps_jobs_arg_type",
        r#"jobs "j", version: "0.1.0" do
  job :BadJob do
    arg :amt, :decimal
  end
end"#,
        "E-JOBS-ARG-TYPE",
    );
}
