# typed: true
# A byte as two upper-case hex digits, as a MIDI message is written: the pedal example's binding
# (examples/pedal.rbst loads it with `use_bindings :hex`). No crate: Rust's format! does the work, and the
# Ruby body is the reference the examples check (test/test_bindings.rb runs them in Ruby, `cargo test` in Rust).
module Hex
  extend T::Sig
  extend GpuiDsl::BindingDsl

  # A byte, 0 to 255.
  rust 'format!("{:02X}", n)'
  sig { params(n: I64).returns(String) }
  def self.byte(n) = format("%02X", n)
  example :byte, 0, expect: "00"
  example :byte, 72, expect: "48"
  example :byte, 255, expect: "FF"
end
