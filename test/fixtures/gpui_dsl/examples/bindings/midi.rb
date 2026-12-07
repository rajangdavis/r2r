# typed: true
# MIDI out, for the pedal example (examples/pedal.rbst loads it with `use_bindings :midi`), with midir (midi.rs).
# Its functions are effects: an action queues them, the store sends them when the action returns, and a law asks what
# was sent (`sent?(Midi.send_cc("Macrocosm", 1, 14, 72))`). A port is named by a string; the first use opens it.
module Midi
  extend T::Sig
  extend GpuiDsl::BindingDsl

  crate "midir", "0.10"
  rust_file "midi.rs", as: :midi_rt

  # The output ports there are now, by name: a select's options (`options: Midi.outputs`), read each time it opens.
  rust "midi_rt::outputs()", effect: true
  sig { returns(T::Array[String]) }
  def self.outputs = nil

  # Opens the output port named `port` (or the first whose name contains it); its action gets true when it is open.
  rust "midi_rt::connect(port)", effect: true
  sig { params(port: String).returns(T::Boolean) }
  def self.connect(port) = nil

  # A control change on a channel, 1 to 16: status B0 + channel - 1, the CC number, its value (0 to 127).
  rust "midi_rt::send_cc(port, channel, cc, value)", effect: true
  sig { params(port: String, channel: I64, cc: I64, value: I64).void }
  def self.send_cc(port, channel, cc, value) = nil

  # A message written as hex bytes ("F0 00 20 6B ... F7"), such as a sysex.
  rust "midi_rt::send_hex(port, hex)", effect: true
  sig { params(port: String, hex: String).void }
  def self.send_sysex(port, hex) = nil
end
