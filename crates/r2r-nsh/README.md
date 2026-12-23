# r2r-nsh

Native Rust `r2r` compiler domain (`nsh` / `ui ..., crate: :nsh`, `gpu` domain) targeting [`longbridge/nsh`](https://github.com/longbridge/nsh) (`v0.8.1`). Emits pure-Rust native UI crates with zero JavaScript VM, zero QuickJS, feature-gated desktop platform backends (zero GTK4 headers required for library or headless builds), a private single-owner reactive `Store`, auto-reactive `move ||` view bindings, and hermetic `nsh_testing::Headless` law suites.

## DSL Overview

Specifications open with either `ui "name", crate: :nsh do ... end` or shorthand `nsh "name" do ... end`:

```ruby
ui "tasks", crate: :nsh, version: "0.1.0", title: "Tasks" do
  set :rust, :none
  set :target, :all
  set :linux_gtk, :opt_in

  record :Task, key: :id do
    field :id, :u64
    field :title, :string
    field :done, :bool
  end

  state :tasks, [:Task]
  derive :remaining, :i64, expr: "@tasks.len"

  action :toggle_task, params: { id: :u64 } do
    toggle_field :tasks, :id, :done
  end

  theme do
    color :bg, "#0b0f14"
    color :fg, "#f3f6fa"
    color :muted, "#8a96a8"
    color :accent, "#ff4d6d"
    size :sm, 8
    size :md, 16
    control :switch, track: "w-10 h-6 rounded-full bg-muted", thumb: "w-5 h-5 rounded-full bg-fg"
    control :button, style: "px-3 py-2 rounded bg-accent text-fg"
  end

  view :App do
    vstack gap: :md, padding: :md, bg: "theme.color.bg" do
      text "Remaining: #{@remaining}", color: "theme.color.fg"
      list "@tasks", id: "task-list", as: :task do
        hstack gap: :sm do
          switch checked: "task.done", style: "theme.control.switch", on_change: :toggle_task
          text "task.title", color: "theme.color.fg"
        end
      end
    end
  end

  law :initial_render do
    wait_for "Remaining: 0"
    max_recomputes 4
  end
end
```

## Compile-Time Invariants

- `E-NSH-ROOT`: single `nsh "..."` or `ui "...", crate: :nsh` root block
- `E-NSH-STATIC-WHEN`: rejects `when` predicates calling `.get()` snapshots or carrying no reactive signal/prop dependency
- `E-NSH-CELL-SIGNAL`: forbids local `state` / `signal` declarations inside virtualized `list` item scopes
- `E-NSH-LIST-KEY`: requires `record`s backing a `list` to declare `key: :field` referencing an existing field
- `E-NSH-PROP-FORK`: forbids initializing local mutable `state` / `signal` from `props.*`
- `E-NSH-UNSTYLED-CONTROL`: requires explicit `theme.*` styling on `switch` and `button` controls
- `E-NSH-RAW-COLOR`: forbids raw hex / `rgb(...)` / `rgba(...)` / `hsl(...)` literals inside `view` blocks
- `E-NSH-FIPS-NET`: refuses `set :net, :on` or `set :websocket, :on` under `set :fips, :strict` or `set :pqc, :strict`
- `E-NSH-DUPLICATE`, `E-NSH-SYNTAX`, `E-NSH-UNKNOWN-TYPE`, `E-NSH-UNKNOWN-TOKEN`, `E-NSH-LAW`: identifier hygiene, keyword/case-collision guards, and full reference resolution

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`). Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
