# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :ash,
  allow_forbidden_field_for_relationships_by_default: true,
  include_embedded_source_by_default?: false,
  show_keysets_for_all_actions?: false,
  default_page_type: :keyset,
  policies: [no_filter_static_forbidden_reads?: false],
  keep_read_action_loads_when_loading?: false,
  default_actions_require_atomic?: true,
  read_action_after_action_hooks_in_order?: true,
  bulk_actions_default_to_errors?: true,
  transaction_rollback_on_error?: true,
  redact_sensitive_values_in_errors?: true,
  known_types: [AshPostgres.Timestamptz, AshPostgres.TimestamptzUsec, Varsel.Types.CVSS],
  custom_expressions: [Varsel.Expr.Coalesce, Varsel.Expr.Md5],
  default_string_length_count: :codepoints,
  infer_generic_action_reactors?: false,
  many_to_many_destroy_destination_on_match?: true

# The OAuth sign-in and the GitHub token refresh
# (`Varsel.Accounts.UserIdentity.Changes.RefreshAccessToken`) both reach the
# provider through this Assent adapter.
config :ash_authentication, :http_adapter, Assent.HTTPAdapter.Req

config :ash_graphql, authorize_update_destroy_with_error?: true, json_type: :json

config :ash_oban, pro?: false

# A refused policy is 403 by default; VarselWeb's own implementation answers
# 401 instead when nobody is signed in and that is what the refusal turned on.
config :ash_phoenix, exclude_exceptions_from_plug: [Ash.Error.Forbidden.Policy]

# Configure esbuild (the version is required)
config :esbuild,
  version: "0.25.4",
  varsel: [
    args:
      ~w(js/app.js js/storybook.js --bundle --target=es2022 --outdir=../priv/static/assets/js --external:/fonts/* --external:/images/* --alias:@=.),
    cd: Path.expand("../assets", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Resolve `file:` references in the vendored CVE record schema (priv/cve_schema)
config :ex_json_schema, :remote_schema_resolver, {Varsel.CVE.CveSchema.Loader, :resolve_ref}

# Configure Elixir's Logger
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

# mdex_native reads this at compile time to pick its precompiled NIF variant.
# Code blocks are highlighted by the `:lumis` package instead
# (`Varsel.Cases.Markdown`, `VarselWeb.CoreComponents.code_block/1`), so the
# variant with a second Lumis engine inside the NIF stays out.
config :mdex_native, syntax_highlighter: nil

# Phoenix filters a logged parameter when its name contains one of these, so
# each name that carries a credential needs an entry that it contains.
config :phoenix, :filter_parameters, [
  "password",
  "token",
  "api_key",
  "secret",
  "code",
  "assertion"
]

# Use Jason for JSON parsing in Phoenix
config :phoenix, :json_library, Jason

# Content-Security-Policy. Deny-by-default (`default-src 'none'`) with an
# explicit allow-list per resource type. Everything the app ships — JS, CSS,
# fonts, its own images — is served same-origin, so those directives stay at
# `'self'`. Notable specifics:
#
#   * script-src carries a per-request nonce (see `nonces_for`) so the one
#     inline <script> in the root layout runs; there is no `'unsafe-inline'`
#     and no `'unsafe-eval'`. Dynamic per-render styling is applied by the
#     CssVars JS hook via CSSOM (which CSP does not govern), so there are no
#     inline styles and style-src needs no nonce or `'unsafe-inline'`.
#   * img-src allows `data:` for the daisyUI/heroicons SVG masks inlined in
#     the CSS, plus github.com + *.githubusercontent.com for the console's
#     GitHub avatar thumbnails (github.com/<handle>.png redirects there) and
#     gravatar.com for the fallback when no GitHub account is linked.
#   * connect-src 'self' covers the LiveView WebSocket (same origin).
config :plug_content_security_policy,
  nonces_for: [:script_src],
  directives: %{
    default_src: ~w('none'),
    script_src: ~w('self'),
    style_src: ~w('self'),
    img_src: ~w('self' data: https://github.com https://*.githubusercontent.com https://www.gravatar.com),
    font_src: ~w('self'),
    connect_src: ~w('self'),
    manifest_src: ~w('self'),
    base_uri: ~w('none'),
    form_action: ~w('self'),
    frame_ancestors: ~w('none'),
    frame_src: ~w('none'),
    object_src: ~w('none')
  }

config :spark,
  formatter: [
    remove_parens?: true,
    "Ash.Resource": [
      section_order: [
        :admin,
        :graphql,
        :authentication,
        :token,
        :user_identity,
        :postgres,
        :resource,
        :code_interface,
        :actions,
        :policies,
        :pub_sub,
        :preparations,
        :changes,
        :validations,
        :multitenancy,
        :attributes,
        :relationships,
        :calculations,
        :aggregates,
        :identities
      ]
    ],
    "Ash.Domain": [
      section_order: [
        :admin,
        :graphql,
        :resources,
        :policies,
        :authorization,
        :domain,
        :execution
      ]
    ]
  ]

# Configure tailwind (the version is required)
config :tailwind,
  version: "4.3.5",
  varsel: [
    args: ~w(
      --input=assets/css/app.css
      --output=priv/static/assets/css/app.css
    ),

    # Import environment specific config. This must remain at the bottom
    # of this file so it overrides the configuration defined above.
    cd: Path.expand("..", __DIR__)
  ],
  # Dev-only bundle for the component storybook (see VarselWeb.Storybook).
  storybook: [
    args: ~w(
      --input=assets/css/storybook.css
      --output=priv/static/assets/css/storybook.css
    ),
    cd: Path.expand("..", __DIR__)
  ]

config :varsel, Oban,
  engine: Oban.Engines.Basic,
  notifier: Oban.Notifiers.Postgres,
  queues: [
    default: 10,
    cve_publishing: 1,
    cve_pool: 1,
    cwe_sync: 1,
    capec_sync: 1,
    osv_sync: 1,
    github_sync: 1,
    github_advisory_sync: 1,
    derivation: 2,
    record_drift: 1,
    case_reminders: 1,
    predisclosure: 1
  ],
  repo: Varsel.Repo,
  plugins: [
    {Oban.Plugins.Cron, []},
    {Oban.Plugins.Pruner, max_age: div(to_timeout(day: 30), 1000)},
    # Rescue jobs orphaned in `executing` (e.g. after an OOM kill) — without
    # this they also block re-inserts of the unique @reboot sync jobs forever.
    {Oban.Plugins.Lifeline, rescue_after: to_timeout(minute: 30)}
  ]

# Configure the mailer
#
# By default it uses the "Local" adapter which stores the emails
# locally. You can see the emails in your browser, at "/dev/mailbox".
#
# For production it's recommended to configure a different adapter
# at the `config/runtime.exs`.
config :varsel, Varsel.Mailer, adapter: Swoosh.Adapters.Local
config :varsel, Varsel.Repo, types: Varsel.PostgrexTypes

# Configure the endpoint
config :varsel, VarselWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: VarselWeb.ErrorHTML, json: VarselWeb.ErrorJSON],
    layout: {VarselWeb.Layouts, :root}
  ],
  pubsub_server: Varsel.PubSub,
  live_view: [signing_salt: "zOuaRJlV"]

# The "from" address used for CNA notification emails (e.g. new vulnerability
# report submissions sent to POCs).
config :varsel, :cna_email_from, "cna@erlef.org"

# The fence languages code blocks are highlighted in. Any other fence renders
# as plain text. Lumis loads a parser only from a `lumis_wasm_*` dependency,
# so each language here needs one in mix.exs, as does each language they
# inject (comment, css, regex).
config :varsel,
       :lumis_languages,
       ~w(elixir erlang iex bash json yaml toml diff heex eex html javascript markdown)

# Whether this instance is a (non-production) test deployment. When true, the
# site serves a "disallow everything" robots.txt, sends a blanket
# `X-Robots-Tag: noindex, nofollow, noarchive` header, and shows a banner on the
# home page. Overridden at runtime by the `TEST_DEPLOYMENT` env var
# (see config/runtime.exs). Defaults to true so a fresh/unconfigured deployment
# never accidentally gets indexed.
config :varsel, :test_deployment?, true

# CNA identity constants rendered into every CVE record's providerMetadata /
# cveMetadata, and the public website self-links appended to references.
config :varsel,
  cna_org_id: "6b3ad84c-e1a6-4bf7-a703-f496b71e49db",
  cna_short_name: "EEF",
  cna_website_base_url: "https://cna.erlef.org"

config :varsel,
  cve_pool_min_size: 5,
  ecto_repos: [Varsel.Repo],
  generators: [timestamp_type: :utc_datetime],
  ash_domains: [
    Varsel.CAPEC,
    Varsel.CWE,
    Varsel.CVE,
    Varsel.Cases,
    Varsel.Accounts,
    Varsel.GitHub,
    Varsel.Notifications,
    Varsel.Predisclosure,
    Varsel.SystemMessages,
    Varsel.AuditTrail
  ]

import_config "#{config_env()}.exs"
