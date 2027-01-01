//! pgroles CLI — declarative PostgreSQL role policy manager.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use kube::api::{ApiResource, DynamicObject, Patch, PatchParams};
use kube::core::GroupVersionKind;
use kube::{Api, Client};
use sqlx::{PgPool, Row};
use tracing::{info, warn};

use pgroles_cli::cluster::client_in;
use pgroles_cli::database::{self, DatabaseAuth};
use pgroles_cli::{
    PlanSummary, candidate, format_bundle_plan_json, format_bundle_validation_result,
    format_managed_scope_summary, format_plan_json, format_plan_sql_with_context,
    format_rendered_bundle, format_role_graph_summary, format_validation_result,
    inject_password_changes, read_manifest_file, resolve_passwords, ui, validate_bundle_file,
    validate_manifest,
};
use pgroles_core::diff::{ReconciliationMode, additive_ignores_absence_assertions, plan_changes};
use pgroles_core::explorer::ExecutorFacts;
use pgroles_core::ownership::validate_changes_against_managed_surface;
use pgroles_core::review_artifact::{
    EvidenceCheck, EvidenceCoverage, EvidenceCoverageKind, EvidenceStatus,
    ExplorationOmissionReason, PolicyProvenance, PreflightCheck, PreflightEvidence,
    PreflightFinding, ReviewArtifact, ReviewArtifactInput, ReviewContext, ReviewExploration,
    ReviewIdentity, ReviewManagedSchema, ReviewManagedScope, ReviewMode, ReviewProvenance,
    build_review_artifact,
};
use pgroles_core::visual::{self, VisualManagedScope, VisualSource};
use pgroles_inspect::InspectConfig;

// ---------------------------------------------------------------------------
// CLI argument definitions
// ---------------------------------------------------------------------------

/// pgroles — declarative PostgreSQL role & privilege manager.
///
/// Define roles, grants, default privileges, and memberships in a YAML manifest
/// and converge your database to match.
#[derive(Parser)]
#[command(name = "pgroles", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// PostgreSQL settings shared only by commands that connect to a database.
#[derive(clap::Args)]
struct DatabaseArgs {
    /// PostgreSQL connection string (or set DATABASE_URL).
    #[arg(long, env = "DATABASE_URL")]
    database_url: String,

    /// Obtain a short-lived password from a token provider.
    #[arg(long, value_enum, env = "PGROLES_DATABASE_AUTH")]
    auth: Option<DatabaseAuth>,
}

#[derive(Subcommand)]
enum Commands {
    /// Validate a manifest or bundle file. No database connection required.
    Validate {
        /// Path to the policy manifest YAML file.
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file.
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,
    },

    /// Show the SQL changes needed to converge the database to the manifest.
    /// Alias: plan.
    #[command(alias = "plan")]
    Diff {
        /// Path to the policy manifest YAML file.
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file.
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,

        #[command(flatten)]
        database: DatabaseArgs,

        /// Output format: "sql" for raw SQL, "summary" for a brief summary, "json" for machine-readable JSON, "markdown" for a redacted review table.
        #[arg(long, default_value = "sql")]
        format: OutputFormat,

        /// Reconciliation mode: how aggressively to converge the database.
        ///
        /// - authoritative: converge declared roles fully, revoking access the manifest does not grant them and dropping roles listed under `retirements` (default).
        /// - additive: preserve undeclared access and enforce explicit privilege absences.
        /// - adopt: converge declared roles fully, but drop no roles.
        ///
        /// No mode changes a role the manifest does not name.
        #[arg(long, default_value = "authoritative")]
        mode: CliReconciliationMode,

        /// Exit with code 2 when drift is detected (useful for CI gates).
        #[arg(long, default_value_t = true, overrides_with = "no_exit_code")]
        exit_code: bool,

        /// Disable non-zero exit when drift is detected.
        #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "exit_code")]
        no_exit_code: bool,

        /// Also exit with code 2 when a role the manifest does not declare
        /// holds direct access in the schemas it manages. Such roles are always
        /// reported as a warning; pgroles never changes their access.
        #[arg(long, conflicts_with = "no_exit_code")]
        fail_on_undeclared: bool,

        /// Evaluate the plan as `apply --allow-schema-owner-transfers` would.
        /// Without it, an adopt-mode schema ownership transfer is reported as
        /// one apply refuses, in a warning and in the review artifact.
        #[arg(long)]
        allow_schema_owner_transfers: bool,

        /// Write a sanitized, review-only plan artifact to this file.
        #[arg(long)]
        review_out: Option<PathBuf>,

        /// Human-readable target label recorded in the review artifact.
        #[arg(long, requires = "review_out")]
        target_label: Option<String>,

        /// Policy source revision recorded in the review artifact.
        #[arg(long, requires = "review_out")]
        policy_commit: Option<String>,

        /// Intended executor role recorded in the review artifact; authority preflight checks the connected inspector instead.
        #[arg(long, requires = "review_out")]
        executor_role: Option<String>,
    },

    /// Apply the changes to bring the database in sync with the manifest.
    Apply {
        /// Path to the policy manifest YAML file.
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file.
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,

        #[command(flatten)]
        database: DatabaseArgs,

        /// Print the SQL that would be executed without actually running it.
        #[arg(long)]
        dry_run: bool,

        /// Reconciliation mode: how aggressively to converge the database.
        ///
        /// - authoritative: converge declared roles fully, revoking access the manifest does not grant them and dropping roles listed under `retirements` (default).
        /// - additive: preserve undeclared access and enforce explicit privilege absences.
        /// - adopt: converge declared roles fully, but drop no roles.
        ///
        /// No mode changes a role the manifest does not name.
        #[arg(long, default_value = "authoritative")]
        mode: CliReconciliationMode,

        /// Allow adopt mode to transfer schema ownership to the declared
        /// owner. Without this flag, apply refuses an adopt plan that would
        /// run `ALTER SCHEMA ... OWNER TO` on a schema whose live owner
        /// differs; additive filters these transfers and authoritative
        /// intends them.
        #[arg(long)]
        allow_schema_owner_transfers: bool,
    },

    /// Inspect the current database state for roles and privileges.
    Inspect {
        /// Path to policy manifest YAML. When provided, scopes output to roles
        /// and schemas declared in the manifest. When omitted, shows all
        /// non-system database roles and privileges.
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file. When provided, scopes output to
        /// the composed bundle ownership boundaries.
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,

        #[command(flatten)]
        database: DatabaseArgs,
    },

    /// Show or check which logins can use an object, by any route.
    ///
    /// PostgreSQL answers, so memberships, SET ROLE, ownership, PUBLIC,
    /// predefined roles, superusers and column grants all count, whether or not
    /// a manifest declares them. Name one object with --type, --schema and
    /// --name, or pass a file of assertions with --check.
    Access {
        /// Path to an access checks YAML file. Exits with code 2 when a check
        /// fails.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["object_type", "schema", "name", "privileges"])]
        check: Option<PathBuf>,

        /// Kind of object to look up.
        #[arg(long = "type", default_value = "table", value_parser = parse_object_type)]
        object_type: pgroles_core::manifest::ObjectType,

        /// Schema of the object.
        #[arg(long)]
        schema: Option<String>,

        /// Object name, or "*" for every object of the type in the schema. A
        /// function may be named with or without its input types.
        #[arg(long)]
        name: Option<String>,

        /// Privilege to look up; repeat for several. Default: all of them.
        #[arg(long = "privilege", value_name = "PRIVILEGE", value_parser = parse_privilege)]
        privileges: Vec<pgroles_core::manifest::Privilege>,

        /// Output format.
        #[arg(long, default_value = "text")]
        format: AccessFormat,

        #[command(flatten)]
        database: DatabaseArgs,
    },

    /// Generate a manifest YAML from the current database state (brownfield adoption).
    ///
    /// Introspects all non-system roles, their grants, default privileges, and
    /// memberships, then emits a flat manifest that reproduces the current state.
    Generate {
        #[command(flatten)]
        database: DatabaseArgs,

        /// Write output to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Refactor the generated manifest into reusable profiles where roles
        /// share an identical schema-relative privilege shape across multiple
        /// schemas. The transformation is deterministic and round-trips: the
        /// produced manifest expands to the exact same role state as the flat
        /// version.
        #[arg(long)]
        suggest_profiles: bool,

        /// Minimum number of distinct schemas a candidate cluster must span
        /// before it becomes a profile. Only meaningful with
        /// `--suggest-profiles`. Default: 2.
        #[arg(long, default_value_t = 2, requires = "suggest_profiles")]
        suggest_min_schemas: usize,
    },

    /// Request an immediate operator reconcile for a Kubernetes PostgresPolicy.
    Reconcile {
        /// Resource to reconcile, either NAME or postgrespolicy/NAME.
        resource: String,

        /// Kubernetes namespace containing the PostgresPolicy. Defaults to
        /// the kubeconfig context's namespace.
        #[arg(short = 'n', long)]
        namespace: Option<String>,

        /// Wait until the operator has run this request. Succeeds once
        /// status.lastHandledReconcileAt reflects it; fails with the Ready
        /// reason as soon as status.lastAttemptedReconcileAt shows it ran and
        /// did not succeed.
        #[arg(long)]
        wait: bool,

        /// Maximum time to wait, e.g. "30s", "2m", or "1m30s".
        #[arg(long, default_value = "2m", requires = "wait")]
        timeout: String,
    },

    /// Work with PostgresPolicyCandidates: propose content, review what the
    /// operator planned for it, and read the SQL approving it would run.
    ///
    /// Decide a plan with `kubectl pgroles approve` or `kubectl pgroles deny`,
    /// or with `pgroles ui`.
    Candidate {
        #[command(subcommand)]
        command: CandidateCommands,
    },

    /// Serve a page on this machine to review plans and handle temporary
    /// access.
    ///
    /// It acts on the cluster as you, with your kubeconfig, and adds nothing
    /// to it. RBAC and the admission policies decide what you may do, as they
    /// do for `kubectl`.
    Ui(ui::Options),

    /// Visualize the role graph structure.
    ///
    /// Renders roles, memberships, grants, and default privileges as a graph
    /// in various output formats.
    Graph {
        #[command(subcommand)]
        source: GraphSource,
    },

    /// Compose a policy bundle into a single flat manifest YAML.
    ///
    /// Validates and composes the bundle (rejecting scope/ownership conflicts),
    /// then emits the resulting manifest. The output round-trips through
    /// `pgroles validate -f` / `diff -f` / `apply -f`, and is suitable for
    /// committing as a `PostgresPolicy` source in a GitOps repo.
    RenderBundle {
        /// Path to the policy bundle YAML file.
        #[arg(long)]
        bundle: PathBuf,

        /// Write output to this file instead of stdout.
        #[arg(short, long, conflicts_with = "check")]
        output: Option<PathBuf>,

        /// Suppress the provenance header comment block at the top of the output.
        #[arg(long)]
        no_header: bool,

        /// Compare the rendered output against an existing file and exit
        /// with code 2 if they differ (useful as a CI gate that catches
        /// stale checked-in renders).
        #[arg(long, conflicts_with = "output", value_name = "PATH")]
        check: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CandidateCommands {
    /// File a candidate proposing the content of a local manifest.
    ///
    /// The content is validated through the same path as `pgroles validate`
    /// before anything is sent, so a candidate the API server would reject on
    /// bounds fails locally first. The object is created with `generateName`,
    /// so concurrent filings never collide.
    Create {
        /// Name of the PostgresPolicy this candidate proposes content for.
        #[arg(long)]
        policy: String,

        /// Path to the policy manifest YAML holding the proposed content.
        #[arg(short, long)]
        file: PathBuf,

        /// Name of an earlier candidate this one supersedes.
        #[arg(long)]
        replaces: Option<String>,

        /// Kubernetes namespace. Defaults to the kubeconfig context's
        /// namespace.
        #[arg(short = 'n', long)]
        namespace: Option<String>,
    },

    /// List the candidates filed against a policy.
    List {
        /// Name of the PostgresPolicy.
        #[arg(long)]
        policy: String,

        /// Kubernetes namespace. Defaults to the kubeconfig context's
        /// namespace.
        #[arg(short = 'n', long)]
        namespace: Option<String>,
    },

    /// Show one candidate in detail: its plan, the plan's decision and decider,
    /// staleness, and any promotion outcome.
    Status {
        /// Name of the PostgresPolicyCandidate.
        name: String,

        /// Kubernetes namespace. Defaults to the kubeconfig context's
        /// namespace.
        #[arg(short = 'n', long)]
        namespace: Option<String>,
    },

    /// Show the reviewed plan's SQL — what approving this candidate would mean.
    Diff {
        /// Name of the PostgresPolicyCandidate.
        name: String,

        /// Kubernetes namespace. Defaults to the kubeconfig context's
        /// namespace.
        #[arg(short = 'n', long)]
        namespace: Option<String>,
    },
}

#[derive(Subcommand)]
enum GraphSource {
    /// Build the graph from a manifest file (desired state).
    Desired {
        /// Path to the policy manifest YAML file.
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file.
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,

        /// Output format.
        #[arg(long, default_value = "tree")]
        format: GraphFormat,

        /// Write output to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Build the graph from a live database (current state).
    Current {
        /// Path to the policy manifest YAML file (required when --scope=managed unless --bundle is used).
        #[arg(short, long, conflicts_with = "bundle")]
        file: Option<PathBuf>,

        /// Path to the policy bundle YAML file (required when --scope=managed unless --file is used).
        #[arg(long, conflicts_with = "file")]
        bundle: Option<PathBuf>,

        #[command(flatten)]
        database: DatabaseArgs,

        /// Which roles to include: "managed" (requires -f) or "all".
        #[arg(long, default_value = "managed")]
        scope: GraphScope,

        /// Output format.
        #[arg(long, default_value = "tree")]
        format: GraphFormat,

        /// Write output to this file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum GraphFormat {
    Tree,
    Json,
    Dot,
    Mermaid,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum AccessFormat {
    Text,
    Json,
}

fn parse_object_type(value: &str) -> Result<pgroles_core::manifest::ObjectType, String> {
    serde_yaml::from_str(value).map_err(|_| {
        "expected table, view, materialized_view, sequence, function, schema, database, type, \
         foreign_table, foreign_server or foreign_data_wrapper"
            .to_string()
    })
}

fn parse_privilege(value: &str) -> Result<pgroles_core::manifest::Privilege, String> {
    serde_yaml::from_str(&value.to_uppercase()).map_err(|_| "unknown privilege".to_string())
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum GraphScope {
    Managed,
    All,
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum OutputFormat {
    Sql,
    Summary,
    Json,
    Markdown,
}

/// CLI wrapper for `ReconciliationMode` — clap derives the `ValueEnum` from this.
#[derive(Clone, Debug, clap::ValueEnum)]
enum CliReconciliationMode {
    Authoritative,
    Additive,
    Adopt,
}

impl From<CliReconciliationMode> for ReconciliationMode {
    fn from(cli: CliReconciliationMode) -> Self {
        match cli {
            CliReconciliationMode::Authoritative => ReconciliationMode::Authoritative,
            CliReconciliationMode::Additive => ReconciliationMode::Additive,
            CliReconciliationMode::Adopt => ReconciliationMode::Adopt,
        }
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Initialise tracing (respects RUST_LOG env var, defaults to info).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    match run(cli).await {
        Ok(exit) => exit,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Exit code 2 indicates drift was detected (used by `diff`/`plan`).
const EXIT_DRIFT: u8 = 2;
const REQUESTED_RECONCILE_ANNOTATION: &str = "reconcile.pgroles.io/requestedAt";
const LAST_HANDLED_RECONCILE_AT_STATUS_FIELD: &str = "lastHandledReconcileAt";
const LAST_ATTEMPTED_RECONCILE_AT_STATUS_FIELD: &str = "lastAttemptedReconcileAt";

async fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Validate { file, bundle } => {
            cmd_validate(file.as_deref(), bundle.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            file,
            bundle,
            database,
            format,
            mode,
            exit_code,
            no_exit_code,
            fail_on_undeclared,
            allow_schema_owner_transfers,
            review_out,
            target_label,
            policy_commit,
            executor_role,
        } => {
            cmd_diff(
                file.as_deref(),
                bundle.as_deref(),
                &database,
                &format,
                ApplySettings {
                    mode: mode.into(),
                    allow_schema_owner_transfers,
                },
                ExitPolicy {
                    on_drift: exit_code && !no_exit_code,
                    on_undeclared: fail_on_undeclared,
                },
                DiffReviewOptions {
                    review_out: review_out.as_deref(),
                    target_label: target_label.as_deref(),
                    policy_commit: policy_commit.as_deref(),
                    executor_role: executor_role.as_deref(),
                },
            )
            .await
        }
        Commands::Apply {
            file,
            bundle,
            database,
            dry_run,
            mode,
            allow_schema_owner_transfers,
        } => {
            cmd_apply(
                file.as_deref(),
                bundle.as_deref(),
                &database,
                dry_run,
                mode.into(),
                allow_schema_owner_transfers,
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Inspect {
            file,
            bundle,
            database,
        } => {
            cmd_inspect(file.as_deref(), bundle.as_deref(), &database).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Access {
            check,
            object_type,
            schema,
            name,
            privileges,
            format,
            database,
        } => {
            cmd_access(
                check.as_deref(),
                pgroles_core::access::AccessTarget {
                    object_type,
                    schema,
                    name,
                },
                privileges,
                format,
                &database,
            )
            .await
        }
        Commands::Generate {
            database,
            output,
            suggest_profiles,
            suggest_min_schemas,
        } => {
            cmd_generate(
                &database,
                output.as_deref(),
                suggest_profiles,
                suggest_min_schemas,
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Reconcile {
            resource,
            namespace,
            wait,
            timeout,
        } => {
            cmd_reconcile(&resource, namespace.as_deref(), wait, &timeout).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::RenderBundle {
            bundle,
            output,
            no_header,
            check,
        } => cmd_render_bundle(&bundle, output.as_deref(), !no_header, check.as_deref()),
        Commands::Candidate { command } => {
            match command {
                CandidateCommands::Create {
                    policy,
                    file,
                    replaces,
                    namespace,
                } => {
                    candidate::cmd_create(&policy, &file, replaces.as_deref(), namespace.as_deref())
                        .await?
                }
                CandidateCommands::List { policy, namespace } => {
                    candidate::cmd_list(&policy, namespace.as_deref()).await?
                }
                CandidateCommands::Status { name, namespace } => {
                    candidate::cmd_status(&name, namespace.as_deref()).await?
                }
                CandidateCommands::Diff { name, namespace } => {
                    candidate::cmd_diff(&name, namespace.as_deref()).await?
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Ui(options) => {
            ui::cmd_ui(&options).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Graph { source } => match source {
            GraphSource::Desired {
                file,
                bundle,
                format,
                output,
            } => {
                cmd_graph_desired(
                    file.as_deref(),
                    bundle.as_deref(),
                    &format,
                    output.as_deref(),
                )?;
                Ok(ExitCode::SUCCESS)
            }
            GraphSource::Current {
                file,
                bundle,
                database,
                scope,
                format,
                output,
            } => {
                cmd_graph_current(
                    file.as_deref(),
                    bundle.as_deref(),
                    &database,
                    &scope,
                    &format,
                    output.as_deref(),
                )
                .await?;
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconcileTargetKind {
    PostgresPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReconcileTarget {
    kind: ReconcileTargetKind,
    name: String,
}

fn parse_reconcile_target(resource: &str) -> Result<ReconcileTarget> {
    let trimmed = resource.trim();
    if trimmed.is_empty() {
        anyhow::bail!("resource must not be empty");
    }

    let (kind, name) = match trimmed.split_once('/') {
        Some((kind, name)) => (parse_reconcile_kind(kind)?, name),
        None => (ReconcileTargetKind::PostgresPolicy, trimmed),
    };

    if name.is_empty() {
        anyhow::bail!("resource name must not be empty");
    }

    Ok(ReconcileTarget {
        kind,
        name: name.to_string(),
    })
}

fn parse_reconcile_kind(kind: &str) -> Result<ReconcileTargetKind> {
    match kind.to_ascii_lowercase().as_str() {
        "postgrespolicy" | "postgrespolicies" | "pgr" | "policy" | "policies" => {
            Ok(ReconcileTargetKind::PostgresPolicy)
        }
        other => {
            anyhow::bail!("unsupported reconcile resource kind {other:?}; use postgrespolicy/NAME")
        }
    }
}

fn parse_cli_duration(duration: &str) -> Result<Duration> {
    let duration = duration.trim();
    if duration.is_empty() {
        anyhow::bail!("duration must not be empty");
    }

    let mut total_secs: u64 = 0;
    let mut current_num = String::new();

    for ch in duration.chars() {
        if ch.is_ascii_digit() {
            current_num.push(ch);
            continue;
        }

        if current_num.is_empty() {
            anyhow::bail!("invalid duration {duration:?}: missing number before {ch:?}");
        }

        let num: u64 = current_num
            .parse()
            .with_context(|| format!("invalid duration {duration:?}"))?;
        current_num.clear();

        match ch {
            'h' => total_secs = total_secs.saturating_add(num.saturating_mul(3600)),
            'm' => total_secs = total_secs.saturating_add(num.saturating_mul(60)),
            's' => total_secs = total_secs.saturating_add(num),
            _ => anyhow::bail!("invalid duration {duration:?}: unknown unit {ch:?}"),
        }
    }

    if !current_num.is_empty() {
        let num: u64 = current_num
            .parse()
            .with_context(|| format!("invalid duration {duration:?}"))?;
        total_secs = total_secs.saturating_add(num);
    }

    if total_secs == 0 {
        anyhow::bail!("duration must be greater than zero");
    }

    Ok(Duration::from_secs(total_secs))
}

fn postgres_policy_api(client: Client, namespace: &str) -> Api<DynamicObject> {
    let gvk = GroupVersionKind::gvk("pgroles.io", "v1alpha1", "PostgresPolicy");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "postgrespolicies");
    Api::namespaced_with(client, namespace, &resource)
}

fn now_rfc3339_timestamp() -> String {
    jiff::Timestamp::now().to_string()
}

fn handled_reconcile_timestamp(policy: &DynamicObject) -> Option<&str> {
    policy
        .data
        .get("status")?
        .get(LAST_HANDLED_RECONCILE_AT_STATUS_FIELD)?
        .as_str()
}

/// Where a requested reconcile stands, as the policy's status reports it.
#[derive(Debug, PartialEq, Eq)]
enum RequestedReconcile {
    /// The operator has not finished evaluating the request yet.
    Pending,
    /// The request reconciled or produced a plan.
    Handled(String),
    /// The request ran and did not succeed; the Ready condition says why.
    Refused { reason: String, message: String },
}

fn requested_reconcile_state(
    policy: &DynamicObject,
    requested: &str,
) -> Result<RequestedReconcile> {
    if let Some(handled_at) = handled_reconcile_timestamp(policy)
        && handled_reconcile_at_least(handled_at, requested)?
    {
        return Ok(RequestedReconcile::Handled(handled_at.to_string()));
    }
    let status = policy.data.get("status");
    let attempted = status
        .and_then(|status| status.get(LAST_ATTEMPTED_RECONCILE_AT_STATUS_FIELD))
        .and_then(|value| value.as_str());
    match attempted {
        Some(attempted_at) if handled_reconcile_at_least(attempted_at, requested)? => {
            let ready = status
                .and_then(|status| status.get("conditions"))
                .and_then(|conditions| conditions.as_array())
                .and_then(|conditions| {
                    conditions.iter().find(|condition| {
                        condition.get("type").and_then(|t| t.as_str()) == Some("Ready")
                    })
                });
            let field = |name: &str| {
                ready
                    .and_then(|condition| condition.get(name))
                    .and_then(|value| value.as_str())
                    .unwrap_or("Unknown")
                    .to_string()
            };
            Ok(RequestedReconcile::Refused {
                reason: field("reason"),
                message: field("message"),
            })
        }
        _ => Ok(RequestedReconcile::Pending),
    }
}

fn handled_reconcile_at_least(handled: &str, requested: &str) -> Result<bool> {
    let handled: jiff::Timestamp = handled.parse().with_context(|| {
        format!("invalid status.{LAST_HANDLED_RECONCILE_AT_STATUS_FIELD} timestamp {handled:?}")
    })?;
    let requested: jiff::Timestamp = requested
        .parse()
        .with_context(|| format!("invalid requested reconcile timestamp {requested:?}"))?;
    Ok(handled >= requested)
}

async fn cmd_reconcile(
    resource: &str,
    namespace: Option<&str>,
    wait: bool,
    timeout: &str,
) -> Result<()> {
    let target = parse_reconcile_target(resource)?;
    let (client, namespace) = client_in(namespace).await?;
    let namespace = namespace.as_str();
    let policies = match target.kind {
        ReconcileTargetKind::PostgresPolicy => postgres_policy_api(client, namespace),
    };
    let requested_at = now_rfc3339_timestamp();
    let patch = serde_json::json!({
        "metadata": {
            "annotations": {
                REQUESTED_RECONCILE_ANNOTATION: requested_at,
            }
        }
    });

    policies
        .patch(&target.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .with_context(|| {
            format!(
                "failed to annotate postgrespolicy/{} in namespace {}",
                target.name, namespace
            )
        })?;

    println!(
        "Requested reconcile for postgrespolicy/{} in namespace {} at {}.",
        target.name, namespace, requested_at
    );

    if wait {
        wait_for_reconcile_handled(&policies, &target.name, &requested_at, timeout).await?;
    }

    Ok(())
}

async fn wait_for_reconcile_handled(
    policies: &Api<DynamicObject>,
    name: &str,
    requested_at: &str,
    timeout: &str,
) -> Result<()> {
    let timeout = parse_cli_duration(timeout)?;
    let started = Instant::now();

    loop {
        let policy = policies
            .get(name)
            .await
            .with_context(|| format!("failed to read postgrespolicy/{name} while waiting"))?;
        match requested_reconcile_state(&policy, requested_at)? {
            RequestedReconcile::Handled(handled_at) => {
                println!(
                    "Reconcile request handled at {} for postgrespolicy/{}.",
                    handled_at, name
                );
                return Ok(());
            }
            RequestedReconcile::Refused { reason, message } => {
                anyhow::bail!(
                    "postgrespolicy/{name} reconciled for this request but did not succeed: \
                     {reason}: {message}"
                );
            }
            RequestedReconcile::Pending => {}
        }

        if started.elapsed() >= timeout {
            anyhow::bail!(
                "timed out waiting for postgrespolicy/{} status.{} to reach {}",
                name,
                LAST_HANDLED_RECONCILE_AT_STATUS_FIELD,
                requested_at
            );
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn cmd_validate(file: Option<&Path>, bundle: Option<&Path>) -> Result<()> {
    if let Some(bundle_path) = bundle {
        let validated = validate_bundle_file(bundle_path)?;
        warn_undeclared_default_owner(
            validated.composed.manifest.default_owner.as_deref(),
            &validated.composed.expanded.roles,
        );
        print!("{}", format_bundle_validation_result(&validated));
        return Ok(());
    }

    let file_path = file.unwrap_or_else(|| Path::new("pgroles.yaml"));
    let yaml = read_manifest_file(file_path)?;
    let validated = validate_manifest(&yaml)?;
    warn_undeclared_default_owner(
        validated.manifest.default_owner.as_deref(),
        &validated.expanded.roles,
    );
    print!("{}", format_validation_result(&validated));
    Ok(())
}

fn cmd_render_bundle(
    bundle_path: &Path,
    output: Option<&Path>,
    include_header: bool,
    check: Option<&Path>,
) -> Result<ExitCode> {
    let validated = validate_bundle_file(bundle_path)?;
    // The source label must be stable across machines so committed renders
    // diff cleanly; use only the bundle file's basename, not its full path.
    let source_label = bundle_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| bundle_path.display().to_string());
    let rendered = format_rendered_bundle(&validated, &source_label, include_header)?;

    if let Some(check_path) = check {
        let existing = std::fs::read_to_string(check_path).with_context(|| {
            format!(
                "failed to read existing rendered file for --check: {}",
                check_path.display()
            )
        })?;
        if existing == rendered {
            info!(path = %check_path.display(), "rendered bundle matches existing file");
            return Ok(ExitCode::SUCCESS);
        }
        eprintln!(
            "rendered bundle differs from {}; regenerate with `pgroles render-bundle --bundle {} --output {}`",
            check_path.display(),
            bundle_path.display(),
            check_path.display(),
        );
        return Ok(ExitCode::from(EXIT_DRIFT));
    }

    match output {
        Some(path) => {
            std::fs::write(path, &rendered).with_context(|| {
                format!("failed to write rendered bundle to {}", path.display())
            })?;
            info!(path = %path.display(), "rendered bundle written");
        }
        None => print!("{rendered}"),
    }
    Ok(ExitCode::SUCCESS)
}

/// The plan with declared password intent in place of credentials: a redacted
/// `SetPassword` exactly where password injection would place one.
///
/// Every `diff` output redacts password values and the review artifact omits
/// them, so `diff` never computes verifiers.
fn password_intent_changes(
    changes: Vec<pgroles_core::diff::Change>,
    expanded: &pgroles_core::manifest::ExpandedManifest,
) -> Vec<pgroles_core::diff::Change> {
    let mut names: std::collections::BTreeSet<_> = expanded
        .roles
        .iter()
        .filter(|role| !role.external && role.password.is_some())
        .map(|role| role.name.clone())
        .collect();
    let mut review_changes = Vec::with_capacity(changes.len() + names.len());
    for change in changes {
        let password_role = match &change {
            pgroles_core::diff::Change::CreateRole { name, .. } if names.remove(name) => {
                Some(name.clone())
            }
            _ => None,
        };
        review_changes.push(change);
        if let Some(name) = password_role {
            review_changes.push(pgroles_core::diff::Change::SetPassword {
                name,
                password: "[REDACTED]".to_owned(),
            });
        }
    }
    review_changes.extend(
        names
            .into_iter()
            .map(|name| pgroles_core::diff::Change::SetPassword {
                name,
                password: "[REDACTED]".to_owned(),
            }),
    );
    review_changes
}

/// Add declared password intent to a `diff` plan.
///
/// Markdown is review-only and never reads password sources. The `sql`,
/// `json`, and `summary` formats keep their established requirement that every
/// `password.from_env` variable is set, but the values are discarded: their
/// output is redacted too. The review artifact never depends on this check.
fn diff_password_changes(
    changes: Vec<pgroles_core::diff::Change>,
    expanded: &pgroles_core::manifest::ExpandedManifest,
    format: &OutputFormat,
) -> Result<Vec<pgroles_core::diff::Change>> {
    if !matches!(format, OutputFormat::Markdown) {
        resolve_passwords(expanded).context("failed to resolve role passwords")?;
    }
    Ok(password_intent_changes(changes, expanded))
}

/// Managed scope for a single manifest: declared, non-external roles plus
/// retirements, and declared schemas. `external: true` roles are referenced,
/// not lifecycle-managed.
fn single_manifest_managed_scope(validated: &pgroles_cli::ValidatedManifest) -> ReviewManagedScope {
    let mut roles = validated
        .expanded
        .roles
        .iter()
        .map(|role| role.name.clone())
        .collect::<Vec<_>>();
    roles.extend(
        validated
            .manifest
            .retirements
            .iter()
            .map(|retirement| retirement.role.clone()),
    );
    roles.sort();
    roles.dedup();
    let schemas = validated
        .manifest
        .schemas
        .iter()
        .map(|binding| ReviewManagedSchema {
            name: binding.name.clone(),
            owner: binding.owner.is_some() || validated.manifest.default_owner.is_some(),
            bindings: !binding.profiles.is_empty(),
        })
        .collect();
    without_external_roles(ReviewManagedScope { roles, schemas }, &validated.expanded)
}

/// Review artifacts record lifecycle-managed roles. A bundle's ownership
/// scope also claims the `external: true` roles its documents reference; drop
/// those so both input shapes record the same meaning.
fn without_external_roles(
    mut scope: ReviewManagedScope,
    expanded: &pgroles_core::manifest::ExpandedManifest,
) -> ReviewManagedScope {
    let external: std::collections::BTreeSet<&str> = expanded
        .roles
        .iter()
        .filter(|role| role.external)
        .map(|role| role.name.as_str())
        .collect();
    scope.roles.retain(|role| !external.contains(role.as_str()));
    scope
}

/// `--target-label` names an environment for reviewers. A connection URL can
/// carry credentials, so the label is rejected rather than echoed.
fn validate_target_label(label: &str) -> Result<()> {
    if label.contains("://") {
        anyhow::bail!(
            "--target-label must be a human-readable name such as \"staging\", not a connection URL (the value contains \"://\")"
        );
    }
    Ok(())
}

struct ReviewArtifactBuildInput<'a> {
    policy_content: &'a [u8],
    policy_commit: Option<&'a str>,
    target_label: Option<&'a str>,
    intended_executor: Option<&'a str>,
    mode: ReconciliationMode,
    managed_scope: Option<ReviewManagedScope>,
    inspector: &'a ExecutionBackendInfo,
    current: pgroles_core::model::RoleGraph,
    changes: &'a [pgroles_core::diff::Change],
    change_sources: Option<&'a [pgroles_core::report::BundleChangeOwner]>,
    sql_context: &'a pgroles_core::sql::SqlContext,
    guards: &'a pgroles_inspect::ExecutionGuardFindings,
}

/// A grantor-less object revoke is checked only for the objects
/// `preflight_authority_issues` explodes: a named object, or a wildcard whose
/// scope has inspected per-object grants. A revoke with no object name, or a
/// wildcard with nothing inspected in its scope, is skipped there.
fn grantor_less_revoke_is_checked(
    current: &pgroles_core::model::RoleGraph,
    role: &pgroles_core::model::Grantee,
    object_type: pgroles_core::manifest::ObjectType,
    schema: &Option<String>,
    name: &Option<String>,
) -> bool {
    match name.as_deref() {
        None => false,
        Some("*") => current.grants.keys().any(|key| {
            key.role == *role
                && key.object_type == object_type
                && key.schema == *schema
                && key.name.is_some()
        }),
        Some(_) => true,
    }
}

fn targeted_authority_coverage(
    changes: &[pgroles_core::diff::Change],
    current: &pgroles_core::model::RoleGraph,
    inspector_is_superuser: bool,
    pg_major_version: i32,
) -> EvidenceCoverage {
    use pgroles_core::diff::Change;
    let mut checks_performed = std::collections::BTreeSet::new();
    let mut checked_change_indices = Vec::new();
    let has_membership_change = changes.iter().any(|change| {
        matches!(
            change,
            Change::AddMember { .. }
                | Change::UpdateMemberOptions { .. }
                | Change::RemoveMember { .. }
        )
    });
    let phase_checks_active = !inspector_is_superuser && pg_major_version >= 16;
    for (index, change) in changes.iter().enumerate() {
        let checked = match change {
            Change::SetDefaultPrivilege { .. } => {
                checks_performed.insert(EvidenceCheck::DefaultPrivilegeOwner);
                true
            }
            Change::RevokeDefaultPrivilege { .. } => {
                if phase_checks_active && has_membership_change {
                    checks_performed.insert(EvidenceCheck::PlanOrderAuthority);
                } else {
                    checks_performed.insert(EvidenceCheck::DefaultPrivilegeOwner);
                }
                true
            }
            Change::Revoke {
                grantor: Some(_), ..
            } => {
                checks_performed.insert(EvidenceCheck::GrantorReachability);
                true
            }
            Change::Revoke {
                role,
                object_type,
                schema,
                name,
                grantor: None,
                ..
            } => {
                let checked =
                    grantor_less_revoke_is_checked(current, role, *object_type, schema, name);
                if checked {
                    checks_performed.insert(EvidenceCheck::RevokeAclOwnership);
                }
                checked
            }
            Change::AddMember { role, .. } => {
                let checked = pgroles_core::manifest::is_predefined_role(role);
                if checked {
                    checks_performed.insert(EvidenceCheck::PredefinedRoleMembership);
                }
                checked
            }
            Change::UpdateMemberOptions { .. } => {
                checks_performed.insert(EvidenceCheck::GrantorReachability);
                true
            }
            Change::RemoveMember { role, grantor, .. } => {
                if pgroles_core::manifest::is_predefined_role(role) {
                    checks_performed.insert(EvidenceCheck::PredefinedRoleMembership);
                }
                if grantor.is_some() {
                    checks_performed.insert(EvidenceCheck::GrantorReachability);
                    if phase_checks_active {
                        checks_performed.insert(EvidenceCheck::PlanOrderAuthority);
                    }
                }
                grantor.is_some() || pgroles_core::manifest::is_predefined_role(role)
            }
            _ => false,
        };
        if checked {
            checked_change_indices.push(index);
        }
    }
    let unchecked_change_indices = (0..changes.len())
        .filter(|index| !checked_change_indices.contains(index))
        .collect();
    EvidenceCoverage {
        kind: EvidenceCoverageKind::Targeted,
        checks_performed: checks_performed.into_iter().collect(),
        checked_change_indices,
        unchecked_change_indices,
    }
}

fn build_cli_review_artifact(input: ReviewArtifactBuildInput<'_>) -> Result<ReviewArtifact> {
    let ReviewArtifactBuildInput {
        policy_content,
        policy_commit,
        target_label,
        intended_executor,
        mode,
        managed_scope,
        inspector,
        current,
        changes,
        change_sources,
        sql_context,
        guards,
    } = input;
    let authority_issues = &guards.authority;
    let drop_safety = &guards.drop_safety;
    let intended_executor = intended_executor.unwrap_or(&inspector.user_name);
    let intended_is_inspector = intended_executor == inspector.user_name;
    let authority_coverage = targeted_authority_coverage(
        changes,
        &current,
        inspector.superuser,
        sql_context.pg_major_version,
    );
    let unchecked_changes = (0..changes.len()).collect::<Vec<_>>();
    let drop_checked = changes
        .iter()
        .enumerate()
        .filter_map(|(index, change)| {
            matches!(change, pgroles_core::diff::Change::DropRole { .. }).then_some(index)
        })
        .collect::<Vec<_>>();
    let drop_unchecked = (0..changes.len())
        .filter(|index| !drop_checked.contains(index))
        .collect();
    let mut preflight = vec![
        PreflightEvidence {
            check: PreflightCheck::ExecutorAuthority,
            status: if authority_issues.is_empty() {
                EvidenceStatus::Unknown
            } else {
                EvidenceStatus::Failed
            },
            actor_role: Some(inspector.user_name.clone()),
            issue_count: authority_issues.len(),
            issues: authority_preflight_findings(authority_issues),
            coverage: authority_coverage,
        },
        PreflightEvidence {
            check: PreflightCheck::RoleDropSafety,
            status: if drop_checked.is_empty() {
                EvidenceStatus::Unknown
            } else if drop_safety.blockers.issues.is_empty() {
                EvidenceStatus::Passed
            } else {
                EvidenceStatus::Failed
            },
            actor_role: None,
            issue_count: drop_safety.warnings.issues.len() + drop_safety.blockers.issues.len(),
            issues: drop_safety_preflight_findings(drop_safety),
            coverage: EvidenceCoverage {
                kind: EvidenceCoverageKind::Targeted,
                checks_performed: if drop_checked.is_empty() {
                    Vec::new()
                } else {
                    vec![EvidenceCheck::DropRoleSafety]
                },
                checked_change_indices: drop_checked,
                unchecked_change_indices: drop_unchecked,
            },
        },
        // The ownership rule is exact, not a probe: every change is covered,
        // and only an adopt-mode transfer the run did not allow fails it.
        PreflightEvidence {
            check: PreflightCheck::SchemaOwnerTransfer,
            status: if guards.refused_schema_owner_transfers.is_empty() {
                EvidenceStatus::Passed
            } else {
                EvidenceStatus::Failed
            },
            actor_role: None,
            issue_count: guards.refused_schema_owner_transfers.len(),
            issues: guards
                .refused_schema_owner_transfers
                .iter()
                .map(|(schema, owner)| PreflightFinding {
                    code: "adopt_schema_owner_transfer".to_string(),
                    message: format!(
                        "adopt mode would transfer ownership of schema \"{schema}\"; apply \
                         refuses it without --allow-schema-owner-transfers"
                    ),
                    role: Some(owner.clone()),
                })
                .collect(),
            coverage: EvidenceCoverage {
                kind: EvidenceCoverageKind::Complete,
                checks_performed: vec![EvidenceCheck::SchemaOwnerTransfer],
                checked_change_indices: (0..changes.len()).collect(),
                unchecked_change_indices: Vec::new(),
            },
        },
        PreflightEvidence {
            check: PreflightCheck::ServerCompatibility,
            status: EvidenceStatus::Unknown,
            actor_role: None,
            issue_count: 0,
            issues: Vec::new(),
            coverage: EvidenceCoverage {
                kind: EvidenceCoverageKind::Targeted,
                checks_performed: Vec::new(),
                checked_change_indices: Vec::new(),
                unchecked_change_indices: unchecked_changes.clone(),
            },
        },
    ];
    if !intended_is_inspector {
        preflight.push(PreflightEvidence {
            check: PreflightCheck::ExecutorAuthority,
            status: EvidenceStatus::NotRun,
            actor_role: Some(intended_executor.to_string()),
            issue_count: 0,
            issues: Vec::new(),
            coverage: EvidenceCoverage {
                kind: EvidenceCoverageKind::Targeted,
                checks_performed: Vec::new(),
                checked_change_indices: Vec::new(),
                unchecked_change_indices: unchecked_changes,
            },
        });
    }
    build_review_artifact(ReviewArtifactInput {
        provenance: ReviewProvenance {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            captured_at: jiff::Timestamp::now().to_string(),
            policy: PolicyProvenance::from_content(
                policy_content,
                policy_commit.map(ToOwned::to_owned),
            ),
            target_label: target_label.unwrap_or("unspecified").to_string(),
            pg_major_version: sql_context.pg_major_version,
        },
        context: ReviewContext {
            mode: ReviewMode::from(mode),
            managed_scope,
            inspector: ReviewIdentity {
                role: inspector.user_name.clone(),
                superuser: Some(inspector.superuser),
            },
            intended_executor: ReviewIdentity {
                role: intended_executor.to_string(),
                superuser: intended_is_inspector.then_some(inspector.superuser),
            },
            authority_graph_complete: false,
        },
        preflight,
        current,
        changes,
        change_sources,
        executor_facts: ExecutorFacts {
            role: intended_executor.to_string(),
            superuser: intended_is_inspector && inspector.superuser,
            bootstrap_role: None,
            createrole: Default::default(),
            memberships: Vec::new(),
            new_membership_set_role: Default::default(),
            new_role_set_role: Default::default(),
            new_role_inherit: Default::default(),
            new_role_admin_option: Default::default(),
        },
        sql_context,
        exploration: ReviewExploration::Omitted {
            reason: ExplorationOmissionReason::RecordedOnlyExport,
        },
    })
    .map_err(|error| anyhow::anyhow!(error))
}

/// Write the artifact and return its review fingerprint.
fn write_review_artifact(path: &Path, artifact: &ReviewArtifact) -> Result<String> {
    let rendered = serde_json::to_vec_pretty(artifact)?;
    std::fs::write(path, rendered)
        .with_context(|| format!("failed to write review artifact to {}", path.display()))?;
    Ok(artifact.recorded.review_fingerprint.clone())
}

fn authority_preflight_findings(
    issues: &[pgroles_inspect::AuthorityIssue],
) -> Vec<PreflightFinding> {
    issues
        .iter()
        .map(|issue| {
            use pgroles_inspect::AuthorityIssue;
            let (code, role) = match issue {
                AuthorityIssue::MembershipOptionsBlocked { role, .. } => {
                    ("membership_options_blocked", Some(role.clone()))
                }
                AuthorityIssue::SchemaOwnerSet { owner, .. } => {
                    ("schema_owner_set", Some(owner.clone()))
                }
                AuthorityIssue::SchemaCurrentOwner { owner, .. } => {
                    ("schema_current_owner", Some(owner.clone()))
                }
                AuthorityIssue::DefaultPrivilegeOwner { owner, .. }
                | AuthorityIssue::MissingDefaultPrivilegeOwner { owner } => {
                    ("default_privilege_owner", Some(owner.clone()))
                }
                AuthorityIssue::PredefinedRoleGrant { role, .. }
                | AuthorityIssue::MissingPredefinedRole { role, .. }
                | AuthorityIssue::ForeignGrantorMembershipRevoke { role, .. } => {
                    ("membership_authority", Some(role.clone()))
                }
                AuthorityIssue::PublicRevoke { .. } => ("public_revoke_authority", None),
                AuthorityIssue::ForeignGrantorRevoke { grantee, .. } => {
                    ("foreign_grantor_revoke", Some(grantee.clone()))
                }
                AuthorityIssue::ColumnGrantOverlap { grantee, .. } => {
                    ("column_grant_overlap", Some(grantee.clone()))
                }
                AuthorityIssue::DependentGrant { role, .. } => {
                    ("dependent_grant", Some(role.clone()))
                }
                AuthorityIssue::GrantorLacksSchemaUsage { grantor, .. } => {
                    ("grantor_schema_usage", Some(grantor.clone()))
                }
                AuthorityIssue::RevokeGrantorUnavailable { grantor, .. }
                | AuthorityIssue::GrantorAuthorityRemovedByPlan { grantor, .. } => {
                    ("grantor_unavailable", Some(grantor.clone()))
                }
            };
            PreflightFinding {
                code: code.to_string(),
                message: issue.to_string(),
                role,
            }
        })
        .collect()
}

fn drop_safety_preflight_findings(
    assessment: &pgroles_inspect::DropRoleSafetyAssessment,
) -> Vec<PreflightFinding> {
    assessment
        .warnings
        .issues
        .iter()
        .map(|issue| PreflightFinding {
            code: "role_drop_retirement_warning".to_string(),
            message: format!(
                "role has {} retirement-handled safety concern(s)",
                drop_safety_concern_count(issue)
            ),
            role: Some(issue.role.clone()),
        })
        .chain(
            assessment
                .blockers
                .issues
                .iter()
                .map(|issue| PreflightFinding {
                    code: "drop_role_safety_blocker".to_string(),
                    message: format!(
                        "role has {} unresolved drop-safety concern(s)",
                        drop_safety_concern_count(issue)
                    ),
                    role: Some(issue.role.clone()),
                }),
        )
        .collect()
}

fn drop_safety_concern_count(issue: &pgroles_inspect::DropRoleSafetyIssue) -> usize {
    issue.owned_object_count
        + issue.shared_owned_object_count
        + issue.external_owned_object_count
        + issue.privilege_dependency_count
        + issue.external_privilege_dependency_count
        + issue.other_dependency_count
        + issue.external_other_dependency_count
        + issue.active_session_count
}

#[derive(Clone, Copy)]
/// How the apply that `diff` previews would run.
struct ApplySettings {
    mode: ReconciliationMode,
    allow_schema_owner_transfers: bool,
}

/// Findings that make `diff` exit with [`EXIT_DRIFT`].
#[derive(Clone, Copy)]
struct ExitPolicy {
    on_drift: bool,
    on_undeclared: bool,
}

impl ExitPolicy {
    fn signals(
        self,
        summary: &PlanSummary,
        undeclared: &[pgroles_inspect::UndeclaredGrantee],
    ) -> bool {
        (self.on_drift && summary.has_structural_changes())
            || (self.on_undeclared && !undeclared.is_empty())
    }
}

struct DiffReviewOptions<'a> {
    review_out: Option<&'a Path>,
    target_label: Option<&'a str>,
    policy_commit: Option<&'a str>,
    executor_role: Option<&'a str>,
}

/// A rendered `diff` report: `stdout` is the requested format, `stderr` the
/// human-oriented notes that accompany it.
#[derive(Debug, Default, PartialEq, Eq)]
struct DiffReport {
    stdout: String,
    stderr: String,
}

struct DiffReportInput<'a> {
    format: &'a OutputFormat,
    changes: &'a [pgroles_core::diff::Change],
    summary: &'a PlanSummary,
    drop_safety: &'a pgroles_inspect::DropRoleSafetyAssessment,
    sql_context: Option<&'a pgroles_core::sql::SqlContext>,
    /// Fingerprint of the review artifact this run wrote, if any.
    review_fingerprint: Option<&'a str>,
}

fn render_diff_report(
    input: DiffReportInput<'_>,
    render_markdown: impl FnOnce() -> Result<String>,
    render_json: impl FnOnce() -> Result<String>,
) -> Result<DiffReport> {
    let DiffReportInput {
        format,
        changes,
        summary,
        drop_safety,
        sql_context,
        review_fingerprint,
    } = input;
    let mut report = DiffReport::default();
    let drop_safety_note = if drop_safety.is_empty() {
        String::new()
    } else {
        format!("\n{drop_safety}\n")
    };
    match format {
        OutputFormat::Sql => {
            if summary.is_empty() {
                report.stdout =
                    "-- No changes needed. The roles this manifest declares match the database.\n"
                        .into();
            } else {
                let sql_context = sql_context.expect("SQL output requested SQL context");
                report.stdout =
                    format!("{}\n", format_plan_sql_with_context(changes, sql_context)?);
                report.stderr = format!("\n{summary}\n{drop_safety_note}");
            }
        }
        OutputFormat::Summary => {
            report.stdout = summary.to_string();
            report.stderr = drop_safety_note;
        }
        OutputFormat::Markdown => {
            report.stdout = render_markdown()?;
            if let Some(fingerprint) = review_fingerprint {
                report
                    .stdout
                    .push_str(&pgroles_core::review::render_review_artifact_footer(
                        fingerprint,
                    ));
            }
            report.stderr = drop_safety_note;
        }
        OutputFormat::Json => {
            report.stdout = format!("{}\n", render_json()?);
        }
    }
    Ok(report)
}

/// Print the report even when the review export failed, then surface the
/// export failure as the command's error.
fn finish_diff(
    report: DiffReport,
    review_out: Option<&Path>,
    export: Option<Result<String>>,
    signal: bool,
) -> Result<ExitCode> {
    print!("{}", report.stdout);
    eprint!("{}", report.stderr);
    match (review_out, export) {
        (Some(path), Some(Ok(fingerprint))) => {
            eprintln!(
                "Recorded review written to {} (review fingerprint {fingerprint})",
                path.display()
            );
        }
        (_, Some(Err(error))) => return Err(error),
        _ => {}
    }
    Ok(if signal {
        ExitCode::from(EXIT_DRIFT)
    } else {
        ExitCode::SUCCESS
    })
}

async fn cmd_diff(
    file: Option<&Path>,
    bundle: Option<&Path>,
    connection: &DatabaseArgs,
    format: &OutputFormat,
    apply: ApplySettings,
    exit_policy: ExitPolicy,
    review: DiffReviewOptions<'_>,
) -> Result<ExitCode> {
    let ApplySettings {
        mode,
        allow_schema_owner_transfers,
    } = apply;
    let DiffReviewOptions {
        review_out,
        target_label,
        policy_commit,
        executor_role,
    } = review;
    if let Some(label) = target_label {
        validate_target_label(label)?;
    }
    if let Some(bundle_path) = bundle {
        let validated = validate_bundle_file(bundle_path)?;
        let pool = connect_db(connection).await?;
        let inspect_config = inspect_config_for_bundle(&pool, &validated).await?;
        let (current, undeclared) =
            inspect_for_plan(&pool, inspect_config.clone(), &validated.composed.expanded).await?;
        info!(%mode, "reconciliation mode");
        warn_additive_absence_assertions(&validated.composed.desired, mode);
        warn_unenforceable_absence_assertions(&current, &validated.composed.desired);
        let changes = plan_changes(
            &current,
            &validated.composed.desired,
            &validated.composed.manifest,
            &validated.composed.expanded,
            mode,
        );
        warn_adopt_schema_owner_transfers(mode, &changes);
        warn_undeclared_default_owner(
            validated.composed.manifest.default_owner.as_deref(),
            &validated.composed.expanded.roles,
        );
        let changes = diff_password_changes(changes, &validated.composed.expanded, format)?;
        let changes = pgroles_inspect::resolve_membership_options(&pool, changes, &current).await?;
        validate_changes_against_managed_surface(
            &changes,
            &validated.composed.managed_change_surface,
        )?;
        let guards = evaluate_apply_guards(
            &pool,
            mode,
            allow_schema_owner_transfers,
            &changes,
            &current,
            &validated.composed.manifest.retirements,
        )
        .await?;
        warn_apply_refusals(&guards);
        let drop_safety = &guards.drop_safety;
        let summary = PlanSummary::from_changes(&changes);
        let sql_context = if matches!(format, OutputFormat::Sql) || review_out.is_some() {
            Some(
                detect_sql_context_with_config(&pool, &inspect_config)
                    .await?
                    .with_implicit_membership_grantor(
                        detect_implicit_membership_grantor(&pool, &changes).await?,
                    ),
            )
        } else {
            None
        };
        let export = match review_out {
            Some(review_path) => Some(
                async {
                    let inspector = fetch_execution_backend_info(&pool)
                        .await
                        .context("failed to identify review artifact inspector")?;
                    let policy_content = serde_json::to_vec(&validated.composed.manifest)?;
                    let change_sources = pgroles_core::report::build_bundle_plan(
                        &changes,
                        &validated.composed.report_context(),
                        pgroles_core::report::PlanOutputMode::Redacted,
                    )?
                    .changes
                    .into_iter()
                    .map(|entry| entry.owner)
                    .collect::<Vec<_>>();
                    let artifact = build_cli_review_artifact(ReviewArtifactBuildInput {
                        policy_content: &policy_content,
                        policy_commit,
                        target_label,
                        intended_executor: executor_role,
                        mode,
                        managed_scope: Some(without_external_roles(
                            ReviewManagedScope::from(&validated.composed.managed_scope),
                            &validated.composed.expanded,
                        )),
                        inspector: &inspector,
                        current: current.clone(),
                        changes: &changes,
                        change_sources: Some(&change_sources),
                        sql_context: sql_context
                            .as_ref()
                            .expect("review artifact requested SQL context"),
                        guards: &guards,
                    })?;
                    write_review_artifact(review_path, &artifact)
                }
                .await,
            ),
            None => None,
        };

        let report_context = validated.composed.report_context();
        let report = render_diff_report(
            DiffReportInput {
                format,
                changes: &changes,
                summary: &summary,
                drop_safety,
                sql_context: sql_context.as_ref(),
                review_fingerprint: export.as_ref().and_then(|result| result.as_deref().ok()),
            },
            || {
                Ok(pgroles_core::review::render_markdown(
                    &changes,
                    &bundle_path.display().to_string(),
                    mode,
                    Some(&report_context),
                )?)
            },
            || format_bundle_plan_json(&changes, &validated.composed),
        )?;
        return finish_diff(
            report,
            review_out,
            export,
            exit_policy.signals(&summary, &undeclared),
        );
    }

    let file_path = file.unwrap_or_else(|| Path::new("pgroles.yaml"));
    let yaml = read_manifest_file(file_path)?;
    let validated = validate_manifest(&yaml)?;

    let pool = connect_db(connection).await?;
    let (current, undeclared) = inspect_for_plan(
        &pool,
        inspect_config_for_manifest(&validated),
        &validated.expanded,
    )
    .await?;

    info!(%mode, "reconciliation mode");
    warn_additive_absence_assertions(&validated.desired, mode);
    warn_unenforceable_absence_assertions(&current, &validated.desired);
    let changes = plan_changes(
        &current,
        &validated.desired,
        &validated.manifest,
        &validated.expanded,
        mode,
    );
    warn_adopt_schema_owner_transfers(mode, &changes);
    warn_undeclared_default_owner(
        validated.manifest.default_owner.as_deref(),
        &validated.expanded.roles,
    );
    let changes = diff_password_changes(changes, &validated.expanded, format)?;
    let changes = pgroles_inspect::resolve_membership_options(&pool, changes, &current).await?;
    let guards = evaluate_apply_guards(
        &pool,
        mode,
        allow_schema_owner_transfers,
        &changes,
        &current,
        &validated.manifest.retirements,
    )
    .await?;
    warn_apply_refusals(&guards);
    let drop_safety = &guards.drop_safety;
    let summary = PlanSummary::from_changes(&changes);
    let sql_context = if matches!(format, OutputFormat::Sql) || review_out.is_some() {
        Some(
            detect_sql_context(&pool, &validated.expanded)
                .await?
                .with_implicit_membership_grantor(
                    detect_implicit_membership_grantor(&pool, &changes).await?,
                ),
        )
    } else {
        None
    };
    let export = match review_out {
        Some(review_path) => Some(
            async {
                let inspector = fetch_execution_backend_info(&pool)
                    .await
                    .context("failed to identify review artifact inspector")?;
                let artifact = build_cli_review_artifact(ReviewArtifactBuildInput {
                    policy_content: yaml.as_bytes(),
                    policy_commit,
                    target_label,
                    intended_executor: executor_role,
                    mode,
                    managed_scope: Some(single_manifest_managed_scope(&validated)),
                    inspector: &inspector,
                    current: current.clone(),
                    changes: &changes,
                    change_sources: None,
                    sql_context: sql_context
                        .as_ref()
                        .expect("review artifact requested SQL context"),
                    guards: &guards,
                })?;
                write_review_artifact(review_path, &artifact)
            }
            .await,
        ),
        None => None,
    };

    let report = render_diff_report(
        DiffReportInput {
            format,
            changes: &changes,
            summary: &summary,
            drop_safety,
            sql_context: sql_context.as_ref(),
            review_fingerprint: export.as_ref().and_then(|result| result.as_deref().ok()),
        },
        || {
            Ok(pgroles_core::review::render_markdown(
                &changes,
                &file_path.display().to_string(),
                mode,
                None,
            )?)
        },
        || format_plan_json(&changes),
    )?;
    // Use structural changes for exit code — password-only changes don't
    // constitute drift because passwords can't be read back for comparison.
    finish_diff(
        report,
        review_out,
        export,
        exit_policy.signals(&summary, &undeclared),
    )
}

async fn cmd_access(
    check: Option<&Path>,
    target: pgroles_core::access::AccessTarget,
    privileges: Vec<pgroles_core::manifest::Privilege>,
    format: AccessFormat,
    connection: &DatabaseArgs,
) -> Result<ExitCode> {
    // Everything about the request is validated before connecting.
    let checks = match check {
        Some(path) => {
            let yaml = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read access checks: {}", path.display()))?;
            Some(pgroles_core::access::parse_access_checks(&yaml)?)
        }
        None => None,
    };
    let Some(checks) = checks else {
        let applicable = pgroles_core::access::privileges_of(target.object_type);
        target
            .validate()
            .map_err(|problem| anyhow::anyhow!("{problem} (or pass --check)"))?;
        if let Some(privilege) = privileges.iter().find(|p| !applicable.contains(p)) {
            anyhow::bail!("{privilege} does not apply to a {}", target.object_type);
        }
        let privileges: std::collections::BTreeSet<_> = if privileges.is_empty() {
            applicable.iter().copied().collect()
        } else {
            privileges.into_iter().collect()
        };
        let pool = connect_db(connection).await?;
        let found = pgroles_inspect::AccessReader::new(&pool)
            .await?
            .read(&target, &privileges)
            .await?;
        match format {
            AccessFormat::Text => print!("{}", pgroles_cli::format_object_access(&found)),
            AccessFormat::Json => println!("{}", serde_json::to_string_pretty(&found)?),
        }
        return Ok(ExitCode::SUCCESS);
    };

    let pool = connect_db(connection).await?;
    let reader = pgroles_inspect::AccessReader::new(&pool).await?;
    let mut results = Vec::with_capacity(checks.checks.len());
    for check in &checks.checks {
        let found = reader
            .read(&check.object, &check.privileges)
            .await
            .with_context(|| format!("access check {}", check.label()))?;
        results.push(check.evaluate(&found));
    }
    match format {
        AccessFormat::Text => print!("{}", pgroles_cli::format_access_checks(&results)),
        AccessFormat::Json => println!("{}", serde_json::to_string_pretty(&results)?),
    }
    Ok(if results.iter().all(|result| result.passed) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_DRIFT)
    })
}

async fn cmd_apply(
    file: Option<&Path>,
    bundle: Option<&Path>,
    connection: &DatabaseArgs,
    dry_run: bool,
    mode: ReconciliationMode,
    allow_schema_owner_transfers: bool,
) -> Result<()> {
    if let Some(bundle_path) = bundle {
        let validated = validate_bundle_file(bundle_path)?;
        let pool = connect_db(connection).await?;
        let inspect_config = inspect_config_for_bundle(&pool, &validated).await?;
        let sql_ctx = detect_sql_context_with_config(&pool, &inspect_config).await?;

        // Detect cloud provider privilege level and warn about unsupported operations.
        let privilege_level = pgroles_inspect::detect_privilege_level(&pool)
            .await
            .context("failed to detect privilege level")?;
        info!(level = %privilege_level, "detected privilege level");

        let (current, _) =
            inspect_for_plan(&pool, inspect_config, &validated.composed.expanded).await?;

        info!(%mode, "reconciliation mode");
        warn_additive_absence_assertions(&validated.composed.desired, mode);
        warn_unenforceable_absence_assertions(&current, &validated.composed.desired);
        let changes = plan_changes(
            &current,
            &validated.composed.desired,
            &validated.composed.manifest,
            &validated.composed.expanded,
            mode,
        );
        warn_adopt_schema_owner_transfers(mode, &changes);
        warn_undeclared_default_owner(
            validated.composed.manifest.default_owner.as_deref(),
            &validated.composed.expanded.roles,
        );
        let resolved_passwords = resolve_passwords(&validated.composed.expanded)
            .context("failed to resolve role passwords")?;
        let changes = inject_password_changes(changes, &resolved_passwords);
        let changes = pgroles_inspect::resolve_membership_options(&pool, changes, &current).await?;
        let sql_ctx = sql_ctx.with_implicit_membership_grantor(
            detect_implicit_membership_grantor(&pool, &changes).await?,
        );
        validate_changes_against_managed_surface(
            &changes,
            &validated.composed.managed_change_surface,
        )?;
        // Validate changes against privilege level.
        let priv_warnings = pgroles_inspect::cloud::validate_changes_for_privilege_level(
            &changes,
            &privilege_level,
        );
        if !priv_warnings.is_empty() {
            for warning in &priv_warnings {
                eprintln!("Warning: {warning}");
            }
        }

        let guards = evaluate_apply_guards(
            &pool,
            mode,
            allow_schema_owner_transfers,
            &changes,
            &current,
            &validated.composed.manifest.retirements,
        )
        .await?;
        if let Some(refusal) = guards.owner_transfer_refusal() {
            anyhow::bail!("{refusal}");
        }
        let drop_safety = &guards.drop_safety;
        let summary = PlanSummary::from_changes(&changes);

        if summary.is_empty() {
            println!("No changes needed. The roles this manifest declares match the database.");
            return Ok(());
        }

        let sql_output = format_plan_sql_with_context(&changes, &sql_ctx)?;

        if dry_run {
            println!("-- DRY RUN: the following SQL would be executed:\n");
            println!("{sql_output}");
            eprintln!("\n{}", summary.format_plan());
            warn_authority_issues(&guards.authority);
            if !drop_safety.is_empty() {
                eprintln!("\n{drop_safety}");
            }
            return Ok(());
        }

        refuse_authority_issues(&guards.authority)?;

        if drop_safety.has_blockers() {
            anyhow::bail!("{}", drop_safety.blockers);
        }

        if !drop_safety.warnings.is_empty() {
            eprintln!("\n{warnings}", warnings = drop_safety.warnings);
        }

        // Execute the entire plan in one transaction to avoid partial convergence.
        info!(changes = summary.total(), "applying changes");
        execute_changes(&pool, &changes, &sql_ctx).await?;

        println!(
            "Applied {total} change(s) successfully.",
            total = summary.total()
        );
        print!("{}", summary.format_applied());

        return Ok(());
    }

    let file_path = file.unwrap_or_else(|| Path::new("pgroles.yaml"));
    let yaml = read_manifest_file(file_path)?;
    let validated = validate_manifest(&yaml)?;

    let pool = connect_db(connection).await?;
    let sql_ctx = detect_sql_context(&pool, &validated.expanded).await?;

    // Detect cloud provider privilege level and warn about unsupported operations.
    let privilege_level = pgroles_inspect::detect_privilege_level(&pool)
        .await
        .context("failed to detect privilege level")?;
    info!(level = %privilege_level, "detected privilege level");

    let (current, _) = inspect_for_plan(
        &pool,
        inspect_config_for_manifest(&validated),
        &validated.expanded,
    )
    .await?;

    info!(%mode, "reconciliation mode");
    warn_additive_absence_assertions(&validated.desired, mode);
    warn_unenforceable_absence_assertions(&current, &validated.desired);
    let changes = plan_changes(
        &current,
        &validated.desired,
        &validated.manifest,
        &validated.expanded,
        mode,
    );
    warn_adopt_schema_owner_transfers(mode, &changes);
    warn_undeclared_default_owner(
        validated.manifest.default_owner.as_deref(),
        &validated.expanded.roles,
    );
    let resolved_passwords =
        resolve_passwords(&validated.expanded).context("failed to resolve role passwords")?;
    let changes = inject_password_changes(changes, &resolved_passwords);
    let changes = pgroles_inspect::resolve_membership_options(&pool, changes, &current).await?;
    let sql_ctx = sql_ctx.with_implicit_membership_grantor(
        detect_implicit_membership_grantor(&pool, &changes).await?,
    );
    // Validate changes against privilege level.
    let priv_warnings =
        pgroles_inspect::cloud::validate_changes_for_privilege_level(&changes, &privilege_level);
    if !priv_warnings.is_empty() {
        for warning in &priv_warnings {
            eprintln!("Warning: {warning}");
        }
    }

    let guards = evaluate_apply_guards(
        &pool,
        mode,
        allow_schema_owner_transfers,
        &changes,
        &current,
        &validated.manifest.retirements,
    )
    .await?;
    if let Some(refusal) = guards.owner_transfer_refusal() {
        anyhow::bail!("{refusal}");
    }
    let drop_safety = &guards.drop_safety;
    let summary = PlanSummary::from_changes(&changes);

    if summary.is_empty() {
        println!("No changes needed. The roles this manifest declares match the database.");
        return Ok(());
    }

    let sql_output = format_plan_sql_with_context(&changes, &sql_ctx)?;

    if dry_run {
        println!("-- DRY RUN: the following SQL would be executed:\n");
        println!("{sql_output}");
        eprintln!("\n{}", summary.format_plan());
        warn_authority_issues(&guards.authority);
        if !drop_safety.is_empty() {
            eprintln!("\n{drop_safety}");
        }
        return Ok(());
    }

    refuse_authority_issues(&guards.authority)?;

    if drop_safety.has_blockers() {
        anyhow::bail!("{}", drop_safety.blockers);
    }

    if !drop_safety.warnings.is_empty() {
        eprintln!("\n{warnings}", warnings = drop_safety.warnings);
    }

    // Execute the entire plan in one transaction to avoid partial convergence.
    info!(changes = summary.total(), "applying changes");
    execute_changes(&pool, &changes, &sql_ctx).await?;

    println!(
        "Applied {total} change(s) successfully.",
        total = summary.total()
    );
    print!("{}", summary.format_applied());

    Ok(())
}

async fn cmd_inspect(
    file: Option<&Path>,
    bundle: Option<&Path>,
    connection: &DatabaseArgs,
) -> Result<()> {
    // Validate manifest or bundle before connecting so YAML errors fail fast.
    let validated_manifest = match (file, bundle) {
        (Some(path), None) => {
            let yaml = read_manifest_file(path)?;
            Some(validate_manifest(&yaml)?)
        }
        (None, Some(_)) | (None, None) => None,
        (Some(_), Some(_)) => unreachable!("clap enforces conflicts"),
    };
    let validated_bundle = match (file, bundle) {
        (None, Some(path)) => Some(validate_bundle_file(path)?),
        (Some(_), None) | (None, None) => None,
        (Some(_), Some(_)) => unreachable!("clap enforces conflicts"),
    };

    let pool = connect_db(connection).await?;

    let current = if let Some(ref validated) = validated_manifest {
        inspect_current(&pool, validated).await?
    } else if let Some(ref validated) = validated_bundle {
        let inspect_config = inspect_config_for_bundle(&pool, validated).await?;
        inspect_current_with_config(&pool, &inspect_config).await?
    } else {
        info!("no manifest provided, inspecting all non-system roles");
        pgroles_inspect::inspect_all(
            &pool,
            &pgroles_inspect::InspectAllConfig {
                exclude_system_roles: true,
            },
        )
        .await
        .context("failed to introspect database")?
    };

    if let Some(ref validated) = validated_bundle {
        print!(
            "{}",
            format_managed_scope_summary(&validated.composed.managed_scope)
        );
    };

    print!("{}", format_role_graph_summary(&current));

    // Query and display PUBLIC grants (informational only).
    let public_grants = pgroles_inspect::fetch_public_grants(&pool)
        .await
        .context("failed to query PUBLIC grants")?;
    let public_output = pgroles_inspect::format_public_grants(&public_grants);
    if !public_output.is_empty() {
        print!("{public_output}");
    }

    // Query and display predefined-role memberships (informational). These
    // grants pass permission checks without any ACL entry, so an audit needs
    // them surfaced even when no manifest declares them.
    let predefined = pgroles_inspect::fetch_predefined_memberships(&pool)
        .await
        .context("failed to query predefined-role memberships")?;
    let predefined_output = pgroles_inspect::format_predefined_memberships(&predefined);
    if !predefined_output.is_empty() {
        print!("{predefined_output}");
    }

    Ok(())
}

async fn cmd_generate(
    connection: &DatabaseArgs,
    output: Option<&Path>,
    suggest_profiles: bool,
    suggest_min_schemas: usize,
) -> Result<()> {
    let pool = connect_db(connection).await?;

    // Introspect all non-system roles by using an unscoped inspect config.
    info!("introspecting all non-system roles for manifest generation");
    let graph = pgroles_inspect::inspect_all(
        &pool,
        &pgroles_inspect::InspectAllConfig {
            exclude_system_roles: true,
        },
    )
    .await
    .context("failed to introspect database for generation")?;

    // Include memberships granted from predefined (`pg_*`) roles, so the
    // generated manifest starts from the truth: these master-key grants pass
    // permission checks without any ACL entry, and leaving them out would
    // hide them from the very policy meant to account for access. They export
    // as ordinary membership stanzas (never `exclusive`), which pgroles
    // converges once declared.
    let mut graph = graph;
    let predefined_memberships = pgroles_inspect::fetch_predefined_memberships(&pool)
        .await
        .context("failed to query predefined-role memberships for generation")?;
    for row in &predefined_memberships {
        graph.memberships.insert(row.to_membership_edge());
    }

    let mut manifest = pgroles_core::export::role_graph_to_manifest(&graph);

    if suggest_profiles {
        // Fetch the *complete* per-schema object inventory from the live DB.
        // The suggester needs this to safely collapse per-name grants into
        // wildcards: a grant-derived inventory would treat ungranted objects
        // as nonexistent and could broaden privileges when the suggested
        // manifest is applied.
        let schemas: Vec<String> = manifest.schemas.iter().map(|s| s.name.clone()).collect();
        let schema_refs: Vec<&str> = schemas.iter().map(String::as_str).collect();
        let raw_inventory = pgroles_inspect::fetch_object_inventory(&pool, &schema_refs)
            .await
            .context("failed to fetch object inventory for profile suggestion")?;
        // Translate `(ObjectType, schema) → Vec<name>` into the suggester's
        // `(schema, ObjectType) → BTreeSet<name>` shape.
        let mut full_inventory: pgroles_core::suggest::Inventory =
            std::collections::BTreeMap::new();
        for ((object_type, schema), names) in raw_inventory {
            full_inventory
                .entry((schema, object_type))
                .or_default()
                .extend(names);
        }

        let opts = pgroles_core::suggest::SuggestOptions {
            min_schemas: suggest_min_schemas,
            full_inventory: Some(full_inventory),
        };
        let report = pgroles_core::suggest::suggest_profiles(&manifest, &opts);
        log_suggest_report(&report);
        manifest = report.manifest;
    }

    let yaml = serde_yaml::to_string(&manifest).context("failed to serialize manifest to YAML")?;

    match output {
        Some(path) => {
            std::fs::write(path, &yaml)
                .with_context(|| format!("failed to write output to {}", path.display()))?;
            info!(path = %path.display(), "manifest written");
        }
        None => print!("{yaml}"),
    }

    Ok(())
}

fn log_suggest_report(report: &pgroles_core::suggest::SuggestReport) {
    use pgroles_core::suggest::SkipReason;

    if !report.round_trip_ok {
        warn!("profile suggestion round-trip check failed; emitting flat manifest");
    }
    info!(
        profiles_extracted = report.profiles.len(),
        roles_skipped = report.skipped.len(),
        "profile suggestion complete"
    );
    for p in &report.profiles {
        let schemas: Vec<&str> = p.schema_to_role.keys().map(String::as_str).collect();
        info!(
            profile = %p.profile_name,
            pattern = %p.role_pattern,
            schemas = ?schemas,
            replaced_roles = ?p.schema_to_role.values().collect::<Vec<_>>(),
            "extracted profile"
        );
    }
    for skip in &report.skipped {
        match skip {
            SkipReason::MultiSchema { role, schemas } => {
                info!(role, ?schemas, "skipped: role spans multiple schemas");
            }
            SkipReason::SchemaNotDeclared { role, schema } => {
                info!(role, schema, "skipped: schema not declared in manifest");
            }
            SkipReason::OwnerMismatch { role, schema } => {
                info!(
                    role,
                    schema, "skipped: default privilege owner != schema owner"
                );
            }
            SkipReason::UniqueAttributes { role } => {
                info!(role, "skipped: role has attributes profiles can't express");
            }
            SkipReason::UnrepresentableGrant { role } => {
                info!(role, "skipped: role has grants profiles can't express");
            }
            SkipReason::SoleSchema { role, schema } => {
                info!(role, schema, "skipped: cluster spans only one schema");
            }
            SkipReason::NoUniformPattern { roles } => {
                info!(
                    ?roles,
                    "skipped: no uniform role-name pattern across cluster"
                );
            }
            SkipReason::SchemaPatternConflict {
                schema,
                winning_pattern,
                dropped_roles,
            } => {
                info!(
                    schema,
                    winning_pattern,
                    ?dropped_roles,
                    "skipped: schema pattern conflict"
                );
            }
            SkipReason::RoundTripFailure { reason } => {
                warn!(reason, "skipped: round-trip failure");
            }
            SkipReason::IncompleteFullInventory { reason } => {
                warn!(
                    reason,
                    "full_inventory looked incomplete; wildcard collapse disabled for safety"
                );
            }
        }
    }
}

fn cmd_graph_desired(
    file: Option<&Path>,
    bundle: Option<&Path>,
    format: &GraphFormat,
    output: Option<&Path>,
) -> Result<()> {
    let visual = if let Some(bundle_path) = bundle {
        let validated = validate_bundle_file(bundle_path)?;
        let mut visual =
            visual::build_visual_graph(&validated.composed.desired, VisualSource::Desired);
        if matches!(format, GraphFormat::Json) {
            visual.meta.managed_scope =
                Some(VisualManagedScope::from(&validated.composed.managed_scope));
        }
        visual
    } else {
        let file_path = file.unwrap_or_else(|| Path::new("pgroles.yaml"));
        let yaml = read_manifest_file(file_path)?;
        let validated = validate_manifest(&yaml)?;
        visual::build_visual_graph(&validated.desired, VisualSource::Desired)
    };

    let rendered = render_graph(&visual, format);
    write_output(&rendered, output)
}

async fn cmd_graph_current(
    file: Option<&Path>,
    bundle: Option<&Path>,
    connection: &DatabaseArgs,
    scope: &GraphScope,
    format: &GraphFormat,
    output: Option<&Path>,
) -> Result<()> {
    // Validate file requirement before connecting to the database.
    if matches!(scope, GraphScope::Managed) && file.is_none() && bundle.is_none() {
        anyhow::bail!(
            "--file or --bundle is required when --scope=managed (to determine which roles are managed)"
        );
    }

    let pool = connect_db(connection).await?;

    let graph = match scope {
        GraphScope::Managed => {
            if let Some(bundle_path) = bundle {
                let validated = validate_bundle_file(bundle_path)?;
                let inspect_config = inspect_config_for_bundle(&pool, &validated).await?;
                let graph = inspect_current_with_config(&pool, &inspect_config).await?;
                let mut visual = visual::build_visual_graph(&graph, VisualSource::Current);
                if matches!(format, GraphFormat::Json) {
                    visual.meta.managed_scope =
                        Some(VisualManagedScope::from(&validated.composed.managed_scope));
                }
                let rendered = render_graph(&visual, format);
                return write_output(&rendered, output);
            } else {
                let file = file.expect("validated above");
                let yaml = read_manifest_file(file)?;
                let validated = validate_manifest(&yaml)?;
                inspect_current(&pool, &validated).await?
            }
        }
        GraphScope::All => {
            info!("introspecting all non-system roles");
            pgroles_inspect::inspect_all(
                &pool,
                &pgroles_inspect::InspectAllConfig {
                    exclude_system_roles: true,
                },
            )
            .await
            .context("failed to introspect database")?
        }
    };

    let visual = visual::build_visual_graph(&graph, VisualSource::Current);
    let rendered = render_graph(&visual, format);
    write_output(&rendered, output)
}

fn render_graph(visual: &visual::VisualGraph, format: &GraphFormat) -> String {
    match format {
        GraphFormat::Tree => visual::render_tree(visual),
        GraphFormat::Json => visual::render_json(visual),
        GraphFormat::Dot => visual::render_dot(visual),
        GraphFormat::Mermaid => visual::render_mermaid(visual),
    }
}

fn write_output(content: &str, output: Option<&Path>) -> Result<()> {
    match output {
        Some(path) => {
            std::fs::write(path, content)
                .with_context(|| format!("failed to write output to {}", path.display()))?;
            info!(path = %path.display(), "output written");
        }
        None => print!("{content}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn connect_db(connection: &DatabaseArgs) -> Result<PgPool> {
    info!("connecting to database");
    database::connect(&connection.database_url, connection.auth).await
}

#[derive(Debug, Clone)]
struct ExecutionBackendInfo {
    server_addr: String,
    server_port: String,
    backend_pid: i32,
    database_name: String,
    user_name: String,
    superuser: bool,
    in_recovery: bool,
}

impl std::fmt::Display for ExecutionBackendInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "server={} port={} pid={} db={} user={} recovery={}",
            self.server_addr,
            self.server_port,
            self.backend_pid,
            self.database_name,
            self.user_name,
            self.in_recovery
        )
    }
}

async fn fetch_execution_backend_info<'e, E>(
    executor: E,
) -> Result<ExecutionBackendInfo, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        r#"
        SELECT
            COALESCE(inet_server_addr()::text, 'local') AS server_addr,
            COALESCE(inet_server_port()::text, 'local') AS server_port,
            pg_backend_pid() AS backend_pid,
            current_database() AS database_name,
            current_user AS user_name,
            (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS superuser,
            pg_is_in_recovery() AS in_recovery
        "#,
    )
    .fetch_one(executor)
    .await?;

    Ok(ExecutionBackendInfo {
        server_addr: row.get("server_addr"),
        server_port: row.get("server_port"),
        backend_pid: row.get("backend_pid"),
        database_name: row.get("database_name"),
        user_name: row.get("user_name"),
        superuser: row.get("superuser"),
        in_recovery: row.get("in_recovery"),
    })
}

fn render_execution_failure(
    statement: &str,
    backend: Option<&ExecutionBackendInfo>,
    error: &sqlx::Error,
) -> String {
    let backend_suffix = backend
        .map(|backend| format!(" on backend [{backend}]"))
        .unwrap_or_default();

    if let Some(database_error) = error.as_database_error() {
        let code = database_error
            .code()
            .map(|code| code.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let message = database_error.message();
        format!("failed to execute: {statement}{backend_suffix}: SQLSTATE {code}: {message}")
    } else {
        format!("failed to execute: {statement}{backend_suffix}: {error}")
    }
}

async fn execute_changes(
    pool: &PgPool,
    changes: &[pgroles_core::diff::Change],
    sql_ctx: &pgroles_core::sql::SqlContext,
) -> Result<()> {
    let mut transaction = pool.begin().await.context("failed to start transaction")?;
    let execution_backend = match fetch_execution_backend_info(transaction.as_mut()).await {
        Ok(backend) => {
            info!(backend = %backend, "using execution backend");
            Some(backend)
        }
        Err(error) => {
            tracing::warn!(%error, "failed to query execution backend details");
            None
        }
    };

    for statement in pgroles_core::sql::render_batch_with_context(changes, sql_ctx)? {
        info!(sql = %statement.redacted_sql, "executing");
        if let Err(error) =
            pgroles_inspect::execute_statement(transaction.as_mut(), &statement).await
        {
            anyhow::bail!(
                "{}",
                render_execution_failure(
                    &statement.redacted_sql,
                    execution_backend.as_ref(),
                    &error
                )
            );
        }
    }

    transaction
        .commit()
        .await
        .context("failed to commit transaction")?;

    Ok(())
}

async fn detect_sql_context(
    pool: &PgPool,
    expanded: &pgroles_core::manifest::ExpandedManifest,
) -> Result<pgroles_core::sql::SqlContext> {
    let inspect_config = InspectConfig::from_expanded(expanded, false);
    detect_sql_context_with_config(pool, &inspect_config).await
}

async fn detect_sql_context_with_config(
    pool: &PgPool,
    inspect_config: &InspectConfig,
) -> Result<pgroles_core::sql::SqlContext> {
    let pg_version = pgroles_inspect::detect_pg_version(pool)
        .await
        .context("failed to detect PostgreSQL version")?;
    let privilege_schemas: Vec<&str> = inspect_config
        .privilege_schemas
        .iter()
        .map(|schema| schema.as_str())
        .collect();
    let relation_inventory = pgroles_inspect::fetch_relation_inventory(pool, &privilege_schemas)
        .await
        .context("failed to inspect relation inventory")?;
    let owned_relations = pgroles_inspect::fetch_owned_relations(pool, &privilege_schemas)
        .await
        .context("failed to inspect relation ownership")?;
    info!(
        pg_major = pg_version.major(),
        "detected PostgreSQL server version"
    );
    // The connection may be configured to run as a role other than its login
    // role (e.g. `options=-c role=...`); grantor-targeted revokes must
    // restore that role, not `RESET ROLE` back to the login role.
    let execution_role = pgroles_inspect::detect_execution_role(pool)
        .await
        .context("failed to detect connection execution role")?;
    Ok(
        pgroles_core::sql::SqlContext::from_version_num(pg_version.version_num)
            .with_object_inventory(relation_inventory)
            .with_owned_relations(owned_relations)
            .with_execution_role(execution_role),
    )
}

async fn detect_implicit_membership_grantor(
    pool: &PgPool,
    changes: &[pgroles_core::diff::Change],
) -> Result<Option<String>> {
    pgroles_inspect::implicit_membership_grantor(pool, changes)
        .await
        .context("failed to detect how membership changes are attributed")
}

async fn inspect_current(
    pool: &PgPool,
    validated: &pgroles_cli::ValidatedManifest,
) -> Result<pgroles_core::model::RoleGraph> {
    let config = inspect_config_for_manifest(validated);
    inspect_current_with_config(pool, &config).await
}

fn inspect_config_for_manifest(validated: &pgroles_cli::ValidatedManifest) -> InspectConfig {
    let has_database_grants = validated
        .expanded
        .grants
        .iter()
        .any(|g| g.object.object_type == pgroles_core::manifest::ObjectType::Database);

    InspectConfig::from_expanded(&validated.expanded, has_database_grants).with_additional_roles(
        validated
            .manifest
            .retirements
            .iter()
            .map(|retirement| retirement.role.clone()),
    )
}

/// Also checks the bundle against the connected database, so that no command
/// can plan from a bundle without that check.
async fn inspect_config_for_bundle(
    pool: &PgPool,
    validated: &pgroles_cli::ValidatedBundle,
) -> Result<InspectConfig> {
    if validated.composed.depends_on_connected_database() {
        let connected: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(pool)
            .await
            .context("failed to read the connected database's name")?;
        for violation in validated.composed.check_connected_database(&connected)? {
            tracing::warn!("{violation}. Set `scope_enforcement: strict` to reject this.");
        }
    }

    Ok(InspectConfig::from_managed_scope(
        &validated.composed.managed_scope,
        &validated.composed.expanded,
        validated
            .composed
            .managed_change_surface
            .needs_database_privilege_inspection(),
    )
    .with_additional_roles(
        validated
            .composed
            .manifest
            .retirements
            .iter()
            .map(|retirement| retirement.role.clone()),
    ))
}

async fn inspect_current_with_config(
    pool: &PgPool,
    config: &InspectConfig,
) -> Result<pgroles_core::model::RoleGraph> {
    info!(
        managed_roles = config.managed_roles.len(),
        managed_schemas = config.managed_schemas.len(),
        privilege_schemas = config.privilege_schemas.len(),
        "inspecting current database state"
    );

    pgroles_inspect::inspect(pool, &config.clone().without_target_rules())
        .await
        .context("failed to inspect database state")
}

/// Inspect current state for `diff` and `apply`: refuse what cannot be planned,
/// and warn about access in the managed schemas that the plan will not show.
async fn inspect_for_plan(
    pool: &PgPool,
    config: InspectConfig,
    expanded: &pgroles_core::manifest::ExpandedManifest,
) -> Result<(
    pgroles_core::model::RoleGraph,
    Vec<pgroles_inspect::UndeclaredGrantee>,
)> {
    let config = config.reporting_undeclared_access(
        expanded
            .roles
            .iter()
            .map(|definition| definition.name.clone()),
    );
    info!(
        managed_roles = config.managed_roles.len(),
        managed_schemas = config.managed_schemas.len(),
        privilege_schemas = config.privilege_schemas.len(),
        "inspecting current database state"
    );

    let inspection = pgroles_inspect::inspect_with_diagnostics(pool, &config)
        .await
        .context("failed to inspect database state")?;
    // Unsatisfiable wildcard grants mean the desired state cannot be reliably
    // computed, so they block diff/apply from proceeding.
    if let Some(message) = inspection.diagnostics.blocking_message() {
        anyhow::bail!("{message}");
    }
    // Access that pgroles doesn't manage is advisory only: diff/apply should
    // still proceed. Warn instead of failing.
    for diagnostic in inspection.diagnostics.advisories() {
        eprintln!("Warning: {diagnostic}");
    }
    let undeclared = inspection.diagnostics.undeclared_grantees;
    if let Some(warning) = undeclared_access_warning(&undeclared) {
        eprintln!("{warning}");
    }
    Ok((inspection.graph, undeclared))
}

fn undeclared_access_warning(undeclared: &[pgroles_inspect::UndeclaredGrantee]) -> Option<String> {
    use std::fmt::Write;

    if undeclared.is_empty() {
        return None;
    }
    let mut warning = format!(
        "Warning: {} role(s) the manifest does not declare hold direct access in the schemas it \
         manages. The plan does not revoke it, but can remove such a role from a role the manifest \
         declares:",
        undeclared.len()
    );
    for grantee in undeclared {
        let _ = write!(warning, "\n  - {grantee}");
    }
    warning.push_str(
        "\nTo keep a role, declare it with `external: true` and the grants, default privileges and \
         memberships it needs, then review the plan: `adopt` and `authoritative` can revoke what \
         you leave out. To remove one, list it under `retirements`. See \
         https://thepartly.github.io/pgroles/docs/adoption/#undeclared-roles",
    );
    Some(warning)
}

/// The apply guards, under the settings `pgroles apply` runs with.
///
/// `diff` and `apply --dry-run` evaluate the same guards and only warn, so a
/// CI drift check running as a read-only role keeps working while its report
/// says exactly what the apply would refuse. The operator evaluates a policy
/// through the same function, with its own settings.
async fn evaluate_apply_guards(
    pool: &PgPool,
    mode: ReconciliationMode,
    allow_schema_owner_transfers: bool,
    changes: &[pgroles_core::diff::Change],
    current: &pgroles_core::model::RoleGraph,
    retirements: &[pgroles_core::manifest::RoleRetirement],
) -> Result<pgroles_inspect::ExecutionGuardFindings> {
    pgroles_inspect::evaluate_execution_guards(
        pool,
        &pgroles_inspect::ExecutionSettings {
            executes: true,
            allow_schema_owner_transfers,
            transfer_allowance: "pass --allow-schema-owner-transfers",
        },
        mode,
        changes,
        current,
        retirements,
    )
    .await
    .context("failed to evaluate the apply guards")
}

/// Warn, for a command that executes nothing, about everything apply would
/// refuse. Role-drop safety is reported with the plan itself.
fn warn_apply_refusals(guards: &pgroles_inspect::ExecutionGuardFindings) {
    if let Some(refusal) = guards.owner_transfer_refusal() {
        eprintln!("Warning: apply would refuse this plan: {refusal}");
    }
    warn_authority_issues(&guards.authority);
}

fn warn_authority_issues(issues: &[pgroles_inspect::AuthorityIssue]) {
    for issue in issues {
        eprintln!("Warning: {issue}");
    }
}

/// Refuse to execute a plan the executor lacks the authority to run. A
/// PUBLIC revoke without that authority would silently no-op.
fn refuse_authority_issues(issues: &[pgroles_inspect::AuthorityIssue]) -> Result<()> {
    if issues.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{}",
        issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn warn_additive_absence_assertions(
    desired: &pgroles_core::model::RoleGraph,
    mode: ReconciliationMode,
) {
    if additive_ignores_absence_assertions(desired, mode) {
        eprintln!(
            "Warning: additive reconciliation ignores exclusive membership removals; use adopt or authoritative mode to enforce them"
        );
    }
}

/// Warn when an `ensure: absent` assertion can never converge because the
/// asserted-against role owns the object — its privileges are inherent, so
/// the assertion stays permanently unsatisfiable rather than drifting.
fn warn_unenforceable_absence_assertions(
    current: &pgroles_core::model::RoleGraph,
    desired: &pgroles_core::model::RoleGraph,
) {
    for warning in pgroles_core::diff::unenforceable_absence_warnings(current, desired) {
        eprintln!("Warning: {warning}");
    }
}

/// Warn when adopt mode transfers schema ownership.
///
/// Adopt filters role drops, not ownership convergence: a binding whose
/// declared owner differs from the live one is transferred even under adopt.
fn warn_adopt_schema_owner_transfers(
    mode: ReconciliationMode,
    changes: &[pgroles_core::diff::Change],
) {
    if mode != ReconciliationMode::Adopt {
        return;
    }
    for change in changes {
        if let pgroles_core::diff::Change::AlterSchemaOwner { name, owner } = change {
            eprintln!(
                "Warning: adopt mode transfers ownership of schema \"{name}\" to \"{owner}\"; \
                 use additive mode if the current owner must be preserved"
            );
        }
    }
}

/// Warn when `default_owner` names a role the manifest never declares.
///
/// An undeclared default owner is invisible to inspection — its privileges
/// are neither inspected nor converged — while still claiming ownership of
/// every schema binding without an explicit `owner:`. A typo here therefore
/// silently changes what the policy claims.
fn warn_undeclared_default_owner(
    default_owner: Option<&str>,
    expanded_roles: &[pgroles_core::manifest::RoleDefinition],
) {
    let Some(owner) = default_owner else {
        return;
    };
    if !expanded_roles.iter().any(|role| role.name == owner) {
        eprintln!(
            "Warning: default_owner \"{owner}\" is not declared under roles; it will not be \
             inspected or converged, but every schema binding without an explicit owner \
             resolves to it. Declare it (external: true) or set the owner per schema."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgroles_core::model::{RoleGraph, RoleState};
    use sqlx::error::{DatabaseError, ErrorKind};

    #[derive(Debug)]
    struct TestDatabaseError {
        message: String,
        code: Option<&'static str>,
    }

    impl std::fmt::Display for TestDatabaseError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}", self.message)
        }
    }

    impl std::error::Error for TestDatabaseError {}

    impl DatabaseError for TestDatabaseError {
        fn message(&self) -> &str {
            &self.message
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.map(std::borrow::Cow::Borrowed)
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    #[test]
    fn parse_reconcile_target_defaults_to_postgres_policy() {
        let target = parse_reconcile_target("accounts").expect("target should parse");

        assert_eq!(target.kind, ReconcileTargetKind::PostgresPolicy);
        assert_eq!(target.name, "accounts");
    }

    #[test]
    fn parse_reconcile_target_accepts_postgres_policy_kind() {
        let target =
            parse_reconcile_target("postgrespolicy/accounts").expect("target should parse");

        assert_eq!(target.kind, ReconcileTargetKind::PostgresPolicy);
        assert_eq!(target.name, "accounts");
    }

    #[test]
    fn parse_reconcile_target_rejects_unsupported_kind() {
        let error =
            parse_reconcile_target("secret/accounts").expect_err("unsupported kind should fail");

        assert!(
            error
                .to_string()
                .contains("unsupported reconcile resource kind")
        );
    }

    #[test]
    fn parse_cli_duration_accepts_compound_duration() {
        assert_eq!(
            parse_cli_duration("1m30s").expect("duration should parse"),
            Duration::from_secs(90)
        );
    }

    #[test]
    fn a_wait_ends_when_the_requested_reconcile_ran_whatever_its_outcome() {
        let policy = |status: serde_json::Value| -> DynamicObject {
            serde_json::from_value(serde_json::json!({
                "apiVersion": "pgroles.io/v1alpha1",
                "kind": "PostgresPolicy",
                "metadata": {"name": "orders"},
                "status": status,
            }))
            .unwrap()
        };
        let requested = "2026-05-15T00:00:00Z";
        assert_eq!(
            requested_reconcile_state(&policy(serde_json::json!({})), requested).unwrap(),
            RequestedReconcile::Pending
        );
        assert_eq!(
            requested_reconcile_state(
                &policy(serde_json::json!({
                    "lastHandledReconcileAt": requested,
                    "lastAttemptedReconcileAt": requested,
                })),
                requested
            )
            .unwrap(),
            RequestedReconcile::Handled(requested.to_string())
        );
        // An older success with a newer refusal reports the refusal.
        assert_eq!(
            requested_reconcile_state(
                &policy(serde_json::json!({
                    "lastHandledReconcileAt": "2026-05-14T00:00:00Z",
                    "lastAttemptedReconcileAt": requested,
                    "conditions": [{
                        "type": "Ready", "status": "False",
                        "reason": "ExecutorAuthority", "message": "cannot revoke"
                    }],
                })),
                requested
            )
            .unwrap(),
            RequestedReconcile::Refused {
                reason: "ExecutorAuthority".into(),
                message: "cannot revoke".into()
            }
        );
        // An operator that predates the attempt field keeps waiting.
        assert_eq!(
            requested_reconcile_state(
                &policy(serde_json::json!({"lastHandledReconcileAt": "2026-05-14T00:00:00Z"})),
                requested
            )
            .unwrap(),
            RequestedReconcile::Pending
        );
    }

    #[test]
    fn handled_reconcile_at_least_compares_rfc3339_timestamps() {
        assert!(
            handled_reconcile_at_least("2026-05-15T00:00:01Z", "2026-05-15T00:00:00Z")
                .expect("timestamps should parse")
        );
        assert!(
            !handled_reconcile_at_least("2026-05-14T23:59:59Z", "2026-05-15T00:00:00Z")
                .expect("timestamps should parse")
        );
    }

    fn sample_visual_graph() -> pgroles_core::visual::VisualGraph {
        let mut graph = RoleGraph::default();
        graph.roles.insert(
            "analytics".to_string(),
            RoleState {
                login: true,
                ..RoleState::default()
            },
        );
        visual::build_visual_graph(&graph, VisualSource::Desired)
    }

    #[test]
    fn render_graph_delegates_to_requested_format() {
        let visual = sample_visual_graph();

        assert_eq!(
            render_graph(&visual, &GraphFormat::Tree),
            visual::render_tree(&visual)
        );
        assert_eq!(
            render_graph(&visual, &GraphFormat::Json),
            visual::render_json(&visual)
        );
        assert_eq!(
            render_graph(&visual, &GraphFormat::Dot),
            visual::render_dot(&visual)
        );
        assert_eq!(
            render_graph(&visual, &GraphFormat::Mermaid),
            visual::render_mermaid(&visual)
        );
    }

    #[test]
    fn write_output_writes_file_when_path_provided() {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let path = dir.path().join("graph.txt");

        write_output("graph output", Some(&path)).expect("write_output should succeed");

        let written = std::fs::read_to_string(&path).expect("failed to read output file");
        assert_eq!(written, "graph output");
    }

    #[tokio::test]
    async fn azure_connection_rejects_static_password_before_token_acquisition() {
        for url in [
            "postgres://operator:password@localhost/postgres",
            "postgres://operator@localhost/postgres?password=secret",
        ] {
            let error = connect_db(&DatabaseArgs {
                database_url: url.into(),
                auth: Some(DatabaseAuth::AzureWorkloadIdentity),
            })
            .await
            .expect_err("Azure auth must reject a persistent password");
            assert!(error.to_string().contains("without a password"));
        }
    }

    #[test]
    fn graph_current_managed_requires_file_before_connecting() {
        let runtime = tokio::runtime::Runtime::new().expect("failed to create runtime");
        let error = runtime
            .block_on(cmd_graph_current(
                None,
                None,
                &DatabaseArgs {
                    database_url: "postgres://unused".into(),
                    auth: None,
                },
                &GraphScope::Managed,
                &GraphFormat::Tree,
                None,
            ))
            .expect_err("managed graph without --file/--bundle should fail");

        assert!(
            error
                .to_string()
                .contains("--file or --bundle is required when --scope=managed"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn render_execution_failure_includes_backend_and_sqlstate() {
        let backend = ExecutionBackendInfo {
            server_addr: "10.0.0.5".to_string(),
            server_port: "5432".to_string(),
            backend_pid: 4242,
            database_name: "pgroles_test".to_string(),
            user_name: "postgres".to_string(),
            superuser: true,
            in_recovery: false,
        };
        let error = sqlx::Error::Database(Box::new(TestDatabaseError {
            message: "role \"accounts-editor\" does not exist".to_string(),
            code: Some("42704"),
        }));

        let rendered = render_execution_failure(
            r#"ALTER ROLE "accounts-editor" NOLOGIN INHERIT;"#,
            Some(&backend),
            &error,
        );

        assert!(rendered.contains("SQLSTATE 42704"));
        assert!(rendered.contains("server=10.0.0.5"));
        assert!(rendered.contains("role \"accounts-editor\" does not exist"));
    }

    #[test]
    fn markdown_password_intent_preserves_execution_order() {
        use pgroles_core::diff::Change;
        let validated = validate_manifest("roles:\n  - name: new_role\n    login: true\n    password:\n      from_env: UNUSED_NEW\n  - name: existing_role\n    login: true\n    password:\n      from_env: UNUSED_EXISTING\n").unwrap();
        let changes = vec![
            Change::CreateRole {
                name: "new_role".into(),
                state: Default::default(),
            },
            Change::SetComment {
                name: "existing_role".into(),
                comment: Some("review".into()),
            },
        ];
        let passwords = std::collections::BTreeMap::from([
            ("new_role".into(), "test-new".into()),
            ("existing_role".into(), "test-existing".into()),
        ]);
        let executable = inject_password_changes(changes.clone(), &passwords);
        let review =
            diff_password_changes(changes, &validated.expanded, &OutputFormat::Markdown).unwrap();
        assert_eq!(
            pgroles_core::report::shape_plan_changes(
                &executable,
                pgroles_core::report::PlanOutputMode::Redacted
            ),
            pgroles_core::report::shape_plan_changes(
                &review,
                pgroles_core::report::PlanOutputMode::Redacted
            )
        );
    }

    #[test]
    fn markdown_password_intent_does_not_require_secret_environment() {
        let validated = validate_manifest("roles:\n  - name: reviewer\n    login: true\n    password:\n      from_env: PGROLES_REVIEW_TEST_UNSET_70185\n").unwrap();
        let changes =
            diff_password_changes(vec![], &validated.expanded, &OutputFormat::Markdown).unwrap();
        assert!(
            matches!(&changes[..], [pgroles_core::diff::Change::SetPassword { name, password }] if name == "reviewer" && password == "[REDACTED]")
        );
        assert!(diff_password_changes(vec![], &validated.expanded, &OutputFormat::Sql).is_err());
        let mut external = validated.expanded;
        external.roles[0].external = true;
        assert!(
            diff_password_changes(vec![], &external, &OutputFormat::Markdown)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn password_intent_matches_injected_passwords_for_every_format() {
        use pgroles_core::diff::Change;
        let validated = validate_manifest("roles:\n  - name: new_role\n    login: true\n    password:\n      from_env: PGROLES_INTENT_TEST_NEW_41907\n  - name: existing_role\n    login: true\n    password:\n      from_env: PGROLES_INTENT_TEST_EXISTING_41907\n").unwrap();
        let changes = vec![Change::CreateRole {
            name: "new_role".into(),
            state: Default::default(),
        }];
        let passwords = std::collections::BTreeMap::from([
            ("new_role".into(), "test-new".into()),
            ("existing_role".into(), "test-existing".into()),
        ]);
        let injected = pgroles_core::report::redact_password_changes(&inject_password_changes(
            changes.clone(),
            &passwords,
        ));
        // Every format records the same plan; none carries a credential.
        assert_eq!(
            password_intent_changes(changes.clone(), &validated.expanded),
            injected
        );
        for format in [OutputFormat::Sql, OutputFormat::Json, OutputFormat::Summary] {
            let error = diff_password_changes(changes.clone(), &validated.expanded, &format)
                .expect_err("these formats keep requiring password sources");
            assert!(format!("{error:#}").contains("PGROLES_INTENT_TEST_NEW_41907"));
        }
    }

    #[test]
    fn target_label_rejects_connection_urls_without_echoing_them() {
        for label in ["staging", "prod eu-west-1", "db.internal:5432/app"] {
            validate_target_label(label).unwrap();
        }
        for label in [
            "postgres://admin:hunter2@db/app",
            "postgresql://db/app",
            "https://example.com",
        ] {
            let message = validate_target_label(label).unwrap_err().to_string();
            assert!(message.contains("not a connection URL"), "{message}");
            assert!(!message.contains("hunter2"), "{message}");
        }
    }

    #[test]
    fn single_manifest_scope_excludes_external_roles() {
        let validated = validate_manifest(
            "roles:\n  - name: app\n  - name: iam_user\n    external: true\nretirements:\n  - role: legacy\n",
        )
        .unwrap();
        assert_eq!(
            single_manifest_managed_scope(&validated).roles,
            vec!["app".to_string(), "legacy".to_string()]
        );
    }

    #[test]
    fn authority_coverage_matches_the_revokes_preflight_checks() {
        use pgroles_core::diff::Change;
        use pgroles_core::manifest::{ObjectType, Privilege};
        use pgroles_core::model::{GrantKey, GrantState, Grantee};
        let revoke = |name: Option<&str>, schema: &str, grantor: Option<&str>| Change::Revoke {
            role: Grantee::from("reader"),
            privileges: std::collections::BTreeSet::from([Privilege::Select]),
            object_type: ObjectType::Table,
            schema: Some(schema.into()),
            name: name.map(Into::into),
            grantor: grantor.map(Into::into),
        };
        let mut current = RoleGraph::default();
        current.grants.insert(
            GrantKey {
                role: Grantee::from("reader"),
                object_type: ObjectType::Table,
                schema: Some("inspected".into()),
                name: Some("orders".into()),
            },
            GrantState {
                privileges: std::collections::BTreeSet::from([Privilege::Select]),
            },
        );
        let changes = vec![
            revoke(None, "app", None),
            revoke(Some("*"), "empty", None),
            revoke(Some("*"), "inspected", None),
            revoke(Some("orders"), "app", None),
            revoke(None, "app", Some("grantor")),
        ];
        let coverage = targeted_authority_coverage(&changes, &current, false, 16);
        assert_eq!(coverage.checked_change_indices, vec![2, 3, 4]);
        assert_eq!(coverage.unchecked_change_indices, vec![0, 1]);
        assert_eq!(
            coverage.checks_performed,
            vec![
                EvidenceCheck::GrantorReachability,
                EvidenceCheck::RevokeAclOwnership
            ]
        );
        let unchecked = targeted_authority_coverage(&changes[..2], &current, false, 16);
        assert!(unchecked.checks_performed.is_empty());
        assert!(unchecked.checked_change_indices.is_empty());
    }

    #[test]
    fn markdown_report_names_the_written_review_fingerprint() {
        let summary = PlanSummary::from_changes(&[]);
        let drop_safety = pgroles_inspect::DropRoleSafetyAssessment::default();
        let render = |format: &OutputFormat, fingerprint: Option<&str>| {
            render_diff_report(
                DiffReportInput {
                    format,
                    changes: &[],
                    summary: &summary,
                    drop_safety: &drop_safety,
                    sql_context: None,
                    review_fingerprint: fingerprint,
                },
                || Ok("## pgroles review\n".to_string()),
                || Ok("[]".to_string()),
            )
            .unwrap()
        };
        let fingerprint = format!("sha256:{}", "a".repeat(64));
        let with = render(&OutputFormat::Markdown, Some(&fingerprint));
        assert!(with.stdout.starts_with("## pgroles review\n"));
        assert!(with.stdout.contains(&format!("`{fingerprint}`")));
        assert!(
            !render(&OutputFormat::Markdown, None)
                .stdout
                .contains("Recorded review artifact fingerprint")
        );
        assert_eq!(
            render(&OutputFormat::Json, Some(&fingerprint)).stdout,
            "[]\n"
        );
        assert_eq!(
            render(&OutputFormat::Sql, None).stdout,
            "-- No changes needed. The roles this manifest declares match the database.\n"
        );
    }

    #[test]
    fn diff_sql_ends_with_a_newline() {
        let changes = [pgroles_core::diff::Change::DropRole {
            name: "old-reader".to_string(),
        }];
        let summary = PlanSummary::from_changes(&changes);
        let report = render_diff_report(
            DiffReportInput {
                format: &OutputFormat::Sql,
                changes: &changes,
                summary: &summary,
                drop_safety: &Default::default(),
                sql_context: Some(&Default::default()),
                review_fingerprint: None,
            },
            || unreachable!("SQL output does not render Markdown"),
            || unreachable!("SQL output does not render JSON"),
        )
        .unwrap();
        // Without it, a terminal shows the last statement after the summary,
        // which goes to stderr.
        assert_eq!(report.stdout, "DROP ROLE IF EXISTS \"old-reader\";\n");
    }

    #[test]
    fn diff_export_failure_is_the_command_error_after_printing() {
        let report = DiffReport {
            stdout: String::new(),
            stderr: String::new(),
        };
        let error = finish_diff(
            report,
            Some(Path::new("review.json")),
            Some(Err(anyhow::anyhow!("disk full"))),
            true,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "disk full");
        let exit = finish_diff(DiffReport::default(), None, None, true).unwrap();
        assert_eq!(exit, ExitCode::from(EXIT_DRIFT));
    }

    #[test]
    fn render_execution_failure_without_database_error_falls_back_to_display() {
        let error = sqlx::Error::Io(std::io::Error::from(std::io::ErrorKind::TimedOut));
        let rendered = render_execution_failure("SELECT 1;", None, &error);

        assert!(rendered.contains("failed to execute: SELECT 1;"));
        assert!(rendered.contains("timed out"));
    }
}
