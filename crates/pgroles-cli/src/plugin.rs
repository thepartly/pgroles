//! `kubectl pgroles`: review and decide plans in a terminal.
//!
//! It holds only what `kubectl` can't do well itself. A decision is the same
//! status write that `pgroles ui` makes, through the same checks, with the
//! caller's own credentials. What a terminal adds is that a decision is asked
//! for right below what it is about, and that a script, which can't be asked,
//! has to name the digest that was reviewed.

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;

use crate::candidate::string_at;
use crate::cluster::{
    CANDIDATES, Caller, PLANS, POLICIES, PlanSql, Refused, SqlCheck, sha256_hex, whole,
};
use crate::decide::{PlanDecision, Shown, write_decision};
use crate::ui::{self, view};

/// Review and decide pgroles plans.
///
/// It acts as you, with your kubeconfig. RBAC and the admission policies decide
/// what you may do. List plans with `kubectl get pgplan`.
#[derive(Debug, Parser)]
#[command(name = "kubectl pgroles", bin_name = "kubectl pgroles", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show what approving a plan would do, its digest and its SQL.
    Show {
        #[command(flatten)]
        plan: PlanArgs,
    },

    /// Show a plan and approve it.
    Approve {
        #[command(flatten)]
        plan: PlanArgs,

        #[command(flatten)]
        decision: DecisionArgs,

        /// Approve although not all of the SQL can be shown, or not checked.
        #[arg(long)]
        without_sql: bool,
    },

    /// Deny a plan, so that it never runs.
    Deny {
        #[command(flatten)]
        plan: PlanArgs,

        #[command(flatten)]
        decision: DecisionArgs,
    },

    /// Serve a page on this machine to review plans and handle temporary
    /// access. The same as `pgroles ui`.
    Ui(ui::Options),
}

#[derive(Debug, Args)]
struct PlanArgs {
    /// Name of the PostgresPolicyPlan.
    #[arg(value_name = "PLAN")]
    name: String,

    /// Kubernetes namespace. Defaults to the kubeconfig context's namespace.
    #[arg(short = 'n', long)]
    namespace: Option<String>,

    /// Kubeconfig context to use instead of the current one.
    #[arg(long)]
    context: Option<String>,
}

#[derive(Debug, Default, Args)]
struct DecisionArgs {
    /// The full digest of the plan you reviewed. Decides without asking, and
    /// only if the plan still has this digest.
    #[arg(long)]
    digest: Option<String>,

    /// A note to record with the decision.
    #[arg(short = 'm', long)]
    message: Option<String>,
}

/// Run the plugin with the process's arguments.
pub async fn main() -> ExitCode {
    match run(Cli::parse().command).await {
        Ok(()) => ExitCode::SUCCESS,
        // Whoever reads the output, such as `head`, has seen enough. A decision
        // is made only after everything about it was written.
        Err(error) if is_closed_pipe(&error) => ExitCode::from(CLOSED_PIPE),
        Err(error) => {
            eprintln!("Error: {}", printable(&format!("{error:#}")));
            ExitCode::FAILURE
        }
    }
}

/// The exit code of a program that SIGPIPE ended.
const CLOSED_PIPE: u8 = 141;

fn is_closed_pipe(error: &anyhow::Error) -> bool {
    let error = error.downcast_ref::<io::Error>();
    error.is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

async fn run(command: Command) -> Result<()> {
    let (plan, wanted) = match command {
        Command::Ui(options) => return ui::cmd_ui(&options).await,
        Command::Show { plan } => (plan, None),
        Command::Approve {
            plan,
            decision,
            without_sql,
        } => {
            let verdict = Verdict::Approve { without_sql };
            (plan, Some((verdict, decision)))
        }
        Command::Deny { plan, decision } => (plan, Some((Verdict::Deny, decision))),
    };
    let caller = Caller::connect(plan.context.as_deref(), plan.namespace.as_deref()).await?;
    let mut output = io::stdout();
    let Some((verdict, decision)) = wanted else {
        return show(&caller, &plan.name, &mut output).await;
    };
    // Someone who sends the output elsewhere has not seen what they are asked
    // about.
    let is_terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    let mut input = io::stdin().lock();
    let answers = is_terminal.then_some(&mut input as &mut dyn BufRead);
    decide(&caller, &plan.name, verdict, decision, answers, &mut output).await
}

// ---------------------------------------------------------------------------
// Printing
// ---------------------------------------------------------------------------

/// Characters that take no room, so that two names can look the same, or that
/// show the text around them in another order or on another line.
fn is_invisible(character: char) -> bool {
    matches!(
        character,
        '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Text from the cluster with the characters escaped that a terminal would act
/// on or not show as they are. Names in the SQL can hold any of them. Line
/// breaks and tabs are kept.
fn printable(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' | '\t' => safe.push(character),
            _ if character.is_control() || is_invisible(character) => {
                safe.extend(character.escape_unicode());
            }
            _ => safe.push(character),
        }
    }
    safe
}

/// A labelled value. Further lines of it are indented, so that no text can pass
/// for a label or a question.
fn line(output: &mut dyn Write, label: &str, value: &str) -> io::Result<()> {
    let value = printable(value).replace('\n', "\n          ");
    writeln!(output, "{label:<10}{value}")
}

fn text<'a>(shown: &'a Value, field: &str) -> &'a str {
    shown[field].as_str().unwrap_or_default()
}

/// How many of a plan's changes there are, of one kind or in all.
fn count(shown: &Value, kind: Option<&str>) -> i64 {
    let changes = shown["changes"].as_array().into_iter().flatten();
    changes
        .filter(|change| kind.is_none_or(|kind| change["kind"] == kind))
        .filter_map(|change| change["count"].as_i64())
        .sum()
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// A plan as it was read, and what there is to say about it.
struct Read {
    plan: Value,
    shown: Value,
}

async fn read(caller: &Caller, name: &str) -> Result<Read> {
    let namespace = &caller.namespace;
    let found = caller.api(PLANS, namespace).get(name).await;
    let found = found.map_err(|error| anyhow!(Refused::from(error).message));
    let plan =
        whole(found.with_context(|| format!("cannot read plan {name} in namespace {namespace}"))?);
    if view::is_scoped(&plan) {
        bail!("{name} belongs to a temporary access request. Decide the request instead.");
    }
    let parent = string_at(&plan, "spec.policyRef.name").unwrap_or_default();
    // Approvers may not be allowed to read either. They get less explanation.
    let policies = caller.api(POLICIES, namespace);
    let candidates = caller.api(CANDIDATES, namespace);
    let origin = string_at(&plan, "spec.origin.name").unwrap_or_default();
    let candidate = async {
        let of_candidate =
            string_at(&plan, "spec.origin.kind").as_deref() == Some("PostgresPolicyCandidate");
        match of_candidate {
            true => candidates.get(&origin).await.ok().map(whole),
            false => None,
        }
    };
    let policy = async { policies.get(&parent).await.ok().map(whole) };
    let may_decide = async {
        match view::is_open(&plan) {
            true => {
                let on = (POLICIES.1, parent.clone());
                caller.may_decide(namespace, "approve", on, PLANS.1).await
            }
            false => None,
        }
    };
    let (policy, candidate, may_decide) = futures::join!(policy, candidate, may_decide);
    let shown = view::plan(&plan, policy.as_ref(), candidate.as_ref(), may_decide);
    Ok(Read { plan, shown })
}

fn print_summary(caller: &Caller, shown: &Value, output: &mut dyn Write) -> io::Result<()> {
    line(output, "Plan", text(shown, "name"))?;
    let policy = format!("{} (namespace {})", text(shown, "policy"), caller.namespace);
    line(output, "Policy", &policy)?;
    if let Some(candidate) = shown["candidate"].as_str() {
        line(output, "Proposal", candidate)?;
    }
    let changes: Vec<String> = shown["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|change| format!("{} {}", change["count"], text(change, "what")))
        .collect();
    let changes = match changes.is_empty() {
        true => "none recorded".to_string(),
        false => changes.join(", "),
    };
    line(output, "Changes", &changes)?;
    if let Some(digest) = shown["changeDigest"].as_str() {
        line(output, "Digest", digest)?;
    }
    if shown["state"] == "past" {
        line(output, "Phase", text(shown, "phase"))?;
    }
    let decision = &shown["decision"];
    if let Some(verb) = decision["verb"].as_str() {
        let by = decision["by"]
            .as_str()
            .unwrap_or("someone who is not recorded");
        let note = match text(decision, "message") {
            "" => String::new(),
            note => format!(": {note}"),
        };
        line(output, "Decision", &format!("{verb} by {by}{note}"))?;
    }
    for (label, field) in [
        ("Error", "error"),
        ("Retired", "superseded"),
        ("Effect", "effect"),
    ] {
        match text(shown, field) {
            "" => {}
            value => line(output, label, value)?,
        }
    }
    for blocker in shown["blockers"].as_array().into_iter().flatten() {
        line(output, "Blocked", blocker.as_str().unwrap_or_default())?;
    }
    Ok(())
}

fn print_sql(sql: &Result<PlanSql, Refused>, output: &mut dyn Write) -> io::Result<()> {
    writeln!(output)?;
    match sql {
        Ok(found) => {
            // Indented, so that no line of it looks like one of ours.
            for line in printable(&found.sql).lines() {
                writeln!(output, "  {line}")?;
            }
            if found.check == SqlCheck::Altered {
                writeln!(
                    output,
                    "\nThis SQL is not what the operator recorded for the plan. Someone may have \
                     changed it. It can't be approved here."
                )?;
            } else if !found.complete {
                writeln!(
                    output,
                    "\nThis is only the start of the SQL. The rest was too large for the operator \
                     to store."
                )?;
            } else if found.check == SqlCheck::Unknown {
                writeln!(
                    output,
                    "\nThe operator recorded no hash for this SQL, so it can't be checked."
                )?;
            }
        }
        Err(refused) => {
            let why = printable(&refused.message).replace('\n', "\n  ");
            writeln!(output, "The SQL can't be shown: {why}")?;
        }
    }
    writeln!(output)
}

async fn show(caller: &Caller, name: &str, output: &mut dyn Write) -> Result<()> {
    let Read { plan, shown } = read(caller, name).await?;
    print_summary(caller, &shown, output)?;
    print_sql(&caller.sql(&caller.namespace, &plan).await, output)?;
    if let Some(why) = shown["refused"].as_str() {
        writeln!(output, "You can't decide this plan. {}", printable(why))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Approve { without_sql: bool },
    Deny,
}

/// Decide a plan: at once when the caller names the digest they reviewed, or
/// else after showing the plan and asking. `answers` is `None` when there is
/// nobody to ask.
async fn decide(
    caller: &Caller,
    name: &str,
    verdict: Verdict,
    args: DecisionArgs,
    answers: Option<&mut dyn BufRead>,
    output: &mut dyn Write,
) -> Result<()> {
    let Read { plan, mut shown } = read(caller, name).await?;
    let is_approval = verdict != Verdict::Deny;
    check_is_open(name, &plan, &shown, is_approval)?;
    if !is_approval {
        // It says what approving leads to.
        shown["effect"] = Value::Null;
    }

    let digest = string_at(&plan, "status.changeDigest").unwrap_or_default();
    let sql = match is_approval {
        true => Some(caller.sql(&caller.namespace, &plan).await),
        false => None,
    };
    if let Some(reviewed) = &args.digest {
        if *reviewed != digest {
            bail!(
                "{name} has the digest {digest}, which is not the one you reviewed. Nothing was \
                 decided."
            );
        }
    } else {
        let Some(answers) = answers else {
            bail!(
                "there is no terminal to ask on. Read the plan with `kubectl pgroles show`, then \
                 pass its digest with --digest. Nothing was decided."
            );
        };
        print_summary(caller, &shown, output)?;
        if let Some(sql) = &sql {
            print_sql(sql, output)?;
            match sql {
                Ok(found) if found.check == SqlCheck::Altered => bail!("nothing was decided"),
                Ok(found) if found.complete && found.check == SqlCheck::Matches => {}
                _ if verdict == (Verdict::Approve { without_sql: true }) => {}
                Ok(found) if found.complete => bail!(
                    "pass --without-sql to approve SQL that can't be checked. Nothing was decided."
                ),
                _ => bail!(
                    "pass --without-sql to approve without seeing all of the SQL. Nothing was \
                     decided."
                ),
            }
            match count(&shown, Some("takes")) {
                0 => {}
                takes => writeln!(
                    output,
                    "{takes} of {} changes {} access away.",
                    count(&shown, None),
                    if takes == 1 { "takes" } else { "take" }
                )?,
            }
        } else {
            let what = match shown["candidate"].is_string() {
                true => "The proposal ends. A new version needs a new proposal.",
                false => {
                    "This plan never runs. The operator makes a new one while the policy still \
                     asks for changes."
                }
            };
            writeln!(output, "\n{what}")?;
        }
        let (user, context) = (printable(&caller.user), printable(&caller.context));
        writeln!(output, "You act as {user} on {context}.")?;
        let verb = if is_approval { "Approve" } else { "Deny" };
        write!(output, "{verb} this plan? [y/N] ")?;
        output.flush()?;
        let mut answer = String::new();
        answers.read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            bail!("nothing was decided");
        }
    }

    let message = args.message.filter(|message| !message.trim().is_empty());
    let decision = PlanDecision {
        approved: is_approval,
        message: message.unwrap_or_else(|| "Decided with kubectl pgroles".to_string()),
        uid: string_at(&plan, "metadata.uid").unwrap_or_default(),
        change_digest: digest,
        // With --digest nothing was shown here. The digest names the effects
        // that were reviewed, and this only ties the approval to the text that
        // is there now.
        sql_hash: sql.and_then(Result::ok).map(|found| sha256_hex(&found.sql)),
        without_sql: verdict == Verdict::Approve { without_sql: true },
    };
    let shown = Shown::Plan {
        caller,
        namespace: &caller.namespace,
        decision: &decision,
    };
    let plans = caller.api(PLANS, &caller.namespace);
    let by = write_decision(&plans, name, &caller.user, shown)
        .await
        .map_err(|refused| anyhow!(refused.message))?;
    let verb = if is_approval { "Approved" } else { "Denied" };
    let by = by.unwrap_or_else(|| "someone who is not recorded".to_string());
    // The decision is made, so output that nobody reads is no failure.
    let _ = writeln!(output, "{verb} {name}, recorded as {}.", printable(&by));
    Ok(())
}

/// Refuse early what a decision could not change, or what the caller may not
/// do, rather than ask them first.
fn check_is_open(name: &str, plan: &Value, shown: &Value, is_approval: bool) -> Result<()> {
    if let Some(why) = view::decision_in_words(plan) {
        bail!("{name} is {why}");
    }
    match text(shown, "state") {
        "waiting" => {}
        "operator" if !is_approval => {}
        "past" if text(shown, "phase") == "Pending" => {
            bail!("the operator has not finished {name} yet")
        }
        "past" => bail!("{name} is now {}", text(shown, "phase").to_lowercase()),
        _ => bail!("{name} has nothing to decide. {}", text(shown, "effect")),
    }
    if let Some(why) = shown["refused"].as_str() {
        bail!("you can't decide {name}. {why}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use clap::CommandFactory;
    use serde_json::json;

    use super::*;
    use crate::ui::demo::{Cluster, Object, plan};

    const PLAN: &str = "orders-plan-1";
    const SQL: &str = "GRANT SELECT ON TABLE \"a\".\"b\" TO \"c\";\n";

    fn cluster() -> Cluster {
        Cluster {
            user: "ana".to_string(),
            objects: vec![plan("shop", PLAN, "orders", 60, SQL, json!({}))],
            ..Default::default()
        }
    }

    struct Run {
        result: Result<(), String>,
        output: String,
        cluster: Arc<Mutex<Cluster>>,
    }

    impl Run {
        fn status(&self) -> Value {
            let mut cluster = self.cluster.lock().expect("no panics");
            let plan = cluster.find("postgrespolicyplans", "shop", PLAN);
            plan.expect("still there")["status"].clone()
        }

        fn is_undecided(&self) -> bool {
            self.status()["decidedBy"].is_null()
        }

        fn error(&self) -> &str {
            self.result.as_ref().expect_err("it was refused")
        }
    }

    const APPROVE: Verdict = Verdict::Approve { without_sql: false };
    const APPROVE_UNSEEN: Verdict = Verdict::Approve { without_sql: true };

    async fn decided(
        cluster: Cluster,
        verdict: Verdict,
        args: DecisionArgs,
        answer: Option<&str>,
    ) -> Run {
        let (client, cluster) = cluster.client();
        let caller = Caller::new(client, "test".into(), "shop".into())
            .await
            .expect("the fake cluster answers");
        let mut output = Vec::new();
        let mut answer = answer.map(str::as_bytes);
        let answers = answer.as_mut().map(|answer| answer as &mut dyn BufRead);
        let result = decide(&caller, PLAN, verdict, args, answers, &mut output).await;
        Run {
            result: result.map_err(|error| format!("{error:#}")),
            output: String::from_utf8(output).expect("text"),
            cluster,
        }
    }

    async fn shown(cluster: Cluster) -> String {
        let (client, _) = cluster.client();
        let caller = Caller::new(client, "test".into(), "shop".into())
            .await
            .expect("the fake cluster answers");
        let mut output = Vec::new();
        show(&caller, PLAN, &mut output).await.expect("it is shown");
        String::from_utf8(output).expect("text")
    }

    fn digest(cluster: &Cluster) -> String {
        string_at(&cluster.objects[0].value, "status.changeDigest").expect("a digest")
    }

    fn reviewed(digest: String) -> DecisionArgs {
        DecisionArgs {
            digest: Some(digest),
            message: None,
        }
    }

    #[test]
    fn the_arguments_are_well_formed() {
        Cli::command().debug_assert();
    }

    #[tokio::test]
    async fn an_approval_is_asked_for_below_the_sql_and_who_makes_it() {
        let run = decided(cluster(), APPROVE, DecisionArgs::default(), Some("y\n")).await;
        assert_eq!(run.result, Ok(()));
        let place = |text: &str| run.output.find(text).expect(text);
        assert!(place("GRANT SELECT") < place("You act as ana on test."));
        assert!(place("You act as ana on test.") < place("Approve this plan?"));
        assert!(run.output.ends_with("recorded as ana.\n"));

        let status = run.status();
        assert_eq!(status["decidedBy"]["username"], "ana");
        let conditions = status["conditions"].as_array().expect("conditions");
        let approved: Vec<&Value> = conditions
            .iter()
            .filter(|condition| condition["type"] == "Approved")
            .collect();
        assert_eq!(approved.len(), 1, "a second entry would wedge the plan");
        assert_eq!(approved[0]["status"], "True");
        assert_eq!(approved[0]["message"], "Decided with kubectl pgroles");
    }

    #[tokio::test]
    async fn anything_but_yes_decides_nothing() {
        for answer in ["", "\n", "n\n", "yeah\n", "approve\n"] {
            for verdict in [APPROVE, Verdict::Deny] {
                let run = decided(cluster(), verdict, DecisionArgs::default(), Some(answer)).await;
                assert_eq!(run.error(), "nothing was decided", "{answer:?}");
                assert!(run.is_undecided());
            }
        }
    }

    #[tokio::test]
    async fn a_script_must_name_the_digest_that_was_reviewed() {
        for verdict in [APPROVE, APPROVE_UNSEEN, Verdict::Deny] {
            let run = decided(cluster(), verdict, DecisionArgs::default(), None).await;
            assert!(run.error().contains("--digest"), "{}", run.error());
            assert!(run.is_undecided());

            for wrong in ["", "sha256:other"] {
                let run = decided(cluster(), verdict, reviewed(wrong.into()), None).await;
                assert!(run.error().contains("not the one you reviewed"));
                assert!(run.is_undecided());
            }

            let cluster = cluster();
            let digest = digest(&cluster);
            let run = decided(cluster, verdict, reviewed(digest), None).await;
            assert_eq!(run.result, Ok(()));
            assert!(!run.is_undecided());
        }
    }

    #[tokio::test]
    async fn a_wrong_digest_is_not_replaced_by_a_question() {
        let args = reviewed("sha256:other".into());
        let run = decided(cluster(), APPROVE, args, Some("y\n")).await;
        assert!(run.error().contains("not the one you reviewed"));
        assert!(run.is_undecided());
    }

    #[tokio::test]
    async fn a_denial_records_the_note_and_needs_no_sql() {
        let mut cluster = cluster();
        cluster.objects[0].value["status"]["sqlInline"] = json!("SELECT 1;");
        let args = DecisionArgs {
            digest: None,
            message: Some("too broad".to_string()),
        };
        let run = decided(cluster, Verdict::Deny, args, Some("yes\n")).await;
        assert_eq!(run.result, Ok(()));
        let status = run.status();
        let conditions = status["conditions"].as_array().expect("conditions");
        let denied = conditions
            .iter()
            .find(|condition| condition["type"] == "Denied")
            .expect("denied");
        assert_eq!(denied["message"], "too broad");
    }

    #[tokio::test]
    async fn altered_sql_is_never_approved() {
        for verdict in [APPROVE, APPROVE_UNSEEN] {
            for by_digest in [false, true] {
                let mut cluster = cluster();
                cluster.objects[0].value["status"]["sqlInline"] = json!("SELECT 1;");
                let args = match by_digest {
                    true => reviewed(digest(&cluster)),
                    false => DecisionArgs::default(),
                };
                let run = decided(cluster, verdict, args, Some("y\n")).await;
                assert!(run.result.is_err());
                assert!(!run.output.contains("[y/N]"));
                assert!(run.is_undecided());
            }
        }
    }

    /// Answers yes, but only after the plan's SQL and its hash were replaced.
    struct Swap(Arc<Mutex<Cluster>>);

    impl io::Read for Swap {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            unreachable!("it is read by line")
        }
    }

    impl BufRead for Swap {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            let status = &mut self.0.lock().expect("no panics").objects[0].value["status"];
            status["sqlInline"] = json!("SELECT 1;");
            status["redactedSqlHash"] = json!(sha256_hex("SELECT 1;"));
            Ok(b"y\n")
        }

        fn consume(&mut self, _: usize) {}
    }

    #[tokio::test]
    async fn sql_that_changed_with_its_hash_after_it_was_shown_is_not_approved() {
        for verdict in [APPROVE, APPROVE_UNSEEN] {
            let (client, cluster) = cluster().client();
            let caller = Caller::new(client, "test".into(), "shop".into())
                .await
                .expect("the fake cluster answers");
            let mut answers = Swap(cluster.clone());
            let args = DecisionArgs::default();
            let result = decide(
                &caller,
                PLAN,
                verdict,
                args,
                Some(&mut answers),
                &mut Vec::new(),
            )
            .await;
            let error = result.expect_err("it was refused").to_string();
            assert!(error.contains("not what you looked at"), "{error}");
            let status = &cluster.lock().expect("no panics").objects[0].value["status"];
            assert!(status["decidedBy"].is_null());
        }
    }

    #[tokio::test]
    async fn sql_that_cannot_be_shown_in_full_needs_a_flag() {
        let truncated = || {
            let mut cluster = cluster();
            cluster.objects[0].value["status"]["sqlTruncated"] = json!(true);
            cluster
        };
        let unreadable = || {
            let mut cluster = cluster();
            cluster.objects[0].value["status"]["sqlInline"] = Value::Null;
            cluster.objects[0].value["status"]["sqlRef"] =
                json!({"name": "sql", "key": "plan.sql.gz", "compression": "gzip"});
            cluster.denied = vec!["get configmaps"];
            cluster
        };
        let unchecked = || {
            let mut cluster = cluster();
            cluster.objects[0].value["status"]["redactedSqlHash"] = Value::Null;
            cluster
        };
        for make in [&truncated as &dyn Fn() -> Cluster, &unreadable, &unchecked] {
            for by_digest in [false, true] {
                let args = |cluster: &Cluster| match by_digest {
                    true => reviewed(digest(cluster)),
                    false => DecisionArgs::default(),
                };
                let cluster = make();
                let asked = args(&cluster);
                let run = decided(cluster, APPROVE, asked, Some("y\n")).await;
                assert!(run.result.is_err());
                assert!(run.is_undecided());

                let cluster = make();
                let asked = args(&cluster);
                let run = decided(cluster, APPROVE_UNSEEN, asked, Some("y\n")).await;
                assert_eq!(run.result, Ok(()));
            }
        }
    }

    #[tokio::test]
    async fn a_plan_with_nothing_to_decide_is_not_asked_about() {
        let policy = |spec: Value| Object {
            plural: "postgrespolicies",
            value: json!({"metadata": {"name": "orders", "namespace": "shop"}, "spec": spec}),
        };
        let mut observed = cluster();
        observed.objects.push(policy(json!({"mode": "observe"})));
        let mut superseded = cluster();
        superseded.objects[0].value["status"]["phase"] = json!("Superseded");
        let mut of_request = cluster();
        of_request.objects[0].value["spec"]["scope"] = json!({"kind": "MembershipBundle"});
        let mut not_allowed = cluster();
        not_allowed.denied = vec!["approve postgrespolicies"];
        for (cluster, why) in [
            (observed, "only observes"),
            (superseded, "now superseded"),
            (of_request, "temporary access request"),
            (not_allowed, "approve verb on postgrespolicies/orders"),
        ] {
            let run = decided(cluster, APPROVE, DecisionArgs::default(), Some("y\n")).await;
            assert!(run.error().contains(why), "{}", run.error());
            assert!(!run.output.contains("[y/N]"));
            assert!(run.is_undecided());
        }

        // The operator approves these itself, but a person can still stop one.
        let automatic = || {
            let mut cluster = cluster();
            let spec = json!({"mode": "apply", "approval": "auto"});
            cluster.objects.push(policy(spec));
            cluster
        };
        let run = decided(automatic(), APPROVE, DecisionArgs::default(), Some("y\n")).await;
        assert!(run.error().contains("approves its own plans"));
        let run = decided(
            automatic(),
            Verdict::Deny,
            DecisionArgs::default(),
            Some("y\n"),
        )
        .await;
        assert_eq!(run.result, Ok(()));
    }

    #[tokio::test]
    async fn text_from_the_cluster_cannot_steer_the_terminal() {
        let sql = "GRANT \"\u{1b}[2J\r\u{202e}x\nApprove this plan? [y/N] \u{9b}1A\" TO \"é\";\n";
        let mut cluster = cluster();
        cluster.objects = vec![plan("shop", PLAN, "orders", 60, sql, json!({}))];
        cluster.objects[0].value["status"]["lastError"] = json!("bad\nDigest    sha256:fake");
        let output = shown(cluster).await;
        assert!(output.contains(r"\u{1b}[2J\u{d}\u{202e}x"));
        assert!(output.contains("\"é\""));
        assert!(
            !output
                .chars()
                .any(|character| character.is_control() && character != '\n')
        );
        assert!(!output.contains('\u{202e}'));
        assert!(!output.lines().any(|line| line.starts_with("Approve")));
        let digests = output.lines().filter(|line| line.starts_with("Digest"));
        assert_eq!(digests.count(), 1);
    }

    #[test]
    fn names_that_look_the_same_are_told_apart() {
        for hidden in ["\u{200b}", "\u{ad}", "\u{2060}", "\u{feff}", "\u{e0061}"] {
            let name = printable(&format!("ad{hidden}min"));
            assert!(
                name.starts_with(r"ad\u{") && name.ends_with("}min"),
                "{name}"
            );
        }
        assert_eq!(printable("naïve 管理者 a\tb"), "naïve 管理者 a\tb");
    }

    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn output_that_nobody_reads_does_not_hide_a_decision() {
        let cluster = cluster();
        let args = reviewed(digest(&cluster));
        let (client, _) = cluster.client();
        let caller = Caller::new(client, "test".into(), "shop".into())
            .await
            .expect("the fake cluster answers");
        let error = show(&caller, PLAN, &mut Closed).await.expect_err("closed");
        assert!(is_closed_pipe(&error));
        let result = decide(&caller, PLAN, APPROVE, args, None, &mut Closed).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn a_plan_is_shown_to_someone_who_may_not_decide_it() {
        let mut cluster = cluster();
        cluster.denied = vec!["approve postgrespolicies"];
        let digest = digest(&cluster);
        let output = shown(cluster).await;
        assert!(output.contains(&digest));
        assert!(output.contains("GRANT SELECT"));
        assert!(output.contains("You can't decide this plan."));
    }
}
