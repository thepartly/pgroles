//! How the operator's spans and log events are created, formatted and exported.
//!
//! Every reconcile runs inside a [`reconcile_span`] naming the object it is
//! for. That span is the only place the object has to be named: the JSON log
//! format and the OTLP log export both copy its fields onto each event inside
//! it, and it becomes the parent of the phase spans in a trace.

use kube::{Resource, ResourceExt};
use opentelemetry::trace::{TraceContextExt, TracerProvider};
use opentelemetry_appender_tracing::layer::{OpenTelemetryTracingBridge, TracingSpanAttributes};
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::field::Empty;
use tracing::{Event, Metadata, Span, Subscriber, info_span};
use tracing_subscriber::filter::{EnvFilter, FilterExt, FilterFn, filter_fn};
use tracing_subscriber::fmt::format::{Format, Json, JsonFields, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormattedFields, MakeWriter};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

const RECONCILE_SPAN: &str = "reconcile";
const REQUEUE_SPAN: &str = "requeue";

/// The span fields copied onto every OTLP log record.
const LOG_RECORD_SPAN_FIELDS: [&str; 6] = [
    "object.kind",
    "object.namespace",
    "object.name",
    "object.uid",
    "object.generation",
    "candidate",
];

/// The span for one reconcile of `resource`.
///
/// `outcome` and `reason` are recorded when the reconcile ends, with the same
/// values as the `pgroles.reconcile.total` metric.
pub fn reconcile_span<K: Resource<DynamicType = ()>>(resource: &K) -> Span {
    info_span!(
        RECONCILE_SPAN,
        object.kind = %K::kind(&()),
        object.namespace = resource.namespace().unwrap_or_default(),
        object.name = %resource.name_any(),
        object.uid = resource.uid().unwrap_or_default(),
        object.generation = resource.meta().generation,
        outcome = Empty,
        reason = Empty,
    )
}

/// The span for deciding when to retry a failed reconcile.
///
/// kube-rs calls the error policy after the reconcile's future has ended, so
/// its events are outside [`reconcile_span`].
pub fn requeue_span<K: Resource<DynamicType = ()>>(resource: &K) -> Span {
    info_span!(
        REQUEUE_SPAN,
        object.kind = %K::kind(&()),
        object.namespace = resource.namespace().unwrap_or_default(),
        object.name = %resource.name_any(),
        object.uid = resource.uid().unwrap_or_default(),
        object.generation = resource.meta().generation,
    )
}

/// Record how the current reconcile ended. Must be called directly inside its
/// [`reconcile_span`], not in a nested span.
pub(crate) fn record_outcome(outcome: &str, reason: &str) {
    let span = Span::current();
    span.record("outcome", outcome);
    span.record("reason", reason);
}

/// The operator's subscriber: JSON logs to `writer`, and OTLP logs and traces
/// for the providers that are configured.
pub fn subscriber<W>(
    filter: EnvFilter,
    writer: W,
    logs: Option<&SdkLoggerProvider>,
    traces: Option<&SdkTracerProvider>,
) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let log_layer = logs.map(|provider| {
        OpenTelemetryTracingBridge::builder(provider)
            .with_tracing_span_attributes(TracingSpanAttributes::allowlist(LOG_RECORD_SPAN_FIELDS))
            .build()
            .with_filter(outside_the_exporter())
    });
    let trace_layer = traces.map(|provider| {
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer(env!("CARGO_PKG_NAME")))
            .with_threads(false)
            .with_filter(outside_the_exporter().and(filter_fn(outside_the_driver)))
    });
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(writer)
                .map_event_format(ReconcileJson),
        )
        .with(log_layer)
        .with(trace_layer)
}

/// Leaves out what the libraries underneath the OTLP exporter record. At
/// `debug` each export would otherwise produce the next one.
fn outside_the_exporter() -> FilterFn<fn(&Metadata<'_>) -> bool> {
    fn allowed(metadata: &Metadata<'_>) -> bool {
        const EXPORTER_CRATES: [&str; 8] = [
            "h2",
            "hyper",
            "hyper_util",
            "opentelemetry",
            "opentelemetry_otlp",
            "opentelemetry_sdk",
            "tonic",
            "tower",
        ];
        let target = metadata.target();
        let root = target.split("::").next().unwrap_or(target);
        !EXPORTER_CRATES.contains(&root)
    }
    filter_fn(allowed)
}

/// Leaves out sqlx's query log, which would attach the text of every query to
/// the span it ran in.
fn outside_the_driver(metadata: &Metadata<'_>) -> bool {
    let target = metadata.target();
    target.split("::").next().unwrap_or(target) != "sqlx"
}

/// `tracing_subscriber`'s JSON format with three more top-level keys.
///
/// `reconcile` holds the fields of the reconcile the event belongs to. They
/// are in `spans` too, but at an index that depends on how deeply the event is
/// nested, which log queries cannot address. `trace_id` and `span_id` are
/// present when the event is part of a sampled trace.
struct ReconcileJson(Format<Json>);

impl<S> FormatEvent<S, JsonFields> for ReconcileJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, JsonFields>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        let Some(open) = line.trim_end().strip_suffix('}') else {
            return writer.write_str(&line);
        };
        writer.write_str(open)?;

        let reconcile = ctx
            .event_scope()
            .into_iter()
            .flatten()
            .find(|span| [RECONCILE_SPAN, REQUEUE_SPAN].contains(&span.name()));
        if let Some(span) = reconcile
            && let Some(fields) = span.extensions().get::<FormattedFields<JsonFields>>()
            && !fields.is_empty()
        {
            // Already a JSON object: this is what `JsonFields` stores.
            write!(writer, r#","reconcile":{fields}"#)?;
        }

        let context = opentelemetry::Context::current();
        let span_context = context.span().span_context().clone();
        if span_context.is_valid() && span_context.is_sampled() {
            write!(
                writer,
                r#","trace_id":"{}","span_id":"{}""#,
                span_context.trace_id(),
                span_context.span_id()
            )?;
        }
        writeln!(writer, "}}")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use k8s_openapi::api::core::v1::ConfigMap;
    use opentelemetry_sdk::logs::InMemoryLogExporter;
    use opentelemetry_sdk::trace::InMemorySpanExporter;

    use super::*;

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn lines(&self) -> Vec<serde_json::Value> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    struct Telemetry {
        output: Captured,
        logs: InMemoryLogExporter,
        spans: InMemorySpanExporter,
        /// Dropping a provider clears its in-memory exporter.
        _providers: (SdkLoggerProvider, SdkTracerProvider),
    }

    /// Run `body` under the operator's subscriber with every export enabled.
    fn observe(filter: &str, body: impl FnOnce()) -> Telemetry {
        let output = Captured::default();
        let log_exporter = InMemoryLogExporter::default();
        let span_exporter = InMemorySpanExporter::default();
        let logs = SdkLoggerProvider::builder()
            .with_simple_exporter(log_exporter.clone())
            .build();
        let traces = SdkTracerProvider::builder()
            .with_simple_exporter(span_exporter.clone())
            .build();
        let writer = output.clone();
        let subscriber = subscriber(
            EnvFilter::new(filter),
            move || writer.clone(),
            Some(&logs),
            Some(&traces),
        );
        tracing::subscriber::with_default(subscriber, body);
        Telemetry {
            output,
            logs: log_exporter,
            spans: span_exporter,
            _providers: (logs, traces),
        }
    }

    fn resource() -> ConfigMap {
        let mut resource = ConfigMap::default();
        resource.metadata.name = Some("orders \"quoted\"".into());
        resource.metadata.namespace = Some("shop".into());
        resource.metadata.generation = Some(3);
        resource
    }

    #[test]
    fn an_event_in_a_nested_span_names_its_object_and_trace_in_every_output() {
        let telemetry = observe("info", || {
            let reconcile = reconcile_span(&resource());
            let _reconcile = reconcile.enter();
            let _phase = info_span!("inspect_database").entered();
            tracing::info!("inspected");
        });

        let spans = telemetry.spans.get_finished_spans().unwrap();
        let [phase, reconcile] = spans.as_slice() else {
            panic!("expected two spans, got {spans:?}");
        };
        assert_eq!(phase.name, "inspect_database");
        assert_eq!(reconcile.name, "reconcile");
        assert_eq!(phase.parent_span_id, reconcile.span_context.span_id());

        let lines = telemetry.output.lines();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert_eq!(line["target"], module_path!());
        assert_eq!(line["reconcile"]["object.kind"], "ConfigMap");
        assert_eq!(line["reconcile"]["object.name"], "orders \"quoted\"");
        assert_eq!(line["reconcile"]["object.namespace"], "shop");
        assert_eq!(line["reconcile"]["object.generation"], 3);
        assert_eq!(
            line["trace_id"],
            phase.span_context.trace_id().to_string().as_str()
        );
        assert_eq!(
            line["span_id"],
            phase.span_context.span_id().to_string().as_str()
        );

        let logs = telemetry.logs.get_emitted_logs().unwrap();
        let record = &logs[0].record;
        let attribute = |name: &str| {
            record
                .attributes_iter()
                .find(|(key, _)| key.as_str() == name)
                .map(|(_, value)| format!("{value:?}"))
        };
        assert!(attribute("object.name").unwrap().contains("orders"));
        assert!(attribute("object.namespace").unwrap().contains("shop"));
        assert_eq!(
            record.trace_context().unwrap().trace_id,
            phase.span_context.trace_id()
        );
    }

    #[test]
    fn an_event_outside_a_reconcile_is_plain_json() {
        let telemetry = observe("info", || tracing::info!("starting"));
        let line = &telemetry.output.lines()[0];
        assert_eq!(line["fields"]["message"], "starting");
        for key in ["reconcile", "trace_id", "span_id"] {
            assert!(line.get(key).is_none(), "{line}");
        }
    }

    #[test]
    fn an_error_marks_its_span_failed_and_the_outcome_is_recorded() {
        let telemetry = observe("info", || {
            let _reconcile = reconcile_span(&resource()).entered();
            record_outcome("error", "InvalidSpec");
            tracing::error!(error = "bad spec", "reconcile failed");
        });
        let span = &telemetry.spans.get_finished_spans().unwrap()[0];
        assert!(matches!(
            span.status,
            opentelemetry::trace::Status::Error { .. }
        ));
        assert!(
            span.attributes
                .iter()
                .any(|kv| kv.key.as_str() == "reason" && kv.value.as_str() == "InvalidSpec")
        );
        assert_eq!(
            telemetry.output.lines()[0]["reconcile"]["reason"],
            "InvalidSpec"
        );
    }

    /// Exporting them would produce more of them: an endless loop at `debug`.
    #[test]
    fn what_the_exporter_records_is_not_exported() {
        let telemetry = observe("trace", || {
            let _span = info_span!(target: "h2::client", "export").entered();
            tracing::debug!(target: "hyper_util::client", "connecting");
            tracing::debug!(target: "opentelemetry_sdk", "exporting");
            tracing::debug!(target: "tower::buffer", "sending");
        });
        assert_eq!(telemetry.output.lines().len(), 3);
        assert!(telemetry.logs.get_emitted_logs().unwrap().is_empty());
        assert!(telemetry.spans.get_finished_spans().unwrap().is_empty());
    }

    #[test]
    fn the_query_log_is_left_out_of_traces() {
        let telemetry = observe("debug", || {
            let _reconcile = reconcile_span(&resource()).entered();
            tracing::debug!(target: "sqlx::query", "SELECT 1");
            tracing::debug!("planned");
        });
        let spans = telemetry.spans.get_finished_spans().unwrap();
        let events: Vec<_> = spans[0].events.iter().map(|e| e.name.as_ref()).collect();
        assert_eq!(events, ["planned"]);
    }
}
