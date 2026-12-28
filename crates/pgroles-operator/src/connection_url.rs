//! Parsing PostgreSQL connection URLs without repeating what they contain.
//!
//! A connection URL is read from a Secret that the author of a `PostgresPolicy`
//! may not be able to read, and neither may whoever reads the operator's logs.
//! The driver quotes parts of a URL in its parse errors, and logs a query
//! parameter it does not recognise together with its value. Parsing goes
//! through [`parse_connection_url`] so that neither text leaves this module.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sqlx::postgres::PgConnectOptions;
use tracing::{Event, Subscriber, warn};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

/// The driver module that logs unrecognised parameters.
const DRIVER_URL_PARSER: &str = "sqlx_postgres::options::parse";

/// A connection URL the driver could not parse. It carries no detail, because
/// the driver's own message can quote the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the connection URL could not be parsed; check its format and parameters such as sslmode")]
pub(crate) struct InvalidConnectionUrl;

/// Parse a connection URL as the driver would.
///
/// An unrecognised parameter is ignored, as the driver does, and reported
/// without its name: in a URL whose password has an unescaped `?`, the rest of
/// the password is what the parser takes for a parameter name.
pub(crate) fn parse_connection_url(
    database_url: &str,
) -> Result<PgConnectOptions, InvalidConnectionUrl> {
    let ignored_parameter = Arc::new(AtomicBool::new(false));
    let driver_events = tracing_subscriber::registry().with(DriverEvents {
        ignored_parameter: ignored_parameter.clone(),
    });
    let options = tracing::subscriber::with_default(driver_events, || {
        PgConnectOptions::from_str(database_url)
    })
    .map_err(|_| InvalidConnectionUrl)?;
    if ignored_parameter.load(Ordering::Relaxed) {
        warn!("connection URL has a parameter that is not recognised and is ignored");
    }
    Ok(options)
}

/// Takes the driver's events in place of the operator's own subscriber while a
/// URL is parsed.
struct DriverEvents {
    ignored_parameter: Arc<AtomicBool>,
}

impl<S: Subscriber> Layer<S> for DriverEvents {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() == DRIVER_URL_PARSER {
            self.ignored_parameter.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Output {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Everything logged at any level while `work` runs.
    fn logged<T>(work: impl FnOnce() -> T) -> (T, String) {
        let output = Output::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, work);
        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        (result, text)
    }

    #[test]
    fn rejected_url_is_not_quoted() {
        for url in [
            "postgresql://app:pw@db.example/app?sslmode=SENTINEL",
            "postgresql://app:pw@db.example:SENTINEL/app",
            "SENTINEL",
        ] {
            let (result, text) = logged(|| parse_connection_url(url));
            let error = result.expect_err("the URL is invalid");
            assert!(!format!("{error} {error:?} {text}").contains("SENTINEL"));
        }
    }

    #[test]
    fn unrecognised_parameter_is_reported_without_its_name_or_value() {
        for url in [
            "postgresql://app:pw@db.example/app?api_key=SENTINEL",
            "postgresql://app:pw@db.example/app?SENTINEL=1",
        ] {
            // The driver's own parse does log it, so this test would notice if
            // the driver moved the event and the warning below went missing.
            let (_, driver) = logged(|| PgConnectOptions::from_str(url));
            assert!(driver.contains("SENTINEL"), "driver logged: {driver}");

            let (result, text) = logged(|| parse_connection_url(url));
            assert_eq!(result.expect("parsed").get_host(), "db.example");
            assert!(!text.contains("SENTINEL"), "logged: {text}");
            assert!(text.contains("not recognised"), "logged: {text}");
        }
    }

    #[test]
    fn recognised_parameters_log_nothing() {
        let (result, text) = logged(|| {
            parse_connection_url(
                "postgresql://app:pw@db.example:6432/app?sslmode=require&application_name=x",
            )
        });
        let options = result.expect("parsed");
        assert_eq!(
            (options.get_port(), options.get_database()),
            (6432, Some("app"))
        );
        assert_eq!(text, "");
    }
}
