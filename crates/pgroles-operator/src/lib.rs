//! pgroles-operator — Kubernetes operator for PostgresPolicy CRDs.
//!
//! Watches `PostgresPolicy` custom resources and reconciles PostgreSQL roles,
//! grants, default privileges, and memberships against live databases.

pub mod advisory;
pub mod allowed_hosts;
pub mod candidate;
pub mod concurrency;
mod connection_url;
pub mod context;
pub mod controller_health;
pub mod crd;
pub mod ephemeral;
pub mod events;
pub mod k8s_names;
pub mod lock_contention;
pub mod observability;
pub mod password;
pub mod plan;
pub mod promotion;
pub mod reconciler;
pub mod request_deadline;
pub mod request_index;
pub mod request_retention;
pub mod telemetry;

mod telemetry_resource;
