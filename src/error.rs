//! Orchestration-level error types.
//!
//! The reference almost never fails fatally: per-port problems (socket
//! creation, bind errors) are printed and skipped, and a pipeline whose
//! output cannot be read simply yields whatever was parsed so far — the
//! reference's `fgets` loop stops on NULL without distinguishing EOF from
//! error. The probe state machines (later milestones) follow the same
//! print-and-continue philosophy, so per-port diagnostics live in
//! [`crate::output`]'s message formatters rather than in this enum. Only the
//! pipeline-startup failure crosses a module boundary as a typed error.

use thiserror::Error;

/// Convenience alias for results produced by this crate's fallible APIs.
pub type Result<T> = std::result::Result<T, Error>;

/// Failures of the comparison-pipeline lifecycle.
#[derive(Debug, Error)]
pub enum Error {
    /// Starting the `sh -c` pipeline failed — the reference's `popen`
    /// returning NULL. The reference prints
    /// `detectsocket.c: error in setcomparisonarray()` (see
    /// [`crate::output::pipeline_error`], which has no trailing newline) and
    /// continues with an empty baseline; callers handle this variant the
    /// same way.
    #[error("failed to start comparison pipeline: {source}")]
    PipelineSpawn {
        /// Underlying OS error.
        source: std::io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_cause() {
        let source = std::io::Error::new(std::io::ErrorKind::NotFound, "sh: missing");
        let error = Error::PipelineSpawn { source };
        assert_eq!(
            error.to_string(),
            "failed to start comparison pipeline: sh: missing"
        );
    }

    #[test]
    fn source_chain_is_preserved() {
        let source = std::io::Error::new(std::io::ErrorKind::NotFound, "sh: missing");
        let error = Error::PipelineSpawn { source };
        let chained: &dyn std::error::Error = &error;
        let cause = chained.source().expect("source must be present");
        assert!(cause.to_string().contains("sh: missing"));
        assert!(matches!(
            cause.downcast_ref::<std::io::Error>(),
            Some(io) if io.kind() == std::io::ErrorKind::NotFound
        ));
    }
}
