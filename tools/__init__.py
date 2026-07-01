"""opensource-dependency-risk-audit — production tool package.

Public API::

    from tools.audit_harness import run_audit
    from tools.schema import Dependency, AuditReport

See ``README.md`` for usage and ``tools/cli.py`` for the command line entry point.
"""
__all__ = ["schema", "sbom_builder", "scoring_engine", "advisory_feed",
           "license_checker", "roadmap", "gates", "audit_harness", "cli"]

__version__ = "1.0.0"
