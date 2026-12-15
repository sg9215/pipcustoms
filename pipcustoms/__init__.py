"""pipcustoms - offline customs checkpoint for Python dependency manifests.

Every dependency change must clear customs before it enters your
environment. pipcustoms diffs two Python dependency manifests, flags
every change with a severity and line-level evidence, and issues a
CLEAR / FLAGGED / DENIED verdict. Manifest text is treated as
untrusted data, never as instructions.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
