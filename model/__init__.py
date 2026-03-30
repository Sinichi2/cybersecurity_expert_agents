"""
CyberSec Expert Agents — model package.

Importing this package (or any module inside it) from an external script
requires `<repo_root>/model` to be on sys.path so that the flat imports
(graph.state, config.settings, agents.factory) resolve correctly.

For external callers (e.g. backend/main.py) add:

    from model._pathsetup import ensure_model_on_path; ensure_model_on_path()

or just use run.py which handles all of this automatically.
"""
