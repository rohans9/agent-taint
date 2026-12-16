"""Serve the console: python -m ui [--llm mock|mlx|openai] [--model ID] [--db PATH_OR_DSN]

Binds to 127.0.0.1 by default. The session cookie is only marked Secure when serving on another
host, since a Secure cookie is never sent over plain http on localhost.
"""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path

import uvicorn

from agent import build_runtime
from llm import PROVIDERS, create_llm
from ui import create_ui

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--llm", choices=list(PROVIDERS), default="mock")
    parser.add_argument("--model", default=None, help="override provider model id")
    parser.add_argument("--base-url", default=None, help="OpenAI-compatible base URL")
    parser.add_argument("--db", default=os.environ.get("DATABASE_URL", ":memory:"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--audit", type=Path, default=None, help="audit log path (default: a temporary file)"
    )
    args = parser.parse_args(argv)

    audit_path = args.audit or Path(tempfile.mkdtemp(prefix="agenttaint-ui-")) / "audit.jsonl"
    runtime = build_runtime(audit_path, db=args.db)
    app = create_ui(
        runtime,
        lambda: create_llm(args.llm, model=args.model, base_url=args.base_url),
        secure_cookies=args.host not in LOOPBACK_HOSTS,
    )
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
