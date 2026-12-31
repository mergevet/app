#!/usr/bin/env python3
"""Build the MergeVet E2B prover sandbox template (`veriforge-prover`).

Reads `E2B_API_KEY` strictly from the environment (never hardcoded or
printed). The prover sandbox runs with outbound internet disabled, so
dependency staging has to happen at template build time: this template
pre-installs the import closure most commonly needed to import and run a
flagged module (pandas/numpy/jsonschema class failures) plus the Go and
Rust toolchains, so Go/Rust findings are provable instead of ending as
unsupported_runtime. Per-lockfile snapshot templates remain future work;
this shared closure is the shippable slice that measurably cuts the
environment-inconclusive rate.
"""

from __future__ import annotations

import argparse
import os
import sys

DEFAULT_TEMPLATE_NAME = "veriforge-prover"
DEFAULT_APT_PACKAGES = (
    "php-cli",
    "php-sqlite3",
    "build-essential",
    "curl",
    "ca-certificates",
)
# Distro Go/Rust are too old for current modules/crates, so pinned
# upstream toolchains are installed at template build time.
GO_TARBALL_URL = "https://go.dev/dl/go1.23.4.linux-amd64.tar.gz"
DEFAULT_PIP_PACKAGES = (
    "pandas",
    "numpy",
    "jsonschema",
    "pyyaml",
    "requests",
    "httpx",
    "pydantic",
    "pytest",
    "python-dateutil",
    "typing-extensions",
)


def build_template_definition() -> object:
    """Construct the E2B Template builder for the prover runtime."""
    from e2b import Template

    return (
        Template()
        .from_base_image()
        .apt_install(list(DEFAULT_APT_PACKAGES), no_install_recommends=True)
        .run_cmd(
            f"curl -fsSL {GO_TARBALL_URL} | tar -C /usr/local -xz "
            "&& ln -sf /usr/local/go/bin/go /usr/local/bin/go "
            "&& ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt", user="root"
        )
        .run_cmd(
            "export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo "
            "&& curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal "
            "--default-toolchain stable "
            "&& ln -sf /usr/local/rustup/toolchains/*/bin/rustc /usr/local/bin/rustc "
            "&& ln -sf /usr/local/rustup/toolchains/*/bin/cargo /usr/local/bin/cargo "
            "&& chmod -R a+rX /usr/local/rustup /usr/local/cargo", user="root"
        )
        .set_envs({"RUSTUP_HOME": "/usr/local/rustup", "CARGO_HOME": "/usr/local/cargo"})
        .pip_install(list(DEFAULT_PIP_PACKAGES))
        .run_cmd(
            "go version && rustc --version && cargo --version && php -v | head -1 "
            "&& python3 -c 'import pandas, jsonschema, numpy, yaml, requests; print(\"PY_DEPS_OK\")'"
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build MergeVet E2B prover template")
    parser.add_argument(
        "--name",
        default=os.getenv("VERIFORGE_E2B_PROVER_TEMPLATE", DEFAULT_TEMPLATE_NAME).strip()
        or DEFAULT_TEMPLATE_NAME,
        help=f"E2B template alias/name (default: {DEFAULT_TEMPLATE_NAME})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="After build, spin up an offline sandbox and verify toolchains and Python deps",
    )
    args = parser.parse_args(argv)

    api_key = os.getenv("E2B_API_KEY", "").strip()
    if not api_key:
        print("ERROR: E2B_API_KEY environment variable is required", file=sys.stderr)
        return 2

    from e2b import Sandbox, Template

    template = build_template_definition()
    print(
        f"Building E2B template {args.name!r} apt={list(DEFAULT_APT_PACKAGES)} "
        f"pip={list(DEFAULT_PIP_PACKAGES)}...",
        flush=True,
    )
    info = Template.build(
        template,
        args.name,
        api_key=api_key,
        on_build_logs=lambda entry: print(f"[e2b-build] {entry.message}", flush=True),
    )
    print(
        f"Built template alias={info.alias!r} template_id={info.template_id!r} "
        f"build_id={info.build_id!r}",
        flush=True,
    )

    if args.verify:
        sbx = Sandbox.create(
            template=args.name,
            timeout=120,
            allow_internet_access=False,
            api_key=api_key,
            metadata={"app": "veriforge-prover-verify"},
        )
        try:
            res = sbx.commands.run(
                "go version && rustc --version && php -v | head -1 && "
                "python3 -c 'import pandas, jsonschema; print(\"PY_DEPS_OK\")'",
                timeout=30,
            )
            print(f"Verify exit={res.exit_code}\n{res.stdout}", flush=True)
            if res.exit_code != 0 or "PY_DEPS_OK" not in (res.stdout or ""):
                print(f"Verify failed stderr: {res.stderr}", file=sys.stderr)
                return 1
        finally:
            sbx.kill()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
