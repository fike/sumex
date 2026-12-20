# SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
import subprocess

_FORCE_CLI = os.environ.get("SUMEX_YAML_FORCE_CLI") == "1"
_PYYAML = None
if not _FORCE_CLI:
    try:
        import yaml as _PYYAML
    except ImportError:
        _PYYAML = None


def _read_text(stream_or_str):
    if hasattr(stream_or_str, "read"):
        return stream_or_str.read()
    return stream_or_str


def _parse_via_cli(text):
    conftest = shutil.which("conftest")
    if conftest:
        proc = subprocess.run(
            [conftest, "parse", "-", "--parser", "yaml"],
            input=text,
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(proc.stdout)
    yq = shutil.which("yq")
    if yq:
        proc = subprocess.run(
            [yq, "eval-all", "-o=json", "."],
            input=text,
            text=True,
            capture_output=True,
            check=True,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            dec = json.JSONDecoder()
            docs = []
            idx = 0
            while idx < len(raw):
                while idx < len(raw) and raw[idx].isspace():
                    idx += 1
                if idx >= len(raw):
                    break
                obj, idx = dec.raw_decode(raw, idx)
                docs.append(obj)
            return docs
    raise SystemExit(
        "PyYAML, conftest, or yq is required for YAML validation"
    )


def safe_load(stream_or_str):
    if _PYYAML is not None:
        return _PYYAML.safe_load(stream_or_str)
    data = _parse_via_cli(_read_text(stream_or_str))
    if isinstance(data, list):
        non_empty = [d for d in data if d is not None]
        if len(non_empty) == 1:
            return non_empty[0]
        if not non_empty:
            return None
        raise ValueError("expected single YAML document, got multiple")
    return data


def safe_load_all(stream_or_str):
    if _PYYAML is not None:
        return list(_PYYAML.safe_load_all(stream_or_str))
    data = _parse_via_cli(_read_text(stream_or_str))
    if data is None:
        return []
    if isinstance(data, list):
        return data
    return [data]


def safe_dump(obj):
    if _PYYAML is not None:
        return _PYYAML.safe_dump(obj)
    return json.dumps(obj)
