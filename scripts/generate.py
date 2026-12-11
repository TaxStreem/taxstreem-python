#!/usr/bin/env python3
"""
Writes taxstreem/_generated.py from the TaxStreem API's OpenAPI description: one class per product with one method
per endpoint, and the method list in README.md.

    python3 scripts/generate.py                       # from https://api.taxstreem.com/v1/openapi.json
    python3 scripts/generate.py path/to/openapi.json  # from a saved copy

Names follow the operationId without its product, in snake_case: fluxValidateRc -> taxstreem.flux.validate_rc(rc).
Arguments: the path values in path order, then the body (or the query for a GET), then keyword options.
"""
from __future__ import annotations

import json
import keyword
import os
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from taxstreem_spec import DEFAULT_SPEC, PRODUCTS, Operation, load_operations, one_line, pascal, snake  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "taxstreem", "_generated.py")
README = os.path.join(ROOT, "README.md")
START, END = "<!-- methods:start -->", "<!-- methods:end -->"


def ident(name: str) -> str:
    n = snake(name)
    return f"{n}_" if keyword.iskeyword(n) else n


def doc(o: Operation) -> list[str]:
    text = f"{one_line(o.summary)}. ``{o.http_method} {o.path}``"
    desc = one_line(o.description, 600)
    parts = [text]
    if desc:
        parts.append(desc)
    if o.prices:
        parts.append(f"Priced as: {', '.join(o.prices)}.")
    if o.idempotency != "none":
        parts.append("Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.")
    if o.deprecated:
        parts.append("Deprecated: an older name; the API reference names its replacement.")
    lines = ['        """']
    for i, p in enumerate(parts):
        if i:
            lines.append("")
        lines += ["        " + l for l in textwrap.wrap(p.replace('"""', "'''"), 110)]
    lines.append('        """')
    return lines


def method(o: Operation) -> list[str]:
    args = ["self"] + [f"{ident(p.name)}: Union[str, int]" for p in o.path_params]
    if o.has_body:
        args.append("body: Any" if o.body_required else "body: Any = None")
        query_arg = None
    elif o.query_params:
        required = any(p.required for p in o.query_params)
        args.append("query: Mapping[str, Any]" if required else "query: Optional[Mapping[str, Any]] = None")
        query_arg = "query"
    else:
        query_arg = None
    args += ["*", "idempotency_key: Optional[str] = None", "extra_query: Optional[Mapping[str, Any]] = None"]
    path = "f" + json.dumps(o.path)
    for p in o.path_params:
        path = path.replace("{" + p.name + "}", "{_q(" + ident(p.name) + ")}")
    query = f"{{**({query_arg} or {{}}), **(extra_query or {{}})}}" if query_arg else "extra_query"
    return [
        f"    def {snake(o.method_name)}({', '.join(args)}) -> Any:",
        *doc(o),
        f"        return self._runtime.call({json.dumps(o.http_method)}, {path}, query={query}, "
        f"body={'body' if o.has_body else 'None'}, idempotency={json.dumps(o.idempotency)}, "
        f"idempotency_key=idempotency_key, retry_safe={o.retry_safe})",
    ]


def generate(source: str) -> str:
    spec, ops = load_operations(source)
    out = [
        f'"""Written by scripts/generate.py from the TaxStreem API\'s OpenAPI description (version {spec.get("info", {}).get("version", "?")}, {len(ops)} endpoints). Do not edit by hand."""',
        "from __future__ import annotations",
        "",
        "from typing import TYPE_CHECKING, Any, Mapping, Optional, Union",
        "from urllib.parse import quote",
        "",
        "if TYPE_CHECKING:",
        "    from taxstreem.runtime import TaxStreemRuntime",
        "",
        "",
        "def _q(value: Union[str, int]) -> str:",
        '    return quote(str(value), safe="")',
        "",
    ]
    for product, blurb in PRODUCTS.items():
        mine = [o for o in ops if o.product == product]
        if not mine:
            continue
        out += ["", f"class {pascal(product)}Api:", f'    """{blurb}"""', "", "    def __init__(self, runtime: \"TaxStreemRuntime\") -> None:", "        self._runtime = runtime"]
        for o in mine:
            out.append("")
            out += method(o)
        out.append("")
    out.append("")
    out.append("#: Every endpoint, for tools and tests: product, method name, HTTP method and path.")
    out.append("OPERATIONS = " + json.dumps(
        [{"operation_id": o.operation_id, "product": o.product, "method": snake(o.method_name), "http_method": o.http_method, "path": o.path} for o in ops],
        indent=4,
    ))
    out.append("")
    return "\n".join(out)


def methods_table(source: str) -> str:
    _, ops = load_operations(source)
    out = [START, ""]
    for product, blurb in PRODUCTS.items():
        mine = [o for o in ops if o.product == product]
        if not mine:
            continue
        out += [f"### `taxstreem.{product}`", "", blurb, "", "| Method | Endpoint | What it does |", "| --- | --- | --- |"]
        for o in mine:
            args = [ident(p.name) for p in o.path_params] + (["body"] if o.has_body else (["query"] if o.query_params else []))
            note = " (older name)" if o.deprecated else ""
            out.append(f"| `{snake(o.method_name)}({', '.join(args)})` | `{o.http_method} {o.path}` | {one_line(o.summary)}{note} |")
        out.append("")
    out.append(END)
    return "\n".join(out)


def write_readme(source: str) -> None:
    with open(README, encoding="utf-8") as f:
        text = f.read()
    if START not in text or END not in text:
        raise SystemExit(f"README.md needs {START} and {END} where the method list goes")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    with open(README, "w", encoding="utf-8") as f:
        f.write(head + methods_table(source) + tail)


if __name__ == "__main__":
    source = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SPEC
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(generate(source))
    write_readme(source)
    print(f"wrote {os.path.relpath(OUT, ROOT)} and the method list in README.md")
