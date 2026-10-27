"""Pre-submit lint for search queries.

Sumo silently no-ops query shapes it cannot evaluate — the search job
"completes" with 0 results / 0 bytes scanned instead of raising a parse
or type error. Every check below encodes a shape verified live with
controlled pairs to zero a scan in production (see docs/decisions.md
§ Search jobs).

Two checks apply to EVERY query (bare ``_index=*``, grouping by
``_index``); the rest fire only when the scope line targets a CSE index
(``sec_signal`` / ``sec_record_*``), because regular indexes raise
proper parse errors for those shapes and linting them there would risk
false alarms.

The linter never blocks a query: callers run the search regardless and
attach the findings as a warning, so a false positive costs nothing
while a true positive turns a misleading empty result into a diagnosis.

This module exists because of the repo design rule (CLAUDE.md § "Design
rule: no silent no-ops"): any input that cannot take effect must produce
an error or a warning, never a quiet default. If you discover a new
silent-zero shape, add a check and a test here.
"""

from __future__ import annotations

import re

# Only CSE indexes are known to swallow malformed predicates; regular
# indexes raise proper parse errors, so linting them risks false alarms.
_CSE_SCOPE_RE = re.compile(r"_index\s*=\s*sec_")

_QUOTED_SPAN_RE = re.compile(r'"[^"]*"|\'[^\']*\'')

# lower()/upper() are CSE rules-language; search language wants
# toLowerCase()/toUpperCase(). (?<![A-Za-z_]) keeps toLowerCase() from
# matching its own tail.
_BAD_FN_RE = re.compile(r"(?<![A-Za-z_])(lower|upper)\s*\(", re.IGNORECASE)

_QUOTED_BOOL_RE = re.compile(r"""[!=]=?\s*['"](?:true|false)['"]""", re.IGNORECASE)

# JSON-array fields on sec_signal serialize as ABSENT when empty —
# equality against "[]" or "" can never match anything.
_ARRAY_FIELD_EQ_RE = re.compile(
    r"\b(suppressedreasons|tags|artifacts|recordtypes|threatintelindicatorids)\b"
    r"""\s*[!=]=?\s*(?:"\[\]"|'\[\]'|""|'')"""
)

_COUNT_BY_RE = re.compile(r"\bcount\s+by\s+([^|]+)", re.IGNORECASE)

# A scope-line filter on a field containing an uppercase letter. CSE
# index fields are lowercase (ruleid, metadata_deviceeventid); the
# CamelCase spellings belong to rule expressions and fullrecords JSON.
# Leading [a-z] excludes _-prefixed built-ins (_sourceCategory is legit).
_UPPER_FIELD_EQ_RE = re.compile(r"(?<![\w.])([a-z][a-z0-9_]*[A-Z]\w*)\s*!?=")

# A * inside a quoted equality value is a literal asterisk, not a glob —
# name="Palo Alto*" matches nothing while name=Palo* and
# `where name matches "Palo Alto*"` both work (verified live 2026-07-16,
# scope and post-pipe `where` alike; the scan completes with normal
# scanned_bytes, so the zero-scan heuristic never flags this one).
# Requires the quote directly after =/!= so parse templates
# (parse "user=*") don't trip it.
_QUOTED_GLOB_EQ_RE = re.compile(
    r"""(?<![\w.])([\w.]+)\s*!?=\s*(?:"[^"]*\*[^"]*"|'[^']*\*[^']*')"""
)

# _index=* with no prefix selects NOTHING — 0 results / 0 bytes scanned
# on any index tier (verified live 2026-07-23: identical query minus the
# term returned 29k messages / 10.8GB). Prefix wildcards
# (_index=sec_record*) work fine; only the bare star zeroes. The
# lookahead keeps _index=*suffix shapes (untested) out of scope.
_BARE_STAR_INDEX_RE = re.compile(r"(?<!\w)_index\s*=\s*\*(?=\s|\||$)")

# Aggregation group-by clause: operator (with optional parens/alias)
# followed by `by` and the field list. Deliberately excludes `sort by` /
# `order by` — only aggregating by a nonexistent field is verified to
# zero the scan.
_AGG_BY_RE = re.compile(
    r"\b(?:count|count_distinct|count_frequent|sum|avg|min|max|stddev"
    r"|variance|pct|first|last)\s*(?:\([^()]*\))?"
    r"(?:\s+as\s+[\w.]+)?\s+by\s+([^|]+)",
    re.IGNORECASE,
)


def lint_query(query: str) -> list[str]:
    """Return warnings for shapes that silently zero a scan.

    The ``_index=*`` and group-by-``_index`` checks run on every query;
    the remaining checks return [] for queries not scoped to a CSE index.
    """
    findings: list[str] = []
    blanked = _QUOTED_SPAN_RE.sub('""', query)
    scope_line = query.split("|", 1)[0]
    blanked_scope = blanked.split("|", 1)[0]

    if _BARE_STAR_INDEX_RE.search(blanked_scope):
        findings.append(
            "`_index=*` matches NO indexes — the search silently completes "
            "with 0 results / 0 bytes scanned. Omit the term entirely (the "
            "default scope) or use a prefix wildcard (`_index=sec_record*`)."
        )

    for agg in _AGG_BY_RE.finditer(blanked):
        agg_fields = {f.strip() for f in agg.group(1).split(",")}
        if "_index" in agg_fields:
            findings.append(
                "`_index` is a search modifier, not a per-row field — "
                "grouping by it silently returns 0 results / 0 bytes "
                "scanned. Rows carry the partition name in `_view`; "
                "group by `_view` instead."
            )
            break

    if not _CSE_SCOPE_RE.search(scope_line):
        return findings

    m = _BAD_FN_RE.search(blanked)
    if m:
        fn = m.group(1).lower()
        findings.append(
            f"{fn}() is not a Sumo search-language function (it is CSE "
            f"rules-language only) — the query will silently return 0 "
            f"results. Use to{fn.capitalize()}Case()."
        )

    if _QUOTED_BOOL_RE.search(query):
        findings.append(
            "quoted boolean compare (= \"true\"/\"false\") silently returns "
            "0 on CSE indexes — booleans must be unquoted (`= true`) or "
            "tested bare (`where success`)."
        )

    m = _ARRAY_FIELD_EQ_RE.search(query)
    if m:
        findings.append(
            f"{m.group(1)} is ABSENT when empty — equality against \"[]\" "
            f"or \"\" never matches. Use isEmpty({m.group(1)}) / "
            f"!isEmpty({m.group(1)})."
        )

    for cb in _COUNT_BY_RE.finditer(blanked):
        fields = {f.strip() for f in cb.group(1).split(",")}
        if "suppressed" in fields and "as suppressed" not in blanked:
            findings.append(
                "`suppressed` is a CSE list-API object field, not an index "
                "field — grouping by it silently returns 0. Derive it first "
                "(| if(isEmpty(suppressedreasons), \"false\", \"true\") as "
                "suppressed) or use query_signals group_by=\"suppressed\"."
            )
        if "entity" in fields and "as entity" not in blanked:
            findings.append(
                "there is no top-level `entity` field on sec_signal — "
                "grouping by it silently returns 0. Extract from the "
                "entities JSON (| json field=entities \"[0].value\" as "
                "entity_value) or use query_signals group_by=\"entity_value\"."
            )

    m = _UPPER_FIELD_EQ_RE.search(blanked_scope)
    if m:
        findings.append(
            f"scope filter on {m.group(1)!r} — CSE index fields are "
            f"lowercase ({m.group(1).lower()!r}); a wrong-case field name "
            f"silently returns 0."
        )

    m = _QUOTED_GLOB_EQ_RE.search(query)
    if m:
        findings.append(
            f"quoted wildcard on {m.group(1)!r} — a * inside quotes is a "
            f"literal asterisk, so the filter silently matches nothing "
            f"(the scan completes normally, results are just 0). Unquote "
            f"the wildcard ({m.group(1)}=value* — space-free values only) "
            f"or use `| where {m.group(1)} matches \"<glob>\"`."
        )

    return findings


def format_lint_warning(findings: list[str]) -> str:
    """Join findings into the single warning string tools attach."""
    return "query lint: " + " Also: ".join(findings)
