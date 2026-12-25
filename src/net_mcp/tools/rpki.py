"""RPKI validation, ROA lookup, and ASPA tools.

Data sources:
  - RIPEstat    — Free, no key. RPKI validation with full ROA details.
                  Primary for rpki_validate and rpki_roa_lookup.
  - Cloudflare  — Free with API token. RPKI status via pfx2as (used to
                  cross-check / fall back), and the ONLY source for ASPA.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from net_mcp import cloudflare_get, cloudflare_unavailable_reason, ripestat_get
from net_mcp.models import (
    ROA,
    ASPAChange,
    ASPAChangesResult,
    ASPAObject,
    ASPASnapshotResult,
    ROALookupResult,
    RPKIValidationResult,
)

logger = logging.getLogger(__name__)

HTTP_TIMEOUT = 15

# Per-prefix RPKI lookups for an ASN query are fanned out across a thread pool.
# Cap how many announced prefixes we scan and how many run concurrently so the
# tool returns within a sane wall-clock even for large ASes.
_ASN_PREFIX_SCAN_CAP = 50
_ROA_LOOKUP_WORKERS = 16
_ROA_LOOKUP_TIMEOUT = 10

# Max ASPA objects returned by rpki_aspa_lookup. An unfiltered snapshot is the
# entire dataset; the full count is still reported via `total`.
_ASPA_OBJECT_CAP = 200


def register_rpki_tools(mcp: FastMCP) -> None:
    @mcp.tool(tags={"rpki", "security"})
    def rpki_validate(
        prefix: Annotated[
            str, Field(description="IP prefix in CIDR notation (e.g. '1.1.1.0/24')")
        ],
        origin_asn: Annotated[
            int, Field(description="Origin AS number to validate (e.g. 13335)")
        ],
    ) -> RPKIValidationResult:
        """Validate a BGP route origin against RPKI ROAs.

        Checks whether a given prefix + origin ASN pair is VALID, INVALID,
        or NOT_FOUND in RPKI. Returns matching ROAs and details about any
        max-length issues.

        Queries RIPEstat first for full ROA details. If RIPEstat returns
        NOT_FOUND, Cloudflare Radar is consulted to confirm the status. If
        RIPEstat is unavailable entirely, falls back to Cloudflare Radar
        (status only, no ROA details).
        """
        # 1. RIPEstat — returns full ROA details
        result = _validate_ripestat(prefix, origin_asn)
        if result is not None:
            # Enrich with Cloudflare status if available
            cf_status = _validate_cloudflare(prefix, origin_asn)
            if cf_status and result.status == "NOT_FOUND" and cf_status != "NOT_FOUND":
                result.status = cf_status
                result.detail = f"Route {prefix} from AS{origin_asn} is RPKI {cf_status} (Cloudflare Radar)."
            return result

        # 2. Cloudflare Radar fallback (no ROA details, but gives status)
        cf_status = _validate_cloudflare(prefix, origin_asn)
        if cf_status:
            return RPKIValidationResult(
                prefix=prefix,
                origin_asn=origin_asn,
                status=cf_status,
                matching_roas=[],
                detail=f"Route {prefix} from AS{origin_asn} is RPKI {cf_status} (Cloudflare Radar). ROA details not available from this source.",
            )

        return RPKIValidationResult(
            prefix=prefix,
            origin_asn=origin_asn,
            status="ERROR",
            matching_roas=[],
            detail="Both RIPEstat and Cloudflare Radar failed.",
        )

    @mcp.tool(tags={"rpki", "security"})
    def rpki_roa_lookup(
        query: Annotated[
            str,
            Field(
                description=(
                    "Prefix in CIDR notation (e.g. '1.1.1.0/24') or "
                    "ASN as integer (e.g. '13335') to look up ROAs for"
                )
            ),
        ],
    ) -> ROALookupResult:
        """Look up RPKI ROAs for a prefix or ASN.

        Returns Route Origin Authorizations matching the query, including
        max-length, trust anchor, and ASN. Useful for understanding what
        routes an AS is authorized to originate or what ROAs cover a prefix.

        For an ASN query only the first 50 announced prefixes are scanned
        (large ASes announce thousands); `note` says when that cap applied.
        Data source: RIPEstat. `error` is set if RIPEstat could not be reached,
        including when only some of the per-prefix lookups failed, in which case
        the ROAs that were found are still returned.
        """
        query = query.strip()
        if query.upper().startswith("AS") and query[2:].isdigit():
            query = query[2:]
        try:
            if "/" in query:
                data = ripestat_get(
                    "rpki-validation/data.json",
                    params={"resource": 0, "prefix": query},
                    timeout=HTTP_TIMEOUT,
                ).get("data", {})
                roas = _parse_roas(data.get("validating_roas", []))
                return ROALookupResult(query=query, roas=roas, total=len(roas))
            else:
                # ASN query — get announced prefixes first, then check ROAs.
                pfx_data = ripestat_get(
                    "announced-prefixes/data.json",
                    params={"resource": f"AS{query}"},
                    timeout=HTTP_TIMEOUT,
                ).get("data", {})
                prefixes_list = pfx_data.get("prefixes", [])
                note = ""
                if len(prefixes_list) > _ASN_PREFIX_SCAN_CAP:
                    note = (
                        f"Scanned the first {_ASN_PREFIX_SCAN_CAP} of "
                        f"{len(prefixes_list)} announced prefixes; query specific "
                        "prefixes for the rest."
                    )

                targets = [
                    p.get("prefix", "")
                    for p in prefixes_list[:_ASN_PREFIX_SCAN_CAP]
                    if p.get("prefix")
                ]

                # Run the per-prefix RPKI lookups concurrently. Done serially
                # (the previous behaviour) this is 50 x up-to-15s requests, which
                # blows past any MCP client timeout; a thread pool bounds the
                # wall-clock to a few batches.
                all_roas: list[ROA] = []
                failures: list[str] = []
                if targets:
                    with ThreadPoolExecutor(
                        max_workers=min(_ROA_LOOKUP_WORKERS, len(targets))
                    ) as pool:
                        for roas, failure in pool.map(
                            lambda pfx: _roas_for_prefix(query, pfx), targets
                        ):
                            all_roas.extend(roas)
                            if failure:
                                failures.append(failure)

                # Deduplicate
                seen = set()
                unique_roas = []
                for roa in all_roas:
                    key = (roa.prefix, roa.asn, roa.max_length)
                    if key not in seen:
                        seen.add(key)
                        unique_roas.append(roa)

                error = None
                if failures:
                    error = (
                        f"{len(failures)} of {len(targets)} per-prefix RIPEstat "
                        f"lookups failed, so ROAs may be missing: {failures[0]}"
                    )

                return ROALookupResult(
                    query=query,
                    roas=unique_roas,
                    total=len(unique_roas),
                    note=note,
                    error=error,
                )

        except Exception as exc:
            logger.warning("RIPEstat ROA lookup failed for %s: %s", query, exc)
            return ROALookupResult(
                query=query, roas=[], total=0, error=f"RIPEstat lookup failed: {exc}"
            )

    @mcp.tool(tags={"rpki", "aspa", "security"})
    def rpki_aspa_lookup(
        asn: Annotated[
            int | None,
            Field(description="Filter by customer ASN or provider ASN"),
        ] = None,
        role: Annotated[
            str,
            Field(
                description="'customer' to find ASPA objects where ASN is the customer, 'provider' to find where ASN is listed as a provider"
            ),
        ] = "customer",
        date: Annotated[
            str | None,
            Field(
                description="Historical date in ISO 8601 (e.g. '2026-03-01'). Default is current."
            ),
        ] = None,
    ) -> ASPASnapshotResult:
        """Look up RPKI ASPA (AS Provider Authorization) objects.

        ASPA defines which upstream providers an AS authorizes for its
        route announcements. This is a newer RPKI extension that helps
        prevent route leaks by validating AS path relationships.

        Use 'customer' role to see who an AS has authorized as providers.
        Use 'provider' role to see which ASes have authorized a given AS
        as their provider.

        At most 200 objects are returned (an unfiltered snapshot is the whole
        dataset); `total` reports the real count. Requires a Cloudflare Radar
        API token (CLOUDFLARE_API_TOKEN); `error` explains if it is missing.
        """
        role = role.lower().strip()
        if role not in ("customer", "provider"):
            raise ToolError("role must be 'customer' or 'provider'")
        params: dict = {}
        if asn:
            if role == "provider":
                params["providerAsn"] = asn
            else:
                params["customerAsn"] = asn
        if date:
            params["date"] = date
        params["includeAsnInfo"] = True

        data = cloudflare_get("radar/bgp/rpki/aspa/snapshot", params=params)
        if not data or not data.get("success"):
            return ASPASnapshotResult(
                objects=[],
                total=0,
                source="Cloudflare Radar",
                error=cloudflare_unavailable_reason(),
            )

        result = data.get("result", {})
        asn_info = result.get("asnInfo", {})
        meta = result.get("meta", {})

        raw_objects = result.get("aspaObjects", [])
        objects = []
        # An unfiltered snapshot is the entire ASPA dataset (thousands of
        # objects). Cap the returned list; `total` reports the real count.
        for obj in raw_objects[:_ASPA_OBJECT_CAP]:
            customer = obj.get("customerAsn", 0)
            info = asn_info.get(str(customer), {})
            objects.append(
                ASPAObject(
                    customer_asn=customer,
                    providers=obj.get("providers", []),
                    customer_name=info.get("name"),
                    customer_country=info.get("country"),
                )
            )

        return ASPASnapshotResult(
            objects=objects,
            total=meta.get("totalCount", len(raw_objects)),
            data_time=meta.get("dataTime", ""),
            source="Cloudflare Radar",
        )

    @mcp.tool(tags={"rpki", "aspa", "security"})
    def rpki_aspa_changes(
        asn: Annotated[
            int | None,
            Field(description="Filter by ASN to see its ASPA changes"),
        ] = None,
        date_start: Annotated[
            str | None,
            Field(description="Start date in ISO 8601 (e.g. '2026-03-01')"),
        ] = None,
        date_end: Annotated[
            str | None,
            Field(description="End date in ISO 8601"),
        ] = None,
    ) -> ASPAChangesResult:
        """Track changes to RPKI ASPA objects over time.

        Shows when ASPA objects were added, removed, or modified.
        Useful for monitoring provider authorization changes and
        detecting potential routing policy shifts.

        Requires Cloudflare Radar API token (CLOUDFLARE_API_TOKEN).
        """
        params: dict = {"includeAsnInfo": True}
        if asn:
            params["asn"] = asn
        if date_start:
            params["dateStart"] = date_start
        if date_end:
            params["dateEnd"] = date_end

        data = cloudflare_get("radar/bgp/rpki/aspa/changes", params=params)
        if not data or not data.get("success"):
            return ASPAChangesResult(
                changes=[],
                total=0,
                source="Cloudflare Radar",
                error=cloudflare_unavailable_reason(),
            )

        result = data.get("result", {})
        changes = []

        for day in result.get("changes", []):
            date_str = day.get("date", "")
            for entry in day.get("entries", []):
                changes.append(
                    ASPAChange(
                        date=date_str,
                        customer_asn=entry.get("customerAsn", 0),
                        providers=entry.get("providers", []),
                        change_type=entry.get("type", "unknown"),
                    )
                )

        return ASPAChangesResult(
            changes=changes,
            total=len(changes),
            date_start=date_start or "",
            date_end=date_end or "",
            source="Cloudflare Radar",
        )


# ---------------------------------------------------------------------------
# RIPEstat backend
# ---------------------------------------------------------------------------


def _validate_ripestat(prefix: str, origin_asn: int) -> RPKIValidationResult | None:
    """Validate via RIPEstat — returns full ROA details."""
    try:
        data = ripestat_get(
            "rpki-validation/data.json",
            params={"resource": origin_asn, "prefix": prefix},
            timeout=HTTP_TIMEOUT,
        ).get("data", {})

        # RIPEstat returns granular statuses: "valid", "invalid_asn",
        # "invalid_length", "unknown". Normalize to the three documented
        # values while preserving the reason for the detail string.
        raw_status = str(data.get("status", "unknown")).lower()
        reason = None
        if raw_status == "valid":
            status = "VALID"
        elif raw_status.startswith("invalid"):
            status = "INVALID"
            if "asn" in raw_status:
                reason = "origin ASN not authorized by any covering ROA"
            elif "length" in raw_status:
                reason = "prefix length exceeds the ROA max-length"
        elif raw_status in ("unknown", "not_found", ""):
            status = "NOT_FOUND"
        else:
            status = "ERROR"
            reason = f"unrecognised RIPEstat status '{raw_status}'"

        roas = _parse_roas(data.get("validating_roas", []))
        detail = _build_detail(status, len(roas), prefix, origin_asn, reason)

        return RPKIValidationResult(
            prefix=prefix,
            origin_asn=origin_asn,
            status=status,
            matching_roas=roas,
            detail=detail,
        )
    except Exception as exc:
        logger.warning("RIPEstat RPKI validation failed for %s: %s", prefix, exc)
        return None


# ---------------------------------------------------------------------------
# Cloudflare Radar backend
# ---------------------------------------------------------------------------


def _validate_cloudflare(prefix: str, origin_asn: int) -> str | None:
    """Validate via Cloudflare Radar pfx2as — returns status string only."""
    data = cloudflare_get(
        "radar/bgp/routes/pfx2as",
        params={"prefix": prefix, "origin": origin_asn},
    )
    if not data or not data.get("success"):
        return None

    for entry in data.get("result", {}).get("prefix_origins", []):
        if entry.get("origin") == origin_asn:
            rpki = entry.get("rpki_validation", "").upper()
            if rpki in ("VALID", "INVALID", "UNKNOWN"):
                return rpki if rpki != "UNKNOWN" else "NOT_FOUND"

    return None


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _roas_for_prefix(query: str, prefix: str) -> tuple[list[ROA], str | None]:
    """Fetch the validating ROAs for one (ASN, prefix) pair. Never raises.

    Returns (roas, error) so one failed prefix does not abort the scan but is
    still reported rather than looking like "no ROAs".
    """
    try:
        d = ripestat_get(
            "rpki-validation/data.json",
            params={"resource": query, "prefix": prefix},
            timeout=_ROA_LOOKUP_TIMEOUT,
        ).get("data", {})
        return _parse_roas(d.get("validating_roas", [])), None
    except Exception as exc:
        logger.warning("RIPEstat ROA fetch failed for %s: %s", prefix, exc)
        return [], f"{prefix}: {exc}"


def _parse_roas(vrps: list[dict]) -> list[ROA]:
    """Parse VRP entries from RIPEstat into ROA models."""
    roas = []
    for vrp in vrps:
        roas.append(
            ROA(
                prefix=vrp.get("prefix", ""),
                max_length=vrp.get("max_length", 0),
                asn=vrp.get("origin", 0),
                trust_anchor=vrp.get("source"),
            )
        )
    return roas


def _build_detail(
    status: str, roa_count: int, prefix: str, origin_asn: int, reason: str | None = None
) -> str:
    """Build a human-readable detail string for RPKI validation."""
    if status == "VALID":
        return f"Route {prefix} from AS{origin_asn} is RPKI VALID — {roa_count} matching ROA(s)."
    elif status == "INVALID":
        why = reason or "origin ASN or prefix length does not match a covering ROA"
        return f"Route {prefix} from AS{origin_asn} is RPKI INVALID — {why}."
    elif status == "NOT_FOUND":
        return f"No ROAs found covering {prefix} — RPKI status is NOT_FOUND."
    else:
        why = reason or "validation source returned an unexpected response"
        return f"Route {prefix} from AS{origin_asn} RPKI status: {status} — {why}."
