"""Tests for RPKI status normalization and detail strings (no network)."""

from __future__ import annotations

import net_mcp.tools.rpki as rpki
from net_mcp.server import mcp
from net_mcp.tools.rpki import _build_detail, _parse_roas, _roas_for_prefix


def test_build_detail_valid():
    detail = _build_detail("VALID", 2, "1.1.1.0/24", 13335)
    assert "VALID" in detail
    assert "2 matching ROA" in detail


def test_build_detail_invalid_uses_reason():
    detail = _build_detail(
        "INVALID", 1, "1.1.1.0/24", 9999, reason="origin ASN not authorized"
    )
    assert "INVALID" in detail
    # The most important case must NOT claim NOT_FOUND.
    assert "NOT_FOUND" not in detail
    assert "origin ASN not authorized" in detail


def test_build_detail_invalid_without_reason_has_default():
    detail = _build_detail("INVALID", 1, "1.1.1.0/24", 9999)
    assert "INVALID" in detail
    assert "NOT_FOUND" not in detail


def test_build_detail_not_found():
    detail = _build_detail("NOT_FOUND", 0, "1.1.1.0/24", 13335)
    assert "NOT_FOUND" in detail


def test_parse_roas():
    vrps = [
        {"prefix": "1.1.1.0/24", "max_length": 24, "origin": 13335, "source": "RIPE"},
        {"prefix": "1.0.0.0/24", "max_length": 24, "origin": 13335},
    ]
    roas = _parse_roas(vrps)
    assert len(roas) == 2
    assert roas[0].prefix == "1.1.1.0/24"
    assert roas[0].asn == 13335
    assert roas[0].trust_anchor == "RIPE"
    assert roas[1].trust_anchor is None


def test_parse_roas_empty():
    assert _parse_roas([]) == []


def test_roas_for_prefix_parses(monkeypatch):
    fake = {
        "data": {
            "validating_roas": [
                {
                    "prefix": "1.1.1.0/24",
                    "max_length": 24,
                    "origin": 13335,
                    "source": "RIPE",
                }
            ]
        }
    }
    monkeypatch.setattr(rpki, "ripestat_get", lambda *a, **k: fake)
    roas, error = _roas_for_prefix("13335", "1.1.1.0/24")
    assert error is None
    assert len(roas) == 1
    assert roas[0].asn == 13335


def test_roas_for_prefix_returns_errors_instead_of_raising(monkeypatch):
    # The parallel ASN scan must never let one failed prefix raise.
    def boom(*a, **k):
        raise RuntimeError("network down")

    monkeypatch.setattr(rpki, "ripestat_get", boom)
    assert _roas_for_prefix("13335", "1.1.1.0/24") == ([], "1.1.1.0/24: network down")


def _fake_asn_scan(failing: set[str]):
    """RIPEstat stand-in: AS13335 announces two prefixes; `failing` ones raise."""

    def fake(path, params=None, **k):
        if "announced-prefixes" in path:
            prefixes = [{"prefix": "1.0.0.0/24"}, {"prefix": "1.1.1.0/24"}]
            return {"data": {"prefixes": prefixes}}
        pfx = params["prefix"]
        if pfx in failing:
            raise RuntimeError("HTTP 503")
        roa = {"prefix": pfx, "max_length": 24, "origin": 13335}
        return {"data": {"validating_roas": [roa]}}

    return fake


async def test_roa_lookup_by_asn_reports_partial_failure(monkeypatch):
    monkeypatch.setattr(rpki, "ripestat_get", _fake_asn_scan({"1.1.1.0/24"}))
    res = await mcp.call_tool("rpki_roa_lookup", {"query": "AS13335"})
    data = res.structured_content
    assert [r["prefix"] for r in data["roas"]] == ["1.0.0.0/24"]
    assert data["error"].startswith("1 of 2 per-prefix RIPEstat lookups failed")
    assert "1.1.1.0/24: HTTP 503" in data["error"]


async def test_roa_lookup_by_asn_total_failure_is_not_an_empty_result(monkeypatch):
    monkeypatch.setattr(
        rpki, "ripestat_get", _fake_asn_scan({"1.0.0.0/24", "1.1.1.0/24"})
    )
    res = await mcp.call_tool("rpki_roa_lookup", {"query": "13335"})
    data = res.structured_content
    assert data["roas"] == []
    assert data["error"].startswith("2 of 2")


async def test_roa_lookup_by_asn_success_has_no_error(monkeypatch):
    monkeypatch.setattr(rpki, "ripestat_get", _fake_asn_scan(set()))
    res = await mcp.call_tool("rpki_roa_lookup", {"query": "13335"})
    data = res.structured_content
    assert data["total"] == 2
    assert data["error"] is None
