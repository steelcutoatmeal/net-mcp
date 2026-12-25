"""Tests for DNSSEC status derivation (no network)."""

from __future__ import annotations

from types import SimpleNamespace

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver
import dns.rrset

from net_mcp.server import mcp
from net_mcp.tools.dns import _dnssec_from_response


def _rrset(rdtype):
    return SimpleNamespace(rdtype=rdtype)


def test_dnssec_signed_and_validated():
    resp = SimpleNamespace(
        answer=[_rrset(dns.rdatatype.A), _rrset(dns.rdatatype.RRSIG)],
        flags=dns.flags.AD,
    )
    status = _dnssec_from_response(resp)
    assert status.enabled is True
    assert status.valid is True


def test_dnssec_signed_but_not_validated():
    resp = SimpleNamespace(
        answer=[_rrset(dns.rdatatype.A), _rrset(dns.rdatatype.RRSIG)],
        flags=0,
    )
    status = _dnssec_from_response(resp)
    assert status.enabled is True
    assert status.valid is False


def test_dnssec_not_enabled():
    resp = SimpleNamespace(answer=[_rrset(dns.rdatatype.A)], flags=0)
    status = _dnssec_from_response(resp)
    assert status.enabled is False
    assert status.valid is None


def test_dns_trace_result_dropped_unused_query_type():
    # record_type was accepted but never used; the field was removed to avoid
    # misleading the model that it influences the delegation trace.
    from net_mcp.models import DNSTraceResult

    assert "query_type" not in DNSTraceResult.model_fields


def _raise(exc):
    def fake(*a, **k):
        raise exc

    return fake


async def test_dns_lookup_unreachable_resolver_returns_error(monkeypatch):
    # Both the query and the CD-bit retry time out. This used to crash with
    # UnboundLocalError instead of returning a result.
    monkeypatch.setattr(
        dns.resolver.Resolver, "resolve", _raise(dns.exception.Timeout("timed out"))
    )
    monkeypatch.setattr(dns.query, "udp", _raise(dns.exception.Timeout("timed out")))

    res = await mcp.call_tool(
        "dns_lookup", {"name": "example.com", "resolver": "192.0.2.1"}
    )
    data = res.structured_content
    assert data["records"] == []
    assert data["error"].startswith("Lookup via 192.0.2.1 failed")
    assert "Timeout" in data["dnssec"]["detail"]


async def test_dns_lookup_dnssec_failure_keeps_records_without_error(monkeypatch):
    # SERVFAIL, but the CD-bit retry resolves: a DNSSEC failure, not a dead resolver.
    monkeypatch.setattr(
        dns.resolver.Resolver, "resolve", _raise(dns.resolver.NoNameservers())
    )

    def fake_udp(request, *a, **k):
        response = dns.message.make_response(request)
        response.answer.append(
            dns.rrset.from_text("example.com.", 60, "IN", "A", "192.0.2.10")
        )
        return response

    monkeypatch.setattr(dns.query, "udp", fake_udp)

    res = await mcp.call_tool("dns_lookup", {"name": "example.com"})
    data = res.structured_content
    assert [r["value"] for r in data["records"]] == ["192.0.2.10"]
    assert data["dnssec"]["valid"] is False
    assert data["error"] is None
