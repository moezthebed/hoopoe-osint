"""The case as a STIX 2.1 bundle, so tools such as OpenCTI and MISP can import it.

The same case always gives the same identifiers, so importing a later run updates objects instead of
adding copies. Phone numbers are left out, because STIX has no standard object for them.
"""

from __future__ import annotations

import ipaddress
import json
import uuid

from . import store

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")      # fixed by the STIX 2.1 standard
OWN_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/moezthebed/hoopoe-osint")
SURE = {"High": 85, "Medium": 50, "Low": 15}                            # STIX's own High, Medium and Low values
_TLP_EXTENSION = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
_TLP = {"CLEAR": "94868c89-83c2-464b-929b-a1a8aa3c8487", "GREEN": "bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        "AMBER": "55d920b0-5e8b-4f79-9ee9-91f868d9b421", "AMBER+STRICT": "939a9414-2ddd-4d32-a0cd-375ea402b003",
        "RED": "e828b379-4e03-4974-9ac4-e53a884c97c1"}


def _moment(value: str) -> str:
    return value[:19] + ".000Z"


def _thing(kind: str, **fields) -> dict:
    """An observable. The standard derives its identifier from its own fields."""
    name = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(SCO_NAMESPACE, name)}", **fields}


def _observable(kind: str, value: str) -> dict | None:
    if kind == "domain":
        return _thing("domain-name", value=value)
    if kind == "host":
        return _thing("ipv6-addr" if ipaddress.ip_address(value).version == 6 else "ipv4-addr", value=value)
    if kind == "email":
        return _thing("email-addr", value=value)
    if kind == "username":
        return _thing("user-account", account_login=value)
    return None


def bundle(result: dict, *, tlp: str) -> dict:
    case, evidence = result["case"], {x["evidence"]: x for x in result["evidence"]}
    mark = {"type": "marking-definition", "spec_version": "2.1", "id": f"marking-definition--{_TLP[tlp]}", "created": "2022-10-01T00:00:00.000Z",
            "name": f"TLP:{tlp}", "extensions": {_TLP_EXTENSION: {"extension_type": "property-extension", "tlp_2_0": tlp.lower()}}}
    times = {"created": _moment(case["created_at"]), "modified": _moment(result["updated"])}
    maker = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid5(OWN_NAMESPACE, 'hoopoe')}", "created": "2026-12-28T00:00:00.000Z",
             "modified": "2026-12-28T00:00:00.000Z", "name": "Hoopoe", "identity_class": "system"}
    objects: dict[str, dict] = {}

    def keep(item: dict | None) -> str:
        assert item is not None
        objects.setdefault(item["id"], {**item, "object_marking_refs": [mark["id"]]})
        return item["id"]

    def made(kind: str, key: str, /, **fields) -> str:
        number = uuid.uuid5(OWN_NAMESPACE, f"{case['case_id']}|{kind}|{key}")
        return keep({"type": kind, "spec_version": "2.1", "id": f"{kind}--{number}", "created_by_ref": maker["id"], **times, **fields})

    def join(source: str, word: str, target: str, sure: str, why: str) -> None:
        made("relationship", f"{source}|{word}|{target}", relationship_type=word, source_ref=source, target_ref=target, confidence=SURE[sure], description=why)

    for item in case["targets"]:
        if (thing := _observable(item["kind"], item["value"])):
            keep(thing)
    for f in result["facts"]:
        subject = _observable(f["kind"], f["target"])
        if subject is None:
            continue
        here = keep(subject)
        if f["fact"] == "ip":
            join(here, "resolves-to", keep(_observable("host", f["value"])), f["confidence"], f["basis"])
        elif f["fact"] == "hostname" and f["value"] != f["target"]:
            join(here, "related-to", keep(_observable("domain", f["value"])), f["confidence"], f"Name seen for this target: {f['basis']}")
        elif f["fact"] == "lookalike":
            join(here, "related-to", keep(_observable("domain", f["value"])), "Low", "Looks similar and is registered. Not known to be harmful.")
        elif f["fact"] == "vulnerability":
            hole = made("vulnerability", f["value"], name=f["value"], external_references=[{"source_name": "cve", "external_id": f["value"]}])
            join(here, "related-to", hole, "Low", "Matched from a software version. Not tested.")
        elif f["fact"] == "account":
            site = str(f["detail"].get("site", ""))
            account = _thing("user-account", account_login=f["target"], account_type=site.lower().replace(" ", "-"))
            join(here, "related-to", keep({**account, "display_name": f"{f['target']} on {site}"}), f["confidence"], f["basis"])
    for f in result["findings"]:
        subject = _observable(next((x["kind"] for x in result["facts"] if x["target"] == f["target"]), ""), f["target"])
        if subject is None or (f["judgement"] and f["judgement"]["verdict"] == "dismissed"):
            continue
        proof = [{"source_name": f"hoopoe {n}", "description": f"{evidence[n]['source']}, collected {evidence[n]['at']}",
                  **({"url": evidence[n]["cite"], "hashes": {"SHA-256": evidence[n]["sha256"]}} if evidence[n]["cite"] else {})}
                 for n in f["evidence"][:20] if n in evidence]
        made("note", f["id"], abstract=f["title"], content=f"{f['why']} What to do: {f['action']} Confidence: {f['confidence'].lower()} ({f['basis']}).",
             confidence=SURE[f["confidence"]], labels=[f"severity:{f['severity']}", f["rule"]], object_refs=[keep(subject)],
             **({"external_references": proof} if proof else {}))
    if objects:
        names = ", ".join(t["value"] for t in case["targets"] if t["kind"] != "phone")
        made("report", "report", name=f"Hoopoe: {names}"[:250], report_types=["observed-data"], published=times["modified"],
             description=f"Purpose: {case['purpose']}", object_refs=sorted(objects))
    everything = [mark, maker, *objects.values()]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(OWN_NAMESPACE, case['case_id'] + '|' + store.sha256(store.canonical_json(everything)))}",
            "objects": everything}
