"""B3/B4 controlled credential ablation v2 (not a latency benchmark).

B3: authenticated identity/environment/static anchor + online revocation.
B4: identical credential checks + production BSigner/EvidenceVerifier.
The historical four-variant script/results are archived; this run does NOT
re-measure B1/B2 or establish chain superiority over independent signatures.
"""
import argparse
import copy
import hashlib
import hmac
import json
import platform
import secrets
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.bsigner import BSigner, BehaviorEvent
from core.governance import EvidenceVerifier, EvidenceRejected


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class TokenContext:
    did: str
    node_id: str
    container_id: str


class RevocationRegistry:
    def __init__(self):
        self.revoked = set()

    def revoke(self, did):
        self.revoked.add(did)


def issue_credential(ctx, signer, issuer_key):
    payload = dict(asdict(ctx), status="active", exp=int(time.time()) + 3600,
                   chain_anchor=signer.get_h0().hex(),
                   public_key=signer.get_public_key_bytes().hex())
    return {"payload": payload,
            "signature": hmac.new(issuer_key, canonical(payload), hashlib.sha256).hexdigest()}


class CredentialVerifier:
    """Trusted provisioning is out-of-band; only B4 consumes per-event evidence.

B3 checks a static anchor, not historical event continuity. Neither variant
claims observation truth, durable replay protection across restart, or execution.
"""
    def __init__(self, variant, ctx, signer, issuer_key, registry):
        if variant not in ("B3", "B4"):
            raise ValueError("Unknown variant")
        self.variant, self.ctx = variant, ctx
        self.issuer_key, self.registry = issuer_key, registry
        self.evidence = EvidenceVerifier(ctx.did, signer.get_public_key_bytes(), signer.get_h0())
        self.anchor = signer.get_h0().hex()

    def snapshot(self):
        return {"next_seq": self.evidence.next_seq, "head": self.evidence.head.hex()}

    def verify(self, token, ctx, event, package):
        try:
            token = copy.deepcopy(token)
            payload = token["payload"]
            expected = hmac.new(self.issuer_key, canonical(payload), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, token["signature"]):
                return False, "credential_signature"
            if payload["did"] != self.ctx.did or ctx.did != self.ctx.did:
                return False, "identity_mismatch"
            if (ctx.node_id != self.ctx.node_id or ctx.container_id != self.ctx.container_id
                    or payload["node_id"] != ctx.node_id or payload["container_id"] != ctx.container_id):
                return False, "environment_mismatch"
            if payload["did"] in self.registry.revoked or payload["status"] == "revoked":
                return False, "revoked"
            if payload["exp"] <= time.time():
                return False, "expired"
            if (payload["chain_anchor"] != self.anchor
                    or payload["public_key"] != self.evidence.public_key.hex()):
                return False, "provisioning_mismatch"
            if self.variant == "B4":
                self.evidence.accept(event, package)
            return True, "accepted"
        except EvidenceRejected as exc:
            return False, str(exc)
        except (KeyError, TypeError, ValueError, AttributeError):
            return False, "malformed_input"


def fixture(sequence_id, length=5):
    ctx = TokenContext("agent-" + str(sequence_id), "node-1", "container-1")
    signer = BSigner(ctx.did, ctx.node_id, ctx.container_id)
    key = secrets.token_bytes(32)
    token = issue_credential(ctx, signer, key)
    pairs = []
    for seq in range(length):
        event = BehaviorEvent("read", "/fixture/item-" + str(seq),
                              json.dumps({"sequence_id": sequence_id}), sequence_id * 100 + seq)
        package = signer.verify_and_sign(event, signer.generate_channel_mac(event, seq), seq)
        pairs.append((event, package))
    return ctx, signer, key, token, pairs


SCENARIOS = ("valid", "replay", "event_tamper", "signature_tamper",
             "cross_container", "post_revocation", "credential_tamper")


def run_sequence(sequence_id, scenario, variant, data):
    ctx, signer, key, token, pairs = data
    registry = RevocationRegistry()
    verifier = CredentialVerifier(variant, ctx, signer, key, registry)
    records = []

    def submit(kind, pair, credential=token, context=ctx):
        before = verifier.snapshot()
        accepted, reason = verifier.verify(credential, context, *pair)
        after = verifier.snapshot()
        event, pkg = pair
        records.append({"kind": kind, "event": asdict(event),
                        "package": {"h_curr": pkg.h_curr.hex(), "seq": pkg.seq,
                                    "sigma": pkg.sigma.hex(), "timestamp": pkg.timestamp,
                                    "version": pkg.version},
                        "accepted": accepted, "reason": reason,
                        "state_before": before, "state_after": after})

    for pair in pairs[:2]:
        submit("legitimate", pair)
    if scenario == "replay":
        submit("attack", pairs[0])
    elif scenario == "event_tamper":
        submit("attack", (replace(pairs[2][0], target_resource="/fixture/modified"), pairs[2][1]))
    elif scenario == "signature_tamper":
        pkg = pairs[2][1]
        submit("attack", (pairs[2][0], replace(pkg, sigma=bytes([pkg.sigma[0] ^ 1]) + pkg.sigma[1:])))
    elif scenario == "cross_container":
        submit("attack", pairs[2], context=replace(ctx, container_id="other-container"))
    elif scenario == "credential_tamper":
        bad = copy.deepcopy(token)
        bad["payload"]["chain_anchor"] = "00" * 32
        submit("attack", pairs[2], credential=bad)
    elif scenario == "post_revocation":
        registry.revoke(ctx.did)
        submit("attack", pairs[2])
    elif scenario != "valid":
        raise ValueError(scenario)
    if scenario != "post_revocation":
        for pair in pairs[2:]:
            submit("legitimate", pair)
    return {"sequence_id": sequence_id, "scenario": scenario, "variant": variant,
            "public_key": signer.get_public_key_bytes().hex(), "anchor": signer.get_h0().hex(),
            "records": records}


def summarize(rows):
    summary = []
    for variant in ("B3", "B4"):
        for scenario in SCENARIOS:
            group = [r for r in rows if r["variant"] == variant and r["scenario"] == scenario]
            records = [x for row in group for x in row["records"]]
            attacks = [x for x in records if x["kind"] == "attack"]
            good = [x for x in records if x["kind"] == "legitimate"]
            summary.append({"variant": variant, "scenario": scenario, "sequences": len(group),
                            "legitimate_total": len(good), "legitimate_accepted": sum(x["accepted"] for x in good),
                            "attack_total": len(attacks), "attack_rejected": sum(not x["accepted"] for x in attacks),
                            "rejected_state_unchanged": all(x["state_before"] == x["state_after"] for x in records if not x["accepted"]),
                            "reasons": dict(Counter(x["reason"] for x in attacks))})
    return summary


def run_experiment(output_dir=None, sequences=10):
    if sequences < 1:
        raise ValueError("sequences must be positive")
    output = Path(output_dir) if output_dir else ROOT / "results" / ("credential_v2_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    for seq_id in range(sequences):
        data = fixture(seq_id)
        for scenario in SCENARIOS:
            for variant in ("B3", "B4"):
                rows.append(run_sequence(seq_id, scenario, variant, data))
    raw = output / "trials.jsonl"
    raw.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    summary = summarize(rows)
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    import cryptography
    metadata = {"experiment": "credential-ablation-v2", "utc": datetime.now(timezone.utc).isoformat(),
                "python": sys.version, "platform": platform.platform(), "cryptography": cryptography.__version__,
                "sequences": sequences, "packets_per_sequence": 5, "scenarios": SCENARIOS,
                "scope": "Local functional validation; no eBPF, LLM or enforcement; B1/B2 not rerun",
                "provisioning": "Trusted issuer key/public key/anchor; B3 static anchor; B4 exact next seq",
                "randomness": "Fresh OS-generated keys and anchor seed; no performance claim",
                "source_sha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in
                                  ("rq3/dct_vs_jwt.py", "core/bsigner.py", "core/governance.py")},
                "raw_sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(output), "summary": summary}, indent=2))
    return summary


def run_dct_ablation(output_dir=None):
    return run_experiment(output_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir")
    parser.add_argument("--sequences", type=int, default=10)
    args = parser.parse_args()
    run_experiment(args.output_dir, args.sequences)
