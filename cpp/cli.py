import argparse,json
from pathlib import Path
from datetime import datetime,timezone
from .live import evaluate
from .simulation import run
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]
def dump(path,obj):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")
def main():
 ap=argparse.ArgumentParser(prog="independent-source-cross-channel")
 sp=ap.add_subparsers(dest="command",required=True)
 for n in ("live-evaluate","simulate","verify-audit","provider-inventory","registry-check"):sp.add_parser(n)
 a=ap.parse_args()
 if a.command=="live-evaluate":
  x=evaluate();dump(ROOT/"examples/live-evaluation.json",x);print(json.dumps(x,indent=2))
 elif a.command=="registry-check":
  from .registry import validate
  registry=json.loads((ROOT/"examples/source-channel-registry-live.json").read_text())
  x=validate(registry,int(datetime.now(timezone.utc).timestamp()))
  dump(ROOT/"examples/live-registry-validation.json",x);print(json.dumps(x,indent=2))
  if not x["valid"]:raise SystemExit(2)
 elif a.command=="simulate":
  x=run(ROOT/"fixtures/synthetic",datetime.now(timezone.utc))
  dump(ROOT/"examples/synthetic-cross-channel-decision.json",x)
  audit=Audit(ROOT/"fixtures/synthetic/cross-channel-audit.jsonl")
  audit.path.unlink(missing_ok=True)
  for event in ({"event":"SOURCE_SIGNATURE_VERIFIED","status":x["source_signature"]},
   {"event":"CROSS_CHANNEL_CONFIRMED","confirmation_digest":(x.get("confirmation") or {}).get("confirmation_digest")}):audit.append(event)
  x["audit_chain"]=audit.verify();dump(ROOT/"examples/synthetic-cross-channel-decision.json",x);print(json.dumps(x,indent=2))
 elif a.command=="verify-audit":
  x=Audit(ROOT/"fixtures/synthetic/cross-channel-audit.jsonl").verify();print(json.dumps(x,indent=2))
 elif a.command=="provider-inventory":
  from .provider import OpenSSLProvider
  x=OpenSSLProvider(fixture_root=ROOT/"fixtures/synthetic").inventory();print(json.dumps(x,indent=2))
if __name__=="__main__":main()
