import json
from pathlib import Path
from .canonical import canonical,digest
class Audit:
 def __init__(self,path):self.path=Path(path)
 def append(self,event):
  rows=self.path.read_text().splitlines() if self.path.exists() else []
  prev=json.loads(rows[-1])["digest"] if rows else "0"*64
  x={"sequence":len(rows)+1,"previous_digest":prev,"event":event};x["digest"]=digest(x)
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canonical(x).decode()+"\n")
  return x
 def verify(self):
  prev="0"*64;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   x=json.loads(line);d=x.pop("digest")
   if x.get("sequence")!=n+1 or x.get("previous_digest")!=prev or digest(x)!=d:raise ValueError("audit chain invalid")
   prev=d;n+=1
  return {"valid":True,"entries":n,"head":prev}
