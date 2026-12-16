"""Narrow Repo32/Repo36-pattern OpenSSL verification adapter; fixture keys only."""
import shutil,subprocess,tempfile
from pathlib import Path
ALGORITHMS={"Ed25519","ECDSA-P256-SHA256"}
class OpenSSLProvider:
 def __init__(self,executable=None,timeout=5,fixture_root=None):
  self.executable=executable or shutil.which("openssl");self.timeout=timeout
  self.fixture_root=Path(fixture_root).resolve() if fixture_root else None
 def inventory(self):
  if not self.executable:return {"available":False,"reason":"OpenSSL CLI absent"}
  try:
   r=subprocess.run([self.executable,"version"],capture_output=True,text=True,timeout=self.timeout,check=False)
   return {"available":r.returncode==0,"version":r.stdout.strip(),"production_assurance":False}
  except Exception as e:return {"available":False,"reason":type(e).__name__}
 def verify(self,algorithm,public_key,message,signature):
  if algorithm not in ALGORITHMS:return {"valid":False,"status":"BLOCK","reason":"algorithm not allowlisted","production_assurance":False}
  if not self.executable:return {"valid":False,"status":"NOT_VERIFIED","reason":"OpenSSL unavailable","production_assurance":False}
  pub=Path(public_key).resolve()
  if self.fixture_root is None or not pub.is_relative_to(self.fixture_root) or not pub.is_file():
   return {"valid":False,"status":"BLOCK","reason":"public key outside configured synthetic fixture root","production_assurance":False}
  try:
   with tempfile.TemporaryDirectory(prefix="repo40-verify-") as td:
    d=Path(td);m=d/"message.bin";s=d/"signature.bin";m.write_bytes(message);s.write_bytes(signature)
    if algorithm=="Ed25519":args=["pkeyutl","-verify","-pubin","-inkey",str(pub),"-rawin","-in",str(m),"-sigfile",str(s)]
    else:args=["dgst","-sha256","-verify",str(pub),"-signature",str(s),str(m)]
    r=subprocess.run([self.executable,*args],capture_output=True,timeout=self.timeout,check=False)
    ok=r.returncode==0
    return {"valid":ok,"status":"PASS_SYNTHETIC_CRYPTO" if ok else "BLOCK",
     "reason":"signature verified" if ok else "signature verification failed","provider":"OpenSSL","production_assurance":False}
  except Exception as e:return {"valid":False,"status":"NOT_VERIFIED","reason":type(e).__name__,"production_assurance":False}
