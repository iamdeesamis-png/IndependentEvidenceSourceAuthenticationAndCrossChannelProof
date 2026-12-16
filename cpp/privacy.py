DENY={"name","full_name","email","phone","address","date_of_birth","government_id","ssn","passport","biometric","photo","document_image","password","token","secret","private_key","credential","identity"}
def errors(x,path="$"):
 out=[]
 if isinstance(x,dict):
  for k,v in x.items():
   z=str(k).lower()
   if z in DENY or any(t in z for t in ("_name","email","phone","address","birth","ssn","passport","credential","password","secret","private_key","biometric","identity_document")):out.append("PII_OR_SECRET_FIELD_FORBIDDEN:"+path+"."+str(k))
   out.extend(errors(v,path+"."+str(k)))
 elif isinstance(x,list):
  for i,v in enumerate(x):out.extend(errors(v,f"{path}[{i}]"))
 elif isinstance(x,str) and "@" in x:out.append("EMAIL_LIKE_VALUE_FORBIDDEN:"+path)
 return out
