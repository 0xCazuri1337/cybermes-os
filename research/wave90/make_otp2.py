import json, os
# manually pick SANS + OWASP quotes for otp margin
otp=json.load(open('research/wave90/candidates/otp.json'))
sans=otp[2]; owasp=otp[0]
sans_q=sans['candidates'][9]
owasp_q=owasp['candidates'][28]
print(sans_q)
print(owasp_q)
B="Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply."
item={
 "item_key":"otp.variant.sms_otp_sim_swap_takeover",
 "kind":"variant",
 "claim":"SMS OTP SIM swap takeover is an OTP variant where an attacker SIM swaps the victim phone number and intercepts the SMS one-time code to authenticate as the victim.",
 "body":"Mechanism: SMS OTP sends a one-time code by text to the registered phone number, so an attacker who SIM swaps that number intercepts the SMS OTP code and uses it to authenticate as the victim. "+B,
 "disproof":"Refuted when a SIM swap does not allow code interception and the service requires an authenticator app OTP instead of SMS, with SMS codes expiring after one use.",
 "sources":[
  {"url":sans['url'],"quote":sans_q,"source_type":"writeup","host":"www.sans.org"},
  {"url":owasp['url'],"quote":owasp_q,"source_type":"writeup","host":"cheatsheetseries.owasp.org"}
 ]
}
os.makedirs('research/wave90/new',exist_ok=True)
p='research/wave90/new/otp2.json'
json.dump({"items":[item]}, open(p,'w',encoding='utf-8'), indent=1, ensure_ascii=False)
print(p)
