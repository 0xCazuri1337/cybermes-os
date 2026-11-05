import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply."
build("otp",[
 ("sms_otp_intercept_variant","variant",
  "SMS OTP interception is an OTP variant where an SMS one-time code sent to a phone can be intercepted or SIM swapped and used to authenticate.",
  "Mechanism: SMS OTP sends a one-time code by text to a phone, so an attacker who intercepts that SMS or swaps the SIM can use the code to authenticate. "+B,
  "Refuted when SMS OTP codes cannot be used after SIM swap and the service requires an authenticator app code instead of SMS.",
  ["otp","sms","one-time"]),
])
