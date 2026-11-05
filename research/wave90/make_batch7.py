import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply."
build("path_traversal",[
 ("dotdot_encoding_variant","variant",
  "Path traversal double encoding is a variant where doubly URL-encoded dot segments bypass a filter and reach a parent directory file.",
  "Mechanism: path traversal filters that decode once miss doubly encoded dot segments, so a double-encoded traversal reaches the parent directory file. "+B,
  "Refuted when doubly encoded traversal is decoded twice by the filter and rejected, with no parent directory file returned.",
  ["traversal","encoding"]),
])
build("cmd",[
 ("blind_cmd_test","test",
  "Blind command injection is proved by a command that produces no response output but causes a measurable time delay or DNS callback from the server.",
  "Mechanism: blind command injection executes a command whose output is not returned, so a time delay or DNS callback from the server proves execution. "+B,
  "Refuted when the injected command produces no delay, no callback, and the response is identical to the baseline.",
  ["blind","command injection"]),
])
build("file_upload",[
 ("double_extension_variant","variant",
  "File upload double extension is a variant where a file with a double extension such as .php.jpg is stored and executed as a script by the server.",
  "Mechanism: a double extension file upload stores the file with both extensions, so the server executes it as the inner script extension. "+B,
  "Refuted when the double extension file is stored with a safe extension only and requesting it returns the file as data, not executed.",
  ["extension","upload"]),
])
build("open_redirect",[
 ("param_redirect_test","test",
  "Open redirect via parameter is proved by supplying an external URL in a redirect parameter and observing a 302 to that external URL.",
  "Mechanism: open redirect parameters that are not validated return a redirect to the supplied URL, so an external URL in the parameter returns a 302 to that host. "+B,
  "Refuted when an external URL in the parameter returns a redirect only to a same-site path or an error, with no external redirect.",
  ["redirect","open redirect"]),
])
build("authn",[
 ("default_password_test","test",
  "Default password authentication is proved by logging in with a factory default password and receiving an authenticated session.",
  "Mechanism: default passwords are known factory credentials, so logging in with a default password and receiving a session proves default password authentication. "+B,
  "Refuted when the default password is rejected and the account requires a changed password before any session.",
  ["default password","authentication"]),
])
build("idor",[
 ("uuid_idor_variant","variant",
  "IDOR via UUID guessing is a variant where a predictable UUID for another user object allows accessing that object by changing the UUID in the request.",
  "Mechanism: IDOR with a predictable UUID lets an attacker change the UUID in the request to another user object and receive that object. "+B,
  "Refuted when changing the UUID to another user object returns 403 and no object data for that UUID.",
  ["uuid","idor"]),
])
