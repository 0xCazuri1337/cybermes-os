import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the full request and response pair so the finding can be rechecked from the evidence alone. Compare the probe response against a baseline response for a legitimate caller. Boundary of the rule: if the probe response matches the baseline in every observable field, the described behaviour is not present on this target and the technique does not apply."
build("idor",[
 ("object_id_other_user_test","test",
  "Object ID from another user returns another user's data when the server accepts a client-supplied object identifier without verifying the caller owns that object.",
  "Mechanism: an object ID from another user is supplied in the request, the server returns that other user's data without an ownership check on the object identifier, and that returned data is the other user's sensitive data. "+B,
  "Refuted when an object ID from another user returns 403 and no other user's data is returned, identical to the baseline unauthorized response.",
  ["object","idor","user"]),
])
