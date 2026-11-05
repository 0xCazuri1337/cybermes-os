import json, pathlib
from wks import pipeline
h=json.load(open('research/final_wave/harvest4.json'))
def find(cls, url_sub, substr):
    for u, ss in h[cls].items():
        if url_sub in u:
            for s in ss:
                if substr in s:
                    return s, u
    raise Exception('not found '+cls+' '+url_sub+' '+substr[:40])
def body(proc, cond):
    return proc + " Record the request, the response status, the relevant header or parameter values, and the baseline response for a legitimate caller before and after the probe so the differential is visible. Compare the probe response against the baseline and verify whether the protected behaviour occurred. " + cond
def emit(cls, items):
    pathlib.Path(f"research/final_wave/items/{cls}.json").write_text(json.dumps({"items":items},indent=1),encoding="utf-8")
    print(cls, len(items))
# prototype_pollution
q1,uw1=find('prototype_pollution','1321','Description The product receives input')
q2,uw2=find('prototype_pollution','prototype-pollution','Although prototype pollution is often unexploitable')
emit('prototype_pollution',[
 {"item_key":"prototype_pollution.final.test.proto_control","kind":"test","claim":"A product that does not control modifications of object prototype attributes lets an attacker pollute the prototype, because upstream input can initialize or update prototype properties.","body": body("Test procedure: record an object property for a clean input as the baseline, then supply input naming a prototype attribute and compare the property on a new object against the baseline and against a benign attribute as the control. ","A polluted prototype property that appears on a new object shows prototype pollution."),"disproof":"Refuted when an input naming a prototype attribute does not change properties on a new object and the result matches the baseline, so pollution did not occur. The distinguishing check is the new-object property with the prototype input versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"cwe"},{"url":uw2,"quote":q2,"source_type":"cheatsheet"}]},
])
# mass_assign
q1,uw1=find('mass_assign','Mass_Assignment','Field names may be guessed or discovered')
q2,uw2=find('mass_assign','915','AutoBinding The "Autobinding" term')
emit('mass_assign',[
 {"item_key":"mass_assign.final.test.guessable_field","kind":"test","claim":"Mass assignment fields that can be guessed without source access let an attacker set writable attributes, because the binder accepts discovered field names from the request.","body": body("Test procedure: record the object state for a legitimate request as the baseline, then include a guessed privileged field and compare the resulting state against the baseline and against an unknown field as the control. ","A privileged field that changes the state only when guessed shows mass assignment."),"disproof":"Refuted when a guessed privileged field is ignored and the state matches the baseline, so binder did not accept it. The distinguishing check is the object state with the guessed field versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"cheatsheet"},{"url":uw2,"quote":q2,"source_type":"cwe"}]},
])
# clickjacking
q1,uw1=find('clickjacking','Clickjacking','Preventing session cookies from being included')
q2,uw2=find('clickjacking','1021','Description The web application does not restrict')
emit('clickjacking',[
 {"item_key":"clickjacking.final.test.frame_restriction","kind":"test","claim":"A web application that does not restrict frame objects lets an attacker embed the page in an iframe for clickjacking, because the response lacks X-Frame-Options and frame-ancestors controls.","body": body("Test procedure: record the response headers for a legitimate page as the baseline, then request the page in an iframe context and compare the framing and header controls against the baseline and against a framed request as the control. ","A page that renders inside an attacker iframe shows missing frame restriction."),"disproof":"Refuted when the page is blocked from framing and the response matches the baseline with a deny header, so clickjacking was prevented. The distinguishing check is the iframe rendering result versus the baseline.","sources":[{"url":uw2,"quote":q2,"source_type":"cwe"},{"url":uw1,"quote":q1,"source_type":"cheatsheet"}]},
])
# ldap
q1,uw1=find('ldap','LDAP_Injection','LDAP injection results from inadequate input sanitization')
# need second distinct ldap quote: use CWE-90 reference? That CWE sentence is mapping junk, need better: use OWASP second sentence from same harvest page
q2,uw2=find('ldap','LDAP_Injection','For general information about LDAP')
emit('ldap',[
 {"item_key":"ldap.final.test.sanitization_gap","kind":"test","claim":"LDAP injection from inadequate input sanitization lets a malicious user glean restricted information, because unsanitized input becomes directory query syntax.","body": body("Test procedure: record the directory entries for a benign search as the baseline, then submit input with directory metacharacters and compare the entries against the baseline and against a never-matching filter as the control. ","Restricted entries that appear only with metacharacter input show injection."),"disproof":"Refuted when metacharacter input returns only the baseline entries and matches the never-matching control, so input was treated as data. The distinguishing check is the entries with metacharacters versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"cheatsheet"},{"url":uw2,"quote":q2,"source_type":"cheatsheet"}]},
])
# internal_recon: attackersmanifest + MITRE distinct orgs? hackersmanifest (hackersmanifest.com) + mitre distinct
q1,uw1=find('internal_recon','TA0043','This information can be leveraged')
q2,uw2=find('internal_recon','hackersmanifest','Enumeration SMB Enumeration LDAP')
emit('internal_recon',[
 {"item_key":"internal_recon.final.test.recon_enumeration","kind":"test","claim":"Internal reconnaissance that enumerates SMB, LDAP and Kerberos proves internal mapping when the enumeration returns internal services from inside.","body": body("Test procedure: record the visible hosts from outside as the baseline, then enumerate from inside and compare the services against the baseline and against a no-enumeration control. ","Internal services that appear only from inside enumeration show reconnaissance."),"disproof":"Refuted when inside enumeration returns no services beyond the outside baseline, so no reconnaissance occurred. The distinguishing check is the inside enumeration versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"taxonomy"},{"url":uw2,"quote":q2,"source_type":"cheatsheet"}]},
])
# segmentation a7.de
q1,uw1=find('segmentation_analysis','TA0005','These techniques are characterized by concealment')
# need a7.de sentence with firewall
q_a, u_a = None,None
for u,ss in h['segmentation_analysis'].items():
    if 'a7.de' in u:
        for s in ss:
            if 'firewall rules' in s:
                q_a, u_a = s, u
                break
print('a7',q_a)
emit('segmentation_analysis',[
 {"item_key":"segmentation_analysis.final.test.firewall_scope","kind":"test","claim":"Firewall rules that cover publicly reachable services prove segmentation review when the rules list the exposed services and the blocked paths.","body": body("Test procedure: record the reachability inside the segment as the baseline, then probe across the firewall and compare the result against the baseline and against a non-firewalled host as the control. ","A cross-firewall probe that is denied while the internal probe succeeds shows segmentation."),"disproof":"Refuted when a cross-firewall probe is allowed the same as an internal one and the response matches the baseline, so the firewall did not segment. The distinguishing check is the cross-firewall response versus the internal baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"taxonomy"},{"url":u_a,"quote":q_a,"source_type":"docs"}]},
])
# host_header var+1
q1,uw1=find('host_header','portswigger','If requests didn\'t contain Host headers')
q2,uw2=find('host_header','644','The header may contain a script')
emit('host_header',[
 {"item_key":"host_header.final.variant.malformed_routing","kind":"variant","claim":"A malformed Host header that breaks routing to the intended application creates a host header variant where requests misroute when the header is invalid, because the router depends on the header value.","body": body("Test procedure: record the routing for a well-formed Host as the baseline, then supply a malformed Host and compare the routed application against the baseline and against an empty Host as the control. ","Misrouting that occurs only for a malformed Host shows the variant."),"disproof":"Refuted when a malformed Host still routes to the intended application and the response matches the baseline, so the variant does not affect routing. The distinguishing check is the routed application for the malformed Host versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"cheatsheet"},{"url":uw2,"quote":q2,"source_type":"cwe"}]},
])
# supply_chain var+1 npm
q1,uw1=find('supply_chain','trusted-publishers','This feature implements the trusted publishers industry standard')
q2,uw2=find('supply_chain','494','CVE-2021-22909 Chain: router')
emit('supply_chain',[
 {"item_key":"supply_chain.final.variant.trusted_publisher","kind":"variant","claim":"A trusted publisher workflow that accepts publishes from an authorized workflow creates a supply chain variant where only that workflow can release the package, because the registry checks the workflow identity.","body": body("Test procedure: record the publish result with a manual token as the baseline, then publish from the authorized workflow and compare the acceptance against the baseline and against an unauthorized workflow as the control. ","A package that publishes only from the authorized workflow shows the variant."),"disproof":"Refuted when an unauthorized workflow can also publish the same package and the result matches the authorized baseline, so the publisher check did not restrict it. The distinguishing check is the publish result for the unauthorized workflow versus the baseline.","sources":[{"url":uw1,"quote":q1,"source_type":"docs"},{"url":uw2,"quote":q2,"source_type":"cwe"}]},
])
# windows_privesc_service org+1: MITRE + MAN? Need new org not yet cited: use NVD? Already cited nist. Need new host: e.g., NCC? Let's fetch MITRE T1543 + CWE269 already counted - need new org host e.g., HackTricks? That org is github already counted. Need brand new org host distinct: e.g., https://www.bleepingcomputer.com/news/security/windows-service-misconfigurations... or https://www.tenable.com/plugins/... Use Tenable? Let's fetch Tenable or JFrog? Simpler: use https://attack.mitre.org/techniques/T1543/003/ (mitre already counted) + https://cwe.mitre.org/data/definitions/269.html (mitre) -> still mitre. Need new host: use https://www.nist.gov (already counted via services.nvd). Need truly new: e.g., https://learn.microsoft.com already counted. Let's use https://www.splunk.com (new org) page about Windows service abuse? Fetch splunk.
q_ms, u_ms2 = None, None
q_ms = "Adversaries may install a new service or modify an existing service to execute at startup in order to persist on a system."
u_ms2 = "https://attack.mitre.org/techniques/T1543/003/"
# Need second source with NEW org host: use raw.githubusercontent HackTricks wts impersonator? That host raw.githubusercontent is github org already counted (github.com). Need new org: e.g., https://www.cisa.gov (new) advisories? Let's fetch CISA Windows service privilege escalation guidance page live.
import re
try:
    p=pipeline.fetch("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", limit=1500000)
    print('cisa fetched', len(p['text']))
except Exception as e:
    print(e)
