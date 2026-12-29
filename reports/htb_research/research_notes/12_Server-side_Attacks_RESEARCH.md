# HTB Academy Module: 12 Server-side Attacks

**Source:** 12_Server-side_Attacks.txt
**Size:** 38050 chars

## Techniques
- Server-Side Request Forgery (SSRF) is a vulnerability where an attacker can manipulate a
- Successful exploitation of SSRF can enable an attacker to access internal systems, bypass
- vulnerability that arises when an attacker can manipulate XSLT transformations performed
- attacker might be able to cause even further undesired behavior by manipulating the URL
- attacker might use this in the exploitation of SSRF vulnerabilities to bypass WAFs,
- For more details on advanced SSRF exploitation techniques, such as filter bypasses and
- DNS rebinding, check out the Modern Web Exploitation Techniques module.
- We can use the SSRF vulnerability to conduct a port scan of the system to enumerate
- However, we can access and enumerate the domain through the SSRF vulnerability. For
- instance, we can conduct a directory brute-force attack to enumerate additional endpoints
- form-urlencoded" -d "dateserver=http://dateserver.htb/FUZZ.php&date=2024-
- * FUZZ: admin
- * FUZZ: availability
- As seen a few sections ago, we can manipulate the URL scheme to provoke further
- Content-Type: application/x-www-form-urlencoded
- We need to URL-encode all special characters to construct a valid gopher URL from this. In
- particular, spaces ( %20) and newlines ( %0D%0A) must be URL-encoded. Afterward, we
- www-form-urlencoded%0D%0A%0D%0Aadminpw%3Dadmin
- our URL within the HTTP POST parameter dateserver, which itself is URL-encoded, we
- need to URL-encode the entire URL again to ensure the correct format of the URL after the
- urlencoded%250D%250A%250D%250Aadminpw%253Dadmin&date=2024-01-01
- prevention and mitigation techniques.
- Technique: render

## Tools
- After checking the availability of a date, we can observe the following request in Burp:
- using ffuf. To do so, let us first determine the web server's response when we access a
- ffuf -w /opt/SecLists/Discovery/Web-Content/raft-small-words.txt -u
- Local File Inclusion (LFI)
- source code. For more details about exploiting LFI vulnerabilities, check out the File

## Payloads
- Successful exploitation of SSRF can enable an attacker to access internal systems, bypass
- Server-Side Template Injection (SSTI)
- Server-Side Includes (SSI) Injection
- attacker can inject commands into the SSI directives, Server-Side Includes (SSI) Injection
- can occur. SSI injection can lead to data leakage or even remote code execution.
- XSLT Server-Side Injection
- XSLT (Extensible Stylesheet Language Transformations) server-side injection is a
- dynamically. In the context of XSLT server-side injection, attackers exploit weaknesses in
- scheme. For instance, the following URL schemes are commonly used in the exploitation of
- attacker might use this in the exploitation of SSRF vulnerabilities to bypass WAFs,
- use this in the exploitation of SSRF vulnerabilities to read local files on the web server
- might use this in the exploitation of SSRF vulnerabilities to send HTTP POST requests
- with arbitrary payloads or communicate with other services such as SMTP servers or
- For more details on advanced SSRF exploitation techniques, such as filter bypasses and
- DNS rebinding, check out the Modern Web Exploitation Techniques module.
- from the response to our SSRF payload. If we supply a port that we assume is closed (such
- source code. For more details about exploiting LFI vulnerabilities, check out the File
- usage: gopherus.py [-h] [--exploit EXPLOIT]
- --exploit EXPLOIT mysql, postgresql, fastcgi, redis, smtp, zabbix,
- URL that we can use in our SSRF exploitation:
- python2.7 gopherus.py --exploit smtp
- such, all of the exploitation vectors discussed in the previous sections are unavailable to us
- SSRF vulnerabilities is generally significantly lower due to the severely restricted exploitation
- and setting up a netcat listener:
- nc -lnvp 8000
- Exploiting Blind SSRF
- Exploiting blind SSRF vulnerabilities is generally severely limited compared to non-blind
- After discussing identifying and exploiting SSRF vulnerabilities, we will dive into SSRF
- As the name suggests, Server-side Template Injection (SSTI) occurs when an attacker can
- Server-side Template Injection

## Methodology
- particularly bad at first, depending on the web application's configuration, SSRF
- Our specified bytes are sent to the target when the web application processes this URL.
- process, enabling an attacker to take over the server completely.
- application uses, as the exploitation process highly depends on the concrete template
- The process of identifying an SSTI vulnerability is similar to the process of identifying any
- we will use the more modern SSTImap to aid the SSTI exploitation process. We can run it
- measures to prevent the takeover of the web server. This process can include hardening the
- before output generation by the XSLT processor. This enables an attacker to inject additional
- XSL elements into the XSL data, which the XSLT processor will execute during output
- processing. In that case, it might suffer from XSLT injection if our name is inserted without
- sanitization before XSLT processing. To confirm that, let us try to inject a broken XML tag to
- We can try to infer some basic information about the XSLT processor in use by injecting the
- If an XSLT processor supports PHP functions, we can call a PHP function that executes a
- prevented by ensuring that user input is not inserted into XSL data before processing by the
- XSLT processor. However, if the output should reflect values provided by the user, user-
- provided data might be required to be added to the XSL document before processing. In this

## Mitigations
- attacker might use this in the exploitation of SSRF vulnerabilities to bypass WAFs,
- form-urlencoded" -d "dateserver=http://dateserver.htb/FUZZ.php&date=2024-
- Content-Type: application/x-www-form-urlencoded
- We need to URL-encode all special characters to construct a valid gopher URL from this. In
- particular, spaces ( %20) and newlines ( %0D%0A) must be URL-encoded. Afterward, we
- www-form-urlencoded%0D%0A%0D%0Aadminpw%3Dadmin
- our URL within the HTTP POST parameter dateserver, which itself is URL-encoded, we
- need to URL-encode the entire URL again to ensure the correct format of the URL after the
- urlencoded%250D%250A%250D%250Aadminpw%253Dadmin&date=2024-01-01
- Preventing SSRF
- prevention and mitigation techniques.
- Prevention
- Mitigations and countermeasures against SSRF vulnerabilities can be implemented at the
- based on user input, proper security measures to prevent SSRF scenarios are crucial.
- The remote origin data is fetched from should be checked against a whitelist to prevent an
- whitelist prevents an attacker from making unintended requests to internal
- restricted to prevent attackers from supplying arbitrary protocols.
- securely if provided as values to the rendering function. That is because template engines
- SSTI Tools of the Trade & Preventing SSTI
- Furthermore, we will briefly explore how to prevent these vulnerabilities.
- To prevent SSTI vulnerabilities, we must ensure that user input is never fed into the call to
- measures to prevent the takeover of the web server. This process can include hardening the
- sanitization before XSLT processing. To confirm that, let us try to inject a broken XML tag to
- Preventing XSLT Injection
- sections, we will conclude this module by discussing how to prevent them.
- prevented by ensuring that user input is not inserted into XSL data before processing by the
- case, it is essential to implement proper sanitization and input validation to avoid XSLT

