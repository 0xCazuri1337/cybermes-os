# HTB Academy Module: 10 Command Injections

**Source:** 10_Command_Injections.txt
**Size:** 49873 chars

## Techniques
- query and manipulate it to change its intended purpose. This is why as more web
- injection methods.
- methods. Furthermore, Command Injection vulnerabilities are not unique to web applications
- command injection methods.
- The following section will discuss different methods of detecting and exploiting command
- injection methods. If the command output changes from the intended usual result, we have
- injection vulnerabilities because we may utilize various fuzzing methods or code reviews to
- Command Injection Methods
- Injection Injection URL-Encoded Executed Command
- command injections and discussed various injection methods we may utilize to exploit the
- as they can be very easily bypassed by sending custom HTTP requests directly to the back-
- Bypassing Front-End Validation
- The easiest method to customize the HTTP requests being sent to the back-end server is to
- should also URL-encode our payload to ensure it gets sent as we intend. We can do so by
- injections methods and many other topics.
- scope and various methods of injection detection and prevent various other attacks like SQL
- blacklisted command, or both. So, let us see how to bypass each.
- denied. Before we start our attempts at bypassing the filter, we should try to identify which
- Bypassing Space Filters
- There are numerous ways to detect injection attempts, and there are multiple methods to
- bypass these detections. We will be demonstrating the concept of detection and how
- bypassing works using Linux as an example. We will learn how to utilize these bypasses and
- go through various sources on the internet to discover other types of bypasses and learn
- Bypass Blacklisted Operators
- us start by discussing how to bypass a commonly blacklisted character - a space character.
- Bypass Blacklisted Spaces
- other filters to bypass. So, as we did before, let us only add the next character (which is a
- Using tabs (%09) instead of spaces is a technique that may work, as both Linux and
- As we can see, we successfully bypassed the space character filter by using a tab instead.
- Let us see another method of replacing space characters.

## Tools
- so, we can start Burp Suite or ZAP and configure Firefox to proxy the traffic through them.
- Burp POST Request
- request in Burp Suite, URL-encoding it, and then finally sending it:

## Payloads
- Intro to Command Injections
- A Command Injection vulnerability is among the most critical types of vulnerabilities. It allows
- able to inject a malicious payload to subvert the intended command and execute our
- What are Injections
- Injection vulnerabilities are considered the number 3 risk in OWASP's Top 10 Web App
- Risks, given their high impact and how common they are. Injection occurs when user-
- There are many types of injections found in web applications, depending on the type of web
- query being executed. The following are some of the most common types of injections:
- Injection Description
- OS Command Injection Occurs when user input is directly used as part of an
- Code Injection Occurs when user input is directly within a function that
- SQL Injections Occurs when user input is directly used as part of an
- Injection page.
- There are many other types of injections other than the above, like LDAP injection, NoSQL
- Injection, HTTP Header Injection, XPath Injection, IMAP Injection, ORM
- Injection, and others. Whenever user input is used within a query without being properly
- technologies are introduced to web applications, we will see new types of injections
- OS Command Injections
- When it comes to OS Command Injections, the user input we control must directly or
- For example, a web application written in PHP may use the exec, system, shell_exec,
- passthru, or popen functions to execute commands directly on the back-end server, each
- vulnerable to command injections:
- <?php
- system("touch /tmp/" . $_GET['filename'] . ".pdf");
- vulnerable to OS command injection. This flaw can be exploited to execute arbitrary system
- child_process.exec(`touch /tmp/${req.query.filename}.txt`);
- The above code is also vulnerable to a command injection vulnerability, as it uses the
- Both PHP and NodeJS web applications can be exploited using the same command
- injection methods.
- the same purposes and, if vulnerable, can be exploited using the same command injection

## Methodology
- and may then be used by the web application for document processing purposes. However,
- child_process.exec or child_process.spawn for the same purpose. The following
- child_process.exec(`touch /tmp/${req.query.filename}.txt`);
- The process of detecting basic OS Command Injection vulnerabilities is the same process
- First, let's try running the above command on our Linux VM to ensure it does run:
- Then, we can enable the proxy intercept feature, send a standard request from the web
- selecting the payload and then clicking [CTRL + U]. Finally, we can click Send to send our
- Finally, let us try the OR ( ||) injection operator. The OR operator only executes the second
- First, we'd have to get the reversed string of our command in our terminal, as follows:
- Then, we can execute the original command by reversing it back in a sub-shell ( $()), as
- encoding). Let's take base64 as an example. First, we'll encode the payload we want to
- We use the same technique with Windows as well. First, we need to base64 encode our
- Finally, we can decode the b64 string and execute it with a PowerShell sub-shell ( iex
- Finally, we can try running the obfuscated command on CMD, and we see that it indeed
- Finally, we should make sure that our back-end server is securely configured to reduce the

## Mitigations
- sanitized, it may be possible to escape the boundaries of the user input string to the parent
- touch command (without being sanitized or escaped first), the web application becomes
- filename parameter from the GET request as part of the command without sanitizing it first.
- but can also affect other binaries and thick clients if they pass unsanitized user input to a
- function without any sanitization.
- If our input is not sanitized and escaped before it is used with the ping command, we may
- Injection Injection URL-Encoded Executed Command
- yet we got an error message. This indicates that the user input validation is
- This appears to be an attempt at preventing us from sending malicious payloads by only
- to perform input validation on the front-end while not validating or
- sanitizing the input on the back-end. This occurs for various reasons, like having
- two different teams working on the front-end/back-end or trusting front-end validation to
- prevent malicious payloads.
- However, as we will see, front-end validations are usually not enough to prevent injections,
- Bypassing Front-End Validation
- should also URL-encode our payload to ensure it gets sent as we intend. We can do so by
- As we have seen in the previous section, even if developers attempt to secure the web
- application against injections, it may still be exploitable if it was not securely coded. Another
- type of injection mitigation is utilizing blacklisted characters and words on the back-end to
- layer on top of this is utilizing Web Application Firewalls (WAFs), which may have a broader
- scope and various methods of injection detection and prevent various other attacks like SQL
- Filter/WAF Detection
- mitigations up its sleeve. We can see that if we try the previous operators we tested, like (
- the field where the output is displayed, meaning that it was detected and prevented by the
- by a WAF.
- eventually be able to prevent them. Once we have a good grasp on how they work, we can
- how to mitigate them.
- Firewalls (WAFs), and basic evasion techniques may not necessarily work. We can utilize
- Encoded Commands
- time. This way, it is much less likely to be denied by a filter or a WAF. The command we

