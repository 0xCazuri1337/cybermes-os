# HTB Academy Module: 14 Broken Authentication

**Source:** 14_Broken_Authentication.txt
**Size:** 35660 chars

## Techniques
- major difference between it and authentication is vital to approach this module with the
- The most widespread authentication method in web applications is login forms, where
- methods and techniques against login forms to bypass authentication and gain unauthorized
- Common Authentication Methods
- Information technology systems can implement different authentication methods. Typically,
- does. This includes biometric factors such as fingerprints, facial patterns, and voice
- Password ID card Fingerprint
- Single-factor authentication relies solely on a single methods. For instance, password
- authentication method.
- methods. For instance, if a web application requires a password and a time-based one-time
- methods discussed in the previous section.
- method suffers from reliance on static personal information that can be potentially obtained,
- guessed, or brute-forced.
- methods based on physical possession, such as hardware tokens or smart cards, are
- biometric data, such as a fingerprint or facial scan, to gain access.
- we can enumerate valid usernames and use them for further attacks on authentication. This
- username. While this functionality can be used to enumerate all users on the platform, it is
- narrow the scope of a brute-force attack or carry out targeted attacks (leveraging OSINT)
- against support employees or users. Also, a common password could be easily sprayed
- harvesting usernames are crawling a web application or using public information, such as
- net-10-million-usernames.txt to enumerate valid users with ffuf. We can specify the
- FUZZ in the username to fuzz valid users. Finally, we can filter out invalid users by removing
- attempting to brute-force the user's password, as we will discuss in the following section.
- to enumerate valid usernames, we might also be able to enumerate valid usernames via
- that case, we might be able to measure a difference in the response time and enumerate
- Brute-Forcing Passwords
- to-remember password, attackers may be able to guess or brute-force it.
- While password brute-forcing is not the focus of this module (it is covered in more detail in
- brute-forcing a password-based login form, as it is one of the most common examples of
- Passwords remain one of the most common online authentication methods, yet they are

## Tools
- net-10-million-usernames.txt to enumerate valid users with ffuf. We can specify the
- "Invalid username", therefore, we can use this information to build our ffuf command to
- ffuf -w ./custom_wordlist.txt -u http://172.17.0.2/index.php -X POST -H
- check out the Cracking Passwords with Hashcat and Password Attacks modules. Further
- We will use ffuf to brute-force all possible reset tokens. First, we need to create a wordlist
- wordlist in ffuf to brute-force all active reset-tokens:
- We can set up the corresponding ffuf command from this request to brute-force the
- ffuf -w ./city_wordlist.txt -u http://pwreset.htb/security_question.php -X
- 302 to 200. To do this, enable Intercept in Burp. Afterward, browse to the /admin.php

## Payloads
- authentication is implemented securely. This module will focus on various exploitation
- methods and techniques against login forms to bypass authentication and gain unauthorized
- exploiting weaknesses in knowledge-based authentication systems through various means,
- Let us exploit this difference in error messages returned and use SecLists's wordlist xato-
- bypassing the rate limit entirely. This
- Authentication Bypass via Direct Access
- showcase vulnerabilities that allow for the complete bypassing of authentication
- The most straightforward way of bypassing authentication checks is to request the protected
- Authentication Bypass via Parameter
- vulnerabilities might lead to authentication and authorization bypasses, allowing for privilege
- bypass authentication entirely by accessing the URL /admin.php?user_id=183 directly:
- base64-encoded data:
- with the data. We can forge our own session token by manipulating the data and base64-
- like plain encoding. Improper handling of cryptographic algorithms or injection of user-

## Methodology
- Authentication is defined as "The process of verifying a claim that a system entity or system
- the process of confirming an entity's identity, ensuring they are who they claim to be. On the
- FUZZ in the username to fuzz valid users. Finally, we can filter out invalid users by removing
- However, first, let us intercept the login request to know the names of the POST parameters
- password reset process as soon as possible. If you did not request a
- We will use ffuf to brute-force all possible reset tokens. First, we need to create a wordlist
- Assuming that there are users currently in the process of resetting their passwords, we can
- with the security response. Finally, we can reset the user's password:
- process is essential. Resetting an account's password is a sensitive process where minor
- endpoint in the web browser. Next, right-click on the request and select Do intercept >
- While this session token might seem random at first, a simple analysis reveals that it is

## Mitigations
- authentication is implemented securely. This module will focus on various exploitation
- On the other hand, multi-factor authentication (MFA) involves multiple authentication
- for authentication. In the particular case when exactly two factors are required, MFA is
- commonly referred to as 2-factor authentication (2FA).
- inherently more secure. This is because physical items are more difficult for attackers to
- "Content-Type: application/x-www-form-urlencoded" -d
- check out the Cracking Passwords with Hashcat and Password Attacks modules. Further
- Brute-Forcing 2FA Codes
- Two-factor authentication (2FA) provides an additional layer of security to protect user
- Attacking Two-Factor Authentication (2FA)
- One of the most common 2FA implementations relies on the user's password and a time-
- responses containing the Invalid 2FA Code error message:
- As we can see, we get many hits. That is because our session successfully passed the 2FA
- a specified time frame, rate limiting helps maintain stability and ensures fair usage of
- When an attacker conducts a brute-force attack and hits the rate limit, the attack will be
- thwarted. A rate limit typically increments the response time iteratively until a brute-force
- A rate limit should only be enforced on an attacker, not regular users, to prevent DoS
- scenarios. Many rate limit implementation rely on the IP address to identify the
- middlebox, not the attacker. Thus, some rate limits rely on HTTP headers such as X-
- bypassing the rate limit entirely. This
- Additionally, tools and browser extensions to solve CAPTCHAs automatically are rising.
- Many open-source CAPTCHA solvers can be found. In particular, the rise of AI-driven tools
- provides CAPTCHA-solving capabilities by utilizing powerful image recognition or voice
- account. However, even if a web application utilizes rate limiting and CAPTCHAs, business
- POST -H "Content-Type: application/x-www-form-urlencoded" -b
- Content-Type: application/x-www-form-urlencoded
- To prevent this vulnerability, keeping a consistent state during the entire password reset
- To prevent the protected information from being returned in the body of the redirect
- This type of vulnerability is closely related to authorization issues such as Insecure Direct
- base64-encoded data:

