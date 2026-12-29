# HTB Academy Module: 7 Cross-Site Scripting (XSS)

**Source:** 7_Cross-Site_Scripting_(XSS).txt
**Size:** 57172 chars

## Techniques
- We use this payload as it is a very easy-to-spot method to know when our XSS payload has
- (especially when security bypasses are required), we can still find open-source tools that can
- Brute XSS, and XSSer. We can try XSS Strike by cloning it to our VM with git clone:
- The most basic method of looking for XSS vulnerabilities is manually testing various XSS
- after a single quote) or are designed to evade certain security measures (like sanitization
- advanced approach to XSS discovery, and it is not part of the scope of this module.
- The most reliable method of detecting XSS vulnerabilities is manual code review, which
- applications. These are also advanced techniques that are out of the scope of this module.
- Now that we understand the different types of XSS and various methods of discovering XSS
- <form role="form" action="index.php" method="GET" id='urlform'>
- Tip: We will notice that the email must match an email format, even if we try manipulating the
- sanitization can be easily bypassed by sending custom GET or POST requests. Luckily,
- means that we have to encode any special characters into their HTML codes, which is
- which would encode certain special characters into their HTML codes (e.g. < into &lt), so
- import encode from 'html-entities';
- encode('<'); // -> '&lt;'
- Once we ensure that all user input is validated, sanitized, and encoded on output, we should
- using such XSS prevention techniques. Even after all of this is done, we should practice all
- offensive and defensive techniques, we should reach a reliable level of security against

## Tools
- Almost all Web Application Vulnerability Scanners (like Nessus, Burp Pro, or ZAP) have
- git clone https://github.com/s0md3v/XSStrike.git
- cd XSStrike
- python xsstrike.py
- XSStrike v3.1.4
- python xsstrike.py -u "http://SERVER_IP:PORT/index.php?task=test"

## Payloads
- overflow in Chrome), they can utilize an XSS vulnerability to execute a JavaScript exploit on
- actively exploited for the past two decades. A well-known XSS example is the Samy Worm,
- which was a browser-based worm that exploited a stored XSS vulnerability in the social
- message itself also contained the same JavaScript payload to re-post the same message
- message posted on their pages. Even though this specific payload did not do any actual
- exploiting a binary vulnerability in user's web browsers (which was more common in web
- TweetDeck dashboard. This vulnerability was exploited to create a self-retweeting tweet in
- exploited. Even Google's search engine page had multiple XSS vulnerabilities in its search
- internet, once reported an XSS Vulnerability that was being actively exploited to steal user
- our injected XSS payload gets stored in the back-end database and retrieved upon visiting
- be easily removable, and the payload may need removing from the back-end database.
- XSS Testing Payloads
- We can test whether the page is vulnerable to XSS with the following basic XSS payload:
- <script>alert(window.origin)</script>
- We use this payload as it is a very easy-to-spot method to know when our XSS payload has
- executed on, directly after we input our payload or when we refresh the page:
- since our payload executed successfully. We can confirm this further by looking at the page
- should see our payload in the page source:
- As some modern browsers may block the alert() JavaScript function in specific locations,
- it may be handy to know a few other basic XSS payloads to verify the existence of XSS. One
- such XSS payload is <plaintext>, which will stop rendering the HTML code that comes
- after it and display it as plaintext. Another easy-to-spot payload is <script>print()
- browsers. Try using these payloads to see how each works. You may use the reset button to
- remove any current payloads.
- To see whether the payload is persistent and stored on the back-end, we can refresh the
- page will trigger the XSS payload and get the same alert.
- cases, we may attempt using XSS payloads to see whether they execute. However, as these
- be vulnerable to XSS. We can try the same XSS payload we used in the previous section
- Since our payload is wrapped with a <script> tag, it does not get rendered by the browser,
- confirm that the error message includes our XSS payload:

## Methodology
- Persistent) XSS processed by the backend server, but without being stored (e.g.,
- directly shown in the browser and is completely processed on the
- processed by the back-end server, and DOM-based XSS, which is completely processed on
- tab. Then, we can put our test payload again and click Add to send it:
- DOM XSS is completely processed on the client-side through JavaScript. DOM XSS occurs
- which means that this is a client-side parameter that is completely processed on the
- browser. This indicates that the input is being processed at the client-side through JavaScript
- So, we must run the XSS Discovery process we previously learned to find a working XSS
- Next, we should prepare our XSS code and test it on the vulnerable form. To write HTML
- Finally, we come to the part where we steal the login credentials when the victim attempts to
- Finally, we can use this cookie on the login.php page to access the victim's account. To do
- reveal the Storage bar in the Developer Tools. Then, we can click on the + button on the
- Finally, we should always ensure that we never use user input directly within certain HTML

## Mitigations
- sanitization to "write" JavaScript code to the page and execute it on the client side, leading
- properly sanitize user input, a malicious user can inject extra JavaScript code in an input
- detecting, remediating, and proactively preventing these types of vulnerabilities.
- seriously, and a good amount of effort should be put towards detecting and preventing them.
- As we can see, our input was displayed on the page. If no sanitization or filtering was
- sanitization on it. In that case, the alert should pop up with the URL of the page it is being
- returned to us without being filtered or sanitized. There are many cases in which our entire
- test as part of the error message. If our input was not filtered or sanitized, the page might
- We see that the input parameter in the URL is using a hashtag # for the item we added,
- the page. If the Sink function does not properly sanitize the user input, it would be
- If a Sink function writes the exact input without any sanitization (like the above functions),
- and no other means of sanitization were used, then we know that the page should be
- So, we can see that we can control the input, and the output is not being sanitized, so this
- [+] WAF Status: Offline
- after a single quote) or are designed to evade certain security measures (like sanitization
- Still, if you are interested in learning them, the Secure Coding 101: JavaScript and the
- HTTP request parameters, as it seems to be validated on both the front-end and the back-
- skip the password field, as passwords are usually hashed and not usually shown in cleartext.
- XSS Prevention
- The most important aspect of preventing XSS vulnerabilities is proper input sanitization and
- validation on both the front and back end. In addition to that, other security measures can be
- taken to help prevent XSS attacks.
- from, it is essential to sanitize and validate the user input on the front-end using JavaScript.
- Input Validation
- function validateEmail(email) {
- whether it matches the Regex validation of an email format.
- Input Sanitization
- In addition to input validation, we should always ensure that we do not allow any input with
- let clean = DOMPurify.sanitize( dirty );
- This will escape any special characters with a backslash \, which should help ensure that a

