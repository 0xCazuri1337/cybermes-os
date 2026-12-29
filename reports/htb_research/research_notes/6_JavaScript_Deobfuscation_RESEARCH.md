# HTB Academy Module: 6 JavaScript Deobfuscation

**Source:** 6_JavaScript_Deobfuscation.txt
**Size:** 26955 chars

## Techniques
- Welcome to the JavaScript Deobfuscation module!
- Code deobfuscation is an important skill to learn if we want to be skilled in code analysis and
- reverse engineering. During red/blue team exercises, we often come across obfuscated
- code that wants to hide certain functionalities, like malware that utilizes obfuscated
- locate JavaScript code within it. Once we do that, we will learn what obfuscation is, how it is
- done, and where it is used and follow that by learning how to deobfuscate such code. Once
- the code is deobfuscated, we will attempt to understand its general usage to replicate its
- Intro to Code Obfuscation
- How to Deobfuscate JavaScript code
- How to decode encoded messages
- The reason behind this is code obfuscation. What is it? How is it done? Where is it used?
- Code Obfuscation
- Before we start learning about deobfuscation, we must first learn about code
- obfuscation. Without understanding how code is obfuscated, we may not be able to
- successfully deobfuscate the code, especially if it was obfuscated using a custom
- obfuscator.
- What is obfuscation
- Obfuscation is a technique used to make a script more difficult to read by humans but allows
- This is usually achieved automatically by using an obfuscation tool, which takes code as an
- For example, code obfuscators often turn the code into a dictionary of all of the words and
- simple JavaScript code being obfuscated:
- executed in cleartext. This is why obfuscation is very often used with JavaScript.
- There are many reasons why developers may consider obfuscating their code. One common
- The most common usage of obfuscation, however, is for malicious actions. It is common for
- attackers and malicious actors to obfuscate their malicious scripts to prevent Intrusion
- learn how to obfuscate a simple JavaScript code and attempt running it before and after
- obfuscation to note any differences.
- Basic Obfuscation
- Code obfuscation is usually not done manually, as there are many tools for various
- languages that do automated code obfuscation. Many online tools can be found to do so,

## Tools
- POST request to /serial.php. In this section, we will attempt to do the same using cURL to
- send a POST request to /serial.php. To learn more about cURL and web requests, you
- cURL
- cURL is a powerful command-line tool used in Linux distributions, macOS, and even the
- curl http://SERVER_IP:PORT/
- curl -s http://SERVER_IP:PORT/ -X POST
- curl -s http://SERVER_IP:PORT/ -X POST -d "param1=sample"
- Now that we know how to use cURL to send basic POST requests, in the next section, we
- curl http://SERVER_IP:PORT/serial.php -X POST -d "param1=sample"

## Payloads
- JavaScript code to retrieve its main payload. Without understanding what this code is doing,
- eval(function (p, a, c, k, e, d) { e = function (c) { '...SNIP...
- eval(function(p,a,c,k,e,d){e=function(c){return
- {p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('5.4(\'3 2
- Encoding to Base64, as seen below:
- ());}};_0x14f83b(++_0x1ec6e5);}(_0x1ec6,0xb4));var
- be used unless for an obvious reason, like bypassing web filters or restrictions.
- eval(function (p, a, c, k, e, d) { e = function (c) { return
- POST request to /serial.php. In this section, we will attempt to do the same using cURL to
- send a POST request to /serial.php. To learn more about cURL and web requests, you
- cURL is a powerful command-line tool used in Linux distributions, macOS, and even the
- latest Windows PowerShell versions. We can request any website by simply providing its
- curl http://SERVER_IP:PORT/
- curl -s http://SERVER_IP:PORT/ -X POST
- curl -s http://SERVER_IP:PORT/ -X POST -d "param1=sample"
- Now that we know how to use cURL to send basic POST requests, in the next section, we
- curl http://SERVER_IP:PORT/serial.php -X POST -d "param1=sample"
- base64
- Base64
- base64 encoding is usually used to reduce the use of special characters, as any characters
- encoded in base64 would be represented in alpha-numeric characters, in addition to + and
- / only. Regardless of the input, even if it is in binary format, the resulting base64 encoded
- Spotting Base64
- base64 encoded strings are easily spotted since they only contain alpha-numeric
- characters. However, the most distinctive feature of base64 is its padding using =
- characters. The length of base64 encoded strings has to be in a multiple of 4. If the resulting
- Base64 Encode
- To encode any text into base64 in Linux, we can echo it and pipe it with ' |' to base64:
- echo https://www.hackthebox.eu/ | base64
- Base64 Decode

## Methodology
- First, let us test running this code in cleartext, to see it work in action. We can go to
- Now, let us obfuscate our line of code to make it more obscure and difficult to read. First, we
- deobfuscation process and give inaccurate results.
- Next, we see that xhr.open is used with "POST" and URL. We can Google this function
- First, we uncovered the HTML source code of the webpage and located the JavaScript
- Then, we learned about various ways to obfuscate JavaScript code.
- Next, we went through the deobfuscated code and analyzed its main function
- Finally, we learned about various methods to encode and decode strings

## Mitigations
- How to decode encoded messages
- reason is to hide the original code and its functions to prevent it from being reused or copied
- authentication or encryption to prevent attacks on vulnerabilities that may be found within the
- It must be noted that doing authentication or encryption on the client-side
- attackers and malicious actors to obfuscate their malicious scripts to prevent Intrusion
- Detection and Prevention systems from detecting their scripts. In the next section, we will
- There are many other JavaScript obfuscators, like JJ Encode or AA Encode. However, such
- can understand, once the code becomes more obfuscated and encoded, it would become
- JavaScript Deobfuscation and Reverse Engineering, you can check out the Secure Coding
- be encoded:
- very often find obfuscated code containing encoded text blocks that get decoded upon
- encoded in base64 would be represented in alpha-numeric characters, in addition to + and
- / only. Regardless of the input, even if it is in binary format, the resulting base64 encoded
- base64 encoded strings are easily spotted since they only contain alpha-numeric
- characters. The length of base64 encoded strings has to be in a multiple of 4. If the resulting
- Base64 Encode
- To encode any text into base64 in Linux, we can echo it and pipe it with ' |' to base64:
- If we want to decode any base64 encoded string, we can use base64 -d, as follows:
- Another common encoding method is hex encoding, which encodes each character into its
- Any string encoded in hex would be comprised of hex characters only, which are 16
- characters only: 0-9 and a-f. That makes spotting hex encoded strings just as easy as
- spotting base64 encoded strings.
- Hex Encode
- To encode any string into hex in Linux, we can use the xxd -p command:
- To decode a hex encoded string, we can use the xxd -p -r command:
- Rot13 Encode
- Another option to encode/decode rot13 would be using an online tool, like rot13.
- Try the encoded strings above with Cipher Identifier, to see if it can correctly identify the
- Other than encoding, many obfuscation tools utilize encryption, which is encoding a string
- Finally, we learned about various methods to encode and decode strings

