# HTB Academy Module: 11 File Upload Attacks

**Source:** 11_File_Upload_Attacks.txt
**Size:** 65524 chars

## Techniques
- may be able to bypass them and still reach arbitrary file uploads to perform our attacks.
- enumerate the system easily and further exploit the network. It may also be possible to
- A Web Shell provides us with an easy method to interact with the back-end server by
- One easy method to determine what language runs the web application is to visit the
- we can use a tool like Burp Intruder for fuzzing the file extension using a Web Extensions
- wordlist, as we will see in upcoming sections. This method may not always be accurate,
- Several other techniques may help identify the technologies running the web application, like
- arsenal, though it is always better to know alternative manual methods to identify the web
- framework, like the earlier method we discussed.
- to enumerate the back-end server for further exploitation. Try a few other web shells from
- interactive method for sending commands and retrieving their output. It could be the only
- reasons. In these cases, we may need to use advanced techniques to bypass these security
- to bypass certain restrictions in place. We can do so as follows for PHP:
- interactive method for controlling the compromised server, they may not always work, and
- However, as the file format validation is happening on the client-side, we can easily bypass it
- As mentioned earlier, to bypass these protections, we can either modify the upload
- request to the back-end server, or we can manipulate the front-end code to
- Another method to bypass client-side validations is through manipulating the front-end code.
- bypass the client-side validation, so it should be enough for this purpose.
- Once we upload our web shell using either of the above methods and then refresh the page,
- methods for applying local changes to the source, like the use of overrides in Chrome.
- validation controls on the front-end (i.e., client-side), which made it trivial to bypass these
- the back-end server, where attackers cannot directly manipulate it.
- attacker can utilize multiple techniques to bypass them and reach PHP file uploads.
- and discuss several methods to bypass it.
- Let's start by trying one of the client-side bypasses we learned in the previous section to
- However, this validation method has a major flaw. It is not comprehensive, as many
- php with a mixed-case (e.g. pHp), which may bypass the blacklist as well, and should still
- So, let's try to exploit this weakness to bypass the blacklist and upload a PHP file.
- Fuzzing Extensions

## Tools
- we can use a tool like Burp Intruder for fuzzing the file extension using a Web Extensions
- We may also run web scanners to identify the web framework, like Burp/ZAP scanners or
- Let's start by examining a normal request through Burp. When we select an image, we see
- If we capture the upload request with Burp, we see the following request being sent by the
- we may use the upload functionality to upload any file type without needing to utilize Burp to
- Burp, replace the file content and filename with our PHP script's, and forward the request:
- we will download and use the above PHP list. Then, from Burp History, we can locate our
- With this custom wordlist, we can run a fuzzing scan with Burp Intruder, similar to the
- through Burp Intruder, to see which types are allowed. However, the message tells us that
- wget
- vulnerabilities (e.g., LFI/XXE) to find where the uploaded files are by reading the web
- grants access to files owned by the users (i.e., avoid IDOR/LFI vulnerabilities) and that the

## Payloads
- may be able to exploit the file upload feature to perform malicious activities, like executing
- may be able to bypass them and still reach arbitrary file uploads to perform our attacks.
- enumerate the system easily and further exploit the network. It may also be possible to
- to exploit the file upload functionality if certain security protections were missing from the
- end server and test whether we can use this to exploit the back-end server. Many kinds of
- scripts can help us exploit web applications through arbitrary file upload, most commonly a
- exploitation would also be different, as our uploaded files may not be directly routable or
- exploit the web application and gain remote control over the back-end server.
- To do so, we will write <?php echo "Hello HTB";?> to test.php, and try uploading it to
- In the next section, we will see how to exploit this vulnerability to execute code on the back-
- Upload Exploitation
- The final step in exploiting this web application is to upload the malicious script in the same
- to enumerate the back-end server for further exploitation. Try a few other web shells from
- For example, with PHP web applications, we can use the system() function that executes
- <?php system($_REQUEST['cmd']); ?>
- applications, we can pass the cmd parameter with request('cmd') to the eval() function,
- by the web shell (e.g. system()), or due to a Web Application Firewall, among other
- reasons. In these cases, we may need to use advanced techniques to bypass these security
- Next, we can start a netcat listener on our machine (with the above port), upload our script
- nc -lvnp OUR_PORT
- exploitation. The same concept can be used for other web frameworks and languages, with
- to bypass certain restrictions in place. We can do so as follows for PHP:
- Payload size: 3033 bytes
- Once our reverse.php script is generated, we can once again start a netcat listener on
- reverse shell payloads with the -p flag and specify the output language with the -f flag.
- However, as the file format validation is happening on the client-side, we can easily bypass it
- As mentioned earlier, to bypass these protections, we can either modify the upload
- Another method to bypass client-side validations is through manipulating the front-end code.
- bypass the client-side validation, so it should be enough for this purpose.
- validation controls on the front-end (i.e., client-side), which made it trivial to bypass these

## Methodology
- Finally, a file upload vulnerability is not only caused by writing insecure functions but is also
- Finally, let's see how we can receive reverse shells through the vulnerable upload
- Next, we can start a netcat listener on our machine (with the above port), upload our script
- As these functions are being completely processed within our web browser, we have
- complete control over them. So, we can modify these scripts or disable them entirely. Then,
- we will download and use the above PHP list. Then, from Burp History, we can locate our
- Finally, we can Load the PHP extensions list from above in the Payloads tab under
- saw in the previous section. Then, we can test executing a command, which should confirm
- Finally, let's discuss another method of bypassing a whitelist validation test through
- Finally, XSS attacks can also be carried with SVG images, along with several other attacks.
- processed, and we should get the info of ( /etc/passwd) printed on the page or shown in
- Finally, many file upload vulnerabilities may lead to a Denial of Service (DOS) attack on
- get executed or processed if the uploaded file name is displayed (i.e., reflected) on the page.
- Finally, we may utilize the Windows 8.3 Filename Convention to overwrite existing files or
- attacks that can be used with file upload functionalities. Any automatic processing that
- Finally, the following are a few other tips we should consider for our web applications:

## Mitigations
- server. If the user input and uploaded files are not correctly filtered and validated, attackers
- risk caused by insecure file upload.
- The most common reason behind file upload vulnerabilities is weak file validation and
- verification, which may not be well secured to prevent unwanted file types or could be
- Many web developers employ various types of tests to validate the extension or content of
- the uploaded file. However, as we will see in this module, if these filters are not secure, we
- Finally, a file upload vulnerability is not only caused by writing insecure functions but is also
- end of the module, we will go through various tips and practices to secure our web
- recommendations to prevent file upload vulnerabilities that we may miss.
- Absent Validation
- have any form of validation filters on the uploaded files, allowing the upload of any
- validation whatsoever on the back-end. Now, we can click the Download button, and
- not work. This may be due to the web server preventing the use of some functions utilized
- mitigations, but this is outside the scope of this module.
- firewall on the back-end network that prevents outgoing connections or if the web server
- Client-Side Validation
- Many web applications only rely on front-end JavaScript code to validate the selected file
- However, as the file format validation is happening on the client-side, we can easily bypass it
- by directly interacting with the server, skipping the front-end validations altogether. We may
- also modify the front-end code through our browser's dev tools to disable any validation in
- This indicates some form of file type validation, so we cannot just upload a web shell through
- the upload form as we did in the previous section. Luckily, all validation appears to be
- validations.
- validations on the back-end, we should be able to upload any file type.
- disable these type validations.
- the front-end type validation restrictions. If the back-end server does not validate the
- Disabling Front-end Validation
- Another method to bypass client-side validations is through manipulating the front-end code.
- JavaScript code whenever we select a file, which appears to be doing the file type validation.
- this function from the HTML code since its primary use appears to be file type validation, and

