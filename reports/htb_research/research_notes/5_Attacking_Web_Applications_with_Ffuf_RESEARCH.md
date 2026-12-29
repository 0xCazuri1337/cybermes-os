# HTB Academy Module: 5 Attacking Web Applications with Ffuf

**Source:** 5_Attacking_Web_Applications_with_Ffuf.txt
**Size:** 36983 chars

## Techniques
- There are many tools and methods to utilize for directory and parameter fuzzing/brute-
- forcing. In this module we will mainly focus on the ffuf tool for web fuzzing, as it is one of the
- most common and reliable tools available for web fuzzing.
- Fuzzing for directories
- Fuzzing for files and extensions
- Fuzzing for PHP parameters
- Fuzzing for parameter values
- Tools such as ffuf provide us with a handy automated way to fuzz the web application's
- Web Fuzzing
- We will start by learning the basics of using ffuf to fuzz websites for directories. We run
- us to more pages. So, it looks like our only option is to ' fuzz' the website.
- Fuzzing
- The term fuzzing refers to a testing technique that sends various types of user input to a
- certain interface to study how it would react. If we were fuzzing for SQL injection
- would react. If we were fuzzing for a buffer overflow, we would be sending long strings and
- fuzzing to see if the webserver would accept them. This is done because web servers do not
- This is the basic idea behind web fuzzing for pages and directories. Still, we cannot do this
- type of fuzzing. Some of the most commonly used wordlists can be found under the GitHub
- SecLists repository, which categorizes wordlists under various types of fuzzing, even
- including commonly used passwords, which we'll later utilize for Password Brute Forcing.
- fuzzing is another commonly used wordlist called directory-list-2.3, and it is available
- Directory Fuzzing
- Now that we understand the concept of Web Fuzzing and know our wordlist, we should be
- -X HTTP method to use (default: GET)
- -recursion Scan recursively. Only FUZZ keyword is supported, and
- Fuzz file paths from wordlist.txt, match all responses but filter out
- ffuf -w wordlist.txt -u https://example.org/FUZZ -mc all -fs 42 -c -v
- for the URL. We can assign a wordlist to a keyword to refer to it where we want to fuzz. For
- example, we can pick our wordlist and assign the keyword FUZZ to it by adding :FUZZ after
- small.txt:FUZZ

## Tools
- Welcome to the Attacking Web Applications with Ffuf module!
- forcing. In this module we will mainly focus on the ffuf tool for web fuzzing, as it is one of the
- Tools such as ffuf provide us with a handy automated way to fuzz the web application's
- We will start by learning the basics of using ffuf to fuzz websites for directories. We run
- use the following in ffuf to get rid of these lines with the -ic flag.
- ready to start using ffuf to find website directories.
- Ffuf
- Ffuf is pre-installed on your PwnBox instance. If you want to use it on your own machine,
- you can either use " apt install ffuf -y" or download it and use it from its GitHub Repo.
- As a new user of this tool, we will start by issuing the ffuf -h command to see how the
- ffuf -h
- curl functionality.
- ffuf -w wordlist.txt -u https://example.org/FUZZ -mc all -fs 42 -c -v
- ffuf -w /opt/useful/seclists/Discovery/Web-Content/directory-list-2.3-
- ffuf -w <SNIP> -u http://SERVER_IP:PORT/FUZZ
- We see that ffuf tested for almost 90k URLs in less than 10 seconds. This speed may vary
- depending on your internet speed and ping if you used ffuf on your machine, but it should
- We now understand the basic use of ffuf through the utilization of wordlists and keywords.
- practical, though. So, we will again utilize ffuf to fuzz the extension, similar to how we
- ffuf -w /opt/useful/seclists/Discovery/Web-Content/web-extensions.txt:FUZZ
- We will now use the same concept of keywords we've been using with ffuf, use .php as
- In ffuf, we can enable recursive scanning with the -recursion flag, and we can specify
- identified (like /login/user, it will not fuzz them for pages). When using recursion in ffuf,
- In this section, we will learn how to use ffuf to identify sub-domains (i.e., *.website.com)
- us use ffuf and place the FUZZ keyword in the place of sub-domains, and see if we get
- ffuf -w /opt/useful/seclists/Discovery/DNS/subdomains-top1million-
- /etc/hosts file, we only added the main domain, so when ffuf is looking for other sub-
- So far, we have not been using any filtering to our ffuf, and the results are automatically
- rest. However, as we saw in our previous run of ffuf, we can get many responses with
- Ffuf provides the option to match or filter out a specific HTTP code, response size, or

## Payloads
- certain interface to study how it would react. If we were fuzzing for SQL injection
- curl functionality.
- curl http://admin.academy.htb:PORT/admin/admin.php -X POST -d 'id=key' -H

## Methodology
- Next, as we want to be fuzzing for web directories, we can place the FUZZ keyword where
- Next, we will learn how to locate pages.
- Finally, we will also add the flag -v to output the full URLs. Otherwise, it may be difficult to
- Finally, you should do some fuzzing on pages you identify to see if any of them has any

## Mitigations
- Such parameters tend to be less tested and less secured, so it is important to test such
- urlencoded". So, we can set that in "ffuf" with "-H 'Content-Type: application/x-www-form-
- urlencoded'".
- 'FUZZ=key' -H 'Content-Type: application/x-www-form-urlencoded' -fs xxx
- :: Header : Content-Type: application/x-www-form-urlencoded
- 'Content-Type: application/x-www-form-urlencoded'
- POST -d 'id=FUZZ' -H 'Content-Type: application/x-www-form-urlencoded' -fs

