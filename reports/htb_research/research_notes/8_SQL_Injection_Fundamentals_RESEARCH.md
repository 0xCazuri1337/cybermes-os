# HTB Academy Module: 8 SQL Injection Fundamentals

**Source:** 8_SQL_Injection_Fundamentals.txt
**Size:** 91696 chars

## Techniques
- common example of this is bypassing login without passing a valid pair of username and
- of being vulnerable to SQL injections through secure coding methods like user input
- variety of methods for communications.
- can be used for each approach. For example, the first table can store and display basic
- table to enumerate who bought those products and with what payment data.
- Non-relational Databases have a different method for injection, known as NoSQL injections.
- and PostgreSQL. In the coming sections, we'll discuss the real methods of injecting SQL
- query's logic. A basic example of this is bypassing web authentication, which we will
- Authentication Bypass
- Before we start subverting the web application's logic and attempting to bypass the
- Payload URL Encoded
- Note: In some cases, we may have to use the URL encoded version of the payload. An
- entered, to bypass the authentication. To do this, we can abuse the OR operator in our SQL
- Note: The payload we used above is one of many auth bypass payloads we can use to
- subvert the authentication logic. You can find a comprehensive list of SQLi auth bypass
- Auth Bypass with OR operator
- queries and end up with a working SQL query to bypass the login authentication process.
- sometimes URL encoded as (--+), as spaces in URLs are encoded as (+). To make it clear,
- comment within a browser, we can use '%23', which is an URL encoded (#) symbol.
- Auth Bypass with comments
- As we see, we were able to bypass the authentication, as the new modified query checks for
- So far, we have only been manipulating the original query to subvert the web application
- logic and bypass authentication, using the OR operator and comments. However, another
- columns selected by the server. There are two methods of detecting the number of columns:
- The other method is to attempt a Union injection with a different number of columns until we
- successfully get the results back. The first method always returns the results until we hit an
- error, while this method always gives an error until we get a success. We can start by
- We can use either method to determine the number of columns. Once we know the number
- In the next section, we will discuss how to enumerate the database and get data from other
- MySQL Fingerprinting

## Tools
- mysql> INSERT INTO logins(username, password) VALUES ('john', 'john123!'),
- | 3 | john | john123! | 2020-07-02 11:47:16 |
- | john | john123! |
- | 3 | john | change_password | 2020-07-02 11:47:16 |
- records where the username is NOT john:
- mysql> SELECT * FROM logins WHERE username != 'john';
- to john:
- mysql> SELECT * FROM logins WHERE username != 'john' AND id > 1;
- | 3 | john | john123! | 2020-07-03 12:03:57 |
- | john |

## Payloads
- known as SQL injection (SQLi).
- SQL injection refers to attacks against relational databases such as MySQL (whereas
- injections against non-relational databases, such as MongoDB, are NoSQL injection). This
- module will focus on MySQL to introduce SQL Injection concepts.
- SQL Injection (SQLi)
- Many types of injection vulnerabilities are possible within web applications, such as HTTP
- injection, code injection, and command injection. The most common example, however, is
- SQL injection. A SQL injection occurs when a malicious user attempts to pass input that
- There are many ways to accomplish this. To get a SQL injection to work, the attacker must
- A SQL injection can have a tremendous impact, especially if privileges on the back-end
- purposes. SQL injections cause many password and data breaches against websites, which
- Another use case of SQL injection is to subvert the intended web application logic. The most
- common example of this is bypassing login without passing a valid pair of username and
- SQL injections are usually caused by poorly coded web applications or poorly secured back-
- of being vulnerable to SQL injections through secure coding methods like user input
- Before we learn about SQL injections, we need to learn more about databases and
- Non-relational Databases have a different method for injection, known as NoSQL injections.
- SQL injections are completely different than NoSQL injections. NoSQL injections will be
- This module introduces SQL injection through MySQL, and it is crucial to learn more about
- MySQL and SQL to understand how SQL injections work and utilize them properly.
- Intro to SQL Injections
- SQL injections.
- cause a variety of issues, like SQL Injection vulnerabilities.
- What is an Injection?
- any injection attempts.
- Injection occurs when an application misinterprets user input as actual code rather than a
- JavaScript code or SQL in SQL Injections. Unless the user input is sanitized, it is very likely
- SQL Injection
- An SQL injection occurs when user-input is inputted into the SQL query string without
- The previous example of SQL injection would return an error:

## Methodology
- query or executing a completely new one. First, the attacker has to inject code outside the
- queries or using Union queries. Finally, to retrieve our new query's output, we have to
- First, we may retrieve secret/sensitive information that should not be visible to us, like user
- required by the DBMS. Finally, the application layer uses specific libraries and drivers based
- deletion, or updating of data. After processing, the DBMS returns any requested data or error
- However, when processing an integrated database, a concept is required to link one table to
- Finally, one of the most important properties is PRIMARY KEY, which we can use to uniquely
- Finally, We can use ALTER to change the name of any table and any of its fields or to delete
- Finally, we can drop a column using DROP:
- know that subtraction comes first, so it will first evaluate 3 - 2 to 1:
- Next, we have two comparison operations, > and !=. Both of these are of the same
- First, let us see how web applications use databases MySQL, in this case, to store and
- Then, the query's output will be stored in $result, and we can print it to the page or use it
- Finally, in some cases, we may not have direct access to the output whatsoever, so we may
- The AND operator will be evaluated first, and it will return false. Then, the OR operator
- queries and end up with a working SQL query to bypass the login authentication process.
- the UNION operator in a sample database. First, let us see the content of the ports table:
- Next, let us see the output of the ships tables:
- Next, let us try to sort by the second column, with the following payload:
- First, we have to determine which user we are within the database. While we do not
- Windows. Finally, if none of the above works, we can use server errors displayed to us and

## Mitigations
- basic case, this is done by injecting a single quote ( ') or a double quote ( ") to escape the
- Prevention
- SQL injections are usually caused by poorly coded web applications or poorly secured back-
- of being vulnerable to SQL injections through secure coding methods like user input
- sanitization and validation and proper back-end user privileges and control.
- authentication and permissions. This will prevent unauthorized
- a bad practice, as passwords should always be hashed/encrypted before storage.
- If we use user-input within an SQL query, and if not securely coded, it may
- sanitization.
- Sanitization refers to the removal of any special characters in user-input, in order to break
- JavaScript code or SQL in SQL Injections. Unless the user input is sanitized, it is very likely
- properly sanitizing or filtering the input. The previous example showed how user-input can be
- used within an SQL query, and it did not use any form of input sanitization:
- similar to SHOW DATABASES;. However, as there is no sanitization, in this case, we can add
- Notice how we added a single quote (') after "1", in order to escape the bounds of the user-
- As we can see from the syntax highlighting, we can escape the original query's bounds and
- If the condition evaluates to true, the admin record is returned, and our login is validated.
- Payload URL Encoded
- Note: In some cases, we may have to use the URL encoded version of the payload. An
- sometimes URL encoded as (--+), as spaces in URLs are encoded as (+). To make it clear,
- comment within a browser, we can use '%23', which is an URL encoded (#) symbol.
- The above query ensures that the user's id is always greater than 1, which will prevent
- anyone from logging in as admin. Additionally, we also see that the password was hashed
- before being used in the query. This will prevent us from injecting through the password field
- because the input is changed to a hash.
- information such as password hashes and an API key.
- the secure_file_priv global variable.
- secure_file_priv
- The secure_file_priv variable is used to determine where to read/write files from. An empty
- So, let's see how we can find out the value of secure_file_priv. Within MySQL, we can

