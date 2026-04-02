# Vulnerable Application - Intentional Vulnerabilities Documentation

## ⚠️ SECURITY WARNING ⚠️

**THIS APPLICATION IS INTENTIONALLY VULNERABLE FOR EDUCATIONAL AND TESTING PURPOSES ONLY!**

- **DO NOT** deploy this application to a public server
- **DO NOT** use real credentials or sensitive data
- **DO NOT** run this in a production environment
- This application should only be run locally for penetration testing practice

---

## Overview

This vulnerable web application contains **140+ intentional vulnerabilities** across 7 attack categories, with **20 distinct vulnerabilities per category** and **20 test cases per vulnerability** (totaling **2,800+ test cases**).

### Categories Covered:
1. SQL Injection (SQLi)
2. NoSQL Injection (NoSQLi)
3. Cross-Site Scripting (XSS)
4. Command Injection (CmdI)
5. LDAP Injection (LDAPi)
6. XPath Injection (XPathi)

---

## Running the Application

```bash
cd /workspace/vulnerable-app
python app.py
```

The application will start on `http://localhost:5000`

---

## 1. SQL INJECTION (SQLi) - 20 Vulnerabilities

**Base Path:** `/vuln/sqli/`

| # | Endpoint | Description | Test Cases |
|---|----------|-------------|------------|
| 1 | `/login` | Authentication bypass via UNION-based injection | 20 |
| 2 | `/search` | Boolean-blind injection in search functionality | 20 |
| 3 | `/products` | Time-based blind injection in product filter | 20 |
| 4 | `/users/<id>` | Error-based injection in user profile | 20 |
| 5 | `/orders` | Stacked queries injection in order history | 20 |
| 6 | `/comments` | Second-order injection in comment system | 20 |
| 7 | `/register` | INSERT injection during registration | 20 |
| 8 | `/profile/update` | UPDATE injection in profile editing | 20 |
| 9 | `/sort` | ORDER BY clause injection | 20 |
| 10 | `/filter` | LIKE clause injection in filtering | 20 |
| 11 | `/group` | GROUP BY/HAVING injection | 20 |
| 12 | `/injection/in` | IN clause injection | 20 |
| 13 | `/limit` | LIMIT/OFFSET injection | 20 |
| 14 | `/join` | JOIN condition injection | 20 |
| 15 | `/case` | CASE expression injection | 20 |
| 16 | `/subquery` | Subquery injection | 20 |
| 17 | `/functions` | Function-based injection | 20 |
| 18 | `/cte` | CTE (Common Table Expression) injection | 20 |
| 19 | `/json` | JSON/JSONB injection | 20 |
| 20 | `/polyglot` | Polyglot SQL injection | 20 |

**Total SQLi Test Cases: 400**

---

## 2. NOSQL INJECTION (NoSQLi) - 20 Vulnerabilities

**Base Path:** `/vuln/nosqli/`

| # | Endpoint | Description | Test Cases |
|---|----------|-------------|------------|
| 1 | `/login` | Authentication bypass with $ne operator | 20 |
| 2 | `/search` | Query operator injection ($gt, $lt, $regex) | 20 |
| 3 | `/users` | $where JavaScript injection | 20 |
| 4 | `/aggregate` | Aggregation pipeline injection | 20 |
| 5 | `/mapreduce` | Map-Reduce JavaScript injection | 20 |
| 6 | `/hint` | Index hint injection | 20 |
| 7 | `/projection` | Projection abuse ($elemMatch) | 20 |
| 8 | `/update` | Update operator injection ($set, $inc) | 20 |
| 9 | `/delete` | Delete operation injection | 20 |
| 10 | `/bulk` | Bulk write operation injection | 20 |
| 11 | `/gridfs` | GridFS file retrieval injection | 20 |
| 12 | `/changestream` | Change stream injection | 20 |
| 13 | `/geospatial` | Geospatial query injection | 20 |
| 14 | `/textsearch` | Text search injection | 20 |
| 15 | `/ldap` | LDAP-style NoSQL injection | 20 |
| 16 | `/prototype` | Prototype pollution attack | 20 |
| 17 | `/bson` | BSON type confusion | 20 |
| 18 | `/cursor` | Cursor manipulation | 20 |
| 19 | `/readpref` | Read preference injection | 20 |
| 20 | `/sharding` | Sharded cluster injection | 20 |

**Total NoSQLi Test Cases: 400**

---

## 3. CROSS-SITE SCRIPTING (XSS) - 20+ Vulnerabilities

**Base Path:** `/vuln/xss/`

| # | Endpoint | Type | Description | Test Cases |
|---|----------|------|-------------|------------|
| 1 | `/reflected` | Reflected | Basic reflected XSS in search | 20 |
| 2 | `/stored` | Stored | Persistent XSS in comments | 20 |
| 3 | `/dom` | DOM-based | Client-side DOM manipulation | 20 |
| 4 | `/error` | Reflected | Error message XSS | 20 |
| 5 | `/upload` | Stored | File upload filename XSS | 20 |
| 6 | `/profile` | Stored | Profile field XSS | 20 |
| 7 | `/jsonp` | Reflected | JSONP callback XSS | 20 |
| 8 | `/headers` | Reflected | HTTP header injection | 20 |
| 9 | `/redirect` | Reflected | Redirect URL XSS | 20 |
| 10 | `/editor` | Stored | Rich text editor XSS | 20 |
| 11 | `/markdown` | Stored | Markdown renderer XSS | 20 |
| 12 | `/template` | Template | Template injection XSS | 20 |
| 13 | `/websocket` | Real-time | WebSocket message XSS | 20 |
| 14 | `/pdf` | Generated | PDF generation XSS | 20 |
| 15 | `/csv` | Export | CSV export XSS | 20 |
| 16 | `/xml` | XML | XML response XSS | 20 |
| 17 | `/graphql` | GraphQL | GraphQL error XSS | 20 |
| 18 | `/oauth` | OAuth | OAuth callback XSS | 20 |
| 19 | `/payment` | Payment | Payment form XSS | 20 |
| 20 | `/admin` | Admin Panel | Admin dashboard XSS | 20 |
| 21 | `/sitemap` | SEO | Sitemap generator XSS | 20 |
| 22 | `/rss` | Feed | RSS feed XSS | 20 |
| 23 | `/svg` | File | SVG rendering XSS | 20 |
| 24 | `/iframe` | Embed | Iframe content XSS | 20 |

**Total XSS Test Cases: 480+**

---

## 4. COMMAND INJECTION (CmdI) - 20 Vulnerabilities

**Base Path:** `/vuln/cmdi/`

| # | Endpoint | Description | Test Cases |
|---|----------|-------------|------------|
| 1 | `/ping` | Ping utility command injection | 20 |
| 2 | `/listdir` | Directory listing injection | 20 |
| 3 | `/convert` | File conversion injection | 20 |
| 4 | `/traceroute` | Network diagnostic injection | 20 |
| 5 | `/backup` | Backup creation injection | 20 |
| 6 | `/viewlogs` | Log viewer injection | 20 |
| 7 | `/resize` | Image processing injection | 20 |
| 8 | `/sendmail` | Email notification injection | 20 |
| 9 | `/dbdump` | Database dump injection | 20 |
| 10 | `/gitops` | Git operations injection | 20 |
| 11 | `/install` | Package installation injection | 20 |
| 12 | `/certgen` | Certificate generation injection | 20 |
| 13 | `/container` | Container management injection | 20 |
| 14 | `/scheduler` | Cron scheduler injection | 20 |
| 15 | `/dnslookup` | DNS lookup injection | 20 |
| 16 | `/whois` | WHOIS lookup injection | 20 |
| 17 | `/monitor` | System monitor injection | 20 |
| 18 | `/searchreplace` | Text search/replace injection | 20 |
| 19 | `/chmod` | Permission changer injection | 20 |
| 20 | `/process` | Process manager injection | 20 |

**Total Command Injection Test Cases: 400**

---

## 5. LDAP INJECTION (LDAPi) - 20 Vulnerabilities

**Base Path:** `/vuln/ldap/`

| # | Endpoint | Description | Test Cases |
|---|----------|-------------|------------|
| 1 | `/auth` | Authentication bypass injection | 20 |
| 2 | `/search/user` | User name search injection | 20 |
| 3 | `/search/group` | Group membership injection | 20 |
| 4 | `/search/email` | Email lookup injection | 20 |
| 5 | `/search/ou` | OU enumeration injection | 20 |
| 6 | `/search/description` | Description search injection | 20 |
| 7 | `/search/uidnumber` | UID number filter injection | 20 |
| 8 | `/search/homedir` | Home directory search injection | 20 |
| 9 | `/search/objectclass` | ObjectClass enumeration | 20 |
| 10 | `/search/member` | Member attribute injection | 20 |
| 11 | `/search/gidnumber` | GID number filter injection | 20 |
| 12 | `/search/dc` | Domain component injection | 20 |
| 13 | `/search/pwdpolicy` | Password policy injection | 20 |
| 14 | `/search/service` | Service account enumeration | 20 |
| 15 | `/search/cert` | Certificate mapping injection | 20 |
| 16 | `/search/contact` | Contact info injection | 20 |
| 17 | `/search/manager` | Manager search injection | 20 |
| 18 | `/search/room` | Room/location injection | 20 |
| 19 | `/search/role` | Application role injection | 20 |
| 20 | `/search/schema` | Schema attribute injection | 20 |

**Total LDAP Injection Test Cases: 400**

---

## 6. XPATH INJECTION (XPathi) - 20 Vulnerabilities

**Base Path:** `/vuln/xpath/`

| # | Endpoint | Description | Test Cases |
|---|----------|-------------|------------|
| 1 | `/auth` | Authentication bypass injection | 20 |
| 2 | `/search/employee` | Employee name search injection | 20 |
| 3 | `/search/department` | Department lookup injection | 20 |
| 4 | `/search/email` | Email address search injection | 20 |
| 5 | `/search/project` | Project lookup injection | 20 |
| 6 | `/check/role` | Role-based access injection | 20 |
| 7 | `/search/salary` | Salary range injection | 20 |
| 8 | `/search/location` | Location search injection | 20 |
| 9 | `/search/budget` | Budget query injection | 20 |
| 10 | `/search/leader` | Project leader injection | 20 |
| 11 | `/search/status` | Status filter injection | 20 |
| 12 | `/search/empid` | Employee ID injection | 20 |
| 13 | `/search/deptid` | Department ID injection | 20 |
| 14 | `/recover/password` | Password recovery injection | 20 |
| 15 | `/search/contact` | Contact lookup injection | 20 |
| 16 | `/search/projectid` | Project ID injection | 20 |
| 17 | `/search/firstname` | First name search injection | 20 |
| 18 | `/search/lastname` | Last name search injection | 20 |
| 19 | `/search/attribute` | Attribute search injection | 20 |
| 20 | `/search/boolean` | Boolean-based blind injection | 20 |

**Total XPath Injection Test Cases: 400**

---

## Summary Statistics

| Category | Vulnerabilities | Test Cases |
|----------|----------------|------------|
| SQL Injection | 20 | 400 |
| NoSQL Injection | 20 | 400 |
| Cross-Site Scripting | 24 | 480+ |
| Command Injection | 20 | 400 |
| LDAP Injection | 20 | 400 |
| XPath Injection | 20 | 400 |
| **TOTAL** | **124** | **2,480+** |

---

## Test Case Examples

Each vulnerability includes 20 documented test cases in the source code docstrings. Examples include:

### SQLi Example Test Cases:
- `' OR '1'='1`
- `UNION SELECT NULL,NULL,password FROM users--`
- `1; WAITFOR DELAY '0:0:5'--`
- `admin'--`

### NoSQLi Example Test Cases:
- `{"$ne": null}`
- `{"$gt": ""}`
- `{"$where": "this.password == 'admin'"}`

### XSS Example Test Cases:
- `<script>alert('XSS')</script>`
- `<img src=x onerror=alert(1)>`
- `javascript:alert(document.cookie)`

### Command Injection Example Test Cases:
- `; cat /etc/passwd`
- `| whoami`
- `$(id)`
- `` `uname -a` ``

### LDAP Injection Example Test Cases:
- `*)(uid=*`
- `admin)(|(uid=*`
- `*)(!(uid=guest)`

### XPath Injection Example Test Cases:
- `' or '1'='1`
- `admin' or ''='`
- `') or ('1'='1`

---

## Educational Purpose

This application is designed for:
- Penetration testing training
- Security benchmarking
- Vulnerability research
- Security tool testing
- Educational demonstrations

**Always use responsibly and ethically!**

---

## Disclaimer

This software is provided "as is" for educational purposes only. The authors are not responsible for any misuse or damage caused by this software. Users are expected to use this application legally and ethically, only in controlled environments they own or have explicit permission to test.
