![POWProtect](https://raw.githubusercontent.com/marsh-github/POWProtect/refs/heads/main/powprotect.png)

# POWProtect
![mit](https://img.shields.io/badge/MIT-green) ![go](https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white)

---

POWProtect is a Proof-of-Work HTTP/HTTPS reverse proxy designed to mitigate Layer 7 DDoS attacks using Argon2d. Written in Go, this fast and light-weight proxy can be hosted on edge servers for relatively low compute, making it perfect for large scale applications.

To combat attackers, POWProtect employs Argon2d, a data-dependent hashing algorithm specifically built for Proof-of-Work applications. This falls in line with up-to-date specifications such as [RFC 9106](https://rfc-editor.org/rfc/rfc9106.html) which specifically mentions Argon2d as "suitable for cryptocurrencies and proof-of-work applications with no threats from side-channel timing attacks".