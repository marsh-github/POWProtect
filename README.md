> POWProtect is still a work in progress
>
> If you have any new features you'd like to see added, don't be shy to submitting a pull request :)

![POWProtect](https://raw.githubusercontent.com/marsh-github/POWProtect/refs/heads/main/powprotect.png)

# POWProtect
![mit](https://img.shields.io/badge/MIT-green) ![go](https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white)

---

POWProtect is a Proof-of-Work HTTP/HTTPS reverse proxy designed to mitigate Layer 7 DDoS attacks using Argon2d. Written in Go, this fast and light-weight proxy can be hosted on edge servers for relatively low compute, making it perfect for large scale applications.

To combat attackers, POWProtect employs Argon2d, a data-dependent hashing algorithm specifically built for Proof-of-Work applications. This falls in line with up-to-date specifications such as [RFC 9106](https://rfc-editor.org/rfc/rfc9106.html) which specifically mentions Argon2d as "suitable for cryptocurrencies and proof-of-work applications with no threats from side-channel timing attacks".

POWProtect serves a small solver binary in WASM which makes it easy to split up work between multiple web workers (instances of the solver).

# Usage

### Clone repository

```bash
git clone https://github.com/marsh-github/POWProtect.git
cd ./POWProtect
```

### Install packages, build WASM, test, and run

```bash
go mod download
.\build-wasm.ps1
go test ./...
go run ./cmd/server
```

By default, the listener is bound to the loopback address `127.0.0.1`. If you are planning on using this for production deployments, please remember to supply a certificate and private key.

### Build executable binary

```bash
go build ./cmd/server -o ./bin/powprotect
```

# Request tracking

Each request is tracked by a unique 128-bit ID called `X-Request-ID`. POWProtect always includes it in the response header and in the request log alongside the IP address of the client. Any ID that the client provides to the server is automatically replaced so it can't spoof logs.

# Config

| Variable                             | Default               | Description                                                                                   |
|--------------------------------------|-----------------------|-----------------------------------------------------------------------------------------------|
| protection_mode                      | normal                | normal challenges suspicious requests; always_active challenges every unauthenticated request |
| listen_address                       | 127.0.0.1:8080        | Address where the proxy will listen; non-loopback listeners require TLS certificates          |
| upstream_address                     | http://127.0.0.1:8081 | Address where the proxy will forward requests to (Origin/Upstream server)                     |
| requests_per_second                  | 10                    | Limit on the number of individual requests per second                                         |
| burst_capacity                       | 20                    | Maximum number of requests that can be made at once                                           |
| maximum_body_bytes                   | 1048576               | Maximum number of bytes allowed in a packet body                                              |
| certificate_file                     | N/A                   | Certificate path required for non-loopback listeners                                          |
| private_key_file                     | N/A                   | Private key path required for non-loopback listeners                                          |
| minimum_tls_version                  | 1.2                   | Minimum TLS protocol version (1.2 or 1.3)                                                     |
| maximum_body_bytes_limit             | 16777216              | Upper validation limit for request bodies                                                     |
| maximum_request_target_bytes         | 8192                  | Maximum encoded request-target length                                                         |
| maximum_request_target_decode_depth  | 2                     | Number of URL-decoding passes when inspecting request targets                                 |
| suspicious_input_pattern             | N/A                   | Regular expression used to detect suspicious request content                                  |
| maximum_tracked_clients              | 10000                 | Maximum number of client buckets retained by the rate limiter                                 |
| client_inactivity_limit_seconds      | 600                   | Seconds before an inactive client bucket is removed                                           |
| cleanup_request_count_interval       | 128                   | Requests between inactive-client cleanup passes                                               |
| read_header_timeout_seconds          | 5                     | HTTP server read-header timeout                                                               |
| read_timeout_seconds                 | 30                    | HTTP server read timeout                                                                      |
| idle_timeout_seconds                 | 60                    | HTTP server idle timeout                                                                      |
| max_header_bytes                     | 1048576               | Maximum HTTP request header size                                                              |
| hash_length                          | 32                    | Argon2 hash length in bytes                                                                   |
| minimum_salt_length                  | 8                     | Minimum proof-of-work challenge salt length                                                   |
| maximum_salt_length                  | 1024                  | Maximum proof-of-work challenge salt length                                                   |
| maximum_time_cost                    | 10                    | Maximum Argon2 time cost                                                                      |
| maximum_memory_kib                   | 1048576               | Maximum Argon2 memory cost in KiB                                                             |
| maximum_parallelism                  | 64                    | Maximum Argon2 parallelism                                                                    |
| challenge_salt_length                | 16                    | Salt length used when issuing proof-of-work challenges                                        |
| challenge_difficulty_bits            | 9                     | Required leading zero bits in each proof-of-work hash                                         |
| challenge_time_cost                  | 1                     | Argon2 time cost used for issued challenges                                                   |
| challenge_memory_kib                 | 8192                  | Argon2 memory cost used for issued challenges in KiB                                          |
| challenge_parallelism                | 1                     | Argon2 parallelism used for issued challenges                                                 |
| challenge_signing_secret             | N/A                   | Optional 32+ byte HMAC secret for challenges                                                  |
| challenge_lifetime_seconds           | 60                    | Challenge validity lifetime                                                                   |
| authorization_token_secret           | N/A                   | Optional 32+ byte HMAC secret for authorization tokens                                        |
| authorization_token_lifetime_seconds | 600                   | Authorization cookie and bearer-token lifetime                                                |
| authorization_cookie_name            | pow_authorization     | Name of the authorization cookie                                                              |
| verification_maximum_body_bytes      | 16384                 | Maximum body size accepted by the proof-of-work verification endpoint                         |