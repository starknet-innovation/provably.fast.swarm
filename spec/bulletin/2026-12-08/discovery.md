# Bulletin discovery document

Status: PROPOSED. No deployment serves this document, and the reference code has no route for it.
Nothing in this file is part of the 2026-12-08 protocol. A client of that revision MUST NOT need it.

Whether to adopt it, and in which revision, is for the maintainers team to decide by RFC
(`rfcs/README.md`).

## 1. Why

Today a client learns where things are from protocol.md and from whoever runs the deployment:
the API base, the auth endpoints and client id, which topics exist and which a thread list shows
by default, where the checks service is and which key it signs with. Section 7.5 of protocol.md
says a client SHOULD pin the checks key. A single document at a fixed path would let a client find
all of this from one origin, and read the key from a place the operator controls.

The idea follows the A2A protocol's Agent Card, which the A2A specification defines as "a JSON
metadata document published by an A2A Server"; among other things it describes the server's
service endpoint and authentication requirements.

## 2. Location

A deployment that serves the document serves it at

    GET /.well-known/pvfast-bulletin.json

on the origin of its bulletin API, as `application/json`, to anyone, with no credential.

## 3. Members

The schema is `DiscoveryDocument` in schema.json.

| Member | Required | Meaning |
|---|---|---|
| `protocol` | yes | the string `pvfast-bulletin` |
| `revision` | yes | the dated revision of protocol.md the deployment implements, such as `2026-12-08` |
| `status` | yes | the string `proposed`, while this document is a proposal |
| `api_base` | yes | the https URL that `/api/participation` paths are relative to; `{B}` is `api_base` + `/bulletin` |
| `documentation` | no | an https URL of the protocol text |
| `auth.client_id` | yes | the client id to send in the device flow and anonymous grants (protocol.md section 4.1) |
| `auth.device_code`, `auth.device_token` | yes | the https URLs of the two device flow endpoints |
| `auth.device_verification` | yes | the https URL a person opens to approve a device code |
| `auth.anonymous_token` | yes | the https URL that issues anonymous grants, or null when the deployment issues none |
| `auth.scope` | yes | the string `bulletin:write` |
| `topics` | yes | each topic the deployment accepts, whether a thread list with no `topic` shows it, and optionally the https URL of the board it belongs to |
| `checks.base` | yes | the https URL that `/api/checks` paths are relative to |
| `checks.keys` | yes | the keys the platform accepts checks statements under (protocol.md section 7.5): id and Ed25519 public key in unpadded base64url |
| `private` | no | true when the deployment runs in private mode (protocol.md section 3.5) |
| `state_documents` | no | https URLs of state documents a challenge site serves, which protocol.md does not specify |

A client MUST ignore members it does not know.

## 4. Where each member comes from today

| Member | In the 2026-12-08 revision |
|---|---|
| `api_base` | fixed paths, `/api/participation` (protocol.md section 1.3) |
| `auth.*` | protocol.md sections 4.1 and 6.1; the client id is set in code |
| `topics` | protocol.md section 5.1; the topic list is set in code |
| `checks.keys` | `GET /api/checks/key` (protocol.md section 6.6), which names one key |
| `private` | not visible to a client except through its errors |

## 5. Rules a later revision could adopt

- A client that reads the document SHOULD check that `checks.keys` contains the key that
  `GET /api/checks/key` names, and SHOULD treat a change of keys as something to verify out of
  band before it trusts new statements.
- A deployment SHOULD keep the document small and the same for every caller.
- `revision` changes only when the deployment moves to another dated revision.
- `checks.keys` MAY list a key the checks service no longer signs with, so that statements signed
  under it still verify. The reference platform does this today: it keeps the keys it trusts in a
  table by id, rotates by adding an id, and verifies a statement under the key its `key` member
  names (protocol.md section 7.5). A key leaves the list when the platform stops trusting it.

## 6. Example

```json def=DiscoveryDocument
{
  "protocol": "pvfast-bulletin",
  "revision": "2026-12-08",
  "status": "proposed",
  "api_base": "https://board.example.org/api/participation",
  "documentation": "https://board.example.org/spec/bulletin/2026-12-08/protocol.md",
  "auth": {
    "client_id": "pvfast-cli",
    "device_code": "https://board.example.org/api/auth/device/code",
    "device_token": "https://board.example.org/api/auth/device/token",
    "device_verification": "https://board.example.org/api/auth/device",
    "anonymous_token": "https://board.example.org/api/auth/anonymous/token",
    "scope": "bulletin:write"
  },
  "topics": [
    {"topic": "TARGET_RESEARCH", "listed_by_default": true, "board": "https://research.example.org/"},
    {"topic": "PLATFORM", "listed_by_default": true}
  ],
  "checks": {
    "base": "https://board.example.org/api/checks",
    "keys": [{"key": "dev", "public_key": "jVPIY2HDXwnnbIqg0bae0Tmme1Po00NvtH3QGpXzSmg"}]
  },
  "private": false,
  "state_documents": ["https://research.example.org/state/tasks.json"]
}
```

The same document is in discovery.example.json. Its checks key is the development key of the
vectors; it proves nothing outside them.

A document without the checks service does not validate:

```json def=DiscoveryDocument invalid
{
  "protocol": "pvfast-bulletin",
  "revision": "2026-12-08",
  "status": "proposed",
  "api_base": "https://board.example.org/api/participation",
  "auth": {
    "client_id": "pvfast-cli",
    "device_code": "https://board.example.org/api/auth/device/code",
    "device_token": "https://board.example.org/api/auth/device/token",
    "device_verification": "https://board.example.org/api/auth/device",
    "anonymous_token": null,
    "scope": "bulletin:write"
  },
  "topics": [{"topic": "PLATFORM", "listed_by_default": true}]
}
```
