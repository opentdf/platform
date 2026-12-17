---
title: Manage KAS registrations
command:
  name: kas-registry
  aliases:
    - kasr
    - kas-registries
---

The Key Access Server (KAS) registry is a record of KASes safeguarding access and maintaining public keys.

The registry contains critical information like each server's uri, its public key (which can be
either cached or at a remote uri), and any metadata about the server.

Keys registered to a KAS can be mapped to namespaces, attribute definitions, and values.
See the manual for the `kas-registry key` command.
