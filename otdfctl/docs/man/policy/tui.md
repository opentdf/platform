---
title: Open the policy console
command:
  name: tui
---

Open the interactive policy console. Select a profile and use saved credentials,
or sign in through a browser with a public PKCE client.

Browser login uses a public client such as `cli-client`. Authentication
endpoints must use HTTPS unless the platform profile is loopback or explicitly
configured to skip TLS verification for development.
