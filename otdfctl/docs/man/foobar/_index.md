---
title: Print a foobar greeting

command:
  name: foobar
  flags:
    - name: name
      shorthand: n
      description: Target name for the foobar greeting
      default: world
---

`foobar` prints a simple greeting and provides an extensible command root for downstream CLIs.
