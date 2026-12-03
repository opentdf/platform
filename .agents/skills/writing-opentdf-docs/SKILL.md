---
name: writing-opentdf-docs
description: Write, update, or review user-facing OpenTDF guides, configuration examples, and Mermaid diagrams. Use for consistent structure, precise Platform and SDK naming, and docs that can be reused across sites.
---

# Writing user-facing docs

Start with the reader's task. Check nearby docs for conventions and verify
behavior against the implementation, default configuration, API definitions, or
tests for the version being documented.

## Structure a guide

1. **Define the feature.** Say what it controls and who uses it. Link to any
   similarly named service or feature and explain the difference in one sentence.
2. **Explain how it works.** Name the components, what each one owns, and what
   passes between them. For configuration that maps external inputs to internal
   behavior, show the input, mapping, and result.
3. **State the defaults.** Identify the applicable version and distinguish
   built-in behavior from quickstart fixtures and custom settings.
4. **Show how to configure it.** Use the smallest complete example for the task,
   or say which existing configuration a snippet must be merged into. Explain
   what it adds, replaces, or inherits. Use placeholders for secrets.
5. **Show how to verify it.** Give the expected result and, for controls such as
   authorization, an example of an operation that should be denied.

Use this order for conceptual and configuration guides where it fits. For a
reference or a narrow how-to, keep the surrounding format and include only the
context the reader needs.

## Draw diagrams that explain behavior

- Use a fenced `mermaid` diagram when a flow, boundary, or mapping is easier to
  understand visually. Use flowcharts for relationships and sequence diagrams
  for ordered exchanges.
- Name components consistently across prose and diagrams. Label edges with the
  action, input, or rule that explains the transition.
- When comparing a default with a customization, use the same orientation,
  labels for equivalent stages, and ordering where practical. Make the changed
  mapping visible and state any inherited behavior in the adjacent text.
- Give the diagram's main takeaway in text. Render the diagram in the target
  renderer when available and check labels and layout; distinguish syntax checks
  from visual review.

## Name the component in reusable prose

- Use **Platform** for the running service suite, **SDK** for a client library
  (such as **Go SDK**), and the specific service or tool name where it is more
  precise. Apply the same names to headings, diagram labels, and link text.
- Use **OpenTDF** when referring to the actual project or specification. Avoid
  using it as a generic name for a component in guides that may be imported into
  another documentation site.
- Keep literal API names, configuration keys and values, default role names
  such as `opentdf-admin`, file names, commands, and package paths intact.

## Review before handing off

- Check that defaults and examples agree with code and that the example's
  expected behavior is testable. Run the relevant checks when available.
- Check heading anchors, links, and code fences. For an import, check where
  repository-relative links and assets will resolve in the destination.
- State which examples and diagrams were verified and what remains unchecked.
