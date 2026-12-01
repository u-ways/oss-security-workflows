# Writing ADRs

Rules for every architecture decision record in this directory.

- One decision per ADR. File name `NNN-kebab-title.md`, numbered in order, with an
  imperative title: `# ADR NNN: <Decide something>`.
- Start with the header table (Status, Date, Deciders), then these sections in this
  order: Problem Statement, Decision, Reasons (with an alternatives table),
  Consequences, Related documents.
- Status is one of Proposed, Accepted, Superseded by ADR NNN, or Deprecated. Never
  rewrite an accepted decision: supersede it with a new ADR.
- Self-contained: a reader understands the decision without opening other files.
  Link to evidence (upstream docs, release notes, CVEs, spike runs) rather than
  restating it at length.
- Evidence-backed: name exact versions, dates and run links where they matter.
- Under 100 lines, British English, short sentences, prose wrapped at about 78
  characters. No mention of AI tools, and no private or proprietary references.
- Add every new ADR to the index in `README.md` in the same pull request; the
  documentation tests fail otherwise.
