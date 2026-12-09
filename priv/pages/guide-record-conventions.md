%{
  title: "Record Conventions",
  description: "House conventions for descriptions, CVSS scoring, CWE/CAPEC classification, credits, references, and the optional fields"
}
---

These conventions keep the CNA's records consistent. The
[machine-readable checklist](https://github.com/erlef-cna/varsel/tree/main/skills)
the [AI tooling](/guide/ai-tooling) runs encodes the same rules; this page is
the human-readable form.

The conventions apply to the container the CNA authors. For an
[upstream CVE](/guide/review-and-publication#upstream-cves) that is the CNA's
ADP container, never the upstream CNA's container. Validation of an upstream
record checks the CVE schema only, so review holds the ADP container to these
conventions by hand.

## Descriptions

A description is a report, not a blog post. Target 100 to 150 words, hard
ceiling 250, two paragraphs at most and often one.

Open with the standard CVE summary sentence, our convention:

> [PROBLEMTYPE] in [COMPONENT] in [VENDOR] [PRODUCT] allows [ATTACKER] to
> [IMPACT] via [VECTOR]

Drop the placeholders that do not apply rather than padding them out. The
rest of paragraph one says what the flaw actually is and who can trigger it.
Add a second paragraph only when the mechanism is not obvious from the
summary, or to rule out a more severe reading. Never a third.

Style rules, applied to every prose field:

- Write for a security-oriented audience in prose, not bullet lists.
- Inline code in backticks for paths, functions, and identifiers. No code
  blocks; describe code in prose, naming the file and the function.
- No affected versions in the description. Varsel appends the
  "This issue affects …" sentence, so writing it yourself publishes it twice.
- No other CVE IDs; name the vulnerability class instead.
- `TODO` marks any value not yet known, in URLs and prose alike. Never
  paraphrase it, and never write "no fix available": records are only
  published once a fix exists.
- Cut hedges, intensifiers, and background a security reader already has.

Varsel renders both the plain-text and the HTML form of each prose field from
the markdown, so write markdown once and check both on the case's **CVE**
tab.

## CVSS

The case carries a CVSS v4.0 **vector** per scenario; the numeric score and
severity bucket are derived from it at render time. Score the Base metrics
only, with a one-sentence rationale per metric in the proposal reasoning, and
keep both the score and the reasoning out of the description.

Every case has one score for the **GENERAL** scenario. It is the score for a
standard build in a standard configuration, it sets the case's severity, and
a case cannot publish without it.

In almost all cases, the GENERAL score is sufficient. Add a further scenario
only when a very uncommon use, demonstrated in the report, gives a very
different result. Name the condition in the scenario text, in plain text: for
example, remote code execution when the VM is built without stack protection,
next to a GENERAL score for the crash. Each further scenario keeps its own
vector and its own rationale.

The metric that most often goes wrong is Attack Vector:

- **Network only if the vulnerable component itself handles network
  traffic**: a web framework, an HTTP server, a protocol library. A
  general-purpose library is Local even when an application could expose it
  over the network.
- Within a network-handling library, **decoder and encoder bugs score
  differently**: a parser of bytes arriving off the wire is Network; an
  encoder runs on whatever the application passes it, so it is Local, since
  the attacker first has to get the application to call it. When in doubt:
  does the attacker send bytes, or get the application to pass a string?

Subsequent System impact (SC/SI/SA) stays None unless the impact meaningfully
extends beyond the vulnerable component.

## CWE and CAPEC

Pick the CWE for the **root cause**, not the impact, at the most specific
level that fits: Base rather than a broad Class or an over-narrow Variant.
One CWE is the norm; a second needs a genuinely distinct root cause.

Pick the CAPEC by **attack mechanism**, starting from the patterns MITRE maps
to the chosen CWE. Several CAPECs are fine when several distinct techniques
exploit the weakness.

The CWE and the CAPEC should agree. A CAPEC from a weakness family you
already ruled out when picking the CWE usually means one of the two is
wrong; re-pick both before settling for the mismatch. The same goes for
earlier cases on the same package: if the evidence points elsewhere, do not
copy their classification just to stay consistent.

## Credits

The roles are the CVE record format's, with their meanings:

- `finder` identified the vulnerability.
- `reporter` reported it to the vendor or the CNA.
- `analyst` validated the vulnerability, its accuracy, or its severity.
- `coordinator` facilitated the coordinated response process.
- `remediation developer` prepared the fix or other remediation.
- `remediation reviewer` reviewed the fix for effectiveness and completeness.
- `remediation verifier` tested the vulnerability or its remediation.
- `tool` names a tool used in discovering the vulnerability.
- `sponsor` supported the identification or remediation work.
- `other` covers anything else.

Give each person every role that applies. GHSA allows only one role per
person, so an advisory usually understates them; the CVE record has no such
limit, and several roles per person is the common case.

A case credits each person once, with all of their roles checked.

A credit that a Point of Contact excluded under
[Security Policy](/security-policy) section 3.4 stays off the case, also when
the advisory carries it.

Two more rules:

- `name` holds the full real name with its correct diacritics, nothing else.
  The affiliation goes in `organization`; Varsel renders the two together, so
  a name with the organization appended publishes it twice. Fall back to the
  bare handle only when the real name is genuinely unknown.
- Check how a person was credited on earlier records before inventing a new
  spelling.

A credit also names the person by their GitHub and hex.pm usernames. Give
them: a handle is checked at its provider, and when an account here holds
it, or the person signs in with it later, the credit links to that account.
A linked account supplies the name and organization the person asked to be
credited as (set on their account page) wherever the credit leaves them
blank, and a refresh button on the credit copies them again. A name you give
stands.

## References

References are ordered: the vendor advisory comes first (a GHSA is tagged
`vendor-advisory, related`). A reference may carry a name, the page's title
as a rule; the derived references come named. A case linked to its GitHub
advisory renders that reference itself; store one only for a case with no
link. The `patch` reference is derived from the fix commits and a `related`
one from the introducing commit, so add one by hand only when there is no
fix commit to point at, and a record naming OTP versions gets the
[OTP version-scheme page](https://www.erlang.org/doc/system/versions.html#order-of-versions)
derived too. Add further references only
when they give useful context; skip aggregators that just point back at this
same record.

## Workarounds, Configurations, Solutions

All three fields are optional, and **omitting them is the default**:

- **Workarounds** name a real mitigation available *without upgrading*:
  disabling the affected feature, avoiding the vulnerable API, a
  configuration change that closes the hole. Never "apply the patch", never
  "upgrade", and never "There are no workarounds"; omit instead.
- **Configurations** appear only when specific deployment conditions make the
  vulnerability reachable. Unconditional issues have none.
- **Solutions** appear only when remediation goes beyond upgrading, which is
  rare.

A workaround is advice users act on, so test it before publishing it: run the
exploit with the mitigation applied and confirm it no longer succeeds.

## Technical Analysis, Proof of Concept, Impact

Three markdown sections carry the depth a GHSA puts under Details, PoC and
Impact. All are optional.

- **Technical analysis** (`x_technicalAnalysis` on the record) explains how
  the vulnerability works. A multi-step chain gets bold sub-headings. The
  description still has to stand on its own; write it as if this section
  did not exist.
- **Proof of concept** (`x_proofOfConcept`) is the attack path in numbered
  steps, the minimum that reproduces the issue, not a complete exploit.
  Publish only one you have seen in the report or run yourself.
- **Impact** is written per CAPEC entry, as that entry's description: one or
  two sentences on what an attacker gains and who is affected in practice.
  No version ranges, no CVSS score, never "no fix available". An entry
  without one shows the CAPEC catalog name.

The OSV record carries all three under their own headings.

## Internal Notes

The internal notes field holds whatever helps the next human or agent working
the case: reproduction status, how the boundary commits were established,
ruled-out alternatives, dead ends. It is never published.

## Verifying Before Review

Before sending a case to review, refresh the
[derivation](/guide/affected-versions), open the case's **Publication** tab,
and clear everything it flags: publish blockers are hard stops, and the
built-in validation (CVE schema, cvelint, and the hex.pm package check) must
pass. Then cross-check the rendered record on the **CVE** tab against the
vendor advisory one last time:
version ranges, credits including pending ones, and any `TODO` the advisory
has since resolved.
